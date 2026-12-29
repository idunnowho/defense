//! Follows the systemd journal and recognises attacks in it.
use crate::model::{Finding, Severity, clean};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};

#[derive(Debug, Default)]
pub struct Entry {
    /// Microseconds since the epoch.
    pub ts: u64,
    pub ident: String,
    pub uid: Option<u32>,
    pub kernel: bool,
    pub msg: String,
}

pub fn parse(line: &str) -> Option<Entry> {
    let v: Value = serde_json::from_str(line).ok()?;
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let msg = match v.get("MESSAGE")? {
        Value::String(s) => s.clone(),
        // journald encodes non-UTF-8 messages as an array of bytes.
        Value::Array(a) => {
            let b: Vec<u8> = a.iter().filter_map(|x| x.as_u64()).map(|x| x as u8).collect();
            String::from_utf8_lossy(&b).into_owned()
        }
        _ => return None,
    };
    Some(Entry {
        ts: s("__REALTIME_TIMESTAMP")?.parse().ok()?,
        ident: s("SYSLOG_IDENTIFIER").unwrap_or("").into(),
        uid: s("_UID").and_then(|u| u.parse().ok()),
        kernel: s("_TRANSPORT") == Some("kernel"),
        msg,
    })
}

/// A running `journalctl --follow`.
pub struct Follower {
    child: Child,
    rx: Receiver<Entry>,
}

impl Follower {
    pub fn start(since_secs: u64) -> std::io::Result<Self> {
        let mut child = Command::new("journalctl")
            .args(["--follow", "--no-tail", "--quiet", "--output=json"])
            .arg("--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_UID,_TRANSPORT")
            .arg(format!("--since=@{since_secs}"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let out = child.stdout.take().expect("stdout is piped");
        // Bounded: a log flood slows the reader down instead of eating memory.
        let (tx, rx) = sync_channel(10_000);
        std::thread::spawn(move || {
            for line in BufReader::new(out).split(b'\n') {
                let Ok(line) = line else { break };
                if let Some(e) = parse(&String::from_utf8_lossy(&line)) {
                    if tx.send(e).is_err() {
                        break;
                    }
                }
            }
        });
        Ok(Self { child, rx })
    }

    /// Everything logged since the last call; `false` once journalctl has died.
    pub fn drain(&mut self) -> (Vec<Entry>, bool) {
        let mut v = vec![];
        while v.len() < 20_000 {
            match self.rx.try_recv() {
                Ok(e) => v.push(e),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return (v, false),
            }
        }
        (v, true)
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Simulated journal used when inspecting a directory other than `/`.
pub fn read_file(root: &Path) -> Vec<Entry> {
    std::fs::read_to_string(root.join("journal.jsonl")).unwrap_or_default().lines().filter_map(parse).collect()
}

const WINDOW: u64 = 10 * 60;
const MAX_TRACKED: usize = 5_000;

#[derive(Default)]
pub struct Analyzer {
    failures: HashMap<IpAddr, VecDeque<u64>>,
    local_failures: HashMap<String, VecDeque<u64>>,
    blocked: HashMap<IpAddr, VecDeque<(u64, u16)>>,
}

fn after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.split_once(key).map(|x| x.1)
}
fn word<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    after(s, key)?.split([' ', ',', ';']).next().filter(|w| !w.is_empty())
}
/// sshd puts the attacker-chosen username before the address, so only the last
/// " from " can be trusted.
fn ssh_ip(msg: &str) -> Option<IpAddr> {
    msg.rsplit_once(" from ")?.1.split_whitespace().next()?.parse().ok()
}
fn cap<K: Clone + std::hash::Hash + Eq, V>(m: &mut HashMap<K, V>, newest: impl Fn(&V) -> u64) {
    if m.len() > MAX_TRACKED {
        let mut ages: Vec<_> = m.iter().map(|(k, v)| (newest(v), k.clone())).collect();
        ages.sort_by_key(|a| a.0);
        for (_, k) in ages.into_iter().take(MAX_TRACKED / 2) {
            m.remove(&k);
        }
    }
}

impl Analyzer {
    pub fn ingest(&mut self, e: &Entry) -> Option<Finding> {
        let t = e.ts / 1_000_000;
        if e.kernel {
            return self.kernel(&e.msg, t);
        }
        // Any user can write "sshd: ..." to the log; only believe root.
        if e.ident.starts_with("sshd") && e.uid == Some(0) {
            return self.ssh(&e.msg, t);
        }
        self.local(e, t)
    }

    fn ssh(&mut self, m: &str, t: u64) -> Option<Finding> {
        let find = |key: String, severity, title: String, detail: String, advice: &str, command| {
            Some(Finding { key, severity, category: "Login", title, detail, advice: advice.into(), command })
        };
        if m.starts_with("Failed ") {
            let ip = ssh_ip(m)?;
            let q = self.failures.entry(ip).or_default();
            q.push_back(t);
            while q.len() > 1000 || q.front().is_some_and(|x| x + WINDOW < t) {
                q.pop_front();
            }
            let n = q.len();
            cap(&mut self.failures, |q| q.back().copied().unwrap_or(0));
            let (sev, title) = match n {
                0..=2 => (Severity::Info, format!("Failed SSH login from {ip}")),
                3..=9 => (Severity::Warning, format!("Repeated failed SSH logins from {ip}")),
                _ => (Severity::Critical, format!("SSH brute-force attack from {ip}")),
            };
            return find(
                format!("ssh:fail:{ip}"),
                sev,
                title,
                format!("{n} failures in 10 minutes · {}", clean(m)),
                "Block the address if you don't recognise it, and use SSH keys instead of passwords.",
                Some(format!("sudo ufw prepend deny from {ip}")),
            );
        }
        if m.starts_with("Accepted ") {
            let ip = ssh_ip(m)?;
            let fails =
                self.failures.get(&ip).map_or(0, |q| q.iter().filter(|x| **x + WINDOW >= t).count());
            return if fails >= 3 {
                find(
                    format!("ssh:breach:{ip}"),
                    Severity::Critical,
                    format!("SSH login succeeded after {fails} failures from {ip}"),
                    clean(m),
                    "Someone may have guessed a password. If this wasn't you: disconnect, change passwords, and check ~/.ssh/authorized_keys.",
                    Some(format!("sudo ufw prepend deny from {ip}")),
                )
            } else {
                find(
                    format!("ssh:ok:{ip}"),
                    Severity::Info,
                    format!("Remote login from {ip}"),
                    clean(m),
                    "No action needed if this was you.",
                    None,
                )
            };
        }
        None
    }

    fn local(&mut self, e: &Entry, t: u64) -> Option<Finding> {
        let m = &e.msg;
        let find = |key: String, severity, title: String, advice: &str| {
            Some(Finding {
                key,
                severity,
                category: "Account",
                title,
                detail: clean(m),
                advice: advice.into(),
                command: None,
            })
        };
        if m.starts_with("pam_unix(") && m.contains(":auth): authentication failure;") {
            let svc = clean(m[9..].split(':').next()?);
            let user = clean(word(m, " user=").unwrap_or("unknown"));
            let q = self.local_failures.entry(format!("{svc}:{user}")).or_default();
            q.push_back(t);
            while q.len() > 1000 || q.front().is_some_and(|x| x + WINDOW < t) {
                q.pop_front();
            }
            let n = q.len();
            cap(&mut self.local_failures, |q| q.back().copied().unwrap_or(0));
            return find(
                format!("auth:{svc}:{user}"),
                if n >= 3 { Severity::Warning } else { Severity::Info },
                format!("Wrong password for {user} ({svc}), {n} in 10 minutes"),
                "Fine if you mistyped. Otherwise someone, or some program, on this PC is guessing passwords.",
            );
        }
        if e.ident == "sudo" && m.contains("NOT in sudoers") {
            let user = clean(m.split_whitespace().next().unwrap_or("?"));
            return find(
                format!("sudo:denied:{user}"),
                Severity::Warning,
                format!("{user} tried to gain root without permission"),
                "Check who uses this account and what it was running.",
            );
        }
        if e.uid == Some(0) && e.ident == "useradd" && m.starts_with("new user:") {
            let user = clean(word(m, "name=").unwrap_or("?"));
            return find(
                format!("user:new:{user}"),
                Severity::Warning,
                format!("New user account created: {user}"),
                "Installing packages can create service accounts. If you didn't install anything, investigate.",
            );
        }
        if e.uid == Some(0) && e.ident == "usermod" && m.starts_with("add ") && (m.contains("'sudo'") || m.contains("'root'")) {
            return find(
                format!("user:admin:{}", clean(m)),
                Severity::Critical,
                "A user was given administrator rights".into(),
                "Confirm you made this change.",
            );
        }
        None
    }

    fn kernel(&mut self, m: &str, t: u64) -> Option<Finding> {
        let find = |key: String, severity, category, title: String, detail: String, advice: &str, command| {
            Some(Finding { key, severity, category, title, detail, advice: advice.into(), command })
        };
        if m.contains("[UFW BLOCK]") {
            // Only unsolicited packets: late replies to our own connections
            // also hit many ports and would look like a scan.
            let udp = m.contains("PROTO=UDP") && !matches!(word(m, "SPT="), Some("53" | "443" | "123"));
            let syn = m.contains(" SYN ") && !m.contains(" ACK ");
            if !(udp || syn) {
                return None;
            }
            let ip: IpAddr = word(m, "SRC=")?.parse().ok()?;
            let port: u16 = word(m, "DPT=")?.parse().ok()?;
            let q = self.blocked.entry(ip).or_default();
            q.push_back((t, port));
            while q.len() > 1000 || q.front().is_some_and(|x| x.0 + 60 < t) {
                q.pop_front();
            }
            let ports = q.iter().map(|x| x.1).collect::<HashSet<_>>().len();
            cap(&mut self.blocked, |q| q.back().map_or(0, |x| x.0));
            return if ports >= 10 {
                find(
                    format!("scan:{ip}"),
                    Severity::Warning,
                    "Network",
                    format!("Port scan from {ip}"),
                    format!("Probed {ports} different ports within a minute. The firewall blocked them."),
                    "Someone is mapping this PC for weaknesses. Block the address if you don't recognise it.",
                    Some(format!("sudo ufw prepend deny from {ip}")),
                )
            } else {
                None
            };
        }
        if m.contains("Possible SYN flooding on port") {
            return find(
                "synflood:log".into(),
                Severity::Critical,
                "Network",
                "Denial-of-service: connection flood detected".into(),
                clean(m),
                "The kernel is defending itself with SYN cookies. If it continues, close the service or drop off the network.",
                None,
            );
        }
        if m.contains("apparmor=\"DENIED\"") {
            let profile = clean(after(m, "profile=\"").and_then(|x| x.split('"').next()).unwrap_or("?"));
            return find(
                format!("apparmor:{profile}"),
                Severity::Info,
                "System",
                format!("AppArmor blocked an action by {profile}"),
                clean(m),
                "The sandbox did its job. Investigate only if you don't recognise the program.",
                None,
            );
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(ts: u64, msg: &str) -> Entry {
        Entry { ts: ts * 1_000_000, ident: "sshd-session".into(), uid: Some(0), kernel: false, msg: msg.into() }
    }

    #[test]
    fn brute_force_escalates_then_flags_breach() {
        let mut a = Analyzer::default();
        let fail = "Failed password for root from 203.0.113.9 port 4022 ssh2";
        let sev: Vec<_> = (0..10).map(|i| a.ingest(&ssh(1000 + i, fail)).unwrap().severity).collect();
        assert_eq!((sev[0], sev[2], sev[9]), (Severity::Info, Severity::Warning, Severity::Critical));
        let ok = a.ingest(&ssh(1011, "Accepted password for root from 203.0.113.9 port 4022 ssh2")).unwrap();
        assert_eq!(ok.severity, Severity::Critical);
        // Much later, the old failures no longer count.
        let ok = a.ingest(&ssh(9000, "Accepted password for root from 203.0.113.9 port 4022 ssh2")).unwrap();
        assert_eq!(ok.severity, Severity::Info);
    }

    #[test]
    fn username_cannot_frame_another_address() {
        let mut a = Analyzer::default();
        let f = a
            .ingest(&ssh(1, "Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.9 port 5 ssh2"))
            .unwrap();
        assert_eq!(f.key, "ssh:fail:203.0.113.9");
    }

    #[test]
    fn ordinary_users_cannot_forge_sshd_or_kernel_entries() {
        let mut a = Analyzer::default();
        let mut e = ssh(1, "Failed password for root from 203.0.113.9 port 4022 ssh2");
        e.uid = Some(1000);
        assert!(a.ingest(&e).is_none());
        e.msg = "TCP: Possible SYN flooding on port 80".into();
        assert!(a.ingest(&e).is_none());
    }

    #[test]
    fn late_web_replies_are_not_a_port_scan() {
        let mut a = Analyzer::default();
        let mut run = |flags: &str| {
            (0..12).filter_map(|p| {
                a.ingest(&Entry {
                    ts: 1_000_000,
                    kernel: true,
                    msg: format!("[UFW BLOCK] IN=eth0 SRC=198.51.100.7 DST=10.0.0.2 PROTO=TCP SPT=443 DPT={} WINDOW=1 RES=0x00 {flags} URGP=0", 4000 + p),
                    ..Default::default()
                })
            }).count()
        };
        assert_eq!(run("ACK FIN"), 0);
        assert!(run("SYN") > 0);
    }

    #[test]
    fn decodes_binary_messages() {
        let e = parse(r#"{"__REALTIME_TIMESTAMP":"5","MESSAGE":[104,105,255]}"#).unwrap();
        assert!(e.msg.starts_with("hi"));
    }
}
