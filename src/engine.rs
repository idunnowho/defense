//! Runs every detector and combines the results into a snapshot.
use crate::integrity::Integrity;
use crate::logs::{Analyzer, Follower, read_file};
use crate::model::*;
use crate::net::{self, SYN_RECV, Socket};
use crate::{hardening, procs};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What survives a restart of the agent.
#[derive(Serialize, Deserialize, Default)]
pub struct Persistent {
    store: Store,
    integrity: Integrity,
    /// Known network services as proto:port → process names.
    services: Option<BTreeMap<String, BTreeSet<String>>>,
    /// Timestamp (µs) of the last journal entry processed.
    journal_ts: u64,
}

/// Runs a task at a fixed interval, starting immediately.
struct Every(Duration, Option<Instant>);
impl Every {
    fn new(secs: u64) -> Self {
        Self(Duration::from_secs(secs), None)
    }
    fn due(&mut self) -> bool {
        let due = self.1.is_none_or(|t| t.elapsed() >= self.0);
        if due {
            self.1 = Some(Instant::now());
        }
        due
    }
}

pub struct Engine {
    root: PathBuf,
    live: bool,
    pub state: Persistent,
    analyzer: Analyzer,
    journal: Option<Follower>,
    journal_retry: Every,
    journal_denied: bool,
    integrity_every: Every,
    checks_every: Every,
    updates_every: Every,
    unreadable: usize,
    checks: Vec<Check>,
    updates: Option<Check>,
    gateways: HashMap<(String, String), String>,
    usb: Option<BTreeSet<String>>,
    resets: Option<(u64, Instant)>,
}

fn finding(key: &str, severity: Severity, category: &'static str, title: String, detail: String, advice: &str) -> Finding {
    Finding { key: key.into(), severity, category, title, detail, advice: advice.into(), command: None }
}

impl Engine {
    pub fn new(root: &Path, mut state: Persistent) -> Self {
        let live = root == Path::new("/");
        // Start with recent history so attacks from before launch show up.
        let day = if live { 86_400 } else { 0 };
        state.journal_ts = state.journal_ts.max(now().saturating_sub(day) * 1_000_000 * live as u64);
        Self {
            root: root.into(),
            live,
            state,
            analyzer: Analyzer::default(),
            journal: None,
            journal_retry: Every::new(10),
            journal_denied: live && !can_read_journal(),
            integrity_every: Every::new(10),
            checks_every: Every::new(10),
            updates_every: Every::new(30 * 60),
            unreadable: 0,
            checks: vec![],
            updates: None,
            gateways: HashMap::new(),
            usb: None,
            resets: None,
        }
    }

    pub fn tick(&mut self) -> Snapshot {
        let at = now();
        let journal_ok = self.journal();

        let table = net::sockets(&self.root);
        let net_ok = table.is_some();
        let socks = table.unwrap_or_default();
        let (procs, denied) = procs::scan(&self.root);
        let mut owner: HashMap<u64, (u32, &str)> = HashMap::new();
        for p in &procs {
            for (_, i) in &p.sockets {
                owner.entry(*i).or_insert((p.pid, &p.name));
            }
        }

        let mut ongoing = procs::analyze(&procs, &socks);
        ongoing.extend(self.network_conditions(&socks));
        self.new_services(&socks, &owner, denied > 0, at);
        self.gateway_changes(at);
        self.scan_rate(at);
        self.usb_devices(at);
        if self.integrity_every.due() {
            let (changes, unreadable) = self.state.integrity.scan(&self.root);
            self.unreadable = unreadable;
            for f in changes {
                self.state.store.event(f, at);
            }
        }
        self.state.store.sync_ongoing(ongoing, at);

        if self.live && self.updates_every.due() {
            self.updates = Some(hardening::pending_updates(&self.root));
        }
        if self.checks_every.due() {
            self.checks = hardening::run(&self.root, &socks);
        }
        let mut checks = self.checks.clone();
        checks.extend(self.updates.clone());
        checks.sort_by_key(|c| (c.status != Status::Fail, std::cmp::Reverse(c.severity)));

        let conn = |s: &Socket| {
            let o = owner.get(&s.inode).filter(|_| s.inode != 0);
            Conn {
                proto: if s.tcp { "TCP" } else { "UDP" }.into(),
                local: s.local.to_string(),
                remote: s.remote.to_string(),
                process: o.map_or("unknown".into(), |o| o.1.into()),
                pid: o.map(|o| o.0),
                exposed: s.exposed(),
            }
        };
        let mut listeners: Vec<Conn> = socks.iter().filter(|s| s.listening()).map(conn).collect();
        listeners.sort_by(|a, b| (!a.exposed, &a.process, &a.local).cmp(&(!b.exposed, &b.process, &b.local)));
        let mut connections: Vec<Conn> =
            socks.iter().filter(|s| s.tcp && s.state == net::ESTABLISHED && s.outside()).map(conn).collect();
        connections.sort_by(|a, b| (&a.process, &a.remote).cmp(&(&b.process, &b.remote)));

        let sensor = |name: &str, ok: bool, bad: String| Sensor {
            name: name.into(),
            ok,
            note: if ok { "Watching".into() } else { bad },
        };
        let sensors = vec![
            sensor("Logins & kernel log", journal_ok, "Cannot read the system journal".into()),
            sensor("Network", net_ok, "Cannot read network tables".into()),
            sensor(
                "Processes",
                !procs.is_empty() && denied == 0,
                if procs.is_empty() { "Cannot read the process table".into() } else { format!("{denied} processes hidden from this user") },
            ),
            sensor("File integrity", self.unreadable == 0, format!("{} protected files unreadable", self.unreadable)),
        ];
        Snapshot { generated: at, threats: self.state.store.list(), checks, listeners, connections, sensors }
    }

    /// Feeds new log entries to the analyzer. Returns whether logs are readable.
    fn journal(&mut self) -> bool {
        let entries = if !self.live {
            read_file(&self.root)
        } else {
            if self.journal.is_none() && self.journal_retry.due() {
                self.journal = Follower::start(self.state.journal_ts / 1_000_000).ok();
            }
            let Some(j) = &mut self.journal else { return false };
            let (entries, alive) = j.drain();
            if !alive {
                self.journal = None;
            }
            entries
        };
        let mut last = self.state.journal_ts;
        for e in entries {
            // The follower restarts on a whole second and replays a few entries.
            if e.ts <= self.state.journal_ts {
                continue;
            }
            last = last.max(e.ts);
            if let Some(f) = self.analyzer.ingest(&e) {
                self.state.store.event(f, e.ts / 1_000_000);
            }
        }
        self.state.journal_ts = last;
        (!self.live || self.journal.is_some()) && !self.journal_denied
    }

    fn network_conditions(&self, socks: &[Socket]) -> Vec<Finding> {
        let mut out = vec![];
        let half_open = socks.iter().filter(|s| s.tcp && s.state == SYN_RECV).count();
        if half_open >= 50 {
            out.push(finding(
                "synflood", Severity::Critical, "Network",
                "Denial-of-service: connection flood in progress".into(),
                format!("{half_open} half-open connections are waiting"),
                "Close the targeted service or drop off the network until it stops.",
            ));
        }
        for i in net::promiscuous(&self.root) {
            let i = clean(&i);
            out.push(finding(
                &format!("promisc:{i}"), Severity::Warning, "Network",
                format!("Network traffic is being captured on {i}"),
                "The interface is in promiscuous mode".into(),
                "Expected while you run Wireshark, tcpdump or virtual machines. Otherwise something is sniffing traffic.",
            ));
        }
        let arp = net::arp(&self.root);
        for (gw, dev) in net::gateways(&self.root) {
            let Some((_, mac, _)) = arp.iter().find(|a| a.0 == gw && a.2 == dev) else { continue };
            if let Some((ip, ..)) = arp.iter().find(|a| a.0 != gw && a.2 == dev && a.1 == *mac) {
                out.push(finding(
                    &format!("arp:dup:{gw}"), Severity::Critical, "Network",
                    "Possible man-in-the-middle on this network".into(),
                    format!("{ip} and your router {gw} share the hardware address {mac}"),
                    "Another device may be impersonating the router to read your traffic. Leave this network or use a VPN. Some routers legitimately own several addresses.",
                ));
            }
        }
        out
    }

    fn new_services(&mut self, socks: &[Socket], owner: &HashMap<u64, (u32, &str)>, partial: bool, at: u64) {
        let first = self.state.services.is_none();
        let known = self.state.services.get_or_insert_default();
        for s in socks.iter().filter(|s| s.listening() && s.exposed()) {
            let key = format!("{}:{}", if s.tcp { "tcp" } else { "udp" }, s.local.port());
            let name = owner.get(&s.inode).map(|o| o.1.to_string());
            let entry = known.get(&key);
            let seen = match (&name, entry) {
                (_, None) => false,
                (None, Some(_)) => true,
                // An owner we previously could not see is not a new service.
                (Some(n), Some(set)) => set.contains(n) || set.is_empty(),
            };
            // With full visibility, a missing owner means the process list is a
            // moment out of date; the next tick will have the name.
            if !seen && name.is_none() && !partial && !first {
                continue;
            }
            known.entry(key.clone()).or_default().extend(name.clone());
            if seen || first {
                continue;
            }
            let port = s.local.port();
            let who = name.unwrap_or_else(|| "An unidentified program".into());
            self.state.store.event(
                finding(
                    &format!("listen:{key}:{who}"),
                    if port < 32768 { Severity::Warning } else { Severity::Info },
                    "Network",
                    format!("New service open to the network on port {port}"),
                    format!("{who} started listening on {} ({})", s.local, if s.tcp { "TCP" } else { "UDP" }),
                    "Fine if you just started it. Otherwise find out what it is and stop it.",
                ),
                at,
            );
        }
    }

    fn gateway_changes(&mut self, at: u64) {
        let arp = net::arp(&self.root);
        for (gw, dev) in net::gateways(&self.root) {
            let Some((_, mac, _)) = arp.iter().find(|a| a.0 == gw && a.2 == dev) else { continue };
            let old = self.gateways.insert((gw.clone(), dev), mac.clone());
            if let Some(old) = old.filter(|o| o != mac) {
                self.state.store.event(
                    finding(
                        &format!("arp:change:{gw}"), Severity::Warning, "Network",
                        "Your router's identity changed".into(),
                        format!("{gw} was {old} and is now {mac}"),
                        "Normal if you just switched networks. Otherwise someone may be impersonating the router (ARP spoofing).",
                    ),
                    at,
                );
            }
        }
    }

    fn scan_rate(&mut self, at: u64) {
        let Some(n) = net::resets_sent(&self.root) else { return };
        if let Some((old, t)) = self.resets.replace((n, Instant::now())) {
            let rate = n.saturating_sub(old) as f32 / t.elapsed().as_secs_f32().max(0.5);
            if rate >= 100.0 {
                self.state.store.event(
                    finding(
                        "scan:rst", Severity::Warning, "Network",
                        "Possible port scan against this PC".into(),
                        format!("Rejecting {rate:.0} connections per second"),
                        "Someone may be probing for open ports. Turn on the firewall to hide them. Scans you run against yourself also trigger this.",
                    ),
                    at,
                );
            }
        }
    }

    fn usb_devices(&mut self, at: u64) {
        let dir = self.root.join("sys/bus/usb/devices");
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        let mut current = BTreeSet::new();
        for e in rd.flatten() {
            let id = e.file_name().to_string_lossy().into_owned();
            // Entries containing ':' are interfaces of a device.
            let Some((dev, _)) = id.split_once(':') else { continue };
            let attr = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default().trim().to_string();
            let keyboard = attr(e.path().join("bInterfaceClass")) == "03" && attr(e.path().join("bInterfaceProtocol")) == "01";
            let new = self.usb.as_ref().is_some_and(|u| !u.contains(&id));
            if keyboard && new {
                let name = clean(&attr(dir.join(dev).join("product")));
                self.state.store.event(
                    finding(
                        &format!("usb:kbd:{name}"), Severity::Warning, "Device",
                        "A new USB keyboard was connected".into(),
                        if name.is_empty() { "Unnamed device".into() } else { name.clone() },
                        "If you plugged in something that isn't a keyboard, unplug it: malicious USB sticks type commands by posing as one.",
                    ),
                    at,
                );
            }
            current.insert(id);
        }
        self.usb = Some(current);
    }
}

/// journalctl silently shows only your own entries unless you are root or in
/// one of these groups.
fn can_read_journal() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    std::process::Command::new("id").arg("-Gn").output().is_ok_and(|o| {
        String::from_utf8_lossy(&o.stdout).split_whitespace().any(|g| matches!(g, "adm" | "systemd-journal"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("defense-{name}-{}", std::process::id()));
            let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixture.sh");
            assert!(std::process::Command::new("sh").arg(script).arg(&dir).status().unwrap().success());
            Self(dir)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn threat<'a>(s: &'a Snapshot, key: &str) -> Option<&'a Threat> {
        s.threats.iter().find(|t| t.key == key && t.active)
    }

    #[test]
    fn detects_every_simulated_attack_and_nothing_else() {
        let f = Fixture::new("attacks");
        let s = Engine::new(&f.0, Default::default()).tick();
        let mut got: Vec<_> = s.threats.iter().filter(|t| t.active).map(|t| (t.key.as_str(), t.severity)).collect();
        got.sort();
        use Severity::*;
        assert_eq!(
            got,
            [
                ("arp:dup:192.168.1.1", Critical),
                ("auth:sudo:sam", Info),
                ("proc:c2port:1337", Warning),
                ("proc:masquerade:1400", Critical),
                ("proc:revshell:1337", Critical),
                ("proc:shm:1500", Critical),
                ("scan:198.51.100.23", Warning),
                ("ssh:fail:203.0.113.77", Critical),
            ]
        );
    }

    #[test]
    fn reports_configuration_problems() {
        let f = Fixture::new("checks");
        let s = Engine::new(&f.0, Default::default()).tick();
        let st = |id: &str| s.checks.iter().find(|c| c.id == id).unwrap().status;
        for id in ["firewall", "services", "ssh-root", "ssh-pass", "fail2ban", "empty-pass", "uid0", "kernel"] {
            assert_eq!(st(id), Status::Fail, "{id}");
        }
        assert_eq!(st("shadow"), Status::Pass);
        assert_eq!(st("apparmor"), Status::Pass);
        // ipv6 and fs settings are missing from the fixture: not a pass.
        assert_eq!(st("network"), Status::Unknown);
        assert_eq!(st("secureboot"), Status::Unknown);
    }

    #[test]
    fn notices_changes_between_scans() {
        let f = Fixture::new("changes");
        let mut e = Engine::new(&f.0, Default::default());
        e.tick();
        fs::write(f.0.join("home/sam/.ssh/authorized_keys"), "ssh-ed25519 EVIL").unwrap();
        fs::write(f.0.join("etc/sudoers.d/x"), "ALL").unwrap();
        fs::write(f.0.join("proc/net/arp"), "h\n192.168.1.1 0x1 0x2 aa:aa:aa:aa:aa:aa * eth0\n").unwrap();
        fs::write(f.0.join("proc/net/snmp"), "Tcp: InErrs OutRsts\nTcp: 0 9000\n").unwrap();
        let mut tcp = fs::read_to_string(f.0.join("proc/net/tcp")).unwrap();
        tcp += "   9: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 1000 0 200 1\n";
        fs::write(f.0.join("proc/net/tcp"), tcp).unwrap();
        std::os::unix::fs::symlink("socket:[200]", f.0.join("proc/950/fd/5")).unwrap();
        fs::remove_dir_all(f.0.join("proc/1337")).unwrap();
        let kbd = f.0.join("sys/bus/usb/devices/1-2:1.0");
        fs::create_dir_all(&kbd).unwrap();
        fs::write(kbd.join("bInterfaceClass"), "03\n").unwrap();
        fs::write(kbd.join("bInterfaceProtocol"), "01\n").unwrap();
        e.integrity_every = Every::new(10); // due again

        let s = e.tick();
        for key in [
            "file:/home/sam/.ssh/authorized_keys",
            "file:/etc/sudoers.d/x",
            "arp:change:192.168.1.1",
            "scan:rst",
            "listen:tcp:8080:bash",
            "usb:kbd:",
        ] {
            assert!(threat(&s, key).is_some(), "missing {key}: {:#?}", s.threats);
        }
        // The attacker's shell is gone: kept as history, no longer active.
        assert!(threat(&s, "proc:revshell:1337").is_none());
        assert!(s.threats.iter().any(|t| t.key == "proc:revshell:1337"));

        // A restart keeps history and baselines, and raises nothing twice.
        let saved = serde_json::to_vec(&e.state).unwrap();
        let again = Engine::new(&f.0, serde_json::from_slice(&saved).unwrap()).tick();
        let count = |s: &Snapshot, k: &str| s.threats.iter().find(|t| t.key == k).unwrap().count;
        assert_eq!(count(&again, "file:/etc/sudoers.d/x"), 1);
        assert_eq!(count(&again, "ssh:fail:203.0.113.77"), 12);
    }
}
