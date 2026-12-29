//! Reads the process table and looks for signs of malicious processes.
use crate::model::{Finding, Severity, clean};
use crate::net::{ESTABLISHED, Socket};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmdline: String,
    /// `None` when we lack permission, or for kernel threads.
    pub exe: Option<String>,
    /// (file descriptor, socket inode)
    pub sockets: Vec<(u32, u64)>,
}

/// Returns the processes and how many could not be inspected for lack of privileges.
pub fn scan(root: &Path) -> (Vec<Proc>, usize) {
    let (mut out, mut denied) = (vec![], 0);
    let Ok(dir) = fs::read_dir(root.join("proc")) else { return (out, denied) };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let p = e.path();
        // The process may exit at any point while we look at it.
        let Ok(status) = fs::read_to_string(p.join("status")) else { continue };
        let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).unwrap_or("");
        let cmdline = String::from_utf8_lossy(&fs::read(p.join("cmdline")).unwrap_or_default())
            .trim_end_matches('\0')
            .replace('\0', " ");
        let mut sockets = vec![];
        match fs::read_dir(p.join("fd")) {
            Ok(fds) => {
                for fd in fds.flatten() {
                    let Ok(link) = fs::read_link(fd.path()) else { continue };
                    let inode = link
                        .to_str()
                        .and_then(|s| s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok());
                    let n = fd.file_name().to_str().and_then(|s| s.parse().ok());
                    if let (Some(n), Some(i)) = (n, inode) {
                        sockets.push((n, i));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied += 1,
            Err(_) => {}
        }
        out.push(Proc {
            pid,
            ppid: field("PPid:").parse().unwrap_or(0),
            name: clean(field("Name:")),
            cmdline: clean(&cmdline),
            exe: fs::read_link(p.join("exe")).ok().map(|l| l.to_string_lossy().into_owned()),
            sockets,
        });
    }
    (out, denied)
}

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "busybox", "rbash", "mksh"];
const MINERS: &[&str] =
    &["xmrig", "minerd", "cpuminer", "ccminer", "ethminer", "cgminer", "nbminer", "kinsing", "kdevtmpfsi", "xmr-stak"];
/// Defaults used by common remote-access payloads and botnets.
const BACKDOOR_PORTS: &[u16] = &[1337, 4444, 4445, 5554, 6666, 6667, 9001, 12345, 27374, 31337];

fn base(path: &str) -> &str {
    path.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or("")
}

pub fn analyze(procs: &[Proc], socks: &[Socket]) -> Vec<Finding> {
    let by_inode: HashMap<u64, &Socket> = socks.iter().filter(|s| s.inode != 0).map(|s| (s.inode, s)).collect();
    let mut out = vec![];
    for p in procs {
        let exe = p.exe.as_deref().unwrap_or("");
        let kill = Some(format!("sudo kill -STOP {}", p.pid));
        let what = format!("{} (PID {}) · {}", p.name, p.pid, if p.cmdline.is_empty() { "no command line" } else { &p.cmdline });
        let mut add = |kind: &str, severity, title: &str, detail: String, advice: &str, command| {
            out.push(Finding {
                key: format!("proc:{kind}:{}", p.pid),
                severity,
                category: "Process",
                title: title.into(),
                detail,
                advice: advice.into(),
                command,
            })
        };

        // A shell reading its commands directly from a remote machine.
        let remote = p
            .sockets
            .iter()
            .filter(|(fd, _)| *fd == 0)
            .filter_map(|(_, i)| by_inode.get(i))
            .find(|s| s.tcp && s.state == ESTABLISHED && s.outside());
        if let (true, Some(s)) = (SHELLS.contains(&base(exe)) || SHELLS.contains(&p.name.as_str()), remote) {
            add(
                "revshell",
                Severity::Critical,
                "Reverse shell: a remote machine is controlling a shell",
                format!("{what} · connected to {}", s.remote),
                "If this isn't your own lab session, disconnect from the network now. Freezing the process keeps the evidence.",
                kill.clone(),
            );
        }

        if MINERS.iter().any(|m| p.name.eq_ignore_ascii_case(m) || base(exe).eq_ignore_ascii_case(m)) {
            add(
                "miner",
                Severity::Critical,
                "Cryptominer or known malware process",
                what.clone(),
                "The name matches known mining malware. Freeze it, then find how it was started (cron, systemd, SSH keys).",
                kill.clone(),
            );
        }

        // Real kernel threads have no executable.
        if p.cmdline.starts_with('[') && !exe.is_empty() && p.ppid != 2 && p.pid != 2 {
            add(
                "masquerade",
                Severity::Critical,
                "Process pretending to be part of the kernel",
                format!("{what} · really running {}", clean(exe)),
                "Malware hides by using kernel thread names. Freeze it and inspect the file it runs.",
                kill.clone(),
            );
        }

        if exe.starts_with("/dev/shm/") || exe.starts_with("/run/shm/") {
            add(
                "shm",
                Severity::Critical,
                "Program running from shared memory",
                format!("{what} · {}", clean(exe)),
                "Legitimate software almost never runs from /dev/shm; malware does it to avoid touching disk.",
                kill.clone(),
            );
        } else if exe.starts_with("/memfd:") {
            add(
                "memfd",
                Severity::Warning,
                "Program running with no file on disk",
                format!("{what} · {}", clean(exe)),
                "Used by fileless malware, and by a few legitimate container tools. Confirm you recognise it.",
                kill.clone(),
            );
        } else if exe.starts_with("/tmp/") || exe.starts_with("/var/tmp/") {
            // AppImages mount themselves under /tmp/.mount_*
            let appimage = exe.starts_with("/tmp/.mount_");
            add(
                "tmp",
                if appimage { Severity::Info } else { Severity::Warning },
                if appimage { "AppImage running" } else { "Program running from a temporary folder" },
                format!("{what} · {}", clean(exe)),
                "Anyone can write to temporary folders, so dropped malware often runs there. Confirm you started this.",
                (!appimage).then(|| kill.clone()).flatten(),
            );
        }

        let suspicious = p
            .sockets
            .iter()
            .filter_map(|(_, i)| by_inode.get(i))
            .find(|s| s.tcp && s.state == ESTABLISHED && s.outside() && BACKDOOR_PORTS.contains(&s.remote.port()));
        if let Some(s) = suspicious {
            add(
                "c2port",
                Severity::Warning,
                "Connection to a port commonly used by backdoors",
                format!("{what} · connected to {}", s.remote),
                "Expected if you are running a security lab. Otherwise treat the program as suspicious.",
                kill,
            );
        }
    }
    out
}
