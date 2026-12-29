//! Notices changes to the files attackers modify to gain or keep access.
use crate::model::{Finding, Severity, clean};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Default)]
pub struct Integrity {
    /// Path to fingerprint. `None` until the first scan has recorded a baseline.
    baseline: Option<BTreeMap<String, String>>,
}

const FILES: &[&str] = &[
    "etc/passwd", "etc/shadow", "etc/group", "etc/sudoers", "etc/hosts", "etc/crontab", "etc/ld.so.preload",
    "etc/ssh/sshd_config", "etc/profile", "etc/bash.bashrc", "etc/rc.local", "etc/environment",
];
const DIRS: &[&str] = &[
    "etc/sudoers.d", "etc/ssh/sshd_config.d", "etc/cron.d", "etc/cron.daily", "etc/cron.hourly",
    "var/spool/cron/crontabs", "etc/pam.d", "etc/systemd/system", "etc/profile.d",
];

/// (user, home) for root and human accounts.
fn homes(root: &Path) -> Vec<PathBuf> {
    fs::read_to_string(root.join("etc/passwd"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            (uid == 0 || (1000..60000).contains(&uid)).then(|| PathBuf::from(f.get(5).unwrap_or(&"")))
        })
        .collect()
}

/// Users control files in their home, so never block on a FIFO or read an
/// endless device.
fn fingerprint(p: &Path) -> std::io::Result<Option<String>> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(p)?;
    let m = f.metadata()?;
    if !m.is_file() {
        return Ok(None);
    }
    let mut buf = vec![];
    f.take(4 << 20).read_to_end(&mut buf)?;
    let hash: String = Sha256::digest(&buf).iter().map(|b| format!("{b:02x}")).collect();
    Ok(Some(format!("{hash}:{}:{:o}:{}", m.len(), m.mode() & 0o7777, m.uid())))
}

impl Integrity {
    /// Returns changes since the previous scan and the number of unreadable files.
    pub fn scan(&mut self, root: &Path) -> (Vec<Finding>, usize) {
        let mut paths: Vec<PathBuf> = FILES.iter().map(PathBuf::from).collect();
        let mut denied = 0;
        let mut denied_dirs = vec![];
        for d in DIRS {
            match fs::read_dir(root.join(d)) {
                Ok(it) => paths.extend(it.flatten().map(|e| Path::new(d).join(e.file_name()))),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    denied += 1;
                    denied_dirs.push(format!("/{d}/"));
                }
                Err(_) => {}
            }
        }
        for h in homes(root) {
            let h = h.strip_prefix("/").unwrap_or(&h).to_owned();
            paths.push(h.join(".ssh/authorized_keys"));
        }

        let mut current = BTreeMap::new();
        for p in paths {
            let name = format!("/{}", p.display());
            match fingerprint(&root.join(&p)) {
                Ok(Some(f)) => {
                    current.insert(name, f);
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    denied += 1;
                    // Unreadable is not deleted: carry the last known value over.
                    if let Some(f) = self.baseline.as_ref().and_then(|b| b.get(&name)) {
                        current.insert(name, f.clone());
                    }
                }
                _ => {}
            }
        }

        let mut out = vec![];
        if let Some(old) = &self.baseline {
            for (p, f) in old {
                if !current.contains_key(p) && denied_dirs.iter().any(|d| p.starts_with(d.as_str())) {
                    current.insert(p.clone(), f.clone());
                }
            }
            for (p, f) in &current {
                match old.get(p) {
                    None => out.push(finding(p, "created")),
                    Some(o) if o != f => out.push(finding(p, "modified")),
                    _ => {}
                }
            }
            out.extend(old.keys().filter(|p| !current.contains_key(*p)).map(|p| finding(p, "deleted")));
        }
        self.baseline = Some(current);
        (out, denied)
    }
}

fn finding(path: &str, what: &str) -> Finding {
    let (critical, risk) = if path.ends_with("authorized_keys") {
        (true, "This file decides who can log in over SSH without a password.")
    } else if path.contains("sudoers") {
        (true, "This file decides who can become root.")
    } else if path.contains("ld.so.preload") {
        (true, "This file injects code into every program; it is a classic rootkit trick.")
    } else if path.contains("cron") || path.contains("systemd") || path.contains("profile") || path.contains("rc.local") {
        (false, "Attackers use this location to restart malware automatically.")
    } else {
        (false, "This file controls accounts or system security.")
    };
    Finding {
        key: format!("file:{}", clean(path)),
        severity: if critical { Severity::Critical } else { Severity::Warning },
        category: "File",
        title: format!("Security file {what}: {}", clean(path)),
        detail: risk.into(),
        advice: "Expected right after you change settings, install or update software. Otherwise review the file.".into(),
        command: None,
    }
}
