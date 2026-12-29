//! Checks the system's configuration and explains how to fix what is weak.
//! Nothing here changes the system: fixes are commands for the user to run.
use crate::model::{Check, Severity, Status};
use crate::net::Socket;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::SystemTime;

use Severity::{Critical, Info, Warning};
use Status::{Fail, Pass, Unknown};

fn read(root: &Path, p: &str) -> Option<String> {
    fs::read_to_string(root.join(p)).ok()
}

fn check(id: &str, title: &str, why: &str, severity: Severity, status: Status, note: impl Into<String>, fix: &[&str]) -> Check {
    Check {
        id: id.into(),
        title: title.into(),
        why: why.into(),
        severity,
        status,
        note: note.into(),
        fix: if status == Pass { vec![] } else { fix.iter().map(|s| s.to_string()).collect() },
    }
}

fn enabled_unit(root: &Path, unit: &str) -> bool {
    fs::read_dir(root.join("etc/systemd/system")).is_ok_and(|d| {
        // Enabled units are symlinks, which may dangle when viewed from a sandbox.
        d.flatten().any(|e| e.path().join(unit).symlink_metadata().is_ok())
    })
}

/// Value of an sshd option. sshd uses the first occurrence it reads, expands
/// `Include` in place, and conditional `Match` blocks end the global section.
/// `Err` if a config file could not be read.
fn sshd_option(root: &Path, file: &str, key: &str, depth: u8) -> Result<Option<String>, ()> {
    let text = read(root, file).ok_or(())?;
    for l in text.lines() {
        let mut w = l.split(|c: char| c.is_whitespace() || c == '=').filter(|w| !w.is_empty());
        let Some(k) = w.next() else { continue };
        if k.eq_ignore_ascii_case("match") {
            break;
        }
        if k.eq_ignore_ascii_case("include") && depth < 4 {
            for pat in w {
                let pat = pat.strip_prefix('/').map_or(format!("etc/ssh/{pat}"), String::from);
                let files = match pat.strip_suffix("/*.conf") {
                    Some(dir) => {
                        let mut v: Vec<String> = fs::read_dir(root.join(dir))
                            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                            .unwrap_or_default();
                        v.retain(|n| n.ends_with(".conf") && !n.starts_with('.'));
                        v.sort();
                        v.into_iter().map(|n| format!("{dir}/{n}")).collect()
                    }
                    None if pat.contains(['*', '?', '[']) => return Err(()),
                    None => vec![pat],
                };
                for f in files {
                    if let Some(v) = sshd_option(root, &f, key, depth + 1)? {
                        return Ok(Some(v));
                    }
                }
            }
        } else if k.eq_ignore_ascii_case(key) {
            return Ok(w.next().map(|v| v.trim_matches('"').to_lowercase()));
        }
    }
    Ok(None)
}

/// Checks a group of kernel settings, each with its minimum or allowed values.
fn sysctls(root: &Path, id: &str, title: &str, why: &str, sev: Severity, want: &[(&str, &[i64], &str)]) -> Check {
    let (mut bad, mut unknown) = (vec![], 0);
    for (name, ok, set) in want {
        let get = |n: &str| read(root, &format!("proc/sys/{}", n.replace('.', "/"))).and_then(|v| v.trim().parse::<i64>().ok());
        let v = if *name == "net.ipv4.conf.all.rp_filter" {
            // The kernel applies the stricter of "all" and the per-interface value.
            get(name).max(get("net.ipv4.conf.default.rp_filter"))
        } else {
            get(name)
        };
        match v {
            Some(v) if ok.contains(&v) => {}
            Some(v) => bad.push((*name, v, *set)),
            None => unknown += 1,
        }
    }
    if !bad.is_empty() {
        let note = bad.iter().map(|(n, v, _)| format!("{n} is {v}")).collect::<Vec<_>>().join(", ");
        let lines = bad.iter().map(|(n, _, s)| format!("{n}={s}\\n")).collect::<String>();
        let fix = format!("printf '{lines}' | sudo tee /etc/sysctl.d/99-defense-{id}.conf");
        return check(id, title, why, sev, Fail, note, &[&fix, "sudo sysctl --system"]);
    }
    let (st, note) = if unknown > 0 {
        (Unknown, format!("{unknown} of {} settings could not be read", want.len()))
    } else {
        (Pass, "All settings are safe".into())
    };
    check(id, title, why, sev, st, note, &[])
}

/// Services that should never face a network, by TCP port.
const RISKY: &[(u16, &str)] = &[
    (21, "FTP"), (23, "Telnet"), (111, "RPC"), (139, "NetBIOS"), (445, "Samba"), (512, "rexec"), (513, "rlogin"),
    (514, "rsh"), (2049, "NFS"), (2375, "Docker API"), (3306, "MySQL"), (5432, "PostgreSQL"), (5900, "VNC"),
    (5901, "VNC"), (6000, "X11"), (6379, "Redis"), (9200, "Elasticsearch"), (11211, "Memcached"), (27017, "MongoDB"),
];

/// Fast checks that only read files.
pub fn run(root: &Path, socks: &[Socket]) -> Vec<Check> {
    let mut out = vec![];
    let ssh_on = ["ssh.service", "sshd.service", "ssh.socket"].iter().any(|u| enabled_unit(root, u))
        || socks.iter().any(|s| s.tcp && s.listening() && s.local.port() == 22);

    // Firewall
    let ufw = read(root, "etc/ufw/ufw.conf")
        .is_some_and(|t| t.lines().any(|l| l.trim().replace('"', "").eq_ignore_ascii_case("enabled=yes")));
    let other = ["nftables.service", "firewalld.service", "netfilter-persistent.service"]
        .into_iter()
        .find(|u| enabled_unit(root, u));
    let mut fix = vec!["sudo apt install -y ufw", "sudo ufw default deny incoming"];
    if ssh_on {
        fix.push("sudo ufw allow ssh"); // don't lock out a remote user
    }
    fix.push("sudo ufw enable");
    let (st, note) = match (ufw, other) {
        (true, _) => (Pass, "UFW is enabled".to_string()),
        (_, Some(u)) => (Pass, format!("{u} is enabled (its rules were not reviewed)")),
        _ => (Fail, "No firewall is enabled at startup".into()),
    };
    out.push(check(
        "firewall", "Turn on the firewall",
        "Without a firewall every service on this PC can be reached by anyone on the same network.",
        Critical, st, note, &fix,
    ));

    // Exposed services
    let mut exposed: Vec<String> = socks
        .iter()
        .filter(|s| s.tcp && s.listening() && s.exposed())
        .filter_map(|s| RISKY.iter().find(|r| r.0 == s.local.port()))
        .map(|(p, n)| format!("{n} (port {p})"))
        .collect();
    exposed.sort();
    exposed.dedup();
    out.push(if exposed.is_empty() {
        check("services", "Close risky network services", "", Warning, Pass, "No high-risk services are exposed", &[])
    } else {
        check(
            "services", "Close risky network services",
            "These services are common break-in targets. Bind them to 127.0.0.1 or stop them if you don't use them.",
            Warning, Fail, format!("Open to the network: {}", exposed.join(", ")),
            &["sudo ss -tlnp", "sudo systemctl disable --now SERVICE_NAME"],
        )
    });

    // SSH
    if ssh_on {
        let opt = |k| sshd_option(root, "etc/ssh/sshd_config", k, 0);
        let (st, note) = match opt("PermitRootLogin") {
            Ok(Some(v)) if v == "yes" => (Fail, "PermitRootLogin is yes"),
            Ok(_) => (Pass, "Root cannot log in with a password"),
            Err(()) => (Unknown, "The SSH configuration could not be read"),
        };
        out.push(check(
            "ssh-root", "Block root login over SSH",
            "Root is the one username every attacker already knows.",
            Critical, st, note,
            &[
                "echo 'PermitRootLogin no' | sudo tee /etc/ssh/sshd_config.d/00-defense-root.conf",
                "sudo sshd -t && sudo systemctl reload ssh",
            ],
        ));
        let (st, note) = match opt("PasswordAuthentication") {
            Ok(Some(v)) if v == "no" => (Pass, "Only SSH keys are accepted"),
            Ok(_) => (Fail, "Passwords are accepted. Set up and test an SSH key before running this fix, or you will be locked out."),
            Err(()) => (Unknown, "The SSH configuration could not be read"),
        };
        out.push(check(
            "ssh-pass", "Use SSH keys instead of passwords",
            "Passwords can be guessed by brute force; keys effectively cannot.",
            Warning, st, note,
            &[
                "echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/00-defense-password.conf",
                "sudo sshd -t && sudo systemctl reload ssh",
            ],
        ));
        let f2b = root.join("usr/bin/fail2ban-server").exists() || root.join("usr/sbin/crowdsec").exists();
        out.push(check(
            "fail2ban", "Ban brute-force attackers automatically",
            "Fail2ban blocks an address after repeated failed logins, day and night.",
            Warning, if f2b { Pass } else { Fail },
            if f2b { "Installed" } else { "SSH is on but nothing bans repeated failures" },
            &["sudo apt install -y fail2ban", "sudo systemctl enable --now fail2ban"],
        ));
    }

    // Accounts
    let shadow = root.join("etc/shadow");
    let mode = fs::metadata(&shadow).ok().map(|m| m.permissions().mode());
    let (st, note) = match mode {
        None => (Unknown, "Could not inspect /etc/shadow".to_string()),
        Some(m) if m & 0o007 != 0 => (Fail, format!("/etc/shadow has mode {:o}", m & 0o777)),
        Some(_) => (Pass, "Password hashes are private".into()),
    };
    out.push(check(
        "shadow", "Protect the password file",
        "Any program can copy the password hashes and crack them offline.",
        Critical, st, note, &["sudo chown root:shadow /etc/shadow", "sudo chmod 640 /etc/shadow"],
    ));
    let (st, note) = match fs::read_to_string(&shadow) {
        Err(_) => (Unknown, "Needs the background agent to check".to_string()),
        Ok(t) => {
            let n = t.lines().filter(|l| l.split(':').nth(1) == Some("")).count();
            if n > 0 { (Fail, format!("{n} account(s) have an empty password")) } else { (Pass, "Every account is locked or has a password".into()) }
        }
    };
    out.push(check(
        "empty-pass", "Set a password on every account",
        "Anyone can log in to an account with an empty password.",
        Critical, st, note, &["sudo awk -F: '$2==\"\"{print $1}' /etc/shadow", "sudo passwd USERNAME"],
    ));
    let (st, note) = match read(root, "etc/passwd") {
        None => (Unknown, "Could not read /etc/passwd".to_string()),
        Some(t) => {
            let extra: Vec<String> = t
                .lines()
                .filter_map(|l| {
                    let mut f = l.split(':');
                    let name = f.next()?;
                    (f.nth(1)? == "0" && name != "root").then(|| crate::model::clean(name))
                })
                .collect();
            if extra.is_empty() { (Pass, "Only root is root".into()) } else { (Fail, format!("Also has full root powers: {}", extra.join(", "))) }
        }
    };
    out.push(check(
        "uid0", "Remove hidden root accounts",
        "A second account with user ID 0 is a classic backdoor.",
        Critical, st, note, &["awk -F: '$3==0{print $1}' /etc/passwd", "sudo passwd -l USERNAME"],
    ));

    // Kernel
    out.push(sysctls(
        root, "kernel", "Harden the kernel",
        "Stops programs from reading kernel memory addresses or spying on each other. Debuggers may need sudo afterwards.",
        Warning,
        &[
            ("kernel.randomize_va_space", &[2], "2"),
            ("kernel.kptr_restrict", &[1, 2], "2"),
            ("kernel.dmesg_restrict", &[1], "1"),
            ("kernel.yama.ptrace_scope", &[1, 2, 3], "1"),
            ("kernel.unprivileged_bpf_disabled", &[1, 2], "1"),
        ],
    ));
    out.push(sysctls(
        root, "network", "Block network spoofing tricks",
        "Prevents other machines on the network from rerouting your traffic or faking their address.",
        Warning,
        &[
            ("net.ipv4.tcp_syncookies", &[1, 2], "1"),
            ("net.ipv4.conf.all.rp_filter", &[1, 2], "2"),
            ("net.ipv4.conf.all.accept_redirects", &[0], "0"),
            ("net.ipv4.conf.default.accept_redirects", &[0], "0"),
            ("net.ipv6.conf.all.accept_redirects", &[0], "0"),
            ("net.ipv4.conf.all.accept_source_route", &[0], "0"),
        ],
    ));
    out.push(sysctls(
        root, "files", "Harden file handling",
        "Closes link-following tricks used to trick privileged programs into opening the wrong file.",
        Info,
        &[
            ("fs.protected_symlinks", &[1], "1"),
            ("fs.protected_hardlinks", &[1], "1"),
            ("fs.suid_dumpable", &[0, 2], "0"),
        ],
    ));
    let aa = read(root, "sys/module/apparmor/parameters/enabled");
    let on = aa.as_deref().map(str::trim) == Some("Y");
    out.push(check(
        "apparmor", "Enable AppArmor sandboxing",
        "AppArmor limits the damage a hacked program can do.",
        Warning, if on { Pass } else { Fail }, if on { "Enabled" } else { "Not active in the running kernel" },
        &["sudo apt install -y apparmor apparmor-utils", "sudo systemctl enable --now apparmor"],
    ));

    // Updates
    let update = if root.join("usr/bin/parrot-upgrade").exists() { "sudo parrot-upgrade" } else { "sudo apt update && sudo apt full-upgrade" };
    let age = fs::metadata(root.join("var/lib/apt/lists"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .map(|d| d.as_secs() / 86400);
    let (st, note) = match age {
        None => (Unknown, "Could not tell when updates were last checked".to_string()),
        Some(d) if d > 7 => (Fail, format!("Last checked {d} days ago")),
        Some(_) => (Pass, "Checked within the last week".into()),
    };
    out.push(check(
        "update-check", "Check for updates weekly",
        "New vulnerabilities are published daily. You can't patch what you haven't looked for.",
        Warning, st, note, &[update],
    ));
    if root.join("run/reboot-required").exists() {
        out.push(check(
            "reboot", "Restart to finish security updates",
            "A patched kernel only protects you after a restart.",
            Warning, Fail, "An installed update is waiting for a restart", &["sudo reboot"],
        ));
    }

    // Physical access
    let crypt = fs::read_dir(root.join("sys/block")).is_ok_and(|d| {
        d.flatten().any(|e| fs::read_to_string(e.path().join("dm/uuid")).is_ok_and(|u| u.starts_with("CRYPT-")))
    });
    out.push(check(
        "encryption", "Encrypt the disk",
        "If the PC is stolen, an unencrypted disk can be read by anyone. Turning this on means reinstalling Parrot with encryption selected.",
        Info, if crypt { Pass } else { Fail }, if crypt { "An encrypted volume is in use" } else { "No encrypted volume is open" }, &[],
    ));
    let sb = fs::read_dir(root.join("sys/firmware/efi/efivars")).ok().and_then(|d| {
        let e = d.flatten().find(|e| e.file_name().to_string_lossy().starts_with("SecureBoot-"))?;
        fs::read(e.path()).ok()?.last().copied()
    });
    out.push(check(
        "secureboot", "Turn on Secure Boot",
        "Secure Boot stops tampered boot loaders. Change it in the BIOS/UEFI menu, and first confirm your kernel and drivers are signed.",
        Info,
        match sb { Some(1) => Pass, Some(_) => Fail, None => Unknown },
        match sb { Some(1) => "On", Some(_) => "Off", None => "Not reported by this PC's firmware" },
        &[],
    ));
    out
}

/// Asks apt what is pending. Slow (seconds), so callers run it rarely.
pub fn pending_updates(root: &Path) -> Check {
    let fix = if root.join("usr/bin/parrot-upgrade").exists() { "sudo parrot-upgrade" } else { "sudo apt update && sudo apt full-upgrade" };
    let out = Command::new("apt")
        .args(["list", "--upgradable"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let (st, note, sev) = match out {
        Ok(o) if o.status.success() => {
            let t = String::from_utf8_lossy(&o.stdout);
            let pkgs: Vec<&str> = t.lines().filter(|l| l.contains("[upgradable")).collect();
            let sec = pkgs.iter().filter(|l| l.split(' ').next().unwrap_or("").contains("security")).count();
            match pkgs.len() {
                0 => (Pass, "Everything is up to date".to_string(), Warning),
                n if sec > 0 => (Fail, format!("{n} updates waiting, {sec} of them security fixes"), Critical),
                n => (Fail, format!("{n} updates waiting"), Warning),
            }
        }
        _ => (Unknown, "Could not ask apt".into(), Warning),
    };
    check("updates", "Install pending updates", "Most break-ins use holes that already have a fix.", sev, st, note, &[fix])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshd_first_value_wins_through_includes() {
        let root = std::env::temp_dir().join(format!("defense-ssh-{}", std::process::id()));
        let d = root.join("etc/ssh/sshd_config.d");
        fs::create_dir_all(&d).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "#PermitRootLogin yes\nInclude /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nMatch User x\n PasswordAuthentication no\n",
        )
        .unwrap();
        fs::write(d.join("50-a.conf"), "PermitRootLogin yes\n").unwrap();
        fs::write(d.join("00-b.conf"), "permitrootlogin no\n").unwrap();
        let get = |k| sshd_option(&root, "etc/ssh/sshd_config", k, 0);
        assert_eq!(get("PermitRootLogin"), Ok(Some("no".into())));
        assert_eq!(get("PasswordAuthentication"), Ok(None)); // only inside Match
        fs::remove_dir_all(&root).unwrap();
    }
}
