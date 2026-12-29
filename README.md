# Defense

A real-time security and performance dashboard for Parrot OS (and other Debian-based systems).

## Install

On the Parrot PC, with [Rust](https://rustup.rs) 1.85+ and `build-essential`:

    ./install.sh

Then open **Defense** from the applications menu. `./install.sh --uninstall` removes it.

To see the dashboard under attack without any real danger:

    sh tests/fixture.sh /tmp/demo && defense --root /tmp/demo

## What it watches

| Area | Detects |
|---|---|
| Logins | SSH brute force, a login that succeeds after failures, wrong sudo passwords, new users and admins |
| Processes | Reverse shells, cryptominers, fake kernel threads, programs running from memory or temp folders |
| Network | Port scans, connection floods, router impersonation, packet capture, backdoor ports, newly opened services |
| Files | Changes to accounts, sudo, SSH keys and config, cron, systemd units, PAM, `ld.so.preload` |
| Devices | New USB keyboards (BadUSB) |

**Tasks to fix** checks the firewall, SSH, updates, accounts, kernel settings, AppArmor, disk encryption
and Secure Boot, and gives the commands that fix each problem.

## How it works

`defense agent` runs as root under systemd, looks every two seconds, and writes `/run/defense/snapshot.json`.
The window runs as you and only reads that file. The agent opens no network ports, accepts no commands,
sends nothing anywhere, and its systemd sandbox stops it from changing the system.
Without the agent the window scans by itself, but sees only what your user can see.

## Limits

- It detects and advises; it does not block attacks or remove malware. The firewall and fail2ban do the blocking.
- Detection is by known patterns. A quiet dashboard is not proof that a PC is clean, and malware that
  already controls the kernel can hide from any program running on it.
- Port scans are identified by source only when UFW is on with logging enabled.
- Security-lab tools (Metasploit, netcat, Wireshark) look like attacks because they work the same way.
  Dismiss those alerts; they come back only if it happens again.
- Popup alerts appear while the window is open. The agent keeps recording when it is closed.

## Development

    cargo test
    cargo run -- --root DIR     # inspect a simulated system
    cargo run -- report         # one scan as JSON
