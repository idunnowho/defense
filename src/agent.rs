//! Background agent: runs the engine as root and publishes snapshots to a
//! file. It opens no sockets and accepts no commands, so the unprivileged
//! dashboard cannot be used to attack it.
use crate::engine::{Engine, Persistent};
use crate::model::{Snapshot, now};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

pub const SNAPSHOT: &str = "/run/defense/snapshot.json";
const STATE: &str = "/var/lib/defense/state.json";
const STALE_SECS: u64 = 15;

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
    f.write_all(data)?;
    fs::rename(&tmp, path)
}

pub fn run() -> io::Result<()> {
    let state = match fs::read(STATE) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            eprintln!("saved state is unreadable, starting fresh: {e}");
            Persistent::default()
        }),
        Err(_) => Persistent::default(),
    };
    let mut engine = Engine::new(Path::new("/"), state);
    let mut saved: Option<Instant> = None;
    loop {
        let snap = engine.tick();
        write_atomic(Path::new(SNAPSHOT), &serde_json::to_vec(&snap)?, 0o640)?;
        if saved.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
            // Losing history is not a reason to stop protecting.
            if let Err(e) = write_atomic(Path::new(STATE), &serde_json::to_vec(&engine.state)?, 0o600) {
                eprintln!("cannot save state: {e}");
            }
            saved = Some(Instant::now());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// The agent's latest snapshot, if it is running.
pub fn latest() -> Option<Snapshot> {
    let s: Snapshot = serde_json::from_slice(&fs::read(SNAPSHOT).ok()?).ok()?;
    (now().saturating_sub(s.generated) < STALE_SECS).then_some(s)
}
