//! Data shared between the detection engine, the background agent and the UI.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// Something a detector noticed.
#[derive(Clone, Debug)]
pub struct Finding {
    pub key: String,
    pub severity: Severity,
    pub category: &'static str,
    pub title: String,
    pub detail: String,
    pub advice: String,
    pub command: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Threat {
    pub key: String,
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub advice: String,
    pub command: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: u32,
    pub active: bool,
    /// True for conditions that hold for as long as we observe them (a running
    /// process), false for one-off events (a failed login).
    pub ongoing: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Pass,
    Fail,
    /// We could not look (usually missing privileges). Never counted as a pass.
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub why: String,
    pub severity: Severity,
    pub status: Status,
    pub note: String,
    pub fix: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Conn {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub process: String,
    pub pid: Option<u32>,
    pub exposed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Sensor {
    pub name: String,
    pub ok: bool,
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Snapshot {
    pub generated: u64,
    pub threats: Vec<Threat>,
    pub checks: Vec<Check>,
    pub listeners: Vec<Conn>,
    pub connections: Vec<Conn>,
    pub sensors: Vec<Sensor>,
}

impl Snapshot {
    /// Weighted share of verifiable checks that pass, minus a penalty for each
    /// live threat. `None` until at least one check could be verified.
    pub fn score(&self, dismissed: impl Fn(&Threat) -> bool) -> Option<u32> {
        let (mut pass, mut total) = (0u32, 0u32);
        for c in &self.checks {
            let w = match c.severity {
                Severity::Critical => 10,
                Severity::Warning => 5,
                Severity::Info => 2,
            };
            match c.status {
                Status::Pass => {
                    pass += w;
                    total += w;
                }
                Status::Fail => total += w,
                Status::Unknown => {}
            }
        }
        if total == 0 {
            return None;
        }
        let penalty: u32 = self
            .threats
            .iter()
            .filter(|t| t.active && !dismissed(t))
            .map(|t| match t.severity {
                Severity::Critical => 25,
                Severity::Warning => 8,
                Severity::Info => 0,
            })
            .sum();
        Some((pass * 100 / total).saturating_sub(penalty))
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Names, paths and log lines can be chosen by an attacker: drop control and
/// bidirectional-override characters, and bound the length.
pub fn clean(s: &str) -> String {
    let bad = |c: char| {
        c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let mut out: String = s.chars().map(|c| if bad(c) { ' ' } else { c }).take(200).collect();
    if s.chars().nth(200).is_some() {
        out.push('…');
    }
    out
}

const EVENT_ACTIVE_SECS: u64 = 30 * 60;
const MAX_THREATS: usize = 500;

#[derive(Serialize, Deserialize, Default)]
pub struct Store {
    map: BTreeMap<String, Threat>,
}

impl Store {
    fn upsert(&mut self, f: Finding, at: u64, ongoing: bool) {
        let t = self.map.entry(f.key.clone()).or_insert_with(|| Threat {
            key: f.key,
            severity: f.severity,
            category: f.category.into(),
            title: String::new(),
            detail: String::new(),
            advice: String::new(),
            command: None,
            first_seen: at,
            last_seen: at,
            count: 0,
            active: false,
            ongoing,
        });
        if !ongoing || !t.active {
            t.count = t.count.saturating_add(1);
        }
        // An event that already escalated stays escalated while it is live.
        t.severity = if t.active { t.severity.max(f.severity) } else { f.severity };
        t.title = f.title;
        t.detail = f.detail;
        t.advice = f.advice;
        t.command = f.command;
        t.last_seen = t.last_seen.max(at);
        t.active = true;
    }

    pub fn event(&mut self, f: Finding, at: u64) {
        self.upsert(f, at, false);
    }

    /// Replace the set of ongoing conditions with the ones seen just now.
    pub fn sync_ongoing(&mut self, found: Vec<Finding>, at: u64) {
        let live: HashSet<String> = found.iter().map(|f| f.key.clone()).collect();
        for f in found {
            self.upsert(f, at, true);
        }
        for t in self.map.values_mut() {
            t.active = if t.ongoing {
                live.contains(&t.key)
            } else {
                at.saturating_sub(t.last_seen) < EVENT_ACTIVE_SECS
            };
        }
        if self.map.len() > MAX_THREATS {
            // Evict quiet, minor, old entries first so noise can't push out a critical.
            let mut order: Vec<_> =
                self.map.values().map(|t| (t.active, t.severity, t.last_seen, t.key.clone())).collect();
            order.sort();
            for (.., key) in order.into_iter().take(self.map.len() - MAX_THREATS) {
                self.map.remove(&key);
            }
        }
    }

    /// Most urgent first.
    pub fn list(&self) -> Vec<Threat> {
        let mut v: Vec<_> = self.map.values().cloned().collect();
        v.sort_by_key(|t| std::cmp::Reverse((t.active, t.severity, t.last_seen)));
        v
    }
}
