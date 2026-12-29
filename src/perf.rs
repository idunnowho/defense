//! CPU, memory, disk, network and process metrics.
use std::collections::{HashSet, VecDeque};
use std::time::Instant;
use sysinfo::{Components, Disks, Networks, ProcessesToUpdate, System};

pub const HISTORY: usize = 120;

#[derive(Clone, Default)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub cpu: f32,
    pub mem: u64,
}

#[derive(Clone, Default)]
pub struct Disk {
    pub mount: String,
    pub used: u64,
    pub total: u64,
}

#[derive(Clone, Default)]
pub struct Perf {
    pub ready: bool,
    pub cpu: f32,
    pub cores: Vec<f32>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub down: f32,
    pub up: f32,
    pub temp: Option<f32>,
    pub load: [f64; 3],
    pub uptime: u64,
    pub disks: Vec<Disk>,
    pub procs: Vec<Proc>,
    pub proc_count: usize,
    pub cpu_hist: VecDeque<f32>,
    pub mem_hist: VecDeque<f32>,
    pub down_hist: VecDeque<f32>,
    pub up_hist: VecDeque<f32>,
}

impl Perf {
    pub fn mem_pct(&self) -> f32 {
        pct(self.mem_used, self.mem_total)
    }
}

pub fn pct(used: u64, total: u64) -> f32 {
    if total == 0 { 0.0 } else { used as f32 / total as f32 * 100.0 }
}

fn push(h: &mut VecDeque<f32>, v: f32) {
    if h.len() == HISTORY {
        h.pop_front();
    }
    h.push_back(v);
}

pub struct Collector {
    sys: System,
    nets: Networks,
    disks: Disks,
    temps: Components,
    last: Instant,
    tick: u32,
    pub perf: Perf,
}

impl Collector {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        Self {
            sys,
            nets: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            temps: Components::new_with_refreshed_list(),
            last: Instant::now(),
            tick: 0,
            perf: Perf::default(),
        }
    }

    pub fn sample(&mut self) {
        let secs = self.last.elapsed().as_secs_f32().max(0.1);
        self.last = Instant::now();
        self.sys.refresh_cpu_all();
        self.sys.refresh_memory();
        self.nets.refresh(true);
        let p = &mut self.perf;

        p.cpu = self.sys.global_cpu_usage().clamp(0.0, 100.0);
        p.cores = self.sys.cpus().iter().map(|c| c.cpu_usage()).collect();
        p.mem_used = self.sys.used_memory();
        p.mem_total = self.sys.total_memory();
        p.swap_used = self.sys.used_swap();
        p.swap_total = self.sys.total_swap();

        let (mut rx, mut tx) = (0, 0);
        for (name, n) in &self.nets {
            if name != "lo" && name != "lo0" {
                rx += n.received();
                tx += n.transmitted();
            }
        }
        p.down = rx as f32 / secs;
        p.up = tx as f32 / secs;
        let l = System::load_average();
        p.load = [l.one, l.five, l.fifteen];
        p.uptime = System::uptime();

        // Walking every process and disk is the expensive part: do it less often.
        if self.tick % 2 == 0 {
            self.sys.refresh_processes(ProcessesToUpdate::All, true);
            let cores = p.cores.len().max(1) as f32;
            let mut v: Vec<Proc> = self
                .sys
                .processes()
                .values()
                .filter(|x| x.thread_kind().is_none())
                .map(|x| Proc {
                    pid: x.pid().as_u32(),
                    name: crate::model::clean(&x.name().to_string_lossy()),
                    cpu: x.cpu_usage() / cores,
                    mem: x.memory(),
                })
                .collect();
            p.proc_count = v.len();
            v.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.mem.cmp(&a.mem)));
            v.truncate(40);
            p.procs = v;
        }
        if self.tick % 5 == 0 {
            self.disks.refresh(true);
            self.temps.refresh(true);
            let mut seen = HashSet::new();
            p.disks = self
                .disks
                .iter()
                .filter(|d| d.total_space() > 0 && !d.name().to_string_lossy().starts_with("/dev/loop"))
                .filter(|d| seen.insert(d.name().to_owned()))
                .map(|d| Disk {
                    mount: d.mount_point().display().to_string(),
                    used: d.total_space() - d.available_space().min(d.total_space()),
                    total: d.total_space(),
                })
                .collect();
            p.temp = self
                .temps
                .iter()
                .filter_map(|c| c.temperature())
                .filter(|t| t.is_finite() && *t > 0.0 && *t < 150.0)
                .reduce(f32::max);
        }
        self.tick = self.tick.wrapping_add(1);

        push(&mut p.cpu_hist, p.cpu);
        push(&mut p.mem_hist, pct(p.mem_used, p.mem_total));
        push(&mut p.down_hist, p.down);
        push(&mut p.up_hist, p.up);
        p.ready = true;
    }
}
