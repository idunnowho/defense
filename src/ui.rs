//! The dashboard window.
use crate::engine::Engine;
use crate::model::*;
use crate::perf::{Collector, Perf, pct};
use crate::widgets::*;
use crate::{agent, model};
use eframe::egui::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const GAP: f32 = 14.0;

#[derive(Default)]
struct Shared {
    perf: Perf,
    snap: Option<Snapshot>,
    from_agent: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Threats,
    Tasks,
    Performance,
    Network,
}

struct App {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    simulated: bool,
    page: Page,
    filter: Option<Severity>,
    history: bool,
    /// Threat key → occurrence count when dismissed. It returns if it happens again.
    dismissed: HashMap<String, u32>,
    copied: Option<(String, f64)>,
    #[cfg(debug_assertions)]
    shot: Option<(String, u32)>,
}

pub fn run(root: PathBuf) -> eframe::Result {
    let size = [1280.0, 840.0];
    #[cfg(debug_assertions)]
    let size = if std::env::var_os("DEFENSE_SMALL").is_some() { [1040.0, 700.0] } else { size };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("Defense")
            .with_app_id("defense")
            .with_inner_size(size)
            .with_min_inner_size([1040.0, 700.0]),
        ..Default::default()
    };
    eframe::run_native("defense", options, Box::new(move |cc| Ok(Box::new(App::new(&cc.egui_ctx, root)))))
}

fn dismissed_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".local/state")))?;
    Some(base.join("defense/dismissed.json"))
}

/// Desktop popup. The text can contain attacker-chosen names, so it is passed
/// as plain arguments and its markup is escaped.
fn notify(t: &Threat) {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    if let Ok(mut c) = std::process::Command::new("notify-send")
        .args(["--urgency=critical", "--app-name=Defense", "--icon=defense", "--"])
        .args([&t.title, &esc(&t.detail)])
        .spawn()
    {
        thread::spawn(move || c.wait());
    }
}

impl App {
    fn new(ctx: &Context, root: PathBuf) -> Self {
        style(ctx);
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let simulated = root != Path::new("/");
        let mut threads = vec![];

        let (s, x, c) = (shared.clone(), stop.clone(), ctx.clone());
        threads.push(thread::spawn(move || {
            let mut col = Collector::new();
            while !x.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
                col.sample();
                s.lock().unwrap().perf = col.perf.clone();
                c.request_repaint();
            }
        }));

        let (s, x, c) = (shared.clone(), stop.clone(), ctx.clone());
        threads.push(thread::spawn(move || {
            let mut engine: Option<Engine> = None;
            let mut alerted: Option<HashSet<String>> = None;
            while !x.load(Ordering::Relaxed) {
                let published = if simulated { None } else { agent::latest() };
                let from_agent = published.is_some();
                let snap = match published {
                    Some(p) => {
                        engine = None;
                        p
                    }
                    None => engine.get_or_insert_with(|| Engine::new(&root, Default::default())).tick(),
                };
                let critical: HashSet<String> = snap
                    .threats
                    .iter()
                    .filter(|t| t.active && t.severity == Severity::Critical)
                    .map(|t| t.key.clone())
                    .collect();
                if let Some(old) = &alerted {
                    snap.threats.iter().filter(|t| critical.contains(&t.key) && !old.contains(&t.key)).take(3).for_each(notify);
                }
                alerted = Some(critical);
                let mut g = s.lock().unwrap();
                g.snap = Some(snap);
                g.from_agent = from_agent;
                drop(g);
                c.request_repaint();
                thread::sleep(Duration::from_secs(2));
            }
        }));

        let dismissed = if simulated {
            HashMap::new()
        } else {
            dismissed_path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
        };
        Self {
            shared,
            stop,
            threads,
            simulated,
            page: Page::Overview,
            filter: None,
            history: false,
            dismissed,
            copied: None,
            #[cfg(debug_assertions)]
            shot: std::env::var("DEFENSE_SHOT").ok().map(|p| (p, 0)),
        }
    }

    fn is_dismissed(&self, t: &Threat) -> bool {
        self.dismissed.get(&t.key).is_some_and(|n| *n >= t.count)
    }

    fn save_dismissed(&self) {
        let Some(p) = dismissed_path().filter(|_| !self.simulated) else { return };
        let save = || -> std::io::Result<()> {
            std::fs::create_dir_all(p.parent().unwrap())?;
            std::fs::write(&p, serde_json::to_vec(&self.dismissed)?)
        };
        if let Err(e) = save() {
            eprintln!("could not save dismissed alerts: {e}");
        }
    }

    fn sidebar(&mut self, ui: &mut Ui, snap: &Snapshot, from_agent: bool) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(30.0, 34.0), Sense::hover());
            shield(ui.painter(), r);
            ui.label(RichText::new("DEFENSE").font(mono(17.0)).extra_letter_spacing(3.0));
        });
        ui.add_space(22.0);
        let threats = snap.threats.iter().filter(|t| t.active && t.severity > Severity::Info && !self.is_dismissed(t)).count();
        let tasks = snap.checks.iter().filter(|c| c.status == Status::Fail).count();
        for (page, name, n) in [
            (Page::Overview, "Overview", 0),
            (Page::Threats, "Threats", threats),
            (Page::Tasks, "Tasks to fix", tasks),
            (Page::Performance, "Performance", 0),
            (Page::Network, "Network", 0),
        ] {
            let on = self.page == page;
            let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::click());
            resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, on, name));
            let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
            let (bg, fg) = if on { (INK, Color32::WHITE) } else if resp.hovered() || resp.has_focus() { (SOFT, INK) } else { (CARD, INK) };
            ui.painter().rect_filled(r, 7, bg);
            ui.painter().text(r.left_center() + vec2(14.0, 0.0), Align2::LEFT_CENTER, name, sans(14.5), fg);
            if n > 0 {
                ui.painter().text(r.right_center() - vec2(14.0, 0.0), Align2::RIGHT_CENTER, n.to_string(), mono(12.5), fg);
            }
            if resp.clicked() {
                self.page = page;
            }
        }

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(4.0);
            let mode = if self.simulated { "Simulated system" } else if from_agent { "Agent: watching 24/7" } else { "Agent: not running" };
            ui.label(RichText::new(mode).font(sans(12.5)).color(MUTED));
            ui.add_space(6.0);
            for s in snap.sensors.iter().rev() {
                ui.horizontal(|ui| {
                    icon_ui(ui, 6.0, if s.ok { Icon::Ok } else { Icon::Warn });
                    ui.label(RichText::new(&s.name).font(sans(13.0)));
                })
                .response
                .on_hover_text(&s.note);
            }
            ui.add_space(4.0);
            caption(ui, "Sensors");
        });
    }

    fn overview(&mut self, ui: &mut Ui, snap: &Snapshot, perf: &Perf, scanned: bool, from_agent: bool) {
        let area = ui.available_rect_before_wrap();
        let (w, x, mut y) = (area.width(), area.left(), area.top());
        let live: Vec<&Threat> = snap.threats.iter().filter(|t| t.active && !self.is_dismissed(t)).collect();
        let crit = live.iter().filter(|t| t.severity == Severity::Critical).count();
        let warn = live.iter().filter(|t| t.severity == Severity::Warning).count();
        let todo: Vec<&Check> = snap.checks.iter().filter(|c| c.status == Status::Fail).collect();
        let urgent = todo.iter().any(|c| c.severity == Severity::Critical);
        let blind = snap.sensors.iter().filter(|s| !s.ok).count();
        let (color, head) = if !scanned {
            (MUTED, "Running the first scan")
        } else if crit > 0 {
            (RED, "Under threat")
        } else if warn > 0 || urgent {
            (YELLOW, "Needs attention")
        } else if blind > 0 {
            (YELLOW, "No threats found")
        } else {
            (GREEN, "Protected")
        };
        let body = if !scanned {
            "This takes a few seconds.".to_string()
        } else if crit > 0 {
            format!("{} Open Threats to see what to do.", live[0].title.trim_end_matches('.').to_string() + ".")
        } else if warn > 0 {
            "Suspicious activity was detected. Review it when you can.".into()
        } else if urgent {
            "No attacks detected, but an important protection is missing.".into()
        } else {
            "Everything that can be checked looks good.".into()
        };

        // Posture
        let r = Rect::from_min_size(pos2(x, y), vec2(w, 164.0));
        card(ui, r, "", "", |ui| {
            ui.painter().rect_filled(Rect::from_min_size(r.min, vec2(5.0, r.height())), CornerRadius { nw: 10, sw: 10, ne: 0, se: 0 }, color);
            let c = pos2(r.left() + 92.0, r.center().y + 8.0);
            gauge(ui, c, 62.0, snap.score(|t| self.is_dismissed(t)).filter(|_| scanned), color);
            let text = Rect::from_min_max(pos2(r.left() + 192.0, r.top() + 34.0), pos2(r.right() - 330.0, r.bottom() - 8.0));
            ui.allocate_new_ui(UiBuilder::new().max_rect(text), |ui| {
                label(ui, head, sans(if w < 960.0 { 22.0 } else { 30.0 }), INK);
                label(ui, body, sans(14.5), MUTED);
                if scanned && blind > 0 && !from_agent && !self.simulated {
                    label(ui, format!("{blind} sensors have blind spots. Install the background agent for full coverage."), sans(13.0), MUTED);
                }
            });
            for (i, (n, name, col)) in [(crit, "Critical", RED), (warn, "Warnings", YELLOW), (todo.len(), "To fix", INK)].into_iter().enumerate() {
                let cx = r.right() - 290.0 + i as f32 * 98.0;
                let p = ui.painter();
                p.vline(cx - 16.0, Rangef::new(r.top() + 44.0, r.bottom() - 44.0), stroke(1.0, LINE));
                p.text(pos2(cx, r.center().y - 10.0), Align2::LEFT_CENTER, n.to_string(), sans(34.0), INK);
                p.rect_filled(Rect::from_min_size(pos2(cx, r.center().y + 14.0), vec2(18.0, 3.0)), 1, if n > 0 { col } else { GREEN });
                p.text(pos2(cx, r.center().y + 30.0), Align2::LEFT_CENTER, name, sans(13.0), MUTED);
            }
        });
        y += r.height() + GAP;

        // Vital signs
        let tw = (w - GAP * 3.0) / 4.0;
        let tile = |i: usize| Rect::from_min_size(pos2(x + (tw + GAP) * i as f32, y), vec2(tw, 138.0));
        let mut stat = |i: usize, name: &str, note: String, value: String, s: Series, max: Option<f32>, fmt: fn(f32) -> String| {
            card(ui, tile(i), name, &note, |ui| {
                label(ui, value, sans(27.0), INK);
                chart(ui, 48.0, &[s], max, fmt, false);
            })
        };
        let percent: fn(f32) -> String = |v| format!("{v:.0}%");
        stat(
            0, "CPU", perf.temp.map_or(String::new(), |t| format!("{t:.0}°C")), percent(perf.cpu),
            Series { data: &perf.cpu_hist, color: level(perf.cpu, 70.0, 90.0), name: "CPU" }, Some(100.0), percent,
        );
        stat(
            1, "Memory", format!("of {}", bytes(perf.mem_total as f32)), percent(perf.mem_pct()),
            Series { data: &perf.mem_hist, color: level(perf.mem_pct(), 80.0, 92.0), name: "Memory" }, Some(100.0), percent,
        );
        stat(
            2, "Download", format!("up {}", rate(perf.up)), rate(perf.down),
            Series { data: &perf.down_hist, color: INK, name: "Download" }, None, rate,
        );
        card(ui, tile(3), "Disk", "", |ui| match perf.disks.iter().find(|d| d.mount == "/").or_else(|| perf.disks.iter().max_by(|a, b| pct(a.used, a.total).total_cmp(&pct(b.used, b.total)))) {
            Some(d) => {
                let v = pct(d.used, d.total);
                label(ui, percent(v), sans(27.0), INK);
                ui.add_space(8.0);
                bar(ui, v, level(v, 80.0, 92.0));
                ui.add_space(4.0);
                ui.add(Label::new(RichText::new(format!("{} free on {}", bytes((d.total - d.used) as f32), d.mount)).font(sans(12.5)).color(MUTED)).truncate());
            }
            None => {
                label(ui, "–", sans(27.0), MUTED);
            }
        });
        y += 138.0 + GAP;

        // Threats beside tasks
        let h = (area.bottom() - y).max(220.0);
        let cw = (w - GAP) / 2.0;
        let mut go = None;
        card(ui, Rect::from_min_size(pos2(x, y), vec2(cw, h)), "Live threats", &format!("{} active", live.len()), |ui| {
            if live.is_empty() {
                let text = match (scanned, blind) {
                    (false, _) => "Scanning",
                    (_, 0) => "No threats detected",
                    _ => "No threats seen, but some sensors have blind spots",
                };
                empty(ui, text, scanned && blind == 0);
            }
            ScrollArea::vertical().id_salt("live").auto_shrink(false).show(ui, |ui| {
                for t in live.iter().take(30) {
                    if line(ui, t.severity.into(), &t.title, &t.detail, &if t.ongoing { "now".into() } else { ago(t.last_seen) }) {
                        go = Some(Page::Threats);
                    }
                }
            });
        });
        card(ui, Rect::from_min_size(pos2(x + cw + GAP, y), vec2(cw, h)), "Fix next", &format!("{} open", todo.len()), |ui| {
            if todo.is_empty() {
                empty(ui, if scanned { "Nothing left to fix" } else { "Scanning" }, scanned);
            }
            ScrollArea::vertical().id_salt("todo").auto_shrink(false).show(ui, |ui| {
                for c in &todo {
                    if line(ui, c.severity.into(), &c.title, &c.note, "") {
                        go = Some(Page::Tasks);
                    }
                }
            });
        });
        if let Some(p) = go {
            self.page = p;
        }
    }

    fn threats(&mut self, ui: &mut Ui, snap: &Snapshot) {
        ui.horizontal(|ui| {
            for (f, name) in [
                (None, "All"),
                (Some(Severity::Critical), "Critical"),
                (Some(Severity::Warning), "Warnings"),
                (Some(Severity::Info), "Info"),
            ] {
                if button(ui, name, self.filter == f).clicked() {
                    self.filter = f;
                }
            }
            ui.add_space(10.0);
            ui.checkbox(&mut self.history, "Include past and dismissed");
        });
        ui.add_space(6.0);
        let shown: Vec<&Threat> = snap
            .threats
            .iter()
            .filter(|t| self.filter.is_none_or(|f| f == t.severity))
            .filter(|t| self.history || (t.active && !self.is_dismissed(t)))
            .collect();
        let mut change = None;
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if shown.is_empty() {
                empty(ui, "Nothing to show here", true);
            }
            for t in shown {
                let gone = self.is_dismissed(t);
                let color = if t.active && !gone { severity_color(t.severity) } else { LINE };
                entry(ui, color, |ui| {
                    ui.horizontal(|ui| {
                        icon_ui(ui, 8.0, t.severity.into());
                        caption(ui, &format!("{} / {}", severity_name(t.severity), t.category));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if button(ui, if gone { "Restore" } else { "Dismiss" }, false).clicked() {
                                change = Some((t.key.clone(), (!gone).then_some(t.count)));
                            }
                            let when = match (t.ongoing, t.active) {
                                (true, true) => format!("Happening now, since {}", ago(t.first_seen)),
                                (true, false) => format!("Ended {}", ago(t.last_seen)),
                                _ if t.count > 1 => format!("{} times, last {}", t.count, ago(t.last_seen)),
                                _ => ago(t.last_seen),
                            };
                            ui.label(RichText::new(when).font(sans(12.5)).color(MUTED));
                        });
                    });
                    label(ui, &t.title, sans(18.0), INK);
                    label(ui, &t.detail, mono(12.0), MUTED);
                    label(ui, &t.advice, sans(14.0), INK);
                    if let Some(c) = &t.command {
                        command(ui, c, &mut self.copied);
                    }
                });
            }
        });
        if let Some((key, count)) = change {
            match count {
                Some(n) => self.dismissed.insert(key, n),
                None => self.dismissed.remove(&key),
            };
            self.save_dismissed();
        }
    }

    fn tasks(&mut self, ui: &mut Ui, snap: &Snapshot) {
        label(ui, "Copy a command into a terminal to apply the fix. Tasks disappear by themselves once fixed.", sans(14.0), MUTED);
        ui.add_space(6.0);
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let of = |s: Status| snap.checks.iter().filter(move |c| c.status == s);
            if of(Status::Fail).next().is_none() && !snap.checks.is_empty() {
                empty(ui, "Nothing left to fix", true);
            }
            for c in of(Status::Fail) {
                entry(ui, severity_color(c.severity), |ui| {
                    ui.horizontal(|ui| {
                        icon_ui(ui, 8.0, c.severity.into());
                        caption(ui, match c.severity {
                            Severity::Critical => "Fix now",
                            Severity::Warning => "Recommended",
                            Severity::Info => "Nice to have",
                        });
                    });
                    label(ui, &c.title, sans(18.0), INK);
                    label(ui, &c.why, sans(14.0), INK);
                    label(ui, &c.note, sans(13.0), MUTED);
                    for f in &c.fix {
                        command(ui, f, &mut self.copied);
                    }
                });
            }
            for (status, title) in [(Status::Unknown, "Could not check"), (Status::Pass, "Already protected")] {
                if of(status).next().is_none() {
                    continue;
                }
                ui.add_space(8.0);
                caption(ui, title);
                for c in of(status) {
                    ui.horizontal(|ui| {
                        icon_ui(ui, 7.0, if status == Status::Pass { Icon::Ok } else { Icon::Info });
                        ui.label(RichText::new(&c.title).font(sans(14.0)));
                        ui.label(RichText::new(&c.note).font(sans(13.0)).color(MUTED));
                    });
                }
            }
        });
    }

    fn performance(&mut self, ui: &mut Ui, p: &Perf) {
        let a = ui.available_rect_before_wrap();
        let cw = (a.width() - GAP) / 2.0;
        let h = ((a.height() - GAP * 2.0) * 0.29).max(170.0);
        let last = (a.height() - GAP * 2.0 - h * 2.0).max(200.0);
        let cell = |c: usize, r: usize, h2: f32| Rect::from_min_size(a.min + vec2((cw + GAP) * c as f32, (h + GAP) * r as f32), vec2(cw, h2));
        let percent = |v: f32| format!("{v:.0}%");
        card(ui, cell(0, 0, h), "CPU", &format!("load {:.2}  {:.2}  {:.2}", p.load[0], p.load[1], p.load[2]), |ui| {
            label(ui, percent(p.cpu), sans(26.0), INK);
            let hh = ui.available_height();
            chart(ui, hh, &[Series { data: &p.cpu_hist, color: level(p.cpu, 70.0, 90.0), name: "CPU" }], Some(100.0), percent, true);
        });
        let swap = if p.swap_total > 0 { format!("swap {} of {}", bytes(p.swap_used as f32), bytes(p.swap_total as f32)) } else { "no swap".into() };
        card(ui, cell(1, 0, h), "Memory", &swap, |ui| {
            label(ui, format!("{} of {}", bytes(p.mem_used as f32), bytes(p.mem_total as f32)), sans(26.0), INK);
            let hh = ui.available_height();
            chart(ui, hh, &[Series { data: &p.mem_hist, color: level(p.mem_pct(), 80.0, 92.0), name: "Memory" }], Some(100.0), percent, true);
        });
        card(ui, cell(0, 1, h), "Network traffic", "", |ui| {
            let gray = Color32::from_rgb(0x9A, 0xA3, 0xAB);
            ui.horizontal(|ui| {
                for (col, name, v) in [(INK, "Down", p.down), (gray, "Up", p.up)] {
                    let (r, _) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
                    ui.painter().hline(r.x_range(), r.center().y, stroke(3.0, col));
                    ui.label(RichText::new(format!("{name} {}", rate(v))).font(sans(15.0)));
                    ui.add_space(10.0);
                }
            });
            let hh = ui.available_height();
            chart(ui, hh, &[Series { data: &p.up_hist, color: gray, name: "Up" }, Series { data: &p.down_hist, color: INK, name: "Down" }], None, rate, true);
        });
        card(ui, cell(1, 1, h), "CPU cores", &format!("{} cores", p.cores.len()), |ui| {
            let r = ui.available_rect_before_wrap();
            let n = p.cores.len().max(1) as f32;
            let bw = (r.width() / n - 4.0).clamp(2.0, 34.0);
            for (i, v) in p.cores.iter().enumerate() {
                let full = Rect::from_min_size(r.min + vec2(r.width() / n * i as f32, 4.0), vec2(bw, r.height() - 22.0));
                ui.painter().rect_filled(full, 3, SOFT);
                let mut fill = full;
                fill.set_top(full.bottom() - (full.height() * v / 100.0).clamp(2.0, full.height()));
                ui.painter().rect_filled(fill, 3, level(*v, 70.0, 90.0));
                if bw >= 14.0 {
                    ui.painter().text(pos2(full.center().x, r.bottom() - 6.0), Align2::CENTER_CENTER, i.to_string(), mono(10.0), MUTED);
                }
                ui.interact(full, ui.id().with(i), Sense::hover()).on_hover_text(format!("Core {i}: {v:.0}%"));
            }
        });
        card(ui, cell(0, 2, last), "Top processes", &format!("{} running", p.proc_count), |ui| {
            let rows: Vec<_> = p
                .procs
                .iter()
                .map(|x| vec![
                    Cell(x.name.clone(), INK),
                    Cell(x.pid.to_string(), MUTED),
                    Cell(format!("{:.1}%", x.cpu), INK),
                    Cell(bytes(x.mem as f32), INK),
                ])
                .collect();
            table(ui, "procs", &[("Name", 0.46), ("PID", 0.17), ("CPU", 0.17), ("Memory", 0.2)], &rows, "Reading processes");
        });
        card(ui, cell(1, 2, last), "Storage", &format!("up {}", duration(p.uptime)), |ui| {
            ScrollArea::vertical().id_salt("disks").auto_shrink(false).show(ui, |ui| {
                for d in &p.disks {
                    let v = pct(d.used, d.total);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&d.mount).font(sans(14.0)));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("{} of {}  {v:.0}%", bytes(d.used as f32), bytes(d.total as f32))).font(mono(12.0)).color(MUTED));
                        });
                    });
                    bar(ui, v, level(v, 80.0, 92.0));
                    ui.add_space(8.0);
                }
                if let Some(t) = p.temp {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Hottest sensor").font(sans(14.0)));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("{t:.0}°C")).font(mono(12.0)).color(MUTED));
                        });
                    });
                    bar(ui, t, level(t, 75.0, 90.0));
                }
            });
        });
    }

    fn network(&mut self, ui: &mut Ui, snap: &Snapshot) {
        let a = ui.available_rect_before_wrap();
        let h = (a.height() - GAP) / 2.0;
        let name = |c: &Conn| Cell(c.process.clone(), if c.pid.is_some() { INK } else { MUTED });
        let pid = |c: &Conn| Cell(c.pid.map_or("–".into(), |p| p.to_string()), MUTED);
        let open = snap.listeners.iter().filter(|c| c.exposed).count();
        card(ui, Rect::from_min_size(a.min, vec2(a.width(), h)), "Services waiting for connections", &format!("{open} reachable from the network"), |ui| {
            let rows: Vec<_> = snap
                .listeners
                .iter()
                .map(|c| vec![
                    name(c), pid(c), Cell(c.proto.clone(), MUTED), Cell(c.local.clone(), INK),
                    Cell(if c.exposed { "Network" } else { "This PC only" }.into(), if c.exposed { INK } else { MUTED }),
                ])
                .collect();
            table(ui, "listen", &[("Program", 0.28), ("PID", 0.12), ("Type", 0.1), ("Address", 0.3), ("Reachable from", 0.2)], &rows, "No services are listening");
        });
        card(ui, Rect::from_min_size(a.min + vec2(0.0, h + GAP), vec2(a.width(), h)), "Active connections", &format!("{} open", snap.connections.len()), |ui| {
            let rows: Vec<_> = snap
                .connections
                .iter()
                .map(|c| vec![name(c), pid(c), Cell(c.local.clone(), MUTED), Cell(c.remote.clone(), INK)])
                .collect();
            table(ui, "conns", &[("Program", 0.28), ("PID", 0.12), ("From", 0.3), ("To", 0.3)], &rows, "No connections to other machines");
        });
    }
}

fn shield(p: &Painter, r: Rect) {
    let at = |x: f32, y: f32| r.min + vec2(r.width() * x, r.height() * y);
    let pts = vec![at(0.5, 0.0), at(0.95, 0.16), at(0.93, 0.55), at(0.78, 0.8), at(0.5, 1.0), at(0.22, 0.8), at(0.07, 0.55), at(0.05, 0.16)];
    p.add(Shape::convex_polygon(pts, INK, Stroke::NONE));
    p.line(vec![at(0.28, 0.48), at(0.45, 0.65), at(0.74, 0.32)], stroke(3.0, Color32::from_rgb(0x2B, 0xD6, 0x7B)));
}

/// Full-width item with a colored edge.
fn entry(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    let r = Frame::new()
        .fill(CARD)
        .stroke(stroke(1.0, LINE))
        .corner_radius(10)
        .inner_margin(Margin { left: 20, right: 16, top: 12, bottom: 14 })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .response
        .rect;
    ui.painter().rect_filled(
        Rect::from_min_size(r.min, vec2(5.0, r.height())),
        CornerRadius { nw: 10, sw: 10, ne: 0, se: 0 },
        color,
    );
    ui.add_space(4.0);
}

/// Compact clickable row. Returns true when clicked.
fn line(ui: &mut Ui, i: Icon, title: &str, detail: &str, right: &str) -> bool {
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width() - 6.0, 44.0), Sense::click());
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, title));
    if resp.hovered() || resp.has_focus() {
        ui.painter().rect_filled(r, 6, SOFT);
    }
    icon(ui.painter(), r.left_center() + vec2(14.0, 0.0), 8.0, i);
    let right = ui.painter().text(r.right_center() - vec2(6.0, 0.0), Align2::RIGHT_CENTER, right, mono(11.0), MUTED);
    let w = right.left() - r.left() - 46.0;
    for (text, font, color, y) in [(title, sans(14.5), INK, 4.0), (detail, sans(12.5), MUTED, 24.0)] {
        let mut job = text::LayoutJob::simple_singleline(text.into(), font, color);
        job.wrap = text::TextWrapping::truncate_at_width(w);
        let g = ui.fonts(|f| f.layout_job(job));
        ui.painter().galley(r.min + vec2(34.0, y), g, color);
    }
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

fn empty(ui: &mut Ui, text: &str, ok: bool) {
    ui.add_space(20.0);
    ui.vertical_centered(|ui| {
        icon_ui(ui, 13.0, if ok { Icon::Ok } else { Icon::Info });
        label(ui, text, sans(15.0), MUTED);
    });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        let (perf, snap, from_agent) = {
            let g = self.shared.lock().unwrap();
            (g.perf.clone(), g.snap.clone(), g.from_agent)
        };
        let scanned = snap.is_some();
        let snap = snap.unwrap_or_default();
        SidePanel::left("nav")
            .exact_width(214.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::new().fill(CARD).inner_margin(14))
            .show(ctx, |ui| self.sidebar(ui, &snap, from_agent));
        CentralPanel::default().frame(Frame::new().fill(BG).inner_margin(Margin::symmetric(20, 16))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                let title = match self.page {
                    Page::Overview => "Overview",
                    Page::Threats => "Threats",
                    Page::Tasks => "Tasks to fix",
                    Page::Performance => "Performance",
                    Page::Network => "Network",
                };
                ui.label(RichText::new(title).font(sans(24.0)));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.simulated {
                        Frame::new().fill(INK).corner_radius(4).inner_margin(Margin::symmetric(8, 3)).show(ui, |ui| {
                            ui.label(RichText::new("SIMULATED THREAT DATA").font(mono(11.0)).color(Color32::WHITE));
                        });
                    } else if scanned {
                        let fresh = model::now().saturating_sub(snap.generated) < 10;
                        ui.label(RichText::new(format!("Scanned {}", ago(snap.generated))).font(mono(11.0)).color(MUTED));
                        icon_ui(ui, 6.0, if fresh { Icon::Ok } else { Icon::Warn });
                    }
                });
            });
            ui.add_space(6.0);
            match self.page {
                Page::Overview => self.overview(ui, &snap, &perf, scanned, from_agent),
                Page::Threats => self.threats(ui, &snap),
                Page::Tasks => self.tasks(ui, &snap),
                Page::Performance => self.performance(ui, &perf),
                Page::Network => self.network(ui, &snap),
            }
        });
        #[cfg(debug_assertions)]
        self.screenshots(ctx);
    }

    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        BG.to_normalized_gamma_f32()
    }

    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        // Let the engine thread stop its journalctl child.
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Debug builds: `DEFENSE_SHOT=dir` saves a BMP of every page and exits.
#[cfg(debug_assertions)]
impl App {
    fn screenshots(&mut self, ctx: &Context) {
        const PAGES: [Page; 5] = [Page::Overview, Page::Threats, Page::Tasks, Page::Performance, Page::Network];
        let Some((dir, n)) = &mut self.shot else { return };
        ctx.request_repaint_after(Duration::from_millis(100));
        let image = ctx.input(|i| i.events.iter().find_map(|e| if let Event::Screenshot { image, .. } = e { Some(image.clone()) } else { None }));
        if let Some(img) = image {
            let [w, h] = img.size;
            let mut b = Vec::with_capacity(54 + w * h * 4);
            b.extend(b"BM");
            for v in [54 + (w * h * 4) as u32, 0, 54, 40, w as u32, (h as i32).wrapping_neg() as u32, 1 | 32 << 16, 0, 0, 2835, 2835, 0, 0] {
                b.extend(v.to_le_bytes());
            }
            for p in &img.pixels {
                b.extend([p.b(), p.g(), p.r(), 255]);
            }
            std::fs::write(format!("{dir}/{n}.bmp"), b).unwrap();
            *n += 1;
            match PAGES.get(*n as usize) {
                Some(p) => self.page = *p,
                None => ctx.send_viewport_cmd(ViewportCommand::Close),
            }
        } else if ctx.input(|i| i.time) > 5.0 + *n as f64 * 0.5 && ctx.cumulative_pass_nr() % 5 == 0 {
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(Default::default()));
        }
    }
}
