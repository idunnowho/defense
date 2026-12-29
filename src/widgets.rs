//! Theme and drawing primitives.
use crate::model::Severity;
use eframe::egui::*;
use std::collections::VecDeque;
use std::f32::consts::{PI, TAU};

pub const BG: Color32 = Color32::from_rgb(0xF5, 0xF6, 0xF7);
pub const CARD: Color32 = Color32::WHITE;
pub const SOFT: Color32 = Color32::from_rgb(0xF1, 0xF3, 0xF4);
pub const INK: Color32 = Color32::from_rgb(0x0D, 0x10, 0x12);
pub const MUTED: Color32 = Color32::from_rgb(0x62, 0x6B, 0x73);
pub const LINE: Color32 = Color32::from_rgb(0xE2, 0xE5, 0xE8);
pub const GREEN: Color32 = Color32::from_rgb(0x0F, 0xA3, 0x54);
pub const YELLOW: Color32 = Color32::from_rgb(0xF2, 0xB4, 0x05);
pub const RED: Color32 = Color32::from_rgb(0xE3, 0x1F, 0x35);

pub fn style(ctx: &Context) {
    ctx.set_theme(Theme::Light);
    ctx.style_mut_of(Theme::Light, |s| {
        s.visuals.override_text_color = Some(INK);
        s.visuals.panel_fill = BG;
        s.visuals.selection.bg_fill = Color32::from_rgb(0xCF, 0xEE, 0xDC);
        s.visuals.widgets.inactive.bg_stroke = stroke(1.0, MUTED);
        s.spacing.button_padding = vec2(12.0, 4.0);
        s.spacing.item_spacing = vec2(8.0, 6.0);
        s.spacing.scroll = style::ScrollStyle::thin();
        s.text_styles.insert(TextStyle::Body, FontId::proportional(14.0));
    });
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}
pub fn sans(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => RED,
        Severity::Warning => YELLOW,
        Severity::Info => MUTED,
    }
}
pub fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::Warning => "WARNING",
        Severity::Info => "INFO",
    }
}
/// Color for a load percentage.
pub fn level(v: f32, warn: f32, danger: f32) -> Color32 {
    if v >= danger { RED } else if v >= warn { YELLOW } else { GREEN }
}

/// Each state has its own shape, so meaning never depends on color alone.
pub enum Icon {
    Ok,
    Warn,
    Danger,
    Info,
}
impl From<Severity> for Icon {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Critical => Icon::Danger,
            Severity::Warning => Icon::Warn,
            Severity::Info => Icon::Info,
        }
    }
}
pub fn icon(p: &Painter, c: Pos2, r: f32, i: Icon) {
    let bang = |col: Color32, dy: f32| {
        p.line_segment([c + vec2(0.0, dy - r * 0.42), c + vec2(0.0, dy + r * 0.1)], stroke(r * 0.24, col));
        p.circle_filled(c + vec2(0.0, dy + r * 0.42), r * 0.14, col);
    };
    match i {
        Icon::Ok => {
            p.circle_filled(c, r, GREEN);
            let s = stroke(r * 0.24, Color32::WHITE);
            p.line(vec![c + vec2(-r * 0.42, 0.02 * r), c + vec2(-r * 0.1, r * 0.34), c + vec2(r * 0.44, -r * 0.32)], s);
        }
        Icon::Warn => {
            let pts = vec![c + vec2(0.0, -r), c + vec2(r * 1.08, r * 0.88), c + vec2(-r * 1.08, r * 0.88)];
            p.add(Shape::convex_polygon(pts, YELLOW, stroke(r * 0.2, YELLOW)));
            bang(INK, r * 0.25);
        }
        Icon::Danger => {
            let pts = (0..8).map(|k| c + Vec2::angled(TAU * (k as f32 + 0.5) / 8.0) * r * 1.06).collect();
            p.add(Shape::convex_polygon(pts, RED, Stroke::NONE));
            bang(Color32::WHITE, 0.0);
        }
        Icon::Info => {
            p.circle_stroke(c, r * 0.9, stroke(1.5, MUTED));
            p.circle_filled(c, r * 0.28, MUTED);
        }
    }
}
pub fn icon_ui(ui: &mut Ui, r: f32, i: Icon) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(r * 2.2), Sense::hover());
    icon(ui.painter(), rect.center(), r, i);
}

pub fn label(ui: &mut Ui, text: impl Into<String>, font: FontId, color: Color32) -> Response {
    ui.add(Label::new(RichText::new(text).font(font).color(color)).wrap())
}
/// Small uppercase technical caption.
pub fn caption(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text.to_uppercase()).font(mono(10.5)).color(MUTED).extra_letter_spacing(1.2));
}

/// White panel occupying exactly `rect`, with a caption and right-hand note.
pub fn card<R>(ui: &mut Ui, rect: Rect, title: &str, note: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    let p = ui.painter();
    p.rect(rect, 10, CARD, stroke(1.0, LINE), StrokeKind::Inside);
    if !title.is_empty() {
        // Instrument-style corner tick.
        p.rect_filled(Rect::from_min_size(rect.min + vec2(16.0, 0.0), vec2(22.0, 2.5)), 0, INK);
    }
    let inner = rect.shrink2(vec2(16.0, 14.0));
    ui.allocate_new_ui(UiBuilder::new().max_rect(inner).id_salt((title, rect.min.x as i32)), |ui| {
        ui.set_clip_rect(ui.clip_rect().intersect(rect));
        if !title.is_empty() {
            ui.horizontal(|ui| {
                caption(ui, title);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(note).font(mono(11.0)).color(MUTED));
                });
            });
            ui.add_space(4.0);
        }
        add(ui)
    })
    .inner
}

pub fn button(ui: &mut Ui, text: &str, filled: bool) -> Response {
    let (bg, fg) = if filled { (INK, Color32::WHITE) } else { (CARD, INK) };
    let b = Button::new(RichText::new(text).font(sans(13.0)).color(fg))
        .fill(bg)
        .stroke(stroke(1.0, if filled { INK } else { LINE }))
        .corner_radius(6)
        .min_size(vec2(0.0, 28.0));
    ui.add(b).on_hover_cursor(CursorIcon::PointingHand)
}

/// A shell command with a copy button.
pub fn command(ui: &mut Ui, cmd: &str, copied: &mut Option<(String, f64)>) {
    let t = ui.input(|i| i.time);
    Frame::new().fill(SOFT).corner_radius(6).inner_margin(Margin::symmetric(10, 5)).show(ui, |ui| {
        ui.horizontal(|ui| {
            let done = copied.as_ref().is_some_and(|(c, at)| c == cmd && t - at < 2.0);
            let w = (ui.available_width() - 84.0).max(80.0);
            ui.scope(|ui| {
                ui.set_max_width(w);
                ui.set_min_width(w);
                let h = ui.fonts(|f| f.layout(cmd.into(), mono(12.0), INK, w).size().y);
                ui.vertical(|ui| {
                    ui.add_space(((28.0 - h) / 2.0).max(0.0));
                    ui.add(Label::new(RichText::new(cmd).font(mono(12.0))).wrap());
                });
            });
            let text = if done { "Copied" } else { "Copy" };
            if button(ui, text, false).clicked() {
                ui.ctx().copy_text(cmd.into());
                *copied = Some((cmd.into(), t));
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(2100));
            }
        });
    });
}

fn arc(p: &Painter, c: Pos2, r: f32, from: f32, to: f32, s: Stroke) {
    let n = ((to - from).abs() / 0.06).ceil().max(2.0) as usize;
    p.line((0..=n).map(|i| c + Vec2::angled(from + (to - from) * i as f32 / n as f32) * r).collect(), s);
}

/// Segmented gauge with the value in the middle.
pub fn gauge(ui: &Ui, c: Pos2, r: f32, value: Option<u32>, color: Color32) {
    let p = ui.painter();
    let (start, sweep, n) = (PI * 0.75, PI * 1.5, 40);
    let lit = value.map_or(0, |v| (v as f32 / 100.0 * n as f32).round() as i32);
    for i in 0..n {
        let a = start + sweep * i as f32 / n as f32;
        let col = if i < lit { color } else { LINE };
        arc(p, c, r, a, a + sweep / n as f32 * 0.62, stroke(9.0, col));
    }
    arc(p, c, r - 11.0, start, start + sweep, stroke(2.0, if value.is_some() { color } else { INK }));
    let text = value.map_or("–".into(), |v| v.to_string());
    p.text(c + vec2(0.0, -4.0), Align2::CENTER_CENTER, text, sans(42.0), INK);
    p.text(c + vec2(0.0, 25.0), Align2::CENTER_CENTER, "SCORE", mono(10.0), MUTED);
}

pub fn bar(ui: &mut Ui, pct: f32, color: Color32) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
    ui.painter().rect_filled(r, 3, LINE);
    let w = r.width() * (pct / 100.0).clamp(0.0, 1.0);
    ui.painter().rect_filled(Rect::from_min_size(r.min, vec2(w.max(3.0), 6.0)), 3, color);
}

pub struct Series<'a> {
    pub data: &'a VecDeque<f32>,
    pub color: Color32,
    pub name: &'a str,
}

/// History line chart filling the remaining space. `max: None` scales to the data.
pub fn chart(ui: &mut Ui, height: f32, series: &[Series], max: Option<f32>, fmt: impl Fn(f32) -> String, axis: bool) {
    let (full, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let p = ui.painter_at(full.expand(2.0));
    let peak = series.iter().flat_map(|s| s.data).copied().fold(0.0, f32::max);
    let max = max.unwrap_or((peak * 1.2).max(10_000.0));
    let rect = if axis { Rect::from_min_max(full.min + vec2(0.0, 6.0), full.max - vec2(62.0, 6.0)) } else { full };
    if axis {
        for k in 0..=2 {
            let y = rect.bottom() - rect.height() * k as f32 / 2.0;
            p.hline(rect.x_range(), y, stroke(1.0, LINE));
            p.text(pos2(full.right(), y), Align2::RIGHT_CENTER, fmt(max * k as f32 / 2.0), mono(10.0), MUTED);
        }
    }
    let n = crate::perf::HISTORY;
    let step = rect.width() / (n - 1) as f32;
    let at = |len: usize, i: usize, v: f32| {
        pos2(rect.right() - (len - 1 - i) as f32 * step, rect.bottom() - (v / max).clamp(0.0, 1.0) * rect.height())
    };
    for s in series {
        let pts: Vec<Pos2> = s.data.iter().enumerate().map(|(i, v)| at(s.data.len(), i, *v)).collect();
        if pts.len() < 2 {
            continue;
        }
        let mut m = Mesh::default();
        for (i, q) in pts.iter().enumerate() {
            m.colored_vertex(*q, s.color.gamma_multiply(0.16));
            m.colored_vertex(pos2(q.x, rect.bottom()), s.color.gamma_multiply(0.01));
            if i > 0 {
                let b = i as u32 * 2;
                m.add_triangle(b - 2, b - 1, b);
                m.add_triangle(b - 1, b, b + 1);
            }
        }
        p.add(m);
        p.line(pts, stroke(1.8, s.color));
    }
    if let Some(h) = resp.hover_pos().filter(|h| rect.x_range().contains(h.x)) {
        let back = ((rect.right() - h.x) / step).round() as usize;
        let len = series.first().map_or(0, |s| s.data.len());
        if back < len {
            let x = rect.right() - back as f32 * step;
            p.vline(x, rect.y_range(), stroke(1.0, INK));
            for s in series {
                if let Some(v) = s.data.get(len - 1 - back) {
                    let q = at(len, len - 1 - back, *v);
                    p.circle(q, 4.0, s.color, stroke(2.0, CARD));
                }
            }
            resp.on_hover_ui_at_pointer(|ui| {
                ui.label(RichText::new(if back == 0 { "Now".into() } else { format!("{back}s ago") }).color(MUTED));
                for s in series {
                    if let Some(v) = s.data.get(len - 1 - back) {
                        ui.label(format!("{}  {}", s.name, fmt(*v)));
                    }
                }
            });
        }
    }
}

pub struct Cell(pub String, pub Color32);

/// Scrollable table; `cols` are (header, share of width).
pub fn table(ui: &mut Ui, id: &str, cols: &[(&str, f32)], rows: &[Vec<Cell>], empty: &str) {
    let w = ui.available_width() - 10.0;
    let paint = |ui: &Ui, r: Rect, i: usize, text: &str, font: FontId, color: Color32| {
        let x: f32 = cols[..i].iter().map(|c| c.1).sum::<f32>() * w;
        let cell = Rect::from_min_size(r.min + vec2(x, 0.0), vec2(cols[i].1 * w - 10.0, r.height()));
        let mut job = text::LayoutJob::simple_singleline(text.into(), font, color);
        job.wrap = text::TextWrapping::truncate_at_width(cell.width());
        let g = ui.fonts(|f| f.layout_job(job));
        ui.painter().galley(pos2(cell.left(), cell.center().y - g.size().y / 2.0), g, color);
    };
    let (head, _) = ui.allocate_exact_size(vec2(w, 20.0), Sense::hover());
    for (i, c) in cols.iter().enumerate() {
        paint(ui, head, i, &c.0.to_uppercase(), mono(10.0), MUTED);
    }
    ui.painter().hline(head.x_range(), head.bottom(), stroke(1.0, LINE));
    if rows.is_empty() {
        ui.add_space(10.0);
        label(ui, empty, sans(13.5), MUTED);
        return;
    }
    ui.spacing_mut().item_spacing.y = 0.0;
    ScrollArea::vertical().id_salt(id).auto_shrink(false).show_rows(ui, 27.0, rows.len(), |ui, range| {
        for row in &rows[range] {
            let (r, resp) = ui.allocate_exact_size(vec2(w, 27.0), Sense::hover());
            if resp.hovered() {
                ui.painter().rect_filled(r.expand2(vec2(6.0, 0.0)), 4, SOFT);
            }
            for (i, c) in row.iter().enumerate() {
                paint(ui, r, i, &c.0, if i == 0 { sans(13.5) } else { mono(12.0) }, c.1);
            }
        }
    });
}

pub fn bytes(v: f32) -> String {
    let (mut v, mut i) = (v, 0);
    while v >= 1000.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    let unit = ["B", "KB", "MB", "GB", "TB"][i];
    if i == 0 || v >= 100.0 { format!("{v:.0} {unit}") } else { format!("{v:.1} {unit}") }
}
pub fn rate(v: f32) -> String {
    format!("{}/s", bytes(v))
}
pub fn ago(t: u64) -> String {
    match crate::model::now().saturating_sub(t) {
        0..=4 => "just now".into(),
        s @ 5..=59 => format!("{s}s ago"),
        s @ 60..=3599 => format!("{}m ago", s / 60),
        s @ 3600..=86399 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86400),
    }
}
pub fn duration(s: u64) -> String {
    let (d, h, m) = (s / 86400, s / 3600 % 24, s / 60 % 60);
    if d > 0 { format!("{d}d {h}h") } else if h > 0 { format!("{h}h {m}m") } else { format!("{m}m") }
}
pub fn stroke(width: f32, color: Color32) -> Stroke {
    Stroke::new(width, color)
}
