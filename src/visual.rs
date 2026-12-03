use crate::{
    app::label,
    charts::{BASE, EDGE, GREEN, MUTED, PANEL, RED, SILVER, WHITE},
};
use eframe::egui::{
    Align, Align2, Color32, Context, FontId, Frame, Layout, Margin, Painter, Pos2, Response,
    RichText, Stroke, Ui, Window,
    text::{LayoutJob, TextWrapping},
    vec2,
};

pub const RADIUS: u8 = 7;
pub const CARD_INSET: i8 = 14;

pub fn surface(fill: Color32) -> Frame {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, EDGE))
        .corner_radius(RADIUS)
        .inner_margin(Margin::same(CARD_INSET))
}

pub fn full_card<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    surface(PANEL)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            content(ui)
        })
        .inner
}

pub fn dialog<'open>(ctx: &Context, title: &str, preferred: f32) -> Window<'open> {
    let area = ctx.content_rect();
    let width = (area.width() - 48.0).clamp(260.0, preferred);
    Window::new(title)
        .id(eframe::egui::Id::unique(title))
        .default_width(width)
        .max_width((area.width() - 36.0).max(width))
        .max_height((area.height() - 90.0).max(260.0))
        .default_pos(area.center() - vec2(width * 0.5, area.height() * 0.28))
        .frame(surface(PANEL))
}

pub fn line(ui: &mut Ui, text: impl Into<String>, color: Color32, points: f32) -> Response {
    ui.add(eframe::egui::Label::new(label(text, color, points)).truncate())
}

/// Make truncation a measured layout decision, keeping characters and glyphs intact.
pub fn paint_line(
    painter: &Painter,
    origin: Pos2,
    align: Align2,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    width: f32,
) {
    if width < 8.0 {
        return;
    }
    let mut job = LayoutJob::simple_singleline(text.into(), font, color);
    job.wrap = TextWrapping::truncate_at_width(width);
    let galley = painter.layout_job(job);
    painter.galley(align.anchor_size(origin, galley.size()).min, galley, color);
}

pub fn progress(ui: &mut Ui, text: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spinner();
        ui.label(label(text, SILVER, 12.0));
    });
}

pub fn notice(ui: &mut Ui, title: &str, description: &str) {
    ui.label(label(title, WHITE, 14.0).strong());
    ui.label(label(description, MUTED, 12.0));
}

pub fn state(ui: &mut Ui, title: &str, description: &str) {
    full_card(ui, |ui| notice(ui, title, description));
}

pub fn command(primary: bool, caption: &str) -> eframe::egui::Button<'_> {
    let color = if primary { BASE } else { SILVER };
    let button = eframe::egui::Button::new(RichText::new(caption).monospace().color(color));
    if primary {
        button.fill(GREEN).stroke(Stroke::NONE)
    } else {
        button
    }
}

pub fn destructive(caption: &str) -> eframe::egui::Button<'_> {
    eframe::egui::Button::new(RichText::new(caption).monospace().color(RED))
        .fill(Color32::from_rgb(52, 23, 25))
        .stroke(Stroke::new(1.0, RED.gamma_multiply(0.6)))
}

pub fn pane<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        add(ui)
    })
    .inner
}

pub fn trailing<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), ui.spacing().interact_size.y),
        Layout::right_to_left(Align::Center),
        add,
    )
    .inner
}
