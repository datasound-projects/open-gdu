use crate::{
    age_plot::{Mode as AgeMode, PlotAction, RelationshipSources},
    app::{Action, AgeTable, App, Job, Projection, View, label, message},
    charts::*,
    visual::{self, dialog, full_card, line, paint_line, pane, progress, state},
};
use eframe::egui::{
    self, Align, Align2, Button, Color32, Context, Frame, Id as WidgetId, Layout, Margin, Pos2,
    Rect, Response, ScrollArea, Sense, Shape, Stroke, StrokeKind, TextEdit, Ui, pos2, vec2,
};
use open_gdu::{
    analytics::{DateField, GroupBy, PRESETS, Sort},
    gdu::Scan,
    inspection::{Content, Format},
    inventory::{Application, SortBy as AppSort},
    model::{
        CLEANUP_PREVIEW_LIMIT, CustomCategory, Id, Index, OVERHEAD, age_days, date, parse_date,
        signed_size, size,
    },
    operations::Method,
    platform,
};
use std::path::{Path, PathBuf};

fn section(ui: &mut Ui, name: &str, caption: &str) {
    ui.label(label(name, WHITE, 15.0).strong());
    if !caption.is_empty() {
        ui.label(label(caption, MUTED, 11.0));
    }
}

fn title(ui: &mut Ui, name: &str) {
    ui.label(label(name, WHITE, 27.0).strong());
    ui.add_space(5.0);
}

fn action_button(ui: &mut Ui, caption: &str, enabled: bool) -> Response {
    ui.add_enabled(enabled, Button::new(caption))
}

pub fn render(app: &mut App, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    let scan = app.scan.clone();
    let narrow = ctx.content_rect().width() < 1020.0;
    let compact = narrow || app.compact_navigation;
    if !app.setup_pending && !app.first_scan {
        egui::Panel::left("navigation")
            .exact_size(if compact { 58.0 } else { 176.0 })
            .resizable(false)
            .show_separator_line(true)
            .frame(Frame::new().fill(BLACK).inner_margin(Margin::same(10)))
            .show(ui, |ui| sidebar(app, ui, compact, !narrow));
    }
    egui::Panel::top("header")
        .exact_size(48.0)
        .resizable(false)
        .show_separator_line(true)
        .frame(
            Frame::new()
                .fill(BASE)
                .inner_margin(Margin::symmetric(16, 9)),
        )
        .show(ui, |ui| header(app, ui));
    if !app.setup_pending {
        egui::Panel::bottom("status")
            .exact_size(27.0)
            .resizable(false)
            .show_separator_line(true)
            .frame(
                Frame::new()
                    .fill(BLACK)
                    .inner_margin(Margin::symmetric(14, 2)),
            )
            .show(ui, |ui| status(app, ui, scan.as_deref()));
    }
    #[cfg(target_os = "macos")]
    {
        let state = crate::assistant::State::new(
            scan.as_ref(),
            app.scan_job.as_ref(),
            app.stale,
            (app.scan_error.is_some(), app.last_scan_cancelled),
            (&app.roots, app.system_scope),
            &app.settings,
        )
        .with_security(&app.security);
        let mut state = state;
        state.page = app.view;
        if let Some(action) = app.assistant.panel(ui, &state) {
            if app.setup_pending {
                app.assistant.tool_started(Err(anyhow::anyhow!(
                    "Finish setup before using storage tools."
                )));
            } else {
                app.assistant_interaction(&ctx, action);
            }
        }
        if let Some(result) = app.assistant.take_security_result() {
            app.security.finish_assessment(result, &ctx);
        }
    }
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(if app.scan_job.is_some() { BLACK } else { BASE })
                .inner_margin(Margin::symmetric(16, 14)),
        )
        .show(ui, |ui| {
            #[cfg(target_os = "macos")]
            if app.setup_pending {
                crate::launch::onboarding(app, ui);
                return;
            }
            if app.first_scan {
                if let Some(job) = &app.scan_job {
                    crate::launch::loading(ui, job);
                } else {
                    crate::launch::selection(app, ui);
                }
                return;
            }
            #[cfg(target_os = "macos")]
            if app.view == View::Cybersecurity {
                app.render_security(ui);
                return;
            }
            if let Some(job) = &app.scan_job
                && app.view != View::Applications
                && !matches!(app.view, View::Cleanup | View::PastActions)
            {
                crate::launch::loading(ui, job);
                return;
            }
            section_navigation(app, ui);
            if matches!(app.view, View::Cleanup | View::PastActions) {
                ScrollArea::vertical()
                    .id_salt("saved-cleanup")
                    .show(ui, |ui| {
                        if !app.history_ready(ui.ctx()) {
                            progress(ui, "Loading local history");
                        } else if app.view == View::Cleanup {
                            queue(app, ui, scan.as_deref());
                        } else {
                            past_actions(app, ui);
                        }
                    });
                return;
            }
            if let Some(scan) = &scan {
                if app.stale && app.scan_job.is_none() {
                    ui.label(label(
                        "Previous scan · Rescan to use these results",
                        AMBER,
                        11.0,
                    ));
                }
                if app.scan_error.is_some() && full_card(ui, |ui| scan_failure(ui, app, true)) {
                    app.scan_error = None;
                }
                let current = app.results_current();
                ui.add_enabled_ui(current || app.view == View::Applications, |ui| {
                    match app.view {
                        View::Overview
                        | View::Duplicates
                        | View::Suggestions
                        | View::Rescue
                        | View::Workspace => {
                            let viewport_height = ui.available_height();
                            ScrollArea::vertical()
                                .id_salt(app.view.slug())
                                .auto_shrink([false, false])
                                .show(ui, |ui| match app.view {
                                    View::Workspace => crate::workspace_view::show(app, ui, scan),
                                    View::Overview => overview(app, ui, scan, viewport_height),
                                    View::Duplicates => crate::duplicate_view::show(app, ui, scan),
                                    View::Suggestions => suggestions(app, ui, scan),
                                    View::Rescue => crate::rescue_view::show(app, ui, scan),
                                    _ => unreachable!(),
                                });
                        }
                        View::Explore => explore(app, ui, scan),
                        View::Age => space_age(app, ui, scan),
                        View::Applications => applications(app, ui, Some(scan)),
                        View::Cleanup | View::PastActions => unreachable!(),
                        #[cfg(target_os = "macos")]
                        View::Cybersecurity => unreachable!(),
                    }
                });
            } else if app.view == View::Rescue && app.scan_job.is_none() && app.scan_error.is_none()
            {
                crate::rescue_view::empty(app, ui);
            } else if app.view == View::Applications {
                applications(app, ui, None);
            } else {
                crate::launch::selection(app, ui);
            }
        });
    if !app.setup_pending {
        dialogs(app, &ctx, scan.as_deref());
    }
}

fn nav_icon(ui: &Ui, center: Pos2, view: View, color: Color32) {
    let p = ui.painter();
    let stroke = Stroke::new(1.15, color);
    let box_ = |offset: (f32, f32), dimensions: (f32, f32)| {
        Rect::from_min_size(
            center + vec2(offset.0, offset.1),
            vec2(dimensions.0, dimensions.1),
        )
    };
    match view {
        View::Overview | View::Applications => {
            for y in [-6., 1.] {
                for x in [-6., 1.] {
                    p.rect_stroke(box_((x, y), (5., 5.)), 1, stroke, StrokeKind::Inside);
                }
            }
            if view == View::Applications {
                p.rect_filled(box_((1., 1.), (5., 5.)), 1, color);
            }
        }
        View::Explore => {
            p.add(Shape::closed_line(
                vec![
                    center + vec2(-7., 5.),
                    center + vec2(-7., -5.),
                    center + vec2(-1., -5.),
                    center + vec2(1., -3.),
                    center + vec2(7., -3.),
                    center + vec2(7., 5.),
                ],
                stroke,
            ));
        }
        View::Age | View::Workspace | View::Suggestions => {
            p.line_segment([center + vec2(-6., -6.), center + vec2(-6., 6.)], stroke);
            p.line_segment([center + vec2(-6., 6.), center + vec2(7., 6.)], stroke);
            for (x, y) in [(-3., 2.), (1., -1.), (5., -4.)] {
                p.circle_filled(center + vec2(x, y), 1.2, color);
            }
        }
        View::Duplicates => {
            p.rect_stroke(box_((-6., -6.), (8., 8.)), 1, stroke, StrokeKind::Inside);
            p.rect_stroke(box_((-2., -2.), (8., 8.)), 1, stroke, StrokeKind::Inside);
        }
        View::Rescue => {
            p.circle_stroke(center, 6.0, stroke);
            p.line_segment([center + vec2(-3., 0.), center + vec2(3., 0.)], stroke);
            p.line_segment([center + vec2(0., -3.), center + vec2(0., 3.)], stroke);
        }
        View::Cleanup | View::PastActions => {
            p.rect_stroke(box_((-5., -3.), (10., 9.)), 1, stroke, StrokeKind::Inside);
            p.line_segment([center + vec2(-7., -4.), center + vec2(7., -4.)], stroke);
            p.line_segment([center + vec2(-2., -6.), center + vec2(2., -6.)], stroke);
        }
        #[cfg(target_os = "macos")]
        View::Cybersecurity => {
            let point = |x, y| center + vec2(x, y);
            p.add(Shape::closed_line(
                vec![
                    point(0., -7.),
                    point(6., -4.),
                    point(6., 1.),
                    point(4., 5.),
                    point(0., 8.),
                    point(-4., 5.),
                    point(-6., 1.),
                    point(-6., -4.),
                ],
                stroke,
            ));
            p.add(Shape::line(
                vec![point(-2.5, 0.), point(-0.5, 2.), point(3., -2.)],
                stroke,
            ));
        }
    }
}

fn navigation_toggle(ui: &mut Ui, compact: bool) -> bool {
    let title = if compact {
        "Expand navigation"
    } else {
        "Collapse navigation"
    };
    let (button, response) = ui.allocate_exact_size(vec2(32., 25.), Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, title));
    if response.hovered() || response.has_focus() {
        ui.painter().rect_filled(button, 4, FIELD);
    }
    let rect = Rect::from_center_size(button.center(), vec2(16., 12.));
    let stroke = Stroke::new(1.3, SILVER);
    ui.painter()
        .rect_stroke(rect, 2, stroke, StrokeKind::Inside);
    ui.painter().line_segment(
        [
            rect.left_top() + vec2(5., 1.),
            rect.left_bottom() + vec2(5., -1.),
        ],
        stroke,
    );
    response.on_hover_text(title).clicked()
}

fn sidebar(app: &mut App, ui: &mut Ui, compact: bool, can_toggle: bool) {
    let ctx = ui.ctx().clone();
    ui.add_space(3.0);
    ui.horizontal(|ui| {
        let (mark, _) = ui.allocate_exact_size(vec2(28.0, 28.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(mark, 6, Color32::from_rgb(4, 29, 20));
        p.rect_stroke(
            mark,
            6,
            Stroke::new(1.0, GREEN.gamma_multiply(0.55)),
            StrokeKind::Inside,
        );
        let c = mark.center();
        p.add(Shape::line(
            vec![c + vec2(-7., -4.), c + vec2(-2., 0.), c + vec2(-7., 4.)],
            Stroke::new(1.4, BRIGHT),
        ));
        p.line_segment(
            [c + vec2(1., 5.), c + vec2(7., 5.)],
            Stroke::new(1.4, BRIGHT),
        );
        if !compact {
            ui.label(label("open-gdu", WHITE, 17.0).strong());
        }
    });
    ui.add_space(12.0);
    for view in [View::Overview, View::Explore, View::Cleanup] {
        let active = app.view.section() == view;
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), 33.0), Sense::click());
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::Button, true, active, view.name())
        });
        if active || response.hovered() || response.has_focus() {
            let bg = if active {
                Color32::from_rgb(10, 32, 24)
            } else {
                FIELD
            };
            let border = if response.has_focus() {
                SILVER
            } else if active {
                Color32::from_rgb(22, 68, 50)
            } else {
                EDGE
            };
            ui.painter()
                .rect(rect, 6, bg, Stroke::new(1.0, border), StrokeKind::Inside);
        }
        if active {
            ui.painter().rect_filled(
                Rect::from_min_size(rect.left_center() + vec2(0., -8.), vec2(2., 16.)),
                1,
                GREEN,
            );
        }
        let color = if active { BRIGHT } else { SILVER };
        nav_icon(
            ui,
            if compact {
                rect.center()
            } else {
                rect.left_center() + vec2(15., 0.)
            },
            view,
            color,
        );
        if !compact {
            let end = if view == View::Cleanup && !app.cleanup_review.basket.is_empty() {
                40.0
            } else {
                6.0
            };
            paint_line(
                ui.painter(),
                rect.left_center() + vec2(30., 0.),
                Align2::LEFT_CENTER,
                view.name(),
                mono(12.5),
                color,
                rect.width() - 30.0 - end,
            );
            if view == View::Cleanup && !app.cleanup_review.basket.is_empty() {
                line_at_right(
                    ui,
                    rect,
                    commas(app.cleanup_review.basket.len()),
                    GREEN,
                    11.0,
                    38.0,
                );
            }
        }
        if response.clicked() {
            app.change_view(
                match view {
                    View::Explore => app.explore_destination,
                    View::Cleanup => app.cleanup_destination,
                    _ => view,
                },
                &ctx,
            );
        }
        response.on_hover_text(view.name());
    }
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        ui.add_space(3.0);
        if can_toggle || !compact {
            visual::trailing(ui, |ui| {
                if can_toggle && navigation_toggle(ui, compact) {
                    app.compact_navigation = !compact;
                }
                if !compact {
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        line(
                            ui,
                            concat!("Open-GDU v", env!("CARGO_PKG_VERSION")),
                            MUTED,
                            10.5,
                        )
                        .on_hover_text(format!(
                            "Bundled disk scanner · GDU {}",
                            open_gdu::gdu::VERSION
                        ));
                    });
                }
            });
            ui.separator();
        }
        for (caption, is_preferences) in [("Preferences", true), ("Scan history", false)] {
            let response = if compact {
                let (rect, r) = ui.allocate_exact_size(vec2(38.0, 27.0), Sense::click());
                let p = ui.painter();
                r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, caption));
                if r.hovered() || r.has_focus() {
                    p.rect(
                        rect,
                        5,
                        FIELD,
                        Stroke::new(1.0, if r.has_focus() { SILVER } else { EDGE }),
                        StrokeKind::Inside,
                    );
                }
                let center = rect.center();
                let stroke = Stroke::new(1.25, SILVER);
                if is_preferences {
                    for y in [-4.0, 0.0, 4.0] {
                        p.line_segment([center + vec2(-6.0, y), center + vec2(6.0, y)], stroke);
                        p.circle_filled(
                            center + vec2(if y == 0.0 { 2.0 } else { -2.0 }, y),
                            1.9,
                            WHITE,
                        );
                    }
                } else {
                    p.circle_stroke(center, 6.2, stroke);
                    p.add(Shape::line(
                        vec![center + vec2(0.0, -3.5), center, center + vec2(3.0, 0.0)],
                        stroke,
                    ));
                }
                r.on_hover_text(caption)
            } else {
                ui.add(Button::new(caption).frame(false))
            };
            if response.clicked() {
                if is_preferences {
                    app.show_preferences = true;
                } else {
                    app.show_snapshot = true;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let unread = app.security.unread();
            let name = if unread > 0 {
                format!("Security Inbox ({unread})")
            } else {
                "Security Inbox".into()
            };
            let (rect, button) =
                ui.allocate_exact_size(vec2(ui.available_width(), 29.), Sense::click());
            let active = app.view == View::Cybersecurity;
            if active || button.hovered() || button.has_focus() {
                ui.painter().rect_filled(rect, 4, FIELD);
            }
            let tint = if active || unread > 0 { GREEN } else { SILVER };
            nav_icon(
                ui,
                if compact {
                    rect.center()
                } else {
                    rect.left_center() + vec2(15., 0.)
                },
                View::Cybersecurity,
                tint,
            );
            if !compact {
                paint_line(
                    ui.painter(),
                    rect.left_center() + vec2(30., 0.),
                    Align2::LEFT_CENTER,
                    &name,
                    mono(12.),
                    tint,
                    rect.width() - 34.,
                );
            }
            button.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, true, active, &name)
            });
            let button = button.on_hover_text(&name);
            if button.clicked() {
                app.change_view(View::Cybersecurity, &ctx);
                app.security.open_inbox(None);
            }
        }
    });
}

fn section_navigation(app: &mut App, ui: &mut Ui) {
    match app.view.section() {
        View::Explore => {
            title(ui, "Explore");
            ui.horizontal_wrapped(|ui| {
                for (view, label) in [
                    (View::Explore, "Files"),
                    (View::Age, "Size over time"),
                    (View::Applications, "Applications"),
                    (View::Workspace, "Developer & AI"),
                    (View::Suggestions, "Suggestions"),
                    (View::Duplicates, "Verified Duplicates"),
                ] {
                    if ui.selectable_label(app.view == view, label).clicked() {
                        app.change_view(view, ui.ctx());
                    }
                }
            });
        }
        View::Cleanup => {
            title(ui, "Cleanup");
            let controls = |ui: &mut Ui| {
                for (view, caption) in [
                    (View::Cleanup, "Cleanup Basket"),
                    (View::Rescue, "Space target"),
                    (View::PastActions, "Past actions"),
                ] {
                    if ui.selectable_label(app.view == view, caption).clicked() {
                        app.change_view(view, ui.ctx());
                    }
                }
            };
            if ui.available_width() >= 710.0 {
                egui::Panel::left("cleanup-navigation")
                    .exact_size(165.0)
                    .resizable(false)
                    .frame(Frame::new().fill(BASE).inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    }))
                    .show(ui, controls);
            } else {
                ui.horizontal_wrapped(controls);
            }
        }
        _ => return,
    }
    ui.add_space(5.0);
}

fn line_at_right(
    ui: &Ui,
    rect: Rect,
    text: impl Into<String>,
    color: Color32,
    points: f32,
    width: f32,
) {
    paint_line(
        ui.painter(),
        rect.right_center() - vec2(8., 0.),
        Align2::RIGHT_CENTER,
        text,
        mono(points),
        color,
        width,
    );
}

fn header(app: &mut App, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    #[cfg(target_os = "macos")]
    if app.setup_pending || app.first_scan || app.view == View::Cybersecurity {
        ui.horizontal_centered(|ui| {
            if app.setup_pending || app.first_scan {
                ui.label(label("open-gdu", WHITE, 16.0).strong());
            } else {
                navigation_buttons(app, ui);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                assistant_button(app, ui);
                if !app.setup_pending {
                    scan_controls(app, ui);
                    last_scan_badge(ui, app.scan.as_deref());
                }
            });
        });
        return;
    }
    let scope = if app.system_scope {
        "Entire system".into()
    } else {
        match app.roots.as_slice() {
            [] => "Scan locations".to_owned(),
            [only] => only
                .file_name()
                .unwrap_or(only.as_os_str())
                .to_string_lossy()
                .into_owned(),
            many => format!("{} locations", many.len()),
        }
    };
    ui.horizontal_centered(|ui| {
        navigation_buttons(app, ui);
        let scope_width = (ui.available_width() * 0.20).clamp(58.0, 180.0);
        let open_scope = ui
            .add_enabled_ui(app.scan_job.is_none(), |ui| {
                ui.add_sized([scope_width, 28.0], Button::new(scope).truncate())
            })
            .inner
            .on_hover_ui(|ui| {
                ui.label("Choose a scan scope or scan again · Ctrl/Cmd + O");
                for p in app.roots.iter().take(12) {
                    ui.label(p.display().to_string());
                }
                if app.roots.len() > 12 {
                    ui.label(format!("{} more locations", app.roots.len() - 12));
                }
            });
        if open_scope.clicked() {
            app.open_scope(&ctx);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            #[cfg(target_os = "macos")]
            assistant_button(app, ui);
            scan_controls(app, ui);
            last_scan_badge(ui, app.scan.as_deref());
            #[cfg(target_os = "macos")]
            if matches!(app.view, View::Overview | View::Suggestions)
                && app.current_removal_count() > 0
            {
                let count = app.current_removal_count();
                let caption = if count > 1 {
                    format!("Trash ({count})…")
                } else {
                    "Review Trash…".into()
                };
                if action_button(ui, &caption, count != 0 && app.finder_review_ready())
                    .on_hover_text("Review the selected files, folders or application · ⌘Delete")
                    .on_disabled_hover_text("Select an item on this page from a current scan.")
                    .clicked()
                {
                    app.review_current_page(&ctx, Method::Trash);
                }
            }
            if app.scan.is_none() || !matches!(app.view, View::Overview | View::Explore | View::Age)
            {
                return;
            }
            let search_width = ui.available_width().min(490.0);
            if search_width < 68.0 {
                return;
            }
            let input = ui.add_sized(
                [search_width, 28.0],
                TextEdit::singleline(&mut app.search)
                    .id(WidgetId::unique("global-search"))
                    .hint_text(if app.files.filter.within_folder {
                        "Search this folder…"
                    } else {
                        "Search scan files…"
                    })
                    .interactive(app.scan.is_some()),
            );
            if input.changed() && app.scan.is_some() && app.view != View::Age {
                app.change_view(View::Explore, &ctx);
            }
        });
    });
}

#[cfg(target_os = "macos")]
fn assistant_button(app: &mut App, ui: &mut Ui) {
    let (status, color) = app.assistant.connection_status();
    let mut caption = egui::text::LayoutJob::default();
    let font = egui::FontId::monospace(12.5);
    caption.append("●  ", 0.0, egui::TextFormat::simple(font.clone(), color));
    caption.append("AI Assistant", 0.0, egui::TextFormat::simple(font, SILVER));
    let expanded = app.assistant.expanded();
    let button = ui
        .add(Button::selectable(expanded, caption))
        .on_hover_text(format!("ChatGPT · {status}"));
    button.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::Button,
            true,
            expanded,
            format!("AI Assistant · {status}"),
        )
    });
    if button.clicked() {
        app.assistant.toggle(ui.ctx());
    }
}

fn last_scan_badge(ui: &mut Ui, scan: Option<&Scan>) {
    let Some(scan) = scan else { return };
    let Some(completed) = scan
        .started_at
        .checked_add(scan.duration)
        .and_then(|t| platform::unix_seconds(Some(t)))
    else {
        return;
    };
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(completed) else {
        return;
    };
    let seconds = scan.duration.as_secs_f64();
    let date = format!("{} {:02}:{:02} UTC", t.date(), t.hour(), t.minute());
    let tip = format!(
        "Last completed scan · {date} · {seconds:.1}s
{} indexed entries",
        commas(scan.index.nodes.len())
    );
    let room = ui.available_width();
    let visible = if room >= 270. {
        format!("◷  Last scan {date} · {seconds:.1}s")
    } else if room >= 145. {
        format!("◷  Last scan {:02}:{:02} UTC", t.hour(), t.minute())
    } else {
        "Last scan".into()
    };
    let response = ui.label(label(visible, GREEN, 11.)).on_hover_text(&tip);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &tip));
}

fn scan_controls(app: &mut App, ui: &mut Ui) {
    if let Some(job) = &app.scan_job {
        cancel_button(ui, job, "Cancel scan");
    } else if let Some(job) = &app.app_size_job {
        cancel_button(ui, job, "Cancel size scan");
    }
}

fn cancel_button<T: Send + 'static, P: Send + 'static>(
    ui: &mut Ui,
    job: &Job<T, P>,
    caption: &str,
) {
    let cancelling = job.cancelling();
    if action_button(
        ui,
        if cancelling { "Cancelling…" } else { caption },
        !cancelling,
    )
    .clicked()
    {
        job.cancel();
    }
}

fn navigation_buttons(app: &mut App, ui: &mut Ui) {
    for (forward, title, name, shortcut) in [
        (false, "‹", "Go back", "Go back · ⌘[ or ⌥⌘←"),
        (true, "›", "Go forward", "Go forward · ⌘] or ⌥⌘→"),
    ] {
        let enabled = app.can_navigate(forward);
        let response = action_button(ui, title, enabled)
            .on_hover_text(shortcut)
            .on_disabled_hover_text(shortcut);
        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, name));
        if response.clicked() {
            app.navigate(ui.ctx(), forward);
        }
    }
}

fn status(app: &mut App, ui: &mut Ui, scan: Option<&Scan>) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        #[cfg(target_os = "macos")]
        if ui
            .add(
                Button::new(scan_access_status(app, 10.5))
                    .small()
                    .frame(false),
            )
            .on_hover_text("Review Open-GDU and the bundled GDU helper’s protected-location access")
            .clicked()
        {
            app.scan_access.review(ui.ctx());
        }
        if let Some(scan) = scan {
            let errors = scan.index.summary.errors.len();
            let limited = scan.index.summary.uncertain_entries != 0 || !scan.warnings.is_empty();
            let label_text = if app.stale {
                "Rescan required".into()
            } else if errors > 0 {
                counted(errors, "read error", "read errors")
            } else if limited {
                "Coverage limited".into()
            } else {
                "Scan coverage".into()
            };
            if ui
                .add(
                    Button::new(label(
                        label_text,
                        if limited || app.stale || errors > 0 {
                            AMBER
                        } else {
                            GREEN
                        },
                        10.5,
                    ))
                    .small()
                    .frame(false),
                )
                .clicked()
            {
                app.show_coverage = true;
            }
            ui.label(label(
                format!("{} items", commas(scan.index.nodes.len())),
                MUTED,
                10.5,
            ));
        }
        if let Some(alert) = app.intelligence.monitoring_alert()
            && ui.small_button(alert).clicked()
        {
            app.show_snapshot = true;
        }
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            let text = if let Some(job) = &app.scan_job {
                // The loading screen already displays live progress.
                if matches!(
                    app.view,
                    View::Overview
                        | View::Explore
                        | View::Age
                        | View::Rescue
                        | View::Duplicates
                        | View::Workspace
                        | View::Suggestions
                ) {
                    return;
                }
                if job.cancelling() {
                    "Cancelling scan…"
                } else {
                    job.label.stage.title()
                }
            } else {
                app.status.as_str()
            };
            line(
                ui,
                text,
                if app.scan_error.is_some() {
                    RED
                } else if app.stale {
                    AMBER
                } else {
                    MUTED
                },
                10.5,
            )
            .on_hover_text(text);
        });
    });
}

fn scan_failure_hint(details: &str) -> &'static str {
    let reason = details.to_ascii_lowercase();
    if reason.contains("no space left on device")
        || reason.contains("storage full")
        || reason.contains("not enough space on the disk")
    {
        "Free some space on the startup volume for temporary scan data, then retry."
    } else if reason.contains("scan location moved or disconnected")
        || (reason.contains("opening scan location")
            && reason.contains("no such file or directory"))
    {
        "Reconnect the drive or select the folder again, then retry."
    } else if cfg!(target_os = "macos")
        && (reason.contains("permission denied")
            || reason.contains("operation not permitted")
            || reason.contains("gdu could not read"))
    {
        "Check folder access or review Full Disk Access in System Settings."
    } else {
        "Review the details, then retry or choose a different folder."
    }
}

pub(crate) fn scan_failure(ui: &mut Ui, app: &mut App, previous: bool) -> bool {
    let Some(error) = app.scan_error.as_deref() else {
        return false;
    };
    let mut dismissed = false;
    visual::trailing(ui, |ui| {
        dismissed = previous && ui.small_button("Dismiss").clicked();
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            line(ui, "Scan could not finish", RED, 14.0);
        });
    });
    ui.label(label(scan_failure_hint(error), SILVER, 11.5));
    if previous {
        ui.label(label(
            "Showing results from the previous completed scan.",
            MUTED,
            11.0,
        ));
    }
    ui.collapsing("Details", |ui| {
        ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
            ui.add(egui::Label::new(label(error, SILVER, 10.5)).selectable(true));
        });
    });
    #[cfg(target_os = "macos")]
    if ui.button("Review scan access…").clicked() {
        app.scan_access.review(ui.ctx());
    }
    dismissed
}

pub(crate) fn commas(n: usize) -> String {
    let s = n.to_string();
    s.chars()
        .enumerate()
        .flat_map(|(i, c)| {
            [
                ((s.len() - i).is_multiple_of(3) && i > 0).then_some(','),
                Some(c),
            ]
        })
        .flatten()
        .collect()
}

fn counted(n: usize, single: &str, plural: &str) -> String {
    format!("{} {}", commas(n), if n == 1 { single } else { plural })
}

fn metric(
    ui: &mut Ui,
    name: &str,
    value: String,
    caption: String,
    tint: Color32,
    proportion: Option<f32>,
) {
    full_card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        line(ui, name, MUTED, 10.5);
        line(ui, value, tint, 25.0);
        line(ui, &caption, SILVER, 11.0).on_hover_text(caption);
        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 3.0), Sense::hover());
        if let Some(proportion) = proportion {
            ui.painter().rect_filled(r, 2, EDGE);
            ui.painter().rect_filled(
                Rect::from_min_size(
                    r.min,
                    vec2(r.width() * proportion.clamp(0.0, 1.0), r.height()),
                ),
                2,
                if tint == AMBER { AMBER } else { GREEN },
            );
        }
    });
}

fn overview(app: &mut App, ui: &mut Ui, scan: &Scan, viewport_height: f32) {
    let page_top = ui.next_widget_position().y;
    let index = &scan.index;
    let summary = &index.summary;
    let root = app.scope_folder(index).map(|id| index.root(id));
    let root_position = root
        .and_then(|id| index.roots.iter().position(|&root| root == id))
        .unwrap_or(0);
    #[cfg(target_os = "macos")]
    let live = app
        .capacity
        .as_ref()
        .and_then(|monitor| monitor.scan_volume(scan, root_position));
    #[cfg(target_os = "macos")]
    let drive = live
        .as_ref()
        .and_then(|v| Some((v.mount.as_path(), v.total, v.available, v.free?, "Live")));
    #[cfg(not(target_os = "macos"))]
    let drive = scan.roots.get(root_position).and_then(|path| {
        scan.drives
            .iter()
            .filter(|d| platform::beneath(path, &d.mount))
            .max_by_key(|d| d.mount.components().count())
            .map(|d| {
                (
                    d.mount.as_path(),
                    d.total,
                    d.free,
                    d.total.saturating_sub(d.used),
                    "Scan start",
                )
            })
    });
    let low_space =
        drive.is_some_and(|(_, _, available, _, _)| app.settings.menu_bar.low_space(available));
    use open_gdu::model::disk_gb;
    title(ui, "Storage overview");

    let scanned = |ui: &mut Ui| {
        metric(
            ui,
            "SCANNED ALLOCATION",
            size(summary.allocated),
            format!(
                "{} · {}",
                counted(summary.files, "file", "files"),
                counted(summary.folders, "folder", "folders")
            ),
            BRIGHT,
            None,
        )
    };
    let used = |ui: &mut Ui| {
        metric(
            ui,
            "VOLUME OCCUPIED",
            drive.map_or_else(
                || "—".into(),
                |(_, total, _, free, _)| disk_gb(total - free),
            ),
            drive.map_or_else(
                || "Capacity unavailable".into(),
                |(_, total, _, free, _)| {
                    format!(
                        "{} of {}",
                        storage_share(total - free, total),
                        disk_gb(total)
                    )
                },
            ),
            if low_space { AMBER } else { WHITE },
            drive.map(|(_, total, _, free, _)| (total - free) as f32 / total.max(1) as f32),
        )
    };
    let free = |ui: &mut Ui| {
        ui.scope(|ui| {
            metric(
                ui,
                if low_space {
                    "AVAILABLE NOW · LOW SPACE"
                } else {
                    "AVAILABLE NOW"
                },
                drive.map_or_else(|| "—".into(), |(_, _, available, _, _)| disk_gb(available)),
                drive.map_or_else(
                    || "Capacity unavailable".into(),
                    |(mount, _, available, free, when)| {
                        let name = match mount.to_str() {
                            Some("/System/Volumes/Data" | "/") if cfg!(target_os = "macos") => {
                                "Startup disk"
                            }
                            _ => mount
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("Volume"),
                        };
                        if free != available {
                            format!("{name} · {when} · {} physically free", disk_gb(free))
                        } else {
                            format!("{name} · {when}")
                        }
                    },
                ),
                if low_space { AMBER } else { WHITE },
                None,
            )
        })
        .response
        .on_hover_ui(|ui| {
            if let Some((_, total, available, free, _)) = drive {
                ui.label(format!(
                    "{} total · {} physically free",
                    disk_gb(total),
                    disk_gb(free)
                ));
                ui.label(format!(
                    "{} available for ordinary writes",
                    disk_gb(available)
                ));
                #[cfg(target_os = "macos")]
                if let Some(monitor) = &app.capacity {
                    monitor.request_estimate();
                    if let Some(at) = monitor.measured_at() {
                        ui.label(format!("Measured {}", open_gdu::model::utc_minute(at)));
                    }
                    if let Some(estimate) = live.as_ref().and_then(|v| v.important) {
                        ui.label(format!(
                            "{} estimated for important writes",
                            disk_gb(estimate)
                        ));
                        ui.label("The estimate can include reclaimable space.");
                    }
                    ui.label("APFS quotas and reservations apply to this volume.");
                }
            }
        });
    };
    let width = ui.available_width();
    let spacing = ui.spacing().item_spacing.x;
    if width >= 660.0 {
        let col = (width - spacing * 2.0) / 3.0;
        ui.horizontal_top(|ui| {
            pane(ui, col, free);
            pane(ui, col, used);
            pane(ui, col, scanned);
        });
    } else {
        ui.horizontal_top(|ui| {
            let col = (width - spacing) / 2.0;
            pane(ui, col, free);
            pane(ui, col, used);
        });
        scanned(ui);
    }
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        if !summary.opportunities.is_empty()
            && ui
                .button(format!(
                    "{} cleanup suggestions",
                    commas(summary.opportunities.len())
                ))
                .clicked()
        {
            app.change_view(View::Suggestions, ui.ctx());
        }
        let errors = summary.errors.len();
        let caption = if errors > 0 {
            format!("Scan coverage · {} read errors", commas(errors))
        } else {
            "Scan coverage".into()
        };
        if ui.button(caption).clicked() {
            app.show_coverage = true;
        }
    });
    overview_intelligence(app, ui, summary.allocated, viewport_height);
    let remaining = viewport_height - (ui.next_widget_position().y - page_top);
    let height = remaining.max(220.0);
    if width >= 850.0 {
        let right = (width * 0.27).clamp(258.0, 520.0);
        ui.horizontal_top(|ui| {
            pane(ui, width - right - spacing, |ui| {
                storage_map(app, ui, index, height)
            });
            pane(ui, right, |ui| largest_items(app, ui, index, height));
        });
    } else {
        storage_map(app, ui, index, height.min(640.0));
        largest_items(app, ui, index, 360.0);
    }
}

fn overview_intelligence(app: &mut App, ui: &mut Ui, allocated: u64, viewport_height: f32) {
    use open_gdu::workspace::catalog::Module;

    let storage = app.previous_measurement.map_or_else(
        || "Compare matching scans".to_owned(),
        |earlier| {
            let saved = &app.snapshots[earlier];
            let (time, bytes) = (saved.time, saved.bytes);
            let comparison = app.comparison.as_ref().filter(|change| {
                app.snapshot_number == earlier
                    && change.verified_scope
                    && !change.historical_target
                    && change.before == time
            });
            if let Some((path, delta)) = comparison.and_then(|change| {
                change
                    .dirs
                    .iter()
                    .filter(|(_, delta)| *delta > 0)
                    .max_by_key(|(_, delta)| *delta)
            }) {
                return format!("{} · {}", path.display(), signed_size(*delta));
            }
            format!(
                "{} since {}",
                signed_size(i128::from(allocated) - i128::from(bytes)),
                date(Some(time))
            )
        },
    );
    let catalog = &app.intelligence.catalog;
    let projects = catalog.footprint(Module::Projects).map_or_else(
        || "Projects, dependencies and build output".into(),
        |p| format!("{} allocated to development", size(p.allocated)),
    );
    let models = catalog.footprint(Module::Models);
    let coding = catalog.footprint(Module::Coding);
    let ai = models.zip(coding).map_or_else(
        || "Local models, coding tools and shared weights".into(),
        |(models, tools)| {
            format!(
                "{} models · {} coding tools",
                size(models.allocated),
                size(tools.allocated)
            )
        },
    );
    let ai_module = if models.is_some_and(|p| p.files == 0) && coding.is_some_and(|p| p.files > 0) {
        Module::Coding
    } else {
        Module::Models
    };
    #[cfg(target_os = "macos")]
    let security = app.security.attention_count().map_or_else(
        || "Review local observations".to_owned(),
        |count| counted(count, "finding needs attention", "findings need attention"),
    );

    let cards = [
        ("Storage Intelligence", storage),
        ("Developer Intelligence", projects),
        ("AI Resource Intelligence", ai),
        #[cfg(target_os = "macos")]
        ("System Security Intelligence", security),
    ];

    let columns = if ui.available_width() >= 550.0 { 2 } else { 1 };
    let compact = columns == 2 && viewport_height < 730.0;
    let width = (ui.available_width() - ui.spacing().item_spacing.x * (columns - 1) as f32)
        / columns as f32;
    for (row, group) in cards.chunks(columns).enumerate() {
        ui.horizontal_top(|ui| {
            for (col, (title, detail)) in group.iter().enumerate() {
                pane(ui, width, |ui| {
                    let mut draw = |ui: &mut Ui| {
                        if ui
                            .button(label(*title, GREEN, 13.0).strong())
                            .on_hover_text(detail)
                            .clicked()
                        {
                            match row * columns + col {
                                0 => app.open_recent_growth(ui.ctx()),
                                1 | 2 => {
                                    let module = if row * columns + col == 1 {
                                        Module::Projects
                                    } else {
                                        ai_module
                                    };
                                    app.intelligence.catalog.open_module(module);
                                    app.change_view(View::Workspace, ui.ctx());
                                }
                                #[cfg(target_os = "macos")]
                                3 => {
                                    app.change_view(View::Cybersecurity, ui.ctx());
                                    app.security.open_attention();
                                }
                                _ => unreachable!(),
                            }
                        }
                        line(ui, detail.as_str(), SILVER, 11.0).on_hover_text(detail);
                    };
                    if compact {
                        ui.horizontal(|ui| draw(ui));
                    } else {
                        visual::surface(PANEL)
                            .inner_margin(Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                draw(ui);
                            });
                    }
                });
            }
        });
    }
}

fn largest_items(app: &mut App, ui: &mut Ui, index: &Index, height: f32) {
    let mut command = None;
    let bottom = ui.next_widget_position().y + height - f32::from(visual::CARD_INSET) - 1.0;
    full_card(ui, |ui| {
        let scoped = app.folder.filter(|&id| {
            (index.get(id).parent.is_some() || index.roots.len() > 1)
                && matches!(
                    app.projection,
                    Projection::Location | Projection::Sunburst | Projection::Relationships
                )
        });
        section(ui, "Largest items", "");
        let scope_name = scoped.map_or("Entire scan", |id| index.label(id));
        line(ui, scope_name, MUTED, 11.0).on_hover_text(scoped.map_or_else(
            || "All scanned locations".into(),
            |id| display_path(index, id),
        ));
        let summary = &index.summary;
        ui.horizontal(|ui| {
            let files = ui.selectable_value(&mut app.largest_folders, false, "Files");
            let folders = ui.selectable_value(&mut app.largest_folders, true, "Folders");
            if files.changed() || folders.changed() {
                app.clear_visible_selection();
            }
        });
        use crate::app::LargestSort;
        ui.horizontal_wrapped(|ui| {
            for (sort, caption) in [
                (LargestSort::Size, "Largest"),
                (LargestSort::Name, "A–Z"),
                (LargestSort::Modified, "Newest"),
            ] {
                ui.selectable_value(&mut app.largest_sort, sort, caption);
            }
        });
        let ranked = if scoped.is_some() {
            let Some(Ok(map)) = app.directory_map.as_ref() else {
                progress(ui, "Ranking this folder");
                return;
            };
            &map.ranked[usize::from(app.largest_folders)]
        } else if app.largest_folders {
            &summary.top_folders
        } else {
            &summary.top_files
        };
        let remaining = (bottom - ui.next_widget_position().y).max(140.0);
        ScrollArea::vertical()
            .id_salt(("largest", app.largest_folders))
            .min_scrolled_height(remaining)
            .max_height(remaining)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut items: Vec<_> = ranked
                    .iter()
                    .copied()
                    .filter(|&id| index.get(id).parent.is_some())
                    .enumerate()
                    .collect();
                match app.largest_sort {
                    LargestSort::Size => (),
                    LargestSort::Name => {
                        items.sort_by_cached_key(|&(_, id)| index.label(id).to_lowercase())
                    }
                    LargestSort::Modified => {
                        items.sort_by_key(|&(_, id)| std::cmp::Reverse(index.get(id).a.mtime))
                    }
                }
                if items.is_empty() {
                    ui.label("No matching items in this scan.");
                }
                for (rank, id) in items {
                    let r = size_row(
                        ui,
                        index,
                        id,
                        rank + 1,
                        scoped.map_or(summary.allocated, |folder| index.get(folder).a.allocated),
                        app.page_item_selected(id),
                    );
                    if let Some(parent) = index.get(id).parent
                        && ranked
                            .iter()
                            .any(|&other| other != id && index.label(other) == index.label(id))
                    {
                        line(ui, display_path(index, parent), MUTED, 10.5)
                            .on_hover_text(index.path(id).display().to_string());
                    }
                    context(&r, id, index, &mut command);
                    if r.double_clicked() {
                        command = Some(Action::Explore(id));
                    } else if r.clicked() {
                        command = Some(Action::SelectForRemoval(id));
                    }
                }
            });
    });
    if let Some(action) = command {
        app.action(ui.ctx(), action);
    }
}

fn storage_map(app: &mut App, ui: &mut Ui, index: &std::sync::Arc<Index>, height: f32) {
    let bottom = ui.next_widget_position().y + height - f32::from(visual::CARD_INSET) - 1.0;
    full_card(ui, |ui| {
        visual::trailing(ui, |ui| {
            egui::ComboBox::from_id_salt("projection")
                .width(122.0)
                .selected_text(app.projection.label())
                .show_ui(ui, |ui| {
                    for value in Projection::ALL {
                        let choice = ui.selectable_value(&mut app.projection, value, value.label());
                        if choice.changed() {
                            app.clear_visible_selection();
                        }
                        if choice.clicked() {
                            ui.close();
                        }
                    }
                });
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                section(ui, "Storage map", "")
            });
        });
        if matches!(
            app.projection,
            Projection::Location | Projection::Sunburst | Projection::Relationships
        ) {
            breadcrumbs(app, ui, index, false);
        } else {
            ui.label(label("Entire scan", MUTED, 11.0));
        }
        let folder = app.scope_folder(index);
        let mut command = None;
        let mut hit = None;
        let mut footer = match app.projection {
            Projection::Location => "Allocated storage by path".to_owned(),
            Projection::Sunburst => "Up to three levels · Inner rings are parent paths".to_owned(),
            Projection::Relationships => "Largest paths and their inferred categories".to_owned(),
            Projection::Category => "Allocated storage by category · Click to filter".to_owned(),
            Projection::Age => {
                "Current allocation · Latest 24 modification months (UTC)".to_owned()
            }
            Projection::Cleanup => format!(
                "Largest {} of {} GDU matches",
                index.summary.opportunities.len().min(40),
                commas(index.summary.opportunities.len())
            ),
        };
        ui.push_id((app.projection.label(), folder), |ui| {
            let minimum = if ui.available_width() < 575.0 {
                300.0
            } else {
                124.0
            };
            let body_height = (bottom - ui.next_widget_position().y - 23.0).max(minimum);
            let (mut plot, mut legend) = chart_panes(ui, body_height);
            let ui = &mut plot;
            match app.projection {
                Projection::Location | Projection::Sunburst | Projection::Relationships => {
                    app.load_directory_map(
                        ui.ctx(),
                        index,
                        folder,
                        app.projection == Projection::Sunburst,
                    );
                    match &app.directory_map {
                        Some(Ok(map)) => {
                            hit = match app.projection {
                                Projection::Location => {
                                    treemap(ui, &mut legend, &map.tiles, app.focus, |r, id| {
                                        context(r, id, index, &mut command)
                                    })
                                }
                                Projection::Sunburst => sunburst(
                                    ui,
                                    &mut legend,
                                    map,
                                    folder.map_or("Roots", |id| index.label(id)),
                                    app.focus,
                                    |r, id| context(r, id, index, &mut command),
                                ),
                                _ => {
                                    if map.children > 6 {
                                        footer = format!(
                                            "Largest paths · {} additional entries in this scope",
                                            commas(map.children - 6)
                                        );
                                    }
                                    relationships(ui, &mut legend, index, map, folder)
                                        .map(MapHit::Item)
                                }
                            };
                            if app.projection != Projection::Relationships {
                                if app.projection == Projection::Sunburst {
                                    footer.push_str(&format!(
                                        " · {} paths at this level",
                                        commas(map.children)
                                    ));
                                }
                                if map.omitted != 0 {
                                    footer.push_str(&format!(
                                        " · {} paths grouped",
                                        commas(map.omitted)
                                    ));
                                }
                                if map.unallocated != 0 {
                                    footer.push_str(&format!(
                                        " · {} with no separate allocation",
                                        commas(map.unallocated)
                                    ));
                                }
                            }
                        }
                        Some(Err(error)) => {
                            visual::notice(ui, "Storage map unavailable", error);
                        }
                        None => {
                            ui.allocate_ui_with_layout(
                                ui.available_size(),
                                Layout::centered_and_justified(egui::Direction::TopDown),
                                |ui| progress(ui, "Laying out storage map"),
                            );
                        }
                    }
                }
                Projection::Category => {
                    let mut selected = donut(ui, index, app.category);
                    chart_values(&mut legend, |ui| {
                        for &(category, bytes) in &index.summary.categories {
                            if value_row(
                                ui,
                                index.category(category),
                                bytes,
                                category_color(category),
                                (category != OVERHEAD).then_some(app.category == Some(category)),
                                Some(&storage_share(bytes, composition_total(index))),
                            )
                            .clicked()
                                && category != OVERHEAD
                            {
                                selected = Some(category);
                            }
                        }
                    });
                    if let Some(category) = selected {
                        select_category(app, ui.ctx(), category);
                    }
                }
                Projection::Age => {
                    let values = timeline_values(index);
                    if let Some(i) = bars(ui, &mut legend, &values)
                        && let Some(first) = parse_date(&format!("{}-01", values[i].0))
                        && let Ok(last) = time::Date::from_calendar_date(
                            first.year(),
                            first.month(),
                            first.month().length(first.year()),
                        )
                    {
                        app.files.filter.preset(9);
                        app.category = None;
                        app.files.filter.from = first.to_string();
                        app.files.filter.to = last.to_string();
                        app.change_view(View::Age, ui.ctx());
                    }
                }
                Projection::Cleanup => {
                    let tiles: Vec<_> = index
                        .summary
                        .opportunities
                        .iter()
                        .take(40)
                        .map(|&id| {
                            let entry = index.get(id);
                            Tile {
                                key: Some(id),
                                label: index.label(id).into(),
                                bytes: entry.a.allocated,
                                color: category_color(entry.category),
                            }
                        })
                        .collect();
                    if let Some(MapHit::Item(id)) =
                        treemap(ui, &mut legend, &tiles, app.focus, |r, id| {
                            context(r, id, index, &mut command)
                        })
                    {
                        app.select_for_removal(id);
                    }
                }
            }
        });
        if let Some(hit) = hit {
            match hit {
                MapHit::Item(id)
                    if matches!(app.projection, Projection::Location | Projection::Sunburst)
                        && index.get(id).folder =>
                {
                    app.set_folder(Some(id));
                    app.focus = Some(id);
                }
                MapHit::Item(id) => app.select_for_removal(id),
                MapHit::Aggregate => {
                    if let Some(id) = folder {
                        app.open_explorer(index, id);
                    } else {
                        app.change_view(View::Explore, ui.ctx());
                    }
                }
            }
        }
        if let Some(action) = command {
            app.action(ui.ctx(), action);
        }
        line(ui, &footer, MUTED, 10.5).on_hover_text(footer);
    });
}

fn timeline_values(index: &Index) -> Vec<(String, u64)> {
    let timeline = &index.summary.timeline;
    let month_no = |(year, month): (i32, u32)| 12 * i64::from(year) + i64::from(month) - 1;
    let Some((first, _)) = timeline.first() else {
        return Vec::new();
    };
    let Some((last, _)) = timeline.last() else {
        return Vec::new();
    };
    let high = month_no(*last);
    (month_no(*first).max(high - 23)..=high)
        .map(|n| {
            let month = (n.div_euclid(12) as i32, (n.rem_euclid(12) + 1) as u32);
            let bytes = timeline
                .binary_search_by_key(&month, |&(key, _)| key)
                .ok()
                .map_or(0, |i| timeline[i].1);
            (format!("{:04}-{:02}", month.0, month.1), bytes)
        })
        .collect()
}

fn relationships(
    ui: &mut Ui,
    legend: &mut Ui,
    index: &Index,
    map: &DirectoryMap,
    scope: Option<Id>,
) -> Option<Id> {
    let (rect, _) = ui.allocate_exact_size(ui.available_size(), Sense::hover());
    let p = ui.painter().with_clip_rect(rect);
    let row_width = rect.width() / 3.0;
    let middle = rect.left() + row_width;
    let right = rect.left() + row_width * 2.0;
    let labels = ["SCOPE", "CONTENTS", "CATEGORY"];
    for (i, text) in labels.into_iter().enumerate() {
        paint_line(
            &p,
            rect.min + vec2(row_width * i as f32 + 5.0, 5.0),
            Align2::LEFT_TOP,
            text,
            mono(10.0),
            MUTED,
            row_width - 10.0,
        );
    }
    let tiles = map
        .tiles
        .iter()
        .filter_map(|t| t.key.map(|id| (id, t)))
        .take(6);
    let count = tiles.clone().count();
    let mid = rect.center().y;
    let source = scope.map_or("Scanned roots", |id| index.label(id));
    paint_line(
        &p,
        pos2(rect.left() + 5.0, mid),
        Align2::LEFT_CENTER,
        source,
        mono(11.5),
        WHITE,
        row_width - 33.0,
    );
    let row = ((rect.height() - 26.0) / count.max(1) as f32).min(68.0);
    let top = (rect.top() + 25.0).max(mid - count as f32 * row / 2.0);
    let mut selected = None;
    for (i, (id, tile)) in tiles.enumerate() {
        let y = top + (i as f32 + 0.5) * row;
        let color = category_color(index.get(id).category);
        p.line_segment(
            [pos2(middle - 23.0, mid), pos2(middle, y)],
            Stroke::new(1.0, color.gamma_multiply(0.5)),
        );
        let hit = Rect::from_min_size(pos2(middle, y - 12.0), vec2(row_width - 9.0, 24.0));
        let response = ui.interact(hit, ui.scope_id().with(id), Sense::click());
        let amount = size(tile.bytes);
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Button,
                true,
                format!("{} · {amount}", tile.label),
            )
        });
        p.rect_filled(
            hit,
            3,
            if response.hovered() || response.has_focus() {
                FIELD
            } else {
                BASE
            },
        );
        paint_line(
            &p,
            hit.left_center() + vec2(5.0, -5.5),
            Align2::LEFT_CENTER,
            &tile.label,
            mono(11.0),
            WHITE,
            hit.width() - 10.0,
        );
        paint_line(
            &p,
            hit.left_center() + vec2(5.0, 6.0),
            Align2::LEFT_CENTER,
            &amount,
            mono(9.5),
            SILVER,
            hit.width() - 10.0,
        );
        p.circle_filled(pos2(right + 7.0, y), 2.5, color);
        paint_line(
            &p,
            pos2(right + 15.0, y),
            Align2::LEFT_CENTER,
            index.category(index.get(id).category),
            mono(10.5),
            SILVER,
            row_width - 20.0,
        );
        if response.clicked() {
            selected = Some(id);
        }
        response.on_hover_text(format!(
            "{} · {}",
            index.path(id).display(),
            size(tile.bytes)
        ));
    }
    if count == 0 {
        paint_line(
            &p,
            rect.center(),
            Align2::CENTER_CENTER,
            "No allocated paths to show",
            mono(11.0),
            MUTED,
            rect.width() - 20.0,
        );
        return selected;
    }
    let row_selection = chart_values(legend, |ui| {
        let mut chosen = None;
        for tile in map.tiles.iter().filter(|tile| tile.key.is_some()).take(6) {
            if let Some(id) = tile.key {
                let category = index.get(id).category;
                let name = format!("{}\n{}", tile.label, index.category(category));
                if value_row(
                    ui,
                    &name,
                    tile.bytes,
                    category_color(category),
                    Some(false),
                    None,
                )
                .clicked()
                {
                    chosen = Some(id);
                }
            }
        }
        chosen
    });
    row_selection.or(selected)
}

fn select_category(app: &mut App, ctx: &Context, category: u16) {
    app.clear_selection();
    app.category = if app.category == Some(category) {
        None
    } else {
        Some(category)
    };
    app.set_folder(None);
    app.search.clear();
    app.change_view(View::Explore, ctx);
}

fn size_row(
    ui: &mut Ui,
    index: &Index,
    id: Id,
    rank: usize,
    total: u64,
    selected: bool,
) -> Response {
    let n = index.get(id);
    let name = if n.folder {
        format!("▸ {}", index.label(id))
    } else {
        index.label(id).to_owned()
    };
    let (r, response) = ui.allocate_exact_size(vec2(ui.available_width(), 28.), Sense::click());
    let amount = size(n.a.allocated);
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::Button,
            true,
            selected,
            format!("Rank {rank} · {name} · {amount}"),
        )
    });
    if selected || response.hovered() || response.has_focus() {
        ui.painter().rect_filled(r, 4, FIELD);
    }
    paint_line(
        ui.painter(),
        r.left_center() + vec2(3., 0.),
        Align2::LEFT_CENTER,
        rank.to_string(),
        mono(10.5),
        MUTED,
        23.,
    );
    paint_line(
        ui.painter(),
        r.left_center() + vec2(28., 0.),
        Align2::LEFT_CENTER,
        name,
        mono(12.),
        WHITE,
        (r.width() - 110.).max(20.),
    );
    line_at_right(ui, r, amount, SILVER, 12., 77.);
    let bar = r.width() * (n.a.allocated as f64 / total.max(1) as f64).min(1.0) as f32;
    ui.painter().line_segment(
        [r.left_bottom(), r.left_bottom() + vec2(bar, 0.)],
        Stroke::new(1.0, GREEN.gamma_multiply(0.46)),
    );
    response.on_hover_text(index.path(id).display().to_string())
}

fn breadcrumbs(app: &mut App, ui: &mut Ui, index: &Index, clear: bool) {
    ui.horizontal_wrapped(|ui| {
        let folder = app.scope_folder(index);
        if ui
            .add(
                Button::new(label("Workspace", MUTED, 11.0))
                    .small()
                    .frame(false),
            )
            .clicked()
        {
            app.set_folder(None);
            if clear {
                app.files.filter.global = false;
                app.category = None;
                app.search.clear();
            }
        }
        if let Some(folder) = folder {
            let compact = ui.available_width() < 442.0;
            let mut ids = index
                .ancestors(folder)
                .take(if compact { 3 } else { 5 })
                .collect::<Vec<_>>();
            ids.reverse();
            if index.get(ids[0]).parent.is_some() {
                ui.label(label("…", MUTED, 11.0))
                    .on_hover_text(index.path(folder).display().to_string());
            }
            for id in ids {
                ui.label(label("›", MUTED, 11.0));
                let name = index.label(id);
                let color = if id == folder { WHITE } else { SILVER };
                if ui
                    .add(
                        Button::new(label(
                            trim(name, if compact { 16 } else { 24 }),
                            color,
                            11.0,
                        ))
                        .small()
                        .frame(false),
                    )
                    .on_hover_text(index.path(id).display().to_string())
                    .clicked()
                {
                    app.set_folder(Some(id));
                    if clear {
                        app.files.filter.global = false;
                        app.search.clear();
                        app.category = None;
                    }
                }
            }
        }
    });
}

fn context(response: &Response, id: Id, index: &Index, action: &mut Option<Action>) {
    response.context_menu(|ui| {
        let n = index.get(id);
        #[cfg(target_os = "macos")]
        ui.menu_button("Ask AI", |ui| {
            for (caption, question) in [
                ("Ask about this item", ""),
                (if n.folder { "Explain this folder" } else { "Explain this file" }, "Explain what the selected item appears to be and why it uses this much space."),
                ("Is this safe to remove?", "What would I need to check before removing this item? Explain the potential consequences."),
            ] {
                if ui.button(caption).clicked() {
                    *action = Some(Action::AskAi(id, question));
                    ui.close();
                }
            }
        });
        if cfg!(target_os = "macos") {
            if ui.button("Select").clicked() {
                *action = Some(Action::SelectForRemoval(id));
                ui.close();
            }
            if ui.button("Move to Trash…").clicked() {
                *action = Some(Action::ReviewRemoval(id, Method::Trash));
                ui.close();
            }
            ui.separator();
        }
        let controls = [
            ("Explore here", Action::Explore(id), true),
            (
                "Scan only this folder",
                Action::ScanFolder(id),
                n.folder && !n.unsafe_name,
            ),
            ("Open in default app", Action::Open(id), !n.a.notreg && !n.unsafe_name),
            (
                "Reveal in file manager",
                Action::Reveal(id),
                !n.a.notreg && !n.unsafe_name,
            ),
            ("Copy path", Action::Copy(id), true),
            ("Inspect", Action::Preview(id), !n.unsafe_name),
            (
                "Add to cleanup review",
                Action::Stage(id),
                !n.unsafe_name,
            ),
        ];
        for (caption, choice, enabled) in controls {
            if action_button(ui, caption, enabled).clicked() {
                *action = Some(choice);
                ui.close();
            }
        }
    });
}

fn explore(app: &mut App, ui: &mut Ui, scan: &Scan) {
    let index = &scan.index;
    file_tools(app, ui, index);
    ui.add_space(4.0);
    app.update_rows(ui.ctx());
    let reveal = if !app.files.updating() {
        app.reveal_row.take()
    } else {
        None
    };
    table(app, ui, index, false, reveal);
}

fn file_tools(app: &mut App, ui: &mut Ui, index: &Index) {
    breadcrumbs(app, ui, index, true);
    ui.horizontal_wrapped(|ui| {
        let f = &mut app.files.filter;
        let scope = if f.within_folder {
            1
        } else if f.global {
            2
        } else {
            0
        };
        let scopes = [
            "Browse folders",
            "This folder and subfolders",
            "Entire scan",
        ];
        egui::ComboBox::from_id_salt("explore-location")
            .selected_text(scopes[scope])
            .show_ui(ui, |ui| {
                for (n, label) in scopes.into_iter().enumerate() {
                    if ui.selectable_label(scope == n, label).clicked() {
                        f.within_folder = n == 1;
                        f.global = n == 2;
                    }
                }
            })
            .response
            .on_hover_text(
                "Browse immediate children and search across the scan, or choose a specific scope.",
            );
        if ui
            .selectable_label(app.show_explorer_filters, "Filters")
            .clicked()
        {
            app.show_explorer_filters = !app.show_explorer_filters;
        }
        if let Some(category) = app.category
            && ui
                .button(format!("{} ×", index.category(category)))
                .clicked()
        {
            app.category = None;
        }
        if !app.search.is_empty() && ui.button("Clear search").clicked() {
            app.search.clear();
        }
        if !app.selected.is_empty()
            && ui
                .selectable_label(
                    app.show_selection,
                    format!("Selection ({})", commas(app.selected.len())),
                )
                .clicked()
        {
            app.show_selection = !app.show_selection;
        }
        if let Some(job) = &app.selection_merge {
            ui.spinner();
            if ui.button("Cancel selection").clicked() {
                job.cancel();
            }
        }
        if let Some(id) = app.focus
            && ui
                .button("Inspect")
                .on_hover_text("File type, properties and preview · Space")
                .clicked()
        {
            app.action(ui.ctx(), Action::Preview(id));
        }
        if cfg!(target_os = "macos")
            && !app.selected.is_empty()
            && action_button(
                ui,
                "Move to Trash…",
                app.finder_review_ready() && app.age_actions_ready(),
            )
            .on_disabled_hover_text("Select files or folders from a current scan.")
            .on_hover_text("Review explicitly selected items · ⌘Delete")
            .clicked()
        {
            app.review_selected(ui.ctx(), Method::Trash);
        }
        if !app.selected.is_empty()
            && action_button(
                ui,
                "Add to cleanup",
                !app.stale
                    && app.cleanup_job_label().is_none()
                    && app.age_actions_ready()
                    && (app.view != View::Age
                        || app.selected.len() <= crate::selection::BASKET_LIMIT),
            )
            .on_disabled_hover_text(
                "Wait for the current results or narrow the selection to fit the Cleanup Basket.",
            )
            .clicked()
        {
            let reason = if app.view == View::Age {
                "Selected in Size over time"
            } else {
                "Selected in Explore"
            };
            app.bookmark_ids(ui.ctx(), app.selected.shared_ids(), reason);
        }
    });
    if app.show_explorer_filters {
        explore_filters(app, ui, index);
    }
}

pub(crate) fn table_groups(ui: &mut Ui, grouping: &mut GroupBy) {
    for group in [
        GroupBy::None,
        GroupBy::Category,
        GroupBy::Location,
        GroupBy::Size,
        GroupBy::Day,
        GroupBy::Month,
        GroupBy::Year,
    ] {
        ui.selectable_value(grouping, group, group.label());
    }
}

fn explore_filters(app: &mut App, ui: &mut Ui, index: &Index) {
    visual::surface(PANEL).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.menu_button("Presets", |ui| {
                for (i, &name) in PRESETS.iter().enumerate() {
                    if ui.button(name).clicked() {
                        let scope = (app.files.filter.global, app.files.filter.within_folder);
                        app.files.filter.preset(i);
                        (app.files.filter.global, app.files.filter.within_folder) = scope;
                        app.category = None;
                        ui.close();
                    }
                }
            });
            sort_picker(ui, "explore-sort", &mut app.files.filter.sort);
            kind_picker(ui, "explore-kind", &mut app.files.filter.kind);
        let selectable = !app.files.updating()
            && app.selection_merge.is_none()
            && !app.files.rows.ids.is_empty()
            && !app.stale
            && app.scan_job.is_none();
        if app.view != View::Age && action_button(ui, "Select results", selectable)
            .on_hover_text("Add all matching rows · ⌘A")
            .clicked()
        {
            app.select_results(ui.ctx());
        }
        });
        let f = &mut app.files.filter;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("explore-category")
                .selected_text(
                    app.category
                        .or(f.category)
                        .map_or("All storage categories", |id| index.category(id)),
                )
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(
                            app.category.or(f.category).is_none(),
                            "All storage categories",
                        )
                        .clicked()
                    {
                        app.category = None;
                        f.category = None;
                    }
                    for id in 0..(open_gdu::model::CATEGORIES.len() + index.custom.len()) as u16 {
                        if ui
                            .selectable_label(
                                app.category.or(f.category) == Some(id),
                                index.category(id),
                            )
                            .clicked()
                        {
                            app.category = None;
                            f.category = Some(id);
                        }
                    }
                });
            native_category_picker(ui, "explore-native-category", &mut f.native_category);
            ui.add(
                TextEdit::singleline(&mut f.extension)
                    .desired_width(103.0)
                    .hint_text("Extension"),
            )
            .on_hover_text("Examples  PDF, xlsx or rs");
            ui.add_enabled(
                app.dup.is_some(),
                egui::Checkbox::new(&mut f.duplicates_only, "Verified duplicates"),
            )
            .on_disabled_hover_text("Run verification in Duplicates first.");
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Allocated MiB");
            ui.add(
                egui::DragValue::new(&mut f.min_mib)
                    .prefix("Min ")
                    .range(0..=u64::MAX / (1 << 20)),
            );
            ui.add(
                egui::DragValue::new(&mut f.max_mib)
                    .prefix("Max ")
                    .range(0..=u64::MAX / (1 << 20)),
            )
            .on_hover_text("Zero means no maximum");
            egui::ComboBox::from_id_salt("explore-date-field")
                .selected_text(f.date_field.label())
                .show_ui(ui, |ui| {
                    for field in [DateField::Modified, DateField::Created, DateField::Accessed] {
                        ui.selectable_value(&mut f.date_field, field, field.label());
                    }
                })
                .response
                .on_hover_text("Creation and access times come from current filesystem metadata. Filesystem policies can limit access-time updates.");
            ui.add(
                TextEdit::singleline(&mut f.from)
                    .desired_width(142.0)
                    .hint_text("From YYYY-MM-DD"),
            );
            ui.add(
                TextEdit::singleline(&mut f.to)
                    .desired_width(142.0)
                    .hint_text("To YYYY-MM-DD"),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Then sort by");
            sort_picker(ui, "explore-second-sort", &mut f.second);
            if app.view == View::Explore {
                egui::ComboBox::from_id_salt("explore-group")
                    .selected_text(f.group.label())
                    .show_ui(ui, |ui| table_groups(ui, &mut f.group));
            }
            ui.label("Age in days");
            ui.add(egui::DragValue::new(&mut f.min_days).prefix("Min ").range(0..=u64::MAX));
            ui.add(egui::DragValue::new(&mut f.max_days).prefix("Max ").range(0..=u64::MAX));
            if f.sort == Sort::Rank {
                ui.add(egui::Slider::new(&mut f.size_weight, 0..=100).text("Size weight"));
                ui.add(egui::Slider::new(&mut f.age_weight, 0..=100).text("Age weight"));
            }
            if ui.button("Reset filters").clicked() {
                *f = open_gdu::analytics::Filter { global: true, ..Default::default() };
                app.category = None;
            }
        });
    });
}

fn sort_picker(ui: &mut Ui, salt: &str, value: &mut Sort) {
    egui::ComboBox::from_id_salt(salt)
        .width(151.0)
        .selected_text(value.label())
        .show_ui(ui, |ui| {
            for item in Sort::ALL {
                ui.selectable_value(value, item, item.label());
            }
        });
}

fn kind_picker(ui: &mut Ui, salt: &str, value: &mut u8) {
    let labels = ["All items", "Files", "Folders"];
    egui::ComboBox::from_id_salt(salt)
        .width(84.0)
        .selected_text(labels[*value as usize])
        .show_ui(ui, |ui| {
            for (i, label) in labels.into_iter().enumerate() {
                ui.selectable_value(value, i as u8, label);
            }
        });
}

fn table(app: &mut App, ui: &mut Ui, index: &Index, age: bool, reveal: Option<Id>) {
    let total = ui.available_width();
    let mut action = None;
    let mut click = None;
    let mut sort_change = None;
    const CHECK_COLUMN: f32 = 26.0;
    let numeric = [
        if total < 480.0 { 68.0 } else { 90.0 },
        if total >= 565.0 { 82.0 } else { 0.0 },
        if total >= 430.0 { 95.0 } else { 0.0 },
        if total >= 730.0 { 64.0 } else { 0.0 },
    ];
    let category_width = if total >= 675.0 {
        (total * 0.19).clamp(98.0, 230.0)
    } else {
        0.0
    };
    let w = [
        total - CHECK_COLUMN - category_width - numeric.iter().sum::<f32>(),
        numeric[0],
        numeric[1],
        numeric[2],
        numeric[3],
    ];
    let header_rect = ui.allocate_exact_size(vec2(total, 28.0), Sense::hover()).0;
    ui.painter().rect_filled(header_rect, 5, FIELD);
    let filter = &app.files.filter;
    let by_access = filter.date_field == DateField::Accessed;
    let by_creation = filter.date_field == DateField::Created
        || (!age && matches!(filter.sort, Sort::CreatedOldest | Sort::CreatedNewest));
    let age_at = app
        .scan
        .as_ref()
        .and_then(|scan| platform::unix_seconds(Some(scan.started_at)));
    let labels = [
        ("NAME", Some(Sort::Name)),
        ("ALLOCATED", Some(Sort::Largest)),
        ("APPARENT", None),
        if by_creation {
            (
                "CREATED UTC",
                Some(if age {
                    Sort::Newest
                } else {
                    Sort::CreatedNewest
                }),
            )
        } else if by_access {
            ("ACCESSED UTC", Some(Sort::Newest))
        } else {
            ("MODIFIED UTC", Some(Sort::Newest))
        },
        (
            "AGE",
            Some(if by_creation && !age {
                Sort::CreatedOldest
            } else {
                Sort::Oldest
            }),
        ),
        ("CATEGORY", Some(Sort::Category)),
    ];
    let mut x = header_rect.left() + CHECK_COLUMN;
    let current_sort = app.files.filter.sort;
    for (i, (label, sort)) in labels.into_iter().enumerate() {
        let width = w.get(i).copied().unwrap_or(category_width);
        if width <= 0.0 {
            continue;
        }
        let rect = Rect::from_min_size(
            pos2(x, header_rect.top()),
            vec2(width, header_rect.height()),
        );
        let current = sort.is_some_and(|column| {
            column == current_sort
                || matches!(
                    (column, current_sort),
                    (Sort::Largest, Sort::Smallest)
                        | (Sort::Newest, Sort::Oldest)
                        | (Sort::CreatedNewest, Sort::CreatedOldest)
                )
        });
        let color = if current { GREEN } else { SILVER };
        let display = if current {
            let mark = if matches!(
                current_sort,
                Sort::Largest | Sort::Newest | Sort::CreatedNewest
            ) {
                "↓"
            } else {
                "↑"
            };
            format!("{label} {mark}")
        } else {
            label.to_owned()
        };
        if matches!(i, 1 | 2 | 4) {
            line_at_right(ui, rect, display, color, 10.0, width - 12.0);
        } else {
            paint_line(
                ui.painter(),
                rect.left_center() + vec2(8., 0.),
                Align2::LEFT_CENTER,
                display,
                mono(10.0),
                color,
                width - 12.0,
            );
        }
        if let Some(sort) = sort {
            let response = ui.interact(rect, ui.scope_id().with(("sort", i)), Sense::click());
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, true, current, label)
            });
            if response.has_focus() {
                ui.painter()
                    .rect_stroke(rect, 3, Stroke::new(1.0, SILVER), StrokeKind::Inside);
            }
            if response
                .on_hover_text("Click to sort · Shift-click for secondary sort")
                .clicked()
            {
                sort_change = Some(match (sort, current_sort) {
                    (Sort::Largest, Sort::Largest) => Sort::Smallest,
                    (Sort::Newest, Sort::Newest) => Sort::Oldest,
                    (Sort::Oldest, Sort::Oldest) => Sort::Newest,
                    (Sort::CreatedNewest, Sort::CreatedNewest) => Sort::CreatedOldest,
                    (Sort::CreatedOldest, Sort::CreatedOldest) => Sort::CreatedNewest,
                    _ => sort,
                });
            }
        }
        x += width;
    }
    if let Some(sort) = sort_change {
        let filter = &mut app.files.filter;
        if ui.input(|i| i.modifiers.shift) {
            filter.second = sort;
        } else {
            filter.sort = sort;
        }
    }
    if app.files.updating() {
        full_card(ui, |ui| {
            progress(ui, "Updating results");
            if !age
                && app.search.is_empty()
                && app.category.is_none()
                && app.files.filter
                    == (open_gdu::analytics::Filter {
                        global: true,
                        ..Default::default()
                    })
            {
                ui.label(label("Largest files in this scan", MUTED, 11.));
                for (rank, &id) in index.summary.top_files.iter().take(5).enumerate() {
                    let r = size_row(ui, index, id, rank + 1, index.summary.allocated, false);
                    if r.clicked() {
                        app.action(ui.ctx(), Action::Preview(id));
                    }
                }
            }
        });
        return;
    }
    if let Some(error) = &app.files.error {
        state(ui, "Could not apply filters", error);
        return;
    }
    let Some(rows) = app.visible_file_rows() else {
        progress(ui, "Preparing chart results");
        return;
    };
    if rows.is_empty() {
        let (title, help) = match app.age_table() {
            AgeTable::Selected if age => (
                "No items selected",
                "Switch to all results or chart matches to select items.",
            ),
            AgeTable::Matches if age => (
                "No chart matches in these results",
                "Adjust the chart, filters or search.",
            ),
            _ => (
                "No matching items",
                "Change the filters, search text or selected folder.",
            ),
        };
        state(ui, title, help);
        return;
    }
    let (groups, header_rows) = app.visible_file_groups();
    ui.spacing_mut().item_spacing.y = 2.0;
    let tree = !age
        && app.search.trim().is_empty()
        && app.category.is_none()
        && app.files.filter.hierarchical();
    let show_location = !tree && total >= 420.0;
    let row_height = if show_location { 39.0 } else { 29.0 };
    let base_folder = app.scope_folder(index);
    let mut toggle_folder = None;
    let mut age_folder = None;
    let max_height = (ui.available_height() - 24.0).max(37.0);
    let row_total = rows.len() + groups.len();
    let row_count = rows.len();
    let mut scroll = ScrollArea::vertical()
        .id_salt(if age {
            match app.age_table() {
                AgeTable::All => "age-table",
                AgeTable::Matches => "age-matches",
                AgeTable::Selected => "age-selected",
            }
        } else {
            "explore-table"
        })
        .max_height(max_height)
        .auto_shrink([false, false]);
    if let Some(position) = reveal.and_then(|id| rows.iter().position(|&row| row == id)) {
        let row = position + groups.partition_point(|group| group.0 <= position);
        let offset = row as f32 * (row_height + ui.spacing().item_spacing.y);
        scroll = scroll.vertical_scroll_offset((offset - max_height * 0.4).max(0.0));
    }
    scroll.show_rows(ui, row_height, row_total, |ui, visible| {
        for row in visible {
            let (rect, group_response) =
                ui.allocate_exact_size(vec2(total, row_height), Sense::hover());
            let headers_before = header_rows.partition_point(|&position| position < row);
            let header = groups
                .get(headers_before)
                .filter(|_| header_rows[headers_before] == row);
            if let Some((_, name, count, bytes)) = header {
                let name = name.display(index);
                let mut headline = if *count == 1 {
                    format!("{name}   ·   1 item")
                } else {
                    format!("{name}   ·   {} items", commas(*count))
                };
                if let Some(bytes) = bytes {
                    headline.push_str(&format!("   ·   {}", size(*bytes)));
                }
                ui.painter().rect_filled(rect, 3, FIELD);
                paint_line(
                    ui.painter(),
                    rect.left_center() + vec2(9.0, 0.0),
                    Align2::LEFT_CENTER,
                    &headline,
                    mono(11.0),
                    GREEN,
                    rect.width() - 19.0,
                );
                group_response.on_hover_text(headline);
                continue;
            }
            let position = row - headers_before;
            let id = rows[position];
            let n = index.get(id);
            let r = ui.interact(rect, ui.scope_id().with(("file-row", id)), Sense::click());
            let is_selected = app.selected.contains(&id);
            r.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, true, is_selected, index.label(id))
            });
            if is_selected || r.hovered() || r.has_focus() {
                ui.painter().rect_filled(
                    rect,
                    3,
                    if is_selected {
                        Color32::from_rgb(10, 35, 25)
                    } else {
                        FIELD
                    },
                );
            } else if row % 2 == 1 {
                ui.painter().rect_filled(rect, 2, PANEL);
            }
            if app.focus == Some(id) || r.has_focus() {
                ui.painter()
                    .rect_stroke(rect, 4, Stroke::new(1.0, SILVER), StrokeKind::Inside);
            }
            let check_rect = Rect::from_center_size(
                rect.left_center() + vec2(13., 0.),
                vec2(19., ui.spacing().interact_size.y),
            );
            let mut checked = is_selected;
            let selectable =
                !age || ((is_selected || app.age_item_selectable(id)) && app.age_actions_ready());
            // Keep the overlay widget from advancing the virtual table's row cursor.
            let mut checkbox = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(check_rect)
                    .id_salt(("select-entry", id)),
            );
            let check = checkbox
                .add_enabled(selectable, egui::Checkbox::without_text(&mut checked))
                .on_hover_text(if age && n.folder {
                    "Check or uncheck this folder and its contents"
                } else {
                    "Include or remove this item from Selection"
                })
                .on_disabled_hover_text(
                    "This item is unavailable for cleanup selection. You can still inspect it.",
                );
            if age {
                check.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::Role::CheckBox,
                        selectable,
                        is_selected,
                        format!("Select {}", index.label(id)),
                    )
                });
            }
            let mut left = rect.left() + CHECK_COLUMN;
            let parent = n
                .parent
                .map_or(n.a.allocated, |p| index.get(p).a.allocated)
                .max(1);
            let allocated_bar =
                (n.a.allocated as f64 / parent as f64).min(1.0) as f32 * (w[1] - 19.);
            let bar_y = rect.bottom() - 4.0;
            ui.painter().line_segment(
                [
                    pos2(left + w[0] + w[1] - 8.0 - allocated_bar, bar_y),
                    pos2(left + w[0] + w[1] - 8.0, bar_y),
                ],
                Stroke::new(1.0, GREEN.gamma_multiply(0.57)),
            );
            let icon = if n.a.read_error || n.unsafe_name {
                "!"
            } else if n.folder {
                "▸"
            } else if n.a.notreg {
                "↗"
            } else if app
                .dup
                .as_ref()
                .is_some_and(|d| d.membership.contains_key(&id))
            {
                "≋"
            } else {
                "·"
            };
            let indent = if tree {
                index
                    .ancestors(id)
                    .skip(1)
                    .take_while(|&p| Some(p) != base_folder)
                    .count()
                    .min(7) as f32
                    * 12.0
            } else {
                0.0
            };
            let branch = tree && n.folder && n.end > id + 1;
            if branch {
                let rect =
                    Rect::from_min_size(pos2(left + indent, rect.top()), vec2(23.0, row_height));
                let button = ui.interact(
                    rect,
                    ui.scope_id().with(("file-branch", id)),
                    Sense::click(),
                );
                let expanded = app.files.filter.expanded.contains(&id);
                button.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::Role::Button,
                        true,
                        format!(
                            "{} {}",
                            if expanded { "Collapse" } else { "Expand" },
                            index.label(id)
                        ),
                    )
                });
                ui.painter().text(
                    rect.center(),
                    Align2::CENTER_CENTER,
                    if expanded { "▾" } else { "▸" },
                    mono(13.0),
                    if button.has_focus() { BRIGHT } else { SILVER },
                );
                if button.clicked() {
                    toggle_folder = Some(id);
                }
            }
            let name = if branch {
                index.label(id).to_owned()
            } else {
                format!("{icon}  {}", index.label(id))
            };
            let timestamp = if by_creation {
                app.files.rows.creation(id)
            } else if by_access {
                app.files.rows.accessed(id)
            } else {
                n.a.mtime
            };
            let values = [
                name,
                size(n.a.allocated),
                size(n.a.apparent),
                date(timestamp),
                timestamp
                    .and_then(|stamp| {
                        age_at
                            .map(|at| {
                                at.saturating_sub(stamp).max(0) as u64 / open_gdu::model::DAY as u64
                            })
                            .or_else(|| age_days(Some(stamp)))
                    })
                    .map_or_else(|| "—".into(), |d| format!("{d}d")),
                index.category(app.category_for(index, id)).into(),
            ];
            for (i, value) in values.into_iter().enumerate() {
                let width = w.get(i).copied().unwrap_or(category_width);
                if width <= 0.0 {
                    continue;
                }
                let inset = if i == 0 {
                    indent + if branch { 23.0 } else { 0.0 }
                } else {
                    0.0
                };
                let color = match i {
                    0 if is_selected => BRIGHT,
                    0 => WHITE,
                    1 => SILVER,
                    _ => MUTED,
                };
                let right = matches!(i, 1 | 2 | 4);
                paint_line(
                    ui.painter(),
                    pos2(
                        left + if right { width - 8.0 } else { 8.0 + inset },
                        rect.center().y - if i == 0 && show_location { 7.0 } else { 0.0 },
                    ),
                    if right {
                        Align2::RIGHT_CENTER
                    } else {
                        Align2::LEFT_CENTER
                    },
                    value,
                    mono(11.5),
                    color,
                    (width - 16.0 - inset).max(0.0),
                );
                if i == 0
                    && show_location
                    && let Some(parent) = n.parent
                {
                    paint_line(
                        ui.painter(),
                        pos2(left + 8.0, rect.center().y + 8.0),
                        Align2::LEFT_CENTER,
                        display_path(index, parent),
                        mono(10.0),
                        MUTED,
                        width - 16.0,
                    );
                }
                left += width;
            }
            let (multi, range) =
                ui.input(|i| (i.modifiers.command || i.modifiers.ctrl, i.modifiers.shift));
            if check.changed() {
                click = Some((id, position, true, range));
            } else if r.double_clicked() {
                if age && n.folder {
                    age_folder = Some(id);
                } else {
                    action = Some(if n.folder {
                        Action::Explore(id)
                    } else {
                        Action::Preview(id)
                    });
                }
            } else if r.clicked() {
                click = Some((id, position, multi, range));
            }
            context(&r, id, index, &mut action);
            if r.hovered() {
                r.on_hover_text(format!(
                    "{}\n{} of parent · {}",
                    index.path(id).display(),
                    format_args!("{:.1}%", n.a.allocated as f64 / parent as f64 * 100.0),
                    n.rule.label()
                ));
            }
        }
    });
    if let Some(id) = age_folder {
        app.open_age_folder(index, id);
    } else if let Some(id) = toggle_folder {
        let expanded = std::sync::Arc::make_mut(&mut app.files.filter.expanded);
        if !expanded.remove(&id) {
            expanded.insert(id);
        }
    } else if let Some((id, row, multi, range)) = click {
        app.select_row(ui.ctx(), id, row, multi, range);
    }
    if let Some(a) = action {
        app.action(ui.ctx(), a);
    }
    ui.label(label(
        format!(
            "{} shown · {} selected",
            commas(row_count),
            commas(app.selected.len())
        ),
        MUTED,
        10.5,
    ));
}

fn native_category_picker(ui: &mut Ui, id: &str, selection: &mut Option<&'static str>) {
    let categories = open_gdu::model::GDU_CATEGORIES;
    let title = categories
        .iter()
        .find_map(|&(category, name)| (*selection == Some(category)).then_some(name));
    egui::ComboBox::from_id_salt(id)
        .selected_text(title.unwrap_or("GDU cleanup category"))
        .show_ui(ui, |ui| {
            ui.selectable_value(selection, None, "Any GDU cleanup category");
            for &(category, name) in categories {
                ui.selectable_value(selection, Some(category), name);
            }
        });
}

fn space_age(app: &mut App, ui: &mut Ui, scan: &Scan) {
    let index = &scan.index;
    let mut plot = app.age_plot.take().unwrap_or_default();
    plot.age_at = platform::unix_seconds(Some(scan.started_at));
    file_tools(app, ui, index);
    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt("age-dates")
            .selected_text(if plot.elapsed {
                match app.files.filter.date_field {
                    DateField::Modified => "Since modification",
                    DateField::Created => "Since creation",
                    DateField::Accessed => "Since last access",
                }
            } else {
                app.files.filter.date_field.label()
            })
            .show_ui(ui, |ui| {
                for (field, elapsed, name) in [
                    (DateField::Modified, false, "Modified date"),
                    (DateField::Created, false, "Created date"),
                    (DateField::Accessed, false, "Last access date"),
                    (DateField::Modified, true, "Since modification"),
                    (DateField::Created, true, "Since creation"),
                    (DateField::Accessed, true, "Since last access"),
                ] {
                    if ui
                        .selectable_label(
                            app.files.filter.date_field == field && plot.elapsed == elapsed,
                            name,
                        )
                        .clicked()
                    {
                        app.files.filter.date_field = field;
                        plot.elapsed = elapsed;
                    }
                }
            });
        egui::ComboBox::from_id_salt("age-mode")
            .selected_text(match plot.mode {
                AgeMode::Timeline => "Timeline",
                AgeMode::Density => "Density",
                AgeMode::Clusters => "Relationship groups",
                AgeMode::Distribution => "Age distribution",
            })
            .show_ui(ui, |ui| {
                for (mode, name) in [
                    (AgeMode::Timeline, "Timeline"),
                    (AgeMode::Density, "Density"),
                    (AgeMode::Clusters, "Relationship groups"),
                    (AgeMode::Distribution, "Age distribution"),
                ] {
                    if ui.selectable_label(plot.mode == mode, name).clicked() && mode != plot.mode {
                        plot.change_mode(mode);
                    }
                }
                ui.separator();
                if ui.button("Saved growth history…").clicked() {
                    app.show_snapshot = true;
                    ui.close();
                }
            });
        if plot.mode != AgeMode::Distribution {
            plot.options(ui, Some(&mut app.files.filter.group));
        }
    });
    app.update_rows(ui.ctx());
    let chart_height = (ui.available_height() - 238.0).max(92.0);
    let action = ScrollArea::vertical()
        .id_salt("age-chart-panel")
        .max_height(chart_height)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.set_max_height(chart_height);
            full_card(ui, |ui| {
                if let Some(error) = &app.files.chart_error {
                    ui.label(error);
                    if ui.button("Retry chart").clicked() {
                        app.files.chart_error = None;
                    }
                    return None;
                }
                if app.files.updating()
                    || (app.files.rows.spatial.is_none() && app.files.error.is_none())
                {
                    progress(ui, "Updating the storage map");
                    return None;
                }
                if app.files.error.is_some() {
                    return None;
                }
                plot.sync(&app.files.rows);
                if plot.mode == AgeMode::Distribution {
                    let at = plot.age_at.unwrap_or_else(open_gdu::model::now);
                    plot.distribution(
                        ui,
                        at,
                        app.files.rows.ids.len(),
                        app.files.filter.date_field,
                        app.age_bands(),
                        app.age_actions_ready(),
                    )
                } else if plot.mode == AgeMode::Clusters {
                    plot.clusters(
                        ui,
                        index,
                        &app.files.rows,
                        app.files.filter.date_field,
                        RelationshipSources {
                            rules: &app.settings.workspace_rules,
                            duplicates: app.dup.clone(),
                            applications: app.inventory.as_deref(),
                            inventory_failed: app.inventory_error.is_some(),
                        },
                        &app.selected,
                    )
                } else {
                    plot.map(
                        ui,
                        index,
                        &app.selected,
                        app.files.filter.date_field,
                        &[],
                        &app.files.rows,
                    )
                }
            })
        })
        .inner;
    app.age_plot = Some(plot);
    let multi = ui.input(|i| i.modifiers.command || i.modifiers.ctrl);
    match action {
        Some(PlotAction::Click(id)) => {
            app.choose_age_point(id, multi);
        }
        Some(PlotAction::Select(spatial, bounds)) => {
            app.select_age_region(ui.ctx(), spatial, bounds, multi, None);
        }
        Some(PlotAction::AgeBand(spatial, bounds, band)) => {
            app.select_age_region(ui.ctx(), spatial, bounds, true, Some(band));
        }
        Some(PlotAction::GroupMembers(groups, at)) => {
            app.select_chart_matches(ui.ctx(), false, None, move |_| {
                Ok(groups[at].members.to_vec())
            });
        }
        Some(PlotAction::ClearMatches) => app.clear_selection(),
        #[cfg(target_os = "macos")]
        Some(PlotAction::AskMembers(ids)) => {
            app.ask_ai(ui.ctx(), ids, "Explain what these group members have in common and what I should check before removing any.");
        }
        Some(PlotAction::Explore(id)) => {
            if index.get(id).folder {
                app.open_age_folder(index, id);
            } else {
                app.action(ui.ctx(), Action::Preview(id));
            }
            return;
        }
        Some(PlotAction::Snapshot(id)) => {
            app.select_history_range(id, None);
            app.show_snapshot = true;
        }
        Some(PlotAction::LoadApplications) => {
            app.load_inventory(ui.ctx());
        }
        Some(PlotAction::Cluster(_)) | None => (),
    }
    ui.add_space(5.0);
    ui.horizontal_wrapped(|ui| {
        for (mode, title) in [
            (AgeTable::All, "All results"),
            (AgeTable::Matches, "Chart matches"),
            (AgeTable::Selected, "Selected items"),
        ] {
            if mode == AgeTable::Matches && !app.has_age_matches() && app.age_table() != mode {
                continue;
            }
            if ui
                .selectable_label(app.age_table() == mode, title)
                .clicked()
            {
                app.set_age_table(mode);
            }
        }
        let can_select =
            app.age_actions_ready() && app.visible_file_rows().is_some_and(|rows| !rows.is_empty());
        if action_button(ui, "Select results", can_select)
            .on_hover_text("Check eligible visible files · ⌘A")
            .clicked()
        {
            app.select_results(ui.ctx());
        }
        if (!app.selected.is_empty() || app.has_age_matches() || app.age_bands() != 0)
            && ui.button("Clear selection").clicked()
        {
            app.clear_selection();
        }
    });
    if app.age_table() == AgeTable::Matches {
        ui.label(label("Bulk selection checks eligible files. Check folders individually to include their contents.", MUTED, 10.5));
    }
    if !app.selected.is_empty() && app.age_actions_ready() {
        let allocation = app.selection_totals.as_ref().map_or_else(
            || "calculating allocation".into(),
            |totals| format!("up to {} allocated", size(totals.upper_bound)),
        );
        ui.label(label(
            format!(
                "{} · {allocation}",
                counted(app.selected.len(), "checked item", "checked items")
            ),
            SILVER,
            11.0,
        ));
    }
    app.prepare_age_table(ui.ctx());
    let reveal = if app.visible_file_rows().is_some() && !app.files.updating() {
        app.reveal_row.take()
    } else {
        None
    };
    table(app, ui, index, true, reveal);
}

fn display_path(index: &Index, id: Id) -> String {
    let path = index.path(id);
    let root = index.root(id);
    path.strip_prefix(&index.get(root).a.name)
        .map(|relative| Path::new(index.label(root)).join(relative))
        .unwrap_or(path)
        .to_string_lossy()
        .escape_debug()
        .to_string()
}

enum ApplicationAction {
    Basket(Vec<(PathBuf, Option<u64>)>),
    Reveal(PathBuf),
    #[cfg(target_os = "macos")]
    Measure(PathBuf),
    Explore(Id),
    #[cfg(target_os = "macos")]
    Ask(Id),
    Close,
    #[cfg(target_os = "macos")]
    Uninstall(open_gdu::inventory::Application),
}

fn applications(app: &mut App, ui: &mut Ui, scan: Option<&Scan>) {
    use crate::app::AppStorage;
    app.application_footprints(ui.ctx());
    let measuring = app.app_size_job.is_some();
    ui.horizontal_wrapped(|ui| {
        if ui
            .add(
                TextEdit::singleline(&mut app.app_query)
                    .hint_text("Find an application…")
                    .desired_width((ui.available_width() * 0.45).clamp(144.0, 330.0)),
            )
            .changed()
        {
            app.app_rows_dirty = true;
            app.app_checked.clear();
        }
        egui::ComboBox::from_id_salt("app-storage-metric").selected_text(app.app_storage.label()).show_ui(ui,|ui| {
            for metric in [AppStorage::Bundle, AppStorage::Related, AppStorage::Combined] {
                if ui.selectable_value(&mut app.app_storage,metric,metric.label()).changed() {app.app_sort=(AppSort::Size,true); app.app_rows_dirty=true;}
            }
        }).response.on_hover_text("Related data uses scanned paths matching a unique bundle identifier. These are possible associations.");
        ui.menu_button("Sort", |ui| {
            for (key, label) in [(AppSort::Size,"Allocated size"),(AppSort::Name,"Name"),(AppSort::Location,"Location"),(AppSort::Date,"Install or creation date")] {
                if ui.selectable_label(app.app_sort.0 == key,label).clicked() {
                    app.app_sort = (key, if app.app_sort.0 == key { !app.app_sort.1 } else { matches!(key,AppSort::Size|AppSort::Date) });
                    app.app_rows_dirty = true; ui.close();
                }
            }
        });
        if action_button(ui, "Refresh inventory", app.inventory_job.is_none() && !measuring).clicked() {
            app.load_inventory(ui.ctx());
        }
        #[cfg(target_os = "macos")]
        if action_button(
            ui,
            "Measure app sizes",
            !measuring && app.scan_job.is_none() && app.inventory_job.is_none()
                && app.inventory.as_ref().is_some_and(|items| !items.is_empty()),
        )
        .on_hover_text("Use GDU to measure standard application folders while keeping your current storage scan")
        .clicked() {
            app.measure_app_sizes(ui.ctx(), None);
        }
        if app.inventory_job.is_some() {
            progress(ui, "Reading inventory");
        }
        #[cfg(windows)]
        if ui.button("Open Installed apps ↗").clicked()
            && let Err(e) = open::that("ms-settings:appsfeatures")
        {
            app.status = e.to_string();
        }
    });
    if let Some(job) = &app.app_size_job {
        line(ui, &job.label, SILVER, 11.0).on_hover_text(&job.label);
    }
    if !app.app_sizes.unavailable.is_empty() {
        line(
            ui,
            "Some application locations could not be measured",
            AMBER,
            11.0,
        )
        .on_hover_ui(|ui| {
            ui.label(
                app.app_sizes
                    .unavailable
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        });
    }
    if let Some(error) = &app.inventory_error {
        state(ui, "Application inventory unavailable", error);
    }
    if let Some(scan) = scan.filter(|_| !app.stale && app.scan_job.is_none()) {
        application_leftovers(app, ui, scan);
    }
    let Some(items) = &app.inventory else {
        return;
    };
    let index = scan.map(|s| s.index.as_ref());
    let measured_storage = |item: &Application| {
        let Some(path) = item.location.as_ref() else {
            return crate::app::BundleStorage::default();
        };
        let mut value = app
            .app_footprints
            .as_ref()
            .and_then(|sizes| sizes.get(path))
            .copied()
            .unwrap_or_default();
        value.bundle = app.app_sizes.resolved_size(path, || value.bundle);
        value
    };
    if app.app_rows_dirty {
        let query = app.app_query.trim().to_lowercase();
        app.app_rows = items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                query.is_empty()
                    || format!("{} {} {}", item.name, item.version, item.publisher)
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|(i, item)| {
                let measured = measured_storage(item);
                let usage = measured.bundle;
                let related = measured.related;
                (
                    i,
                    match app.app_storage {
                        AppStorage::Bundle => usage,
                        AppStorage::Related => related,
                        AppStorage::Combined => usage
                            .zip(related)
                            .map(|(bundle, related)| bundle.saturating_add(related)),
                    },
                )
            })
            .collect();
        open_gdu::inventory::sort_rows(&mut app.app_rows, items, app.app_sort.0, app.app_sort.1);
        // Bundle inventories can include nested apps. Count each measured path once.
        let mut measured: Vec<_> = app
            .app_rows
            .iter()
            .filter_map(|&(i, _)| {
                let path = items[i].location.as_deref()?;
                Some((path, measured_storage(&items[i]).bundle?))
            })
            .collect();
        measured.sort_unstable_by_key(|&(path, _)| path);
        let mut outer: Option<&Path> = None;
        let mut bytes = 0u64;
        for &(path, allocated) in &measured {
            if !outer.is_some_and(|p| path.starts_with(p)) {
                bytes = bytes.saturating_add(allocated);
                outer = Some(path);
            }
        }
        app.app_measured_summary = (measured.len(), bytes);
        app.app_rows_dirty = false;
        if app
            .app_selected
            .is_some_and(|id| !app.app_rows.iter().any(|&(visible, _)| visible == id))
        {
            app.app_selected = None;
        }
    }
    if app.app_rows.is_empty() {
        state(
            ui,
            "No applications to display",
            if app.app_query.is_empty() {
                "The operating system returned no application records."
            } else {
                "Try a shorter name or clear the search."
            },
        );
        return;
    }
    ui.label(label(
        format!(
            "{} applications · {} measured bundles · {} allocated",
            commas(app.app_rows.len()),
            commas(app.app_measured_summary.0),
            size(app.app_measured_summary.1)
        ),
        SILVER,
        12.0,
    ))
    .on_hover_text("Measured bundle paths in this inventory. Nested bundles count once.");
    if app.app_storage != AppStorage::Bundle {
        ui.label(label(if app.app_footprints.is_none() {"Matching indexed paths…"} else {"Related data is a possible association. Shared data and physical recovery require separate review."}, MUTED,11.0));
    }
    let selected = app.app_selected.and_then(|id| items.get(id));
    if let Some(path) = selected.and_then(|item| item.location.as_ref())
        && app.running_apps.contains(path)
    {
        ui.label(label("Running at inventory refresh", GREEN, 11.0));
    }
    let measured_size = selected.and_then(|item| measured_storage(item).bundle);
    let unique_identifier = selected.is_some_and(|item| {
        items
            .iter()
            .filter(|other| other.identifier == item.identifier)
            .take(2)
            .count()
            == 1
    });
    let can_stage = app.cleanup_job_label().is_none();
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        let eligible = || {
            app.app_rows
                .iter()
                .filter(|(i, _)| items[*i].location.is_some())
        };
        let count = app.app_checked.len();
        let total = eligible().count();
        let mut all = total > 0 && count == total;
        if ui
            .add_enabled(
                total > 0,
                egui::Checkbox::new(&mut all, "Select all shown")
                    .indeterminate(count > 0 && count < total),
            )
            .changed()
        {
            app.app_checked.clear();
            if all {
                app.app_checked.extend(eligible().map(|(i, _)| *i));
            }
        }
        if !app.app_checked.is_empty()
            && ui
                .add_enabled(
                    can_stage,
                    visual::command(true, &format!("Add to cleanup ({})", app.app_checked.len())),
                )
                .clicked()
        {
            action = Some(ApplicationAction::Basket(
                eligible()
                    .filter(|(i, _)| app.app_checked.contains(i))
                    .filter_map(|(i, size)| Some((items[*i].location.clone()?, *size)))
                    .collect(),
            ));
        }
    });
    let ready = app.finder_review_ready();
    let measure_ready = !measuring && app.scan_job.is_none() && app.inventory_job.is_none();
    let mut list = |ui: &mut Ui, height, action: &mut Option<ApplicationAction>| {
        application_list(
            ui,
            items,
            &app.app_rows,
            (&mut app.app_selected, &mut app.app_checked),
            (app.app_sort, app.app_storage.label()),
            height,
            action,
        )
    };
    let details = |ui: &mut Ui, item: &Application, action: &mut Option<ApplicationAction>| {
        application_details(
            ui,
            item,
            index,
            (unique_identifier, ready, measure_ready),
            measured_size,
            action,
        )
    };
    let width = ui.available_width();
    let sort = if width >= 938.0
        && let Some(item) = selected
    {
        let side = (width * 0.34).clamp(305.0, 445.0);
        let gap = ui.spacing().item_spacing.x;
        let height = (ui.available_height() - 37.0).max(60.0);
        ui.horizontal_top(|ui| {
            let sort = pane(ui, width - gap - side, |ui| list(ui, height, &mut action));
            pane(ui, side, |ui| details(ui, item, &mut action));
            sort
        })
        .inner
    } else {
        if let Some(item) = selected {
            details(ui, item, &mut action);
        }
        list(ui, (ui.available_height() - 37.0).max(60.0), &mut action)
    };
    if let Some(sort) = sort {
        app.app_sort = (
            sort,
            if sort == app.app_sort.0 {
                !app.app_sort.1
            } else {
                sort == AppSort::Size
            },
        );
        app.app_rows_dirty = true;
    }
    match action {
        Some(ApplicationAction::Basket(paths)) => app.bookmark_applications(ui.ctx(), paths),
        #[cfg(target_os = "macos")]
        Some(ApplicationAction::Ask(id)) => app.ask_ai(
            ui.ctx(),
            vec![id],
            "Explain this measured application bundle and how to inspect its related data.",
        ),
        Some(ApplicationAction::Close) => app.app_selected = None,
        Some(ApplicationAction::Reveal(path)) => {
            if let Err(e) = platform::reveal(&path) {
                app.status = message(e);
            }
        }
        #[cfg(target_os = "macos")]
        Some(ApplicationAction::Measure(path)) => app.measure_app_sizes(ui.ctx(), Some(path)),
        Some(ApplicationAction::Explore(id)) => {
            if let Some(index) = index {
                app.open_explorer(index, id);
            }
        }
        #[cfg(target_os = "macos")]
        Some(ApplicationAction::Uninstall(item)) => app.review_application(ui.ctx(), item),
        None => {}
    }
}

fn application_leftovers(app: &mut App, ui: &mut Ui, scan: &Scan) {
    ui.collapsing("Potential leftovers", |ui| {
        if !app.history_ready(ui.ctx()) {
            progress(ui, "Loading saved scans");
            return;
        }
        let Some(inventory) = &app.inventory else {
            ui.label("Load the application inventory to compare.");
            return;
        };
        let candidates = open_gdu::history::leftovers(scan, inventory, &app.snapshots, "");
        let mut open = None;
        for (previous, parts) in &candidates {
            ui.collapsing(&previous.name, |ui| {
                for part in parts {
                    if ui.button(format!("{} · {}", part.kind.label(), size(part.allocated))).clicked() {
                        open = Some(part.id);
                    }
                }
            });
        }
        ui.label(label(
            if candidates.is_empty() { "No earlier app records with surviving bundle-ID associations were observed in comparable scans." }
            else { "The former bundle is absent from this scan and inventory. The remaining bundle-ID associations may contain user data." },
            MUTED, 11.0));
        if let Some(id) = open {
            app.open_explorer(&scan.index, id);
        }
    });
}

fn application_list(
    ui: &mut Ui,
    items: &[Application],
    order: &[(usize, Option<u64>)],
    selection: (&mut Option<usize>, &mut std::collections::HashSet<usize>),
    order_by: ((AppSort, bool), &'static str),
    height: f32,
    action: &mut Option<ApplicationAction>,
) -> Option<AppSort> {
    let (sort, metric) = order_by;
    let width = ui.available_width();
    let usage = (width * 0.18).clamp(68.0, 120.0);
    let name = (width - usage) * 0.52;
    let (selected, checked) = selection;
    let offsets = [28.0, name.max(48.0), (name + usage).max(64.0), width];
    let (head, header) = ui.allocate_exact_size(vec2(width, 28.0), Sense::hover());
    ui.painter().rect_filled(head, 4, FIELD);
    let cell = |row: Rect, column: usize| {
        Rect::from_min_max(
            row.left_top() + vec2(offsets[column], 0.0),
            row.left_bottom() + vec2(offsets[column + 1], 0.0),
        )
    };
    let mut new_sort = None;
    for (column, (key, caption, help)) in [
        (AppSort::Name, "Application", "Sort by application name"),
        (
            AppSort::Size,
            metric,
            "Sort by the selected storage measurement",
        ),
        (AppSort::Location, "Location", "Sort by installation path"),
    ]
    .into_iter()
    .enumerate()
    {
        let active = sort.0 == key;
        let title = if active {
            format!("{caption} {}", if sort.1 { "↓" } else { "↑" })
        } else {
            caption.to_owned()
        };
        let bounds = cell(head, column);
        let button = ui.interact(bounds, header.id.with(column), Sense::click());
        button.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &title));
        if button.hovered() || button.has_focus() {
            ui.painter().rect_filled(bounds.shrink(1.0), 3, EDGE);
        }
        paint_line(
            ui.painter(),
            bounds.left_center() + vec2(6.0, 0.0),
            Align2::LEFT_CENTER,
            title,
            mono(10.5),
            if active { GREEN } else { SILVER },
            bounds.width() - 11.0,
        );
        if button.on_hover_text(help).clicked() {
            new_sort = Some(key);
        }
    }
    let home = dirs::home_dir();
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ScrollArea::vertical()
            .id_salt("app-table")
            .min_scrolled_height(height)
            .max_height(height)
            .auto_shrink([false, false])
            .show_rows(ui, 36.0, order.len(), |ui, visible| {
                for row in visible {
                    let (i, storage) = order[row];
                    let item = &items[i];
                    let (rect, _slot) = ui.allocate_exact_size(vec2(width, 36.0), Sense::hover());
                    let location = cell(rect, 2);
                    let detail = Rect::from_min_max(
                        rect.min + vec2(28.0, 0.0),
                        pos2(location.left(), rect.bottom()),
                    );
                    let response = ui.interact(
                        detail,
                        ui.scope_id().with(("application", i)),
                        Sense::click(),
                    );
                    let active = *selected == Some(i);
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(egui::Role::Button, true, active, &item.name)
                    });
                    if active || response.has_focus() || response.hovered() || row % 2 == 1 {
                        ui.painter().rect_filled(
                            rect,
                            4,
                            if active {
                                Color32::from_rgb(10, 35, 25)
                            } else if response.hovered() {
                                FIELD
                            } else {
                                PANEL
                            },
                        );
                    }
                    let mut picked = checked.contains(&i);
                    let mut control =
                        ui.new_child(egui::UiBuilder::new().id_salt(("app-check", i)).max_rect(
                            Rect::from_min_size(rect.min + vec2(2., 4.), vec2(24., 27.)),
                        ));
                    if control
                        .add_enabled(
                            item.location.is_some(),
                            egui::Checkbox::without_text(&mut picked),
                        )
                        .on_hover_text(format!("Select {} for cleanup review", item.name))
                        .changed()
                    {
                        if picked {
                            checked.insert(i);
                        } else {
                            checked.remove(&i);
                        }
                    }
                    if response.has_focus() {
                        ui.painter().rect_stroke(
                            detail,
                            4,
                            Stroke::new(1.0, SILVER),
                            StrokeKind::Inside,
                        );
                    }
                    let draw = |column, text: &str, tint, points, y| {
                        let bounds = cell(rect, column);
                        paint_line(
                            ui.painter(),
                            if column == 1 {
                                bounds.right_center() + vec2(-7.0, y)
                            } else {
                                bounds.left_center() + vec2(6.0, y)
                            },
                            if column == 1 {
                                Align2::RIGHT_CENTER
                            } else {
                                Align2::LEFT_CENTER
                            },
                            text,
                            mono(points),
                            tint,
                            bounds.width() - 11.0,
                        );
                    };
                    draw(
                        0,
                        &item.name,
                        if active { BRIGHT } else { WHITE },
                        12.0,
                        0.0,
                    );
                    draw(
                        1,
                        &storage.map_or_else(|| "—".into(), size),
                        if storage.is_some() { WHITE } else { MUTED },
                        11.5,
                        0.0,
                    );
                    if response.clicked() {
                        *selected = (!active).then_some(i);
                    }
                    response.on_hover_text(format!(
                        "{}\n{}",
                        item.name,
                        if storage.is_some() {
                            "Click to view application details"
                        } else {
                            "Bundle size is outside the measured scope or unavailable"
                        }
                    ));
                    if let Some(path) = &item.location {
                        let full = path.display().to_string();
                        let folder = platform::volume_alias(path.parent().unwrap_or(path));
                        let short = home
                            .as_deref()
                            .and_then(|root| folder.strip_prefix(root).ok())
                            .map_or_else(
                                || folder.display().to_string(),
                                |relative| Path::new("~").join(relative).display().to_string(),
                            );
                        let link = ui.interact(
                            location,
                            ui.scope_id().with(("app-location", i)),
                            Sense::click(),
                        );
                        link.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::Role::Button,
                                true,
                                format!("Reveal {} in file manager", item.name),
                            )
                        });
                        draw(
                            2,
                            &format!("↗ {short}"),
                            if link.hovered() || link.has_focus() {
                                BRIGHT
                            } else {
                                SILVER
                            },
                            11.0,
                            0.0,
                        );
                        if link
                            .on_hover_text(full)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            *action = Some(ApplicationAction::Reveal(path.clone()));
                        }
                    } else {
                        draw(2, "—", MUTED, 11.0, 0.0);
                    }
                }
            });
    });
    new_sort
}

fn application_details(
    ui: &mut Ui,
    item: &open_gdu::inventory::Application,
    index: Option<&Index>,
    (unique_identifier, _review_ready, _measure_ready): (bool, bool, bool),
    measured_size: Option<u64>,
    action: &mut Option<ApplicationAction>,
) {
    full_card(ui, |ui| {
        visual::trailing(ui, |ui| {
            if ui
                .small_button("×")
                .on_hover_text("Close application details")
                .clicked()
            {
                *action = Some(ApplicationAction::Close);
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                line(ui, &item.name, WHITE, 15.0).on_hover_text(&item.name);
            });
        });
        let height = (ui.ctx().content_rect().height() * 0.33).clamp(125.0, 350.0);
        ScrollArea::vertical()
            .id_salt(("application-details", &item.identifier))
            .max_height(height)
            .show(ui, |ui| {
                if !item.version.is_empty() || !item.publisher.is_empty() {
                    let info = [item.version.as_str(), item.publisher.as_str()]
                        .into_iter()
                        .filter(|v| !v.is_empty())
                        .collect::<Vec<_>>()
                        .join(" · ");
                    line(ui, &info, SILVER, 11.5).on_hover_text(info);
                }
                if let Some((when, source)) = item.recorded_date() {
                    ui.label(format!("{source} · {when}"));
                }
                if let Some(path) = &item.location {
                    let display = path.display().to_string();
                    line(ui, &display, MUTED, 11.0).on_hover_text(&display);
                    if let Some(index) = index
                        && let Some(id) = index.find_alias(path)
                    {
                        let entry = index.get(id);
                        ui.label(label(
                            format!("Modified {} UTC", date(entry.a.mtime)),
                            SILVER,
                            11.5,
                        ));
                        #[cfg(target_os = "macos")]
                        if ui.small_button("Ask about this bundle…").clicked() { *action = Some(ApplicationAction::Ask(id)); }
                        if ui.button("Explore installation").clicked() {
                            *action = Some(ApplicationAction::Explore(id));
                        }
                    }
                    if let Some(bytes) = measured_size {
                        ui.label(label(format!("{} allocated · GDU", size(bytes)), WHITE, 11.5));
                    } else {
                        ui.label(label(
                            "Bundle size unavailable. Measure this installation with GDU.",
                            MUTED,
                            11.0,
                        ));
                        #[cfg(target_os = "macos")]
                        if action_button(ui, "Measure this app", _measure_ready).clicked() {
                            *action = Some(ApplicationAction::Measure(path.clone()));
                        }
                    }
                    if ui.button("Add to cleanup").clicked() { *action = Some(ApplicationAction::Basket(vec![(path.clone(), measured_size)])); }
                    if ui.button("Reveal installation").clicked() {
                        *action = Some(ApplicationAction::Reveal(path.clone()));
                    }
                    #[cfg(target_os = "macos")]
                    if open_gdu::inventory::review::standalone_location(path, dirs::home_dir().as_deref())
                        && !item.identifier.to_ascii_lowercase().starts_with("com.apple.") {
                        let ready = _review_ready && index.and_then(|index| index.find_alias(path).map(|id| index.get(id)))
                            .is_some_and(|node| node.parent.is_some());
                        if ui.add_enabled(ready, Button::new("Review app for Trash…"))
                            .on_disabled_hover_text("Scan the folder containing this application first.")
                            .on_hover_text("Review this standalone bundle before moving it to Trash.")
                            .clicked() {
                            *action = Some(ApplicationAction::Uninstall(item.clone()));
                        }
                    }
                }
                if let Some(index) = index {
                    let (parts, _) = open_gdu::inventory::components(
                        index, item, dirs::home_dir().as_deref(), unique_identifier);
                    let totals = parts.iter().fold((0u64, 0u64), |(all, cache), part| {
                        (all.saturating_add(part.allocated), if part.kind == open_gdu::inventory::ComponentKind::Cache {
                            cache.saturating_add(part.allocated)
                        } else { cache })
                    });
                    if !parts.is_empty() {
                        ui.label(label(format!("Observed footprint · {} allocated · {} cache candidates", size(totals.0), size(totals.1)), WHITE, 11.5));
                    }
                    if !unique_identifier && !item.identifier.is_empty() {
                        ui.label(label("Multiple installations use this identifier. Related data may be shared.", MUTED, 11.0));
                    }
                    for part in parts {
                        if part.kind != open_gdu::inventory::ComponentKind::Bundle
                            && ui.button(format!("{} · {}", part.kind.label(), size(part.allocated)))
                                .on_hover_text(format!("Bundle identifier path match · {} logical\n{}", size(part.apparent), index.path(part.id).display()))
                                .clicked() {
                            *action = Some(ApplicationAction::Explore(part.id));
                        }
                    }
                }
                ui.label(label(
                    "Last-used data is unavailable from this inventory.",
                    MUTED,
                    10.5,
                ));
            });
    });
}

/// Keep sizes and actions aligned even when filenames are wider than the pane.
fn cleanup_item_heading(
    ui: &mut Ui,
    selected: &mut bool,
    name: &str,
    amount: &str,
    inspect: bool,
) -> bool {
    let mut opened = false;
    visual::trailing(ui, |ui| {
        if inspect {
            opened = ui.small_button("Inspect").clicked();
        }
        ui.label(label(amount, SILVER, 12.0));
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            let check = ui.checkbox(selected, "");
            check.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::CheckBox, true, *selected, name)
            });
            if ui
                .add(
                    egui::Label::new(label(name, WHITE, 13.0).strong())
                        .truncate()
                        .sense(Sense::click()),
                )
                .on_hover_text(name)
                .clicked()
            {
                *selected = !*selected;
            }
        });
    });
    opened
}

fn suggestions(app: &mut App, ui: &mut Ui, scan: &std::sync::Arc<Scan>) {
    let index = &scan.index;
    full_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for (i, preset) in [
                "Old downloads",
                "Large files",
                "Development caches",
                "Old installers",
            ]
            .into_iter()
            .enumerate()
            {
                if action_button(
                    ui,
                    preset,
                    !app.stale
                        && app.scan_job.is_none()
                        && app.dup_job.is_none()
                        && app.cleanup_review.finding.is_none(),
                )
                .clicked()
                {
                    app.find_preset(ui.ctx(), i, preset);
                }
            }
            if app.cleanup_review.finding.is_some() {
                ui.spinner();
            }
        });
    });
    if let Some(mut preview) = app.cleanup_review.preview.take() {
        let mut dismiss = false;
        full_card(ui, |ui| {
            ui.label(
                label(
                    format!("{} · {} matches", preview.name, preview.files.len()),
                    WHITE,
                    14.0,
                )
                .strong(),
            );
            ScrollArea::vertical()
                .id_salt("preset-matches")
                .max_height(210.0)
                .show(ui, |ui| {
                    for (id, selected) in &mut preview.files {
                        let node = index.get(*id);
                        ui.push_id(*id, |ui| {
                            cleanup_item_heading(
                                ui,
                                selected,
                                index.label(*id),
                                &size(node.a.allocated),
                                false,
                            );
                            let path = display_path(index, *id);
                            line(ui, &path, MUTED, 11.0).on_hover_text(path);
                        });
                    }
                });
            ui.horizontal_wrapped(|ui| {
                let ids: Vec<_> = preview
                    .files
                    .iter()
                    .filter_map(|&(id, selected)| selected.then_some(id))
                    .collect();
                if ui
                    .add_enabled(
                        !ids.is_empty() && app.cleanup_job_label().is_none(),
                        visual::command(true, &format!("Add to cleanup ({})", ids.len())),
                    )
                    .clicked()
                {
                    app.stage_ids(ui.ctx(), ids, &preview.name);
                    dismiss = true;
                }
                if ui.button("Select all").clicked() {
                    for (_, selected) in &mut preview.files {
                        *selected = true;
                    }
                }
                if ui.button("Dismiss").clicked() {
                    dismiss = true;
                }
            });
        });
        if !dismiss {
            app.cleanup_review.preview = Some(preview);
        }
    }
    if app.cleanup_review.preview.is_some() || app.cleanup_review.finding.is_some() {
        return;
    }
    let mut action = None;
    full_card(ui, |ui| {
        section(
            ui,
            "Suggested items",
            "Select items to inspect together in the review basket.",
        );
        if index.summary.opportunities.is_empty() {
            ui.label("No cleanup rules matched this scan.");
        }
        let summary = &index.summary;
        ui.label(format!("{} matched locations · {} allocated · {} need inspection",commas(summary.opportunities.len()),size(summary.opportunity_bytes),commas(summary.inspection_count)))
            .on_hover_text("Nested allocations count once. A suggestion identifies a possible action. The recoverable amount depends on what remains in use.");
        ui.horizontal_wrapped(|ui| {
            for (i, title) in ["All matches", "Rebuildable", "Needs inspection"]
                .into_iter()
                .enumerate()
            {
                if ui
                    .selectable_value(&mut app.cleanup_review.suggestion_filter, i, title)
                    .changed()
                {
                    app.selected.clear();
                }
            }
        });
        let (suggestions, matches) = match app.cleanup_review.suggestion_filter {
            1 => (
                &summary.leading_opportunities[0][..],
                summary.opportunities.len() - summary.inspection_count,
            ),
            2 => (
                &summary.leading_opportunities[1][..],
                summary.inspection_count,
            ),
            _ => (
                &summary.opportunities[..summary.opportunities.len().min(CLEANUP_PREVIEW_LIMIT)],
                summary.opportunities.len(),
            ),
        };
        if !suggestions.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let mut all = app.selected.len() == suggestions.len();
                let partial = !all && !app.selected.is_empty();
                if ui
                    .add(egui::Checkbox::new(&mut all, "Select all shown").indeterminate(partial))
                    .changed()
                {
                    app.selected.clear();
                    if all {
                        app.selected = app.selected.merged(suggestions.to_vec());
                    }
                }
                if !app.selected.is_empty()
                    && ui
                        .add_enabled(
                            app.cleanup_job_label().is_none(),
                            visual::command(
                                true,
                                &format!("Add to cleanup ({})", app.selected.len()),
                            ),
                        )
                        .clicked()
                {
                    app.bookmark_ids(ui.ctx(), app.selected.shared_ids(), "Cleanup suggestion");
                }
            });
        }
        if !app.selected.is_empty() {
            let totals = app
                .selected
                .totals(index, &std::sync::atomic::AtomicBool::new(false));
            ui.weak(format!(
                "{} selected allocation · {}",
                size(totals.upper_bound),
                counted(totals.overlapping, "nested selection", "nested selections")
            ));
        }
        for &id in suggestions {
            let node = index.get(id);
            let matched = &index.matches[node.cleanup.unwrap() as usize];
            ui.push_id(id, |ui| {
                let mut picked = app.selected.contains(&id);
                if cleanup_item_heading(
                    ui,
                    &mut picked,
                    index.label(id),
                    &size(node.a.allocated),
                    true,
                ) {
                    action = Some(Action::Preview(id));
                }
                if picked != app.selected.contains(&id) {
                    app.selected.toggle(id);
                }
                line(ui, display_path(index, id), MUTED, 11.)
                    .on_hover_text(index.path(id).display().to_string());
                #[cfg(target_os = "macos")]
                let title = open_gdu::operations::safety_classification(index, id).label();
                #[cfg(not(target_os = "macos"))]
                let title = if matched.confidence == "safe" {
                    "Rebuildable"
                } else {
                    "Check before removal"
                };
                let title = if app.cleanup_review.basket.get(&index.path(id)).is_some() {
                    format!("In basket · {title}")
                } else {
                    title.into()
                };
                ui.collapsing(title, |ui| {
                    ui.label(&matched.category);
                    if !matched.hint.is_empty() {
                        ui.label(&matched.hint);
                    }
                });
                ui.separator();
            });
        }
        if matches > CLEANUP_PREVIEW_LIMIT {
            ui.label(
                        format!("Showing the largest {CLEANUP_PREVIEW_LIMIT} matches. Open Explore and choose the cleanup opportunities preset for the full list."),
                    );
        }
    });
    if let Some(a) = action {
        app.action(ui.ctx(), a);
    }
}

fn past_actions(app: &mut App, ui: &mut Ui) {
    full_card(ui, |ui| {
        section(
            ui,
            "Operation history",
            "See which paths were removed and which still need review.",
        );
        if let Some(impact) = &app.impact {
            ui.label(label(
                format!(
                    "{} verified paths · {} before → {} after · {} observed scan change",
                    impact.verified_paths,
                    size(impact.before),
                    size(impact.after),
                    signed_size(i128::from(impact.after) - i128::from(impact.before))
                ),
                GREEN,
                11.0,
            ));
            if let Some(change) = impact.available_change {
                ui.label(format!(
                    "Observed change in available volume space · {}",
                    signed_size(i128::from(change))
                ));
            }
            let roots = impact
                .roots
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            ui.label(label(
                format!("{} · {}", date(Some(impact.time)), roots),
                MUTED,
                10.0,
            ));
            ui.separator();
        }
        if let Some(error) = &app.journal_error {
            ui.label(label(error, SILVER, 12.0));
        } else if app.cleanup_events.is_empty() {
            visual::notice(
                ui,
                "No operations recorded",
                "Reviewed removals and verification results appear here.",
            );
        }
        ui.horizontal_wrapped(|ui| {
            for (i, title) in ["All actions", "Verified", "Needs review"]
                .into_iter()
                .enumerate()
            {
                ui.selectable_value(&mut app.cleanup_review.journal_filter, i, title);
            }
        });
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("activity-method")
                .selected_text(
                    ["All operations", "Move to Trash", "Permanent deletion"]
                        [app.cleanup_review.journal_method],
                )
                .show_ui(ui, |ui| {
                    for (i, title) in ["All operations", "Move to Trash", "Permanent deletion"]
                        .into_iter()
                        .enumerate()
                    {
                        ui.selectable_value(&mut app.cleanup_review.journal_method, i, title);
                    }
                });
            egui::ComboBox::from_id_salt("activity-period")
                .selected_text(match app.cleanup_review.journal_days {
                    7 => "Past week",
                    30 => "Past month",
                    _ => "All dates",
                })
                .show_ui(ui, |ui| {
                    for (days, title) in [(0, "All dates"), (7, "Past week"), (30, "Past month")] {
                        ui.selectable_value(&mut app.cleanup_review.journal_days, days, title);
                    }
                });
        });
        let cutoff = open_gdu::model::now() - 86400 * app.cleanup_review.journal_days;
        let rows: Vec<_> = app
            .cleanup_events
            .iter()
            .filter(|e| {
                (app.cleanup_review.journal_days == 0 || e.at >= cutoff)
                    && (match app.cleanup_review.journal_method {
                        1 => e.action.contains("Trash"),
                        2 => e.action.contains("Delete"),
                        _ => true,
                    })
                    && (match app.cleanup_review.journal_filter {
                        1 => e.verified,
                        2 => !e.verified && e.recovery_reviewed_at.is_none(),
                        _ => true,
                    })
            })
            .collect();
        if rows.is_empty() && !app.cleanup_events.is_empty() {
            ui.weak("No matching actions.");
        }
        ScrollArea::vertical().id_salt("operation-history").max_height(ui.clip_rect().height().max(120.)).show_rows(ui,76.,rows.len(), |ui, range| {
        for i in range {
            let entry = rows[i];
            ui.push_id(i, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(label(
                        if entry.recovery_reviewed_at.is_some() {
                            "RECOVERY REVIEWED"
                        } else if entry.verified || entry.removal.is_some() {
                            entry.state().label()
                        } else {
                            "NEEDS REVIEW"
                        },
                        if entry.verified { GREEN } else { WHITE },
                        10.0,
                    ));
                    ui.label(format!("{} · {}", open_gdu::model::utc_minute(entry.at), entry.action));
                    if open_gdu::history::local_recovery_pending(entry)
                        && let Some(key) = &entry.journal_key
                        && ui.small_button("Review recovery…").clicked()
                    {
                        app.cleanup_review.recovery_confirmation = Some((key.clone(), entry.path.clone()));
                    }
                });
                let path = entry.path.to_string_lossy().escape_debug().to_string();
                let name = entry
                    .path
                    .file_name()
                    .unwrap_or(entry.path.as_os_str())
                    .to_string_lossy();
                line(ui, name.escape_debug().to_string(), WHITE, 13.0);
                line(ui, &path, MUTED, 11.0).on_hover_text(&path);
                let guidance = if entry.action.contains("Trash") { "Look in Trash to put an item back while it is still there." } else if entry.action.contains("Delete") { "A permanent deletion can only be recovered from another copy or backup." } else { "" };
                line(ui, &entry.result, SILVER, 12.0).on_hover_text(format!("{}\n{guidance}",entry.result));
                ui.separator();
            });
        }
        });
    });
    if let Some((key, path)) = app.cleanup_review.recovery_confirmation.clone() {
        let modal = egui::Modal::new(WidgetId::unique("local-recovery-review")).show(ui.ctx(), |ui| {
            ui.heading("Finish recovery review?");
            ui.label(path.to_string_lossy().escape_debug().to_string());
            ui.label("Check the original path, Trash and any staging location in the operation details. Confirm when you have finished recovering the item.");
            ui.label("This marks the journal record as reviewed. All files stay in place.");
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() { app.cleanup_review.recovery_confirmation = None; }
                if ui.button("Mark recovery reviewed").clicked() {
                    app.cleanup_review.recovery_confirmation = None;
                    app.acknowledge_local_recovery(ui.ctx(), key);
                }
            });
        });
        if modal.should_close() {
            app.cleanup_review.recovery_confirmation = None;
        }
    }
}

fn queue(app: &mut App, ui: &mut Ui, scan: Option<&Scan>) {
    if let Some(error) = &app.cleanup_review.save_error {
        ui.colored_label(AMBER, error);
        if ui.button("Retry basket storage").clicked() {
            app.retry_basket_save();
        }
        if app.cleanup_review.basket.is_empty() {
            return;
        }
    }
    if let Some(label) = app.cleanup_job_label() {
        progress(ui, label);
        if ui.button("Cancel validation").clicked() {
            app.cancel_cleanup_validation();
        }
    }
    if app.cleanup_review.basket.is_empty() {
        full_card(ui, |ui| {
            visual::notice(
                ui,
                "Your Cleanup Basket is empty",
                "Add files, folders or applications from Explore, or choose a cleanup suggestion.",
            );
            if ui.button("Browse suggestions").clicked() {
                app.change_view(View::Suggestions, ui.ctx());
            }
            if ui.button("Open Explore").clicked() {
                app.change_view(View::Explore, ui.ctx());
            }
        });
        return;
    }
    let mut method: Option<Method> = None;
    let mut validate = false;
    let mut reconcile = false;
    full_card(ui, |ui| {
        section(ui, "Selected for cleanup", "");
        let active = app
            .cleanup_review
            .lifecycle
            .as_ref()
            .and_then(|batch| batch.try_lock().ok());
        let counts =
            open_gdu::operations::BasketCounts::of(app.cleanup_review.basket.entries().iter().map(
                |item| crate::app::CleanupReview::lifecycle_for(item, active.as_deref()).state,
            ));
        drop(active);
        ui.label(label(
            format!(
                "{} in basket · {} ready · {} blocked · {} failed · {} unresolved",
                counts.total, counts.ready, counts.blocked, counts.failed, counts.unresolved
            ),
            SILVER,
            12.0,
        ));
        if scan.is_some_and(|s| s.no_delete) {
            ui.label(label(
                "Removal is unavailable because the scan’s GDU policy could not be verified.",
                AMBER,
                12.,
            ));
        } else if scan.is_none() {
            ui.label(label(
                "Open a saved scan or scan the folder containing these items.",
                MUTED,
                12.,
            ));
        }
        ui.horizontal_wrapped(|ui| {
            let total = app.cleanup_review.basket.len();
            let count = app.cleanup_review.checked.len();
            let mut all = count == total;
            if ui
                .add(
                    egui::Checkbox::new(&mut all, "Select all")
                        .indeterminate(count > 0 && count < total),
                )
                .changed()
            {
                app.cleanup_review.selection_summary = None;
                app.cleanup_review.checked.clear();
                if all {
                    app.cleanup_review.checked.extend(
                        app.cleanup_review
                            .basket
                            .entries()
                            .iter()
                            .map(|item| item.path.clone()),
                    );
                }
            }
            let count = app.cleanup_review.checked.len();
            let review = &mut app.cleanup_review;
            let totals = review.selection_summary.get_or_insert_with(|| review.basket.totals(&review.checked));
            ui.label(label(format!("{count} of {total} selected · Up to {} allocated",size(totals.bytes)),SILVER,12.0))
                .on_hover_text("Each selected path counts once. Shared blocks, snapshots and Trash can retain the allocation.");
            if totals.covered > 0 { ui.weak(format!("{} covered by another selection",totals.covered)); }
            if totals.unmeasured > 0 { ui.weak(format!("{} unmeasured",totals.unmeasured)); }
        });
        ui.horizontal_wrapped(|ui| {
            let count = app.cleanup_review.checked.len();
            let total = app.cleanup_review.basket.len();
            let idle = app.cleanup_job_label().is_none()
                && app.cleanup_review.reconciling.is_none()
                && app.finder_review_job.is_none()
                && app.finder_review_ready();
            let ready = idle
                && app.cleanup_review.basket.entries().iter().any(|item| {
                    app.cleanup_review.checked.contains(&item.path)
                        && item.lifecycle.state != open_gdu::operations::State::Reconciling
                });
            validate = ui
                .add_enabled(ready, Button::new("Validate selection"))
                .clicked();
            reconcile = ui
                .add_enabled(
                    app.cleanup_review.reconciling.is_none() && !app.finder_pending(),
                    Button::new("Recheck paths"),
                )
                .clicked();
            if cfg!(target_os = "macos") {
                if ui
                    .add_enabled(ready, Button::new("Move to Trash…"))
                    .clicked()
                {
                    method = Some(Method::Trash);
                }
                if ui
                    .add_enabled(ready, visual::destructive("Delete permanently…"))
                    .on_hover_text(
                        "Review the selected paths before confirming permanent deletion.",
                    )
                    .clicked()
                {
                    method = Some(Method::Permanent);
                }
            }
            if ui
                .add_enabled(count > 0, Button::new("Remove from basket"))
                .on_hover_text("Keep the selected files on disk")
                .clicked()
            {
                if count == total {
                    app.empty_basket();
                } else {
                    for path in std::mem::take(&mut app.cleanup_review.checked) {
                        app.remove_from_basket(&path);
                    }
                }
            }
        });
    });
    if let Some(method) = method {
        app.review_basket_selection(ui.ctx(), method);
    } else if validate {
        app.validate_basket_selection(ui.ctx());
    } else if reconcile {
        app.reconcile_cleanup_basket(ui.ctx());
    }
    if app.cleanup_review.reconciling.is_some() {
        progress(ui, "Checking original paths");
    }
    if app.finder_review_job.is_some()
        && app.finder_approval_job.is_none()
        && ui.button("Cancel basket validation").clicked()
    {
        app.close_finder_review();
    }
    let mut inspect = None;
    let mut scan_location = None;
    let review = &mut app.cleanup_review;
    ui.horizontal_wrapped(|ui| {
        ui.weak("Order");
        for (i, title) in ["Largest", "Parent folder", "Review source"]
            .into_iter()
            .enumerate()
        {
            ui.selectable_value(&mut review.basket_order, i, title);
        }
    });
    let items = review.basket.entries();
    let lifecycle = review.lifecycle.clone();
    let lifecycle = lifecycle.as_ref().and_then(|batch| batch.try_lock().ok());
    if review
        .sorted_basket
        .as_ref()
        .is_none_or(|(rev, sort, _)| *rev != review.basket.revision || *sort != review.basket_order)
    {
        let mut rows: Vec<_> = (0..items.len()).collect();
        rows.sort_unstable_by(|&a, &b| {
            let (a, b) = (&items[a], &items[b]);
            match review.basket_order {
                1 => a.path.parent().cmp(&b.path.parent()),
                2 => a.reason.cmp(&b.reason),
                _ => a
                    .size_unknown
                    .cmp(&b.size_unknown)
                    .then_with(|| b.bytes.cmp(&a.bytes)),
            }
            .then_with(|| a.path.cmp(&b.path))
        });
        review.sorted_basket = Some((review.basket.revision, review.basket_order, rows));
    }
    let order = &review.sorted_basket.as_ref().unwrap().2;
    ScrollArea::vertical()
        .id_salt("cleanup-basket")
        .max_height(
            ui.available_height()
                .min(ui.clip_rect().height())
                .max(128.0),
        )
        .show_rows(ui, 87.0, review.basket.len(), |ui, visible| {
            for row in visible {
                let entry = &items[order[row]];
                let path = &entry.path;
                let indexed = scan.and_then(|s| s.index.find_alias(path).map(|id| (&s.index, id)));
                ui.push_id(path, |ui| {
                    let name = path
                        .file_name()
                        .unwrap_or(path.as_os_str())
                        .to_string_lossy()
                        .escape_debug()
                        .to_string();
                    let amount = if entry.size_unknown {
                        "Unmeasured".into()
                    } else {
                        size(entry.bytes)
                    };
                    let mut selected = review.checked.contains(path);
                    if cleanup_item_heading(ui, &mut selected, &name, &amount, indexed.is_some()) {
                        inspect = indexed.map(|(_, id)| id);
                    }
                    if selected != review.checked.contains(path) {
                        review.selection_summary=None;
                        if selected {
                            review.checked.insert(path.clone());
                        } else {
                            review.checked.remove(path);
                        }
                    }
                    let absolute = path.to_string_lossy().escape_debug().to_string();
                    let display = indexed.map_or_else(|| absolute.clone(), |(index, id)| display_path(index, id));
                    line(ui, &display, SILVER, 11.0).on_hover_text(absolute);
                    let (status, color) = match indexed {
                        None => ("Outside this scan", AMBER),
                        #[cfg(target_os = "macos")]
                        Some((index, id)) if index.get(id).folder && open_gdu::inventory::review::standalone_location(path, dirs::home_dir().as_deref()) => {
                            ("Application · verified Trash review required", SILVER)
                        }
                        #[cfg(target_os = "macos")]
                        Some((index, id)) => {
                            use open_gdu::operations::SafetyClass;
                            let class = open_gdu::operations::safety_classification(index, id);
                            let color = match class {
                                SafetyClass::Regenerable | SafetyClass::UserManaged => SILVER,
                                _ => AMBER,
                            };
                            (class.label(), color)
                        }
                        #[cfg(not(target_os = "macos"))]
                        Some((index, id))
                            if index.get(id).folder
                                && path
                                    .extension()
                                    .is_some_and(|e| e.eq_ignore_ascii_case("app")) =>
                        {
                            ("Application bundle", SILVER)
                        }
                        #[cfg(not(target_os = "macos"))]
                        Some(_) if let Some(kind) = platform::selected_data_kind(path) => {
                            (kind, SILVER)
                        }
                        #[cfg(not(target_os = "macos"))]
                        Some((index, id)) if index.get(id).a.notreg => {
                            ("Link or special entry · checked during review", SILVER)
                        }
                        #[cfg(not(target_os = "macos"))]
                        Some((index, id)) if index.get(id).folder => ("Folder", SILVER),
                        #[cfg(not(target_os = "macos"))]
                        Some(_) => ("File", SILVER),
                    };
                    let phase = crate::app::CleanupReview::lifecycle_for(entry, lifecycle.as_deref());
                    ui.horizontal(|ui| {
                        let phase_color = match phase.state {
                            open_gdu::operations::State::Ready => GREEN,
                            open_gdu::operations::State::Blocked | open_gdu::operations::State::Failed
                            | open_gdu::operations::State::Missing | open_gdu::operations::State::Stale
                            | open_gdu::operations::State::Reconciling => AMBER,
                            _ => SILVER,
                        };
                        line(ui, phase.state.label(), phase_color, 11.0).on_hover_text(&phase.detail);
                        if !phase.detail.is_empty() {
                            line(ui, &phase.detail, SILVER, 11.0).on_hover_text(&phase.detail);
                        }
                    });
                    ui.horizontal(|ui| {
                        line(ui, format!("{status}   ·   {}", entry.reasons()), color, 11.0);
                        if indexed.is_none() && ui.small_button("Scan location…").on_hover_text("Choose this location in the scan picker. Your basket stays saved.").clicked() {
                            scan_location = Some(path.clone());
                        }
                    });
                    ui.separator();
                });
            }
        });
    if let Some(path) = scan_location {
        let directory = if path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            Some(path.as_path())
        } else {
            path.parent()
        };
        if let Some(dir) = directory {
            app.open_scope(ui.ctx());
            if app.show_scope {
                app.scope_draft = vec![dir.to_owned()];
            }
        }
    }
    if let Some(id) = inspect {
        app.action(ui.ctx(), Action::Preview(id));
    }
}

fn dialogs(app: &mut App, ctx: &Context, scan: Option<&Scan>) {
    if app.show_scope {
        scope_dialog(app, ctx);
    }
    #[cfg(target_os = "macos")]
    if app.scan_access.show {
        scan_access_dialog(app, ctx);
    }
    if app.show_preferences {
        preferences(app, ctx);
    }
    if app.show_coverage
        && let Some(scan) = scan
    {
        coverage(app, ctx, scan);
    }
    if app.show_snapshot {
        crate::intelligence_view::history(app, ctx, scan);
    }
    if let Some(scan) = scan {
        finder_review_dialog(app, ctx, &scan.index);
        selection_window(app, ctx, &scan.index);
        inspector_window(app, ctx, &scan.index);
        finder_outcomes(app, ctx);
    }
}

fn selection_window(app: &mut App, ctx: &Context, index: &Index) {
    if !app.show_selection {
        return;
    }
    let mut open = app.show_selection;
    let mut action = None;
    let mut toggle = None;
    let mut focused = None;
    let mut clear = false;
    let mut review = None;
    #[cfg(target_os = "macos")]
    let mut ask = false;
    dialog(ctx, "Selection", 610.0)
        .open(&mut open)
        .show(ctx, |ui| {
            ui.label(
                label(
                    counted(app.selected.len(), "selected item", "selected items"),
                    WHITE,
                    15.0,
                )
                .strong(),
            );
            if let Some(totals) = &app.selection_totals {
                let mut allocation = format!("Up to {} allocated", size(totals.upper_bound));
                if totals.overlapping != 0 {
                    allocation.push_str(&format!(
                        " · {} counted once",
                        counted(totals.overlapping, "nested selection", "nested selections")
                    ));
                }
                ui.label(label(allocation, SILVER, 11.0));
                ui.label(label(
                    "Actual recovery depends on shared storage and whether Trash is emptied.",
                    MUTED,
                    11.0,
                ));
            } else {
                ui.label("Calculating selected allocation…");
            }
            let can_review = !app.selected.is_empty() && app.finder_review_ready();
            ui.horizontal_wrapped(|ui| {
                if cfg!(target_os = "macos") {
                    if action_button(ui, "Move to Trash…", can_review).clicked() {
                        review = Some(Method::Trash);
                    }
                    if action_button(ui, "Review permanent deletion…", can_review).clicked() {
                        review = Some(Method::Permanent);
                    }
                    if (app.finder_pending() || !app.finder_outcomes.is_empty())
                        && ui.button("Removal results").clicked()
                    {
                        app.show_finder_outcomes = true;
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    if action_button(
                        ui,
                        "Ask AI",
                        (1..=crate::assistant::MAX_ITEMS).contains(&app.selected.len())
                            && !app.stale,
                    )
                    .on_disabled_hover_text("Select up to 12 current entries to ask about them.")
                    .clicked()
                    {
                        ask = true;
                    }
                }
                if action_button(ui, "Clear selection", !app.selected.is_empty()).clicked() {
                    clear = true;
                }
            });
            ui.separator();
            if app.selected.is_empty() {
                ui.label("Use the Explore checkboxes or Select results to add items.");
            } else {
                ui.label(label(
                    "Pick a row to choose which parent folder Finder opens for review.",
                    MUTED,
                    11.0,
                ));
                let row_height = ui.spacing().interact_size.y + ui.spacing().item_spacing.y + 12.0;
                ScrollArea::vertical()
                    .max_height((ctx.content_rect().height() * 0.44).clamp(180.0, 470.0))
                    .show_rows(ui, row_height, app.selected.len(), |ui, visible| {
                        for row in visible {
                            let id = app.selected.ids()[row];
                            let item = index.get(id);
                            let path = index.path(id);
                            let root = index.root(id);
                            let root_path = &index.get(root).a.name;
                            let relative = path.strip_prefix(root_path).unwrap_or(&path);
                            let display = Path::new(index.label(root)).join(relative);
                            let full = path.to_string_lossy().escape_debug().to_string();
                            let (rect, _) = ui.allocate_exact_size(
                                vec2(ui.available_width(), row_height),
                                Sense::hover(),
                            );
                            let mut row_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(rect)
                                    .id_salt(("selected-path", id)),
                            );
                            row_ui.horizontal(|ui| {
                                if ui
                                    .add(egui::Button::selectable(
                                        app.focus == Some(id),
                                        trim(index.label(id), 38),
                                    ))
                                    .on_hover_text(&full)
                                    .clicked()
                                {
                                    focused = Some(id);
                                }
                                ui.label(label(size(item.a.allocated), MUTED, 11.0));
                                if ui.button("Inspect").clicked() {
                                    action = Some(Action::Preview(id));
                                }
                                if ui.button("Finder").clicked() {
                                    action = Some(Action::Reveal(id));
                                }
                                if ui
                                    .button("×")
                                    .on_hover_text("Remove from selection")
                                    .clicked()
                                {
                                    toggle = Some(id);
                                }
                            });
                            row_ui
                                .add(
                                    egui::Label::new(label(
                                        display.to_string_lossy().escape_debug().to_string(),
                                        MUTED,
                                        10.0,
                                    ))
                                    .truncate(),
                                )
                                .on_hover_text(full);
                        }
                    });
            }
        });
    app.show_selection = open;
    if let Some(id) = focused {
        app.focus = Some(id);
    }
    if let Some(id) = toggle {
        app.select(id, true);
    }
    if clear {
        app.clear_selection();
    }
    if let Some(action) = action {
        app.action(ctx, action);
    }
    if let Some(method) = review {
        app.review_selected(ctx, method);
    }
    #[cfg(target_os = "macos")]
    if ask {
        app.ask_ai(ctx, app.selected.ids().to_vec(), "Compare these selected items and explain their storage use and potential removal risks.");
    }
}

fn inspector_window(app: &mut App, ctx: &Context, index: &Index) {
    let Some(preview) = &app.preview else {
        return;
    };
    let id = preview.id;
    let node = index.get(id);
    let mut open = true;
    #[cfg(target_os = "macos")]
    let mut quick = false;
    let mut action = None;
    dialog(ctx, "File inspector", 690.0)
        .default_height((ctx.content_rect().height() * 0.71).clamp(405.0, 550.0))
        .open(&mut open)
        .vscroll(true)
        .show(ctx, |ui| {
            let path = preview.path.to_string_lossy().escape_debug().to_string();
            line(ui, index.label(id), WHITE, 22.0).on_hover_text(index.label(id));
            line(ui, display_path(index, id), MUTED, 11.5).on_hover_text(&path);
            ui.horizontal_wrapped(|ui| {
                #[cfg(target_os = "macos")]
                if let Some(Ok(info)) = &preview.result
                    && info.quick_look.is_some()
                {
                    quick = action_button(ui, "Open Quick Look", app.quick_look_job.is_none())
                        .clicked();
                    if app.quick_look_job.is_some() {
                        ui.spinner();
                    }
                }
                if ui
                    .button(if cfg!(target_os = "macos") {
                        "Reveal in Finder"
                    } else {
                        "Reveal file"
                    })
                    .clicked()
                {
                    action = Some(Action::Reveal(id));
                }
                if node.folder && ui.button("Browse contents").clicked() {
                    action = Some(Action::Explore(id));
                }
                if ui.button("Copy path").clicked() {
                    action = Some(Action::Copy(id));
                }
                #[cfg(target_os = "macos")]
                if ui.button("Ask AI").clicked() {
                    action = Some(Action::AskAi(
                        id,
                        "Explain this item and its storage usage.",
                    ));
                }
            });
            ui.horizontal_wrapped(|ui| {
                for metric in [
                    format!("{} allocated", size(node.a.allocated)),
                    format!("{} apparent", size(node.a.apparent)),
                    index.category(app.category_for(index, id)).to_owned(),
                ] {
                    ui.label(label(metric, SILVER, 11.5));
                }
            });
            match &preview.result {
                None => progress(ui, "Reading selected item"),
                Some(Err(error)) => visual::notice(ui, "Preview unavailable", error),
                Some(Ok(info)) => {
                    ui.separator();
                    let source = if info.verified_format {
                        "File signature"
                    } else if node.folder {
                        "Filesystem metadata"
                    } else {
                        "Filename or fallback"
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(label(info.kind.name, WHITE, 13.0).strong());
                        ui.label(label(source, MUTED, 11.0));
                    });
                    if let Some(note) = &info.notice {
                        ui.label(label(note, SILVER, 11.0));
                    }
                    if info.kind.format == Format::Video {
                        ui.label(label(
                            "Video inspection shows metadata and file bytes.",
                            MUTED,
                            11.0,
                        ));
                    }
                    let height = (ui.available_height() - 45.0).clamp(88.0, 360.0);
                    if let Some(texture) = &preview.texture {
                        let source = texture.size_vec2();
                        let scale = (ui.available_width().min(630.0) / source.x)
                            .min(height / source.y)
                            .min(1.0);
                        ui.vertical_centered(|ui| {
                            ui.image((texture.id(), source * scale));
                        });
                    }
                    inspector_content(ui, &info.content, height);
                }
            }
            ui.collapsing("File properties", |ui| {
                ui.label(label(
                    format!("Category basis · {}", node.rule.label()),
                    MUTED,
                    11.0,
                ));
                if node.folder {
                    ui.label(label(
                        counted(node.a.items as usize, "indexed item", "indexed items"),
                        SILVER,
                        11.0,
                    ));
                }
                if node.a.shared != 0 {
                    ui.label(label(
                        format!("{} shared, as reported by GDU", size(node.a.shared)),
                        SILVER,
                        11.0,
                    ));
                }
                ui.label(label(
                    format!("Modified UTC · {}", date(node.a.mtime)),
                    SILVER,
                    11.0,
                ));
                if let Some(cleanup) = node.cleanup.map(|i| &index.matches[i as usize]) {
                    ui.label(label(
                        format!(
                            "GDU cleanup · {} · {} · {}",
                            cleanup.category,
                            cleanup.confidence,
                            if cleanup.path == preview.path {
                                "Direct"
                            } else {
                                "Inherited"
                            }
                        ),
                        SILVER,
                        11.0,
                    ));
                    if !cleanup.hint.is_empty() {
                        ui.label(label(&cleanup.hint, MUTED, 11.0));
                    }
                }
                if let Some(Ok(info)) = &preview.result {
                    if info.kind.mime != "—" {
                        ui.label(label(info.kind.mime, SILVER, 11.0));
                    }
                    ui.horizontal_wrapped(|ui| {
                        for (field, value) in [
                            ("Created UTC", info.created),
                            ("Accessed UTC", info.accessed),
                        ] {
                            ui.label(label(format!("{field}  {}", date(value)), SILVER, 11.0));
                        }
                    });
                    if let Some(entry) = &info.identity {
                        ui.label(label(
                            format!(
                                "File ID {} · Volume {} · {}",
                                entry.identity.inode,
                                entry.identity.volume,
                                counted(
                                    entry.links.try_into().unwrap_or(usize::MAX),
                                    "link",
                                    "links"
                                )
                            ),
                            MUTED,
                            11.0,
                        ));
                    }
                    if let Some(refs) = info.clone_refs.filter(|&count| count > 1) {
                        ui.label(label(
                            format!("Shared APFS clone references · {refs}"),
                            SILVER,
                            11.0,
                        ));
                    }
                    for (field, value) in &info.details {
                        ui.label(label(format!("{field}  {value}"), SILVER, 11.0));
                    }
                }
            });
        });
    if !open {
        app.close_preview();
    }
    if let Some(action) = action {
        if matches!(action, Action::Explore(_)) {
            app.close_preview();
        }
        #[cfg(target_os = "macos")]
        if matches!(action, Action::AskAi(..)) {
            app.close_preview();
        }
        app.action(ctx, action);
    }
    #[cfg(target_os = "macos")]
    if quick {
        app.open_quick_look(ctx);
    }
}

fn inspector_content(ui: &mut Ui, content: &Content, height: f32) {
    match content {
        Content::Text(text) => {
            ui.separator();
            ScrollArea::vertical()
                .id_salt("inspector-text")
                .min_scrolled_height(height)
                .max_height(height)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(label(text, SILVER, 11.0))
                            .wrap()
                            .selectable(true),
                    );
                });
        }
        Content::Hex(bytes) => {
            ui.separator();
            ui.label(label(
                format!("Hex & ASCII · first {} bytes", commas(bytes.len())),
                MUTED,
                11.0,
            ));
            ScrollArea::both()
                .id_salt("inspector-hex")
                .min_scrolled_height(height)
                .max_height(height)
                .show_rows(ui, 16.0, bytes.len().div_ceil(16), |ui, rows| {
                    use std::fmt::Write as _;
                    for row in rows {
                        let start = row * 16;
                        let cells = &bytes[start..(start + 16).min(bytes.len())];
                        let mut line = format!("{start:06X}  ");
                        for cell in cells {
                            let _ = write!(line, "{cell:02X} ");
                        }
                        for _ in cells.len()..16 {
                            line.push_str("   ");
                        }
                        line.push(' ');
                        line.extend(cells.iter().map(|&c| {
                            if c.is_ascii_graphic() || c == b' ' {
                                char::from(c)
                            } else {
                                '·'
                            }
                        }));
                        ui.add(
                            egui::Label::new(label(line, SILVER, 11.0))
                                .extend()
                                .selectable(true),
                        );
                    }
                });
        }
        Content::Table {
            columns,
            rows,
            complete,
        } => {
            ui.separator();
            ui.label(label(
                format!(
                    "{}  ·  {}  ·  {} entries shown",
                    columns.0,
                    columns.1,
                    rows.len()
                ),
                WHITE,
                12.0,
            ));
            if !complete {
                ui.label(label("Listing is partial. The inspection reached a safety limit or an unreadable entry.", MUTED, 11.0));
            }
            ScrollArea::vertical()
                .id_salt("inspector-listing")
                .min_scrolled_height(height)
                .max_height(height)
                .show_rows(ui, 21.0, rows.len(), |ui, visible| {
                    for row in visible {
                        let (name, value) = &rows[row];
                        let (rect, response) = ui
                            .allocate_exact_size(vec2(ui.available_width(), 21.0), Sense::hover());
                        let numbers = (rect.width() * 0.27).clamp(86.0, 160.0);
                        paint_line(
                            ui.painter(),
                            rect.left_center(),
                            Align2::LEFT_CENTER,
                            name,
                            mono(11.0),
                            WHITE,
                            rect.width() - numbers - 10.0,
                        );
                        line_at_right(ui, rect, value, SILVER, 11.0, numbers);
                        response.on_hover_text(format!("{name}  ·  {value}"));
                    }
                });
        }
        Content::Metadata | Content::Image(_) => {}
    }
}

fn finder_review_dialog(app: &mut App, ctx: &Context, index: &Index) {
    if app.basket_validation_only()
        || app.finder_review_job.is_none()
            && app.finder_review.is_none()
            && app.finder_approval_job.is_none()
    {
        return;
    }
    let method = app.finder_approval_method;
    let permanent = method == Method::Permanent;
    let mut approve = None;
    let mut method_change = None;
    let mut cancel = false;
    let panel = if permanent {
        visual::surface(Color32::from_rgb(34, 17, 20)).stroke(Stroke::new(1.5, RED))
    } else {
        visual::surface(PANEL)
    };
    let modal = egui::Modal::new(WidgetId::unique("finder-removal-review")).frame(panel).show(ctx, |ui| {
        ui.set_width((ctx.content_rect().width() - 48.0).clamp(180.0, 680.0));
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(label(if permanent { "Review permanent deletion" } else { "Review for Trash" },
            if permanent { RED } else { WHITE }, 21.0).strong());
        match &app.finder_review {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(if app.finder_approval_job.is_some() { "Processing the approved selection…" } else { "Checking the selected paths…" });
                    if let Some(counts) = app.cleanup_review.batch_counts() {
                        ui.weak(format!("{} processing · {} verifying · {} of {} finished",
                            counts.processing(), counts.verifying(), counts.finished(), counts.total));
                    }
                });
            }
            Some(Err(error)) => {
                ui.label(label("This selection could not be reviewed.", RED, 13.0));
                ui.label(label(error, SILVER, 12.0));
            }
            Some(Ok(batch)) => {
                if batch.items.len() == 1 && let Some(identifier) = batch.application_identifier() {
                    ui.label(label(format!("Verified standalone bundle · {identifier}"), WHITE, 12.0).strong());
                    if let Some(team) = batch.application_team() {
                        ui.label(label(format!("Signing team · {team}"), SILVER, 11.0));
                    }
                    ui.label(label("This plan covers the application bundle. Related caches, containers, preferences and user data are preserved.", MUTED, 11.0));
                }
                if batch.items.iter().any(|item| platform::selected_data_kind(&item.path) == Some("Model data")) {
                    ui.label(label("Other models may share these files. Removing them can stop those models from loading until their data is restored or downloaded again.", AMBER, 12.0));
                }
                if batch.items.iter().any(|item| platform::cloud_location(&item.path)) {
                    ui.label(label("Deleting synced data can remove it from your other devices.", AMBER, 12.0));
                }
                if !batch.skipped.is_empty() {
                    ui.collapsing(label(format!("{} selected paths will stay in place", batch.skipped.len()), AMBER, 13.0), |ui| {
                        ScrollArea::vertical().id_salt("skipped-removal-paths").max_height(105.0).show(ui, |ui| {
                            for (path, reason) in &batch.skipped {
                                let path = path.to_string_lossy().escape_debug().to_string();
                                line(ui, &path, WHITE, 12.0).on_hover_text(&path);
                                line(ui, reason, SILVER, 11.0).on_hover_text(reason);
                            }
                        });
                    });
                    ui.label(label("Only the paths listed below will be removed.", WHITE, 12.0));
                }
                let affected = batch.items.iter().map(|item| item.entries.len()).sum::<usize>();
                let bytes = batch.items.iter().fold(0u64, |bytes, item| bytes.saturating_add(item.allocated));
                ui.label(label(format!("{} · {} · Up to {} allocated",
                    counted(batch.items.len(), "selected path", "selected paths"),
                    counted(affected, "affected item", "affected items"), size(bytes)), SILVER, 11.0));
                let same_folder = batch.items.iter().all(|item| item.path.parent() == Some(batch.parent.as_path()));
                if same_folder {
                    ui.label(label(batch.parent.to_string_lossy().escape_debug().to_string(), SILVER, 11.0));
                } else {
                    ui.label(label("Selected paths across folders", SILVER, 11.0));
                }
                match batch.remaining {
                    0 => {},
                    1 => { ui.label(label("Review the other selected path separately.", WHITE, 11.0)); },
                    n => { ui.label(label(format!("Review the {} other selected paths separately.", commas(n)), WHITE, 11.0)); },
                }
                if batch.overlapping != 0 {
                    let included = if batch.overlapping == 1 {
                        "1 nested selection included with its parent.".into()
                    } else {
                        format!("{} nested selections included with their parents.", commas(batch.overlapping))
                    };
                    ui.label(label(included, MUTED, 11.0));
                }
                if batch.items.iter().any(|item| item.shared) {
                    ui.label(label("Shared storage was detected. Removing these items may recover less than their allocation.", AMBER, 11.0));
                }
                ScrollArea::both().max_height((ctx.content_rect().height() * 0.29).min(220.0))
                    .show_rows(ui, 16.0, affected, |ui, visible| {
                        for row in visible {
                            let mut offset = row;
                            for item in &batch.items {
                                if offset < item.entries.len() {
                                    let id = item.entries.start + offset as Id;
                                    let path = index.path(id);
                                    let relative = if same_folder { path.strip_prefix(&batch.parent).unwrap_or(&path) } else { &path };
                                    let mut name = relative.to_string_lossy().escape_debug().to_string();
                                    if index.get(id).folder {
                                        name.push('/');
                                    }
                                    ui.allocate_ui_with_layout(vec2(20.0, 16.0), Layout::left_to_right(Align::Center), |ui| {
                                        ui.add(egui::Label::new(label(name, if offset == 0 { WHITE } else { SILVER }, 11.0)).extend())
                                            .on_hover_text(path.to_string_lossy().escape_debug().to_string());
                                    });
                                    break;
                                }
                                offset -= item.entries.len();
                            }
                        }
                    });
                if permanent {
                    ui.label(label("These items will bypass Trash and cannot be restored from it. Type DELETE to confirm.", RED, 13.0).strong());
                    ui.add(TextEdit::singleline(&mut app.finder_confirmation).hint_text("DELETE").desired_width(120.0));
                } else {
                    ui.label("Move the reviewed paths to the macOS Trash.");
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(Ok(batch)) = &app.finder_review {
                let saving = app.basket_review_waiting_for_save();
                let enabled = (!permanent || app.finder_confirmation == "DELETE") && !saving;
                if saving {
                    ui.weak("Saving basket changes…");
                }
                #[cfg(target_os = "macos")]
                if batch.can_remove_here() {
                    let caption = if permanent { "Delete permanently" } else { "Move to Trash" };
                    if ui.add_enabled(enabled, visual::destructive(caption)).clicked() {
                        approve = Some(true);
                    }
                }
                #[cfg(target_os = "macos")]
                if !batch.can_remove_here() && !batch.finder_compatible() {
                    ui.label(label("Review fewer paths together or choose items in the same folder for Finder.", AMBER, 12.0));
                }
                if batch.finder_compatible() && ui.add_enabled(enabled, Button::new("Select in Finder"))
                    .on_hover_text(if permanent {
                        "Verify the selection in Finder, then press Option–Command–Delete."
                    } else {
                        "Verify the selection in Finder, then press Command–Delete."
                    }).clicked()
                {
                    approve = Some(false);
                }
                if !app.finder_rescue && batch.application_identifier().is_none() && batch.skipped.is_empty() {
                    let (caption, method) = if permanent {
                        ("Use Trash", Method::Trash)
                    } else {
                        ("Permanent deletion…", Method::Permanent)
                    };
                    if ui.small_button(caption).clicked() {
                        method_change = Some(method);
                    }
                }
            }
            cancel = ui.button(if matches!(app.finder_review, Some(Err(_))) { "Close" } else { "Cancel" }).clicked();
        });
    });
    if let Some(local) = approve {
        app.approve_finder_review(ctx, local);
    } else if let Some(method) = method_change {
        app.change_removal_method(method);
    } else if cancel || modal.should_close() {
        if let Some(job) = &app.finder_approval_job {
            job.cancel();
        } else {
            app.close_finder_review();
        }
    }
}

fn finder_outcomes(app: &mut App, ctx: &Context) {
    if !app.show_finder_outcomes {
        return;
    }
    let mut open = app.show_finder_outcomes;
    let mut verify = false;
    dialog(ctx, "Removal results", 600.0).open(&mut open).show(ctx, |ui| {
        if app.finder_verifying() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Checking the original paths…");
            });
            return;
        }
        if app.finder_pending() {
            ui.label("After completing or cancelling the operation in Finder, return here to verify the original paths.");
            if ui.button("Verify original paths").clicked() { verify = true; }
            return;
        }
        let outcomes = open_gdu::operations::BasketCounts::of(app.finder_outcomes.iter().map(|row| row.state()));
        let counts = app.cleanup_review.latest_batch.filter(|batch| batch.is_resolved()).unwrap_or(outcomes);
        ui.label(label(format!("{} · {} completed · {} failed · {} blocked · {} unresolved · {} cancelled",
            counts.batch_state().label(), counts.completed, counts.failed, counts.blocked, counts.unresolved, counts.cancelled), WHITE, 13.0));
        ui.weak("Allocated sizes are estimates. Check Overview for current available space.");
        if app.scan_job.is_some() { ui.label("Refreshing the GDU scan…"); }
        ScrollArea::vertical().max_height(270.0).show_rows(ui, 51.0, app.finder_outcomes.len(), |ui, rows| {
            for row in rows {
                let result = &app.finder_outcomes[row];
                let path = &result.path;
                let name = path.file_name().unwrap_or(path.as_os_str());
                ui.add(egui::Label::new(label(name.to_string_lossy().escape_debug().to_string(), WHITE, 11.0)).truncate())
                    .on_hover_text(path.to_string_lossy().escape_debug().to_string());
                line(ui, format!("{} · {}", result.state().label(), result.result), if result.verified { GREEN } else { AMBER }, 11.0)
                    .on_hover_text(&result.result);
            }
        });
    });
    app.show_finder_outcomes = open;
    if verify {
        app.verify_finder(ctx);
    }
}

pub(crate) fn scan_chosen_folders(app: &mut App, ctx: &Context) -> bool {
    let Some(paths) = rfd::FileDialog::new().pick_folders() else {
        return false;
    };
    app.scan_locations(ctx, paths)
}

#[cfg(target_os = "macos")]
fn scan_access_status(app: &App, font_size: f32) -> egui::RichText {
    use open_gdu::scan_access::Access;
    let (text, color) = if app.scan_access.checking() {
        ("Checking access…", MUTED)
    } else {
        match app.scan_access.report.status() {
            Access::Verified => ("Access verified", GREEN),
            Access::Restricted => ("Access restricted", AMBER),
            Access::Unknown => ("Access unknown", MUTED),
        }
    };
    label(text, color, font_size)
}

#[cfg(target_os = "macos")]
fn scan_access_dialog(app: &mut App, ctx: &Context) {
    let mut open = app.scan_access.show;
    let mut close = false;
    let busy = app.scan_job.is_some() || app.snapshot_job.is_some();
    dialog(ctx, "Scan access", 550.0)
        .open(&mut open)
        .show(ctx, |ui| {
            crate::launch::permissions(app, ui);
            if app.scan_access.waiting() {
                ui.label("The requested scan will start when access is verified. If macOS asks, quit and reopen Open-GDU.");
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!busy, Button::new("Choose folders…")).clicked() {
                    close = scan_chosen_folders(app, ctx);
                }
                if app.scan_access.requested()
                    && ui.add_enabled(!busy, Button::new("Scan with current access"))
                        .on_hover_text("GDU may skip protected locations or macOS may ask for access")
                        .clicked()
                {
                    close = app.scan_system_with_current_access(ctx);
                }
            });
        });
    if !open || close {
        app.scan_access.dismiss();
    }
}

fn scope_dialog(app: &mut App, ctx: &Context) {
    let mut open = app.show_scope;
    let mut scan = false;
    #[cfg(target_os = "macos")]
    let mut system = false;
    dialog(ctx, "Choose scan locations", 550.0).open(&mut open).show(ctx, |ui| {
        ui.label(label("Select the locations to include in this scan.", SILVER, 12.0));
        ScrollArea::vertical().id_salt("scan-locations")
            .max_height((ctx.content_rect().height() - 265.0).clamp(160.0, 500.0))
            .show(ui, |ui| {
                if let Some(home) = dirs::home_dir() {
                    location_choice(ui, &mut app.scope_draft, &home, "Home folder");
                }
                #[cfg(target_os = "macos")]
                {
                    location_choice(ui, &mut app.scope_draft, Path::new("/Applications"), "Applications");
                    location_choice(ui, &mut app.scope_draft, Path::new("/System/Volumes/Data"), "Mac data volume");
                }
                if !app.scope_draft.is_empty() {
                    ui.separator();
                    ui.label(label("Selected", WHITE, 13.0));
                    app.scope_draft.retain(|path| {
                        let mut keep = true;
                        visual::trailing(ui, |ui| {
                            keep = !ui.small_button("Remove").clicked();
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                let name = path.display().to_string();
                                visual::line(ui, &name, SILVER, 12.0).on_hover_text(name);
                            });
                        });
                        keep
                    });
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(label("Mounted volumes", WHITE, 14.0));
                    if ui.add_enabled(!app.loading_drives(), Button::new("Refresh").small()).clicked() {
                        app.load_drives(ctx);
                    }
                });
                if app.loading_drives() { ui.label("Finding volumes…"); }
                if let Some(error) = &app.drive_error {
                    visual::notice(ui, "Could not list mounted volumes", error);
                }
                for drive in &app.drives {
                    #[cfg(target_os = "macos")]
                    if drive.mount == Path::new("/System/Volumes/Data") { continue; }
                    let name = format!("{} · {} available", drive.mount.display(), open_gdu::model::disk_gb(drive.free));
                    location_choice(ui, &mut app.scope_draft, &drive.mount, &name);
                }
                ui.collapsing("Other folders", |ui| {
                    if ui.button("Choose folders…").clicked()
                        && let Some(paths) = rfd::FileDialog::new().pick_folders()
                    {
                        for path in paths {
                            if !app.scope_draft.contains(&path) { app.scope_draft.push(path); }
                        }
                    }
                    ui.horizontal(|ui| {
                        ui.add(TextEdit::singleline(&mut app.scope_add).hint_text("Absolute folder path")
                            .desired_width((ui.available_width() - 90.0).clamp(100.0, 340.0)));
                        if action_button(ui, "Add path", Path::new(app.scope_add.trim()).is_absolute()).clicked() {
                            let path = PathBuf::from(app.scope_add.trim());
                            if !app.scope_draft.contains(&path) { app.scope_draft.push(path); }
                            app.scope_add.clear();
                        }
                    });
                });
            });
        ui.separator();
        let overlaps = app.scope_draft.iter().enumerate().any(|(i, path)|
            app.scope_draft[..i].iter().any(|other| platform::roots_overlap(path, other)));
        if overlaps {
            ui.label(label("One location includes another. Keep the broader location or remove it to scan the smaller one.", AMBER, 12.0));
        }
        ui.horizontal_wrapped(|ui| {
            scan = ui.add_enabled(!app.scope_draft.is_empty() && !overlaps && app.scan_job.is_none(),
                visual::command(true, "Scan selected locations")).clicked();
            #[cfg(target_os = "macos")]
            { system = ui.button("Scan entire system").clicked(); }
        });
    });
    app.show_scope = open;
    #[cfg(target_os = "macos")]
    if system {
        app.start_system_scan(ctx);
        return;
    }
    if scan {
        let paths = std::mem::take(&mut app.scope_draft);
        app.scan_locations(ctx, paths);
    }
}

fn location_choice(ui: &mut Ui, draft: &mut Vec<PathBuf>, path: &Path, name: &str) {
    let mut picked = draft.iter().any(|p| p == path);
    if ui
        .checkbox(&mut picked, name)
        .on_hover_text(path.display().to_string())
        .changed()
    {
        if picked {
            draft.push(path.to_owned());
        } else {
            draft.retain(|p| p != path);
        }
    }
}

fn preferences(app: &mut App, ctx: &Context) {
    let mut open = app.show_preferences;
    dialog(ctx, "Preferences", 620.0)
        .vscroll(true)
        .open(&mut open)
        .show(ctx, |ui| {
            if let Some(error) = &app.settings_error {
                ui.label(label(error, SILVER, 11.0));
            }
            ui.horizontal_wrapped(|ui| {
                for (id,name) in [(0,"General"), (1,"Storage"), (2,"Scanning"), (3,"Protection & verification"), (4,"Developer & AI"), (5,"AI assistant"), (6,"Security"), (7,"Stored data"), (8,"About")] {
                    if cfg!(target_os = "macos") || !matches!(id, 0 | 5 | 6) {
                        ui.selectable_value(&mut app.preferences_category, id, name);
                    }
                }
            });
            ui.separator();
            match app.preferences_category {
                #[cfg(target_os = "macos")]
                0 => { menu_bar_preferences(app,ui); return; },
                1 => {
                    ui.label("Volume capacity is shown in decimal GB. Scanned files use binary KiB, MiB and GiB.");
                    #[cfg(target_os = "macos")]
                    ui.weak("Available capacity updates as macOS reports changes. The menu bar shares the same measurements.");
                    if let Some(scan) = app.scan.clone().filter(|_| app.results_current()) { crate::intelligence_view::monitoring(app,ui,&scan); }
                    return;
                }
                #[cfg(target_os = "macos")]
                2 => crate::launch::permissions(app,ui),
                4 => { crate::workspace_view::rules(app,ui); return; }
                #[cfg(target_os = "macos")]
                5 => { crate::launch::ai_connection(app,ui); return; }
                #[cfg(target_os = "macos")]
                6 => { app.security.monitoring_preferences(ui); return; }
                7 => { privacy_panel(app,ui); return; }
                8 => {
                    ui.heading(format!("Open-GDU {}",env!("CARGO_PKG_VERSION")));
                    ui.label(format!("GDU {} · {}",open_gdu::gdu::VERSION,std::env::consts::ARCH));
                    ui.hyperlink_to("Source, installation and releases","https://github.com/datasound-projects/open-gdu");
                    ui.label(format!("License · {}",env!("CARGO_PKG_LICENSE")));
                    return;
                }
                _ => {}
            }
            ui.add_enabled_ui(
                app.settings_error.is_none() && app.dup_job.is_none() && app.scan_job.is_none(),
                |ui| {
                    let mut changed = false;
                    if app.preferences_category == 2 {
                    ui.label(label("Scan performance", WHITE, 14.0));
                    changed |= ui.checkbox(&mut app.settings.sequential, "Sequential scan for rotating drives").changed();
                    if cfg!(target_os = "linux") {
                        changed |= ui
                            .checkbox(
                                &mut app.settings.exclusive,
                                "Use GDU’s exclusive extent metric on Linux",
                            )
                            .changed();
                    }
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut app.settings.scan_cores)
                                .range(0..=128)
                                .prefix("GDU scan cores: "),
                        )
                        .changed();
                    ui.label(label(
                        "Zero allows GDU to use all available cores.",
                        MUTED,
                        11.0,
                    ));
                    } else {
                    ui.heading("Duplicate verification");
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut app.settings.duplicate_mib_per_second)
                                .range(0..=2048)
                                .suffix(" MiB/s duplicate read limit"),
                        )
                        .changed();
                    let mut cpu = if app.settings.duplicate_cpu_percent == 0 {
                        100
                    } else {
                        app.settings.duplicate_cpu_percent
                    };
                    if ui
                        .add(egui::Slider::new(&mut cpu, 5..=100).text("Hashing duty cycle (%)"))
                        .changed()
                    {
                        app.settings.duplicate_cpu_percent = cpu;
                        changed = true;
                    }
                    ui.label(label(
                        "One duplicate worker. A read limit of zero leaves reads uncapped.",
                        MUTED,
                        11.0,
                    ));
                    ui.separator();
                    }
                    ui.label(label("Path rules", WHITE, 14.0));
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut app.settings_path)
                                .hint_text("Absolute path")
                                .desired_width(288.0),
                        );
                        if ui.button("Choose…").clicked()
                            && let Some(p) = rfd::FileDialog::new().pick_folder()
                        {
                            app.settings_path = p.to_string_lossy().into_owned();
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        let raw = PathBuf::from(app.settings_path.trim());
                        let resolve = || platform::canonical(&raw).unwrap_or_else(|_| raw.clone());
                        let valid = raw.is_absolute();
                        if action_button(ui, "Exclude from future scans", valid)
                            .clicked()
                            && !app.settings.exclusions.contains(&resolve())
                        {
                            app.settings.exclusions.push(resolve());
                            changed = true;
                        }
                        if action_button(ui, "Protect from changes", valid).clicked()
                            && !app.settings.protected.contains(&resolve())
                        {
                            app.settings.protected.push(resolve());
                            changed = true;
                        }
                        ui.add(
                            TextEdit::singleline(&mut app.settings_category)
                                .hint_text("New category name")
                                .desired_width(160.0),
                        );
                        if action_button(
                            ui,
                            "Assign category",
                            valid
                                && !app.settings_category.trim().is_empty()
                                && app.settings.categories.len() < 100,
                        )
                        .clicked()
                        {
                            let path = resolve();
                            app.settings.categories.retain(|c| c.prefix != path);
                            app.settings.categories.push(CustomCategory {
                                prefix: path,
                                name: app.settings_category.trim().into(),
                            });
                            changed = true;
                        }
                    });
                    ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                        for (caption, paths) in [
                            ("Excluded", &mut app.settings.exclusions),
                            ("Protected", &mut app.settings.protected),
                        ] {
                            let mut remove = None;
                            for (i, path) in paths.iter().enumerate() {
                                ui.push_id((caption, i), |ui| {
                                    ui.horizontal(|ui| {
                                        if ui.button("×").clicked() {
                                            remove = Some(i);
                                        }
                                        ui.label(label(
                                            format!("{caption} · {}", path.display()),
                                            SILVER,
                                            11.0,
                                        ));
                                    });
                                });
                            }
                            if let Some(i) = remove {
                                paths.remove(i);
                                changed = true;
                            }
                        }
                        let mut remove = None;
                        for (i, rule) in app.settings.categories.iter().enumerate() {
                            ui.push_id(("category", i), |ui| {
                                ui.horizontal(|ui| {
                                    if ui.button("×").clicked() {
                                        remove = Some(i);
                                    }
                                    ui.label(label(
                                        format!("{} · {}", rule.name, rule.prefix.display()),
                                        SILVER,
                                        11.0,
                                    ));
                                });
                            });
                        }
                        if let Some(i) = remove {
                            app.settings.categories.remove(i);
                            changed = true;
                        }
                    });
                    ui.label(label(
                        "Rescan to refresh category rules, exclusions and scan metrics.",
                        MUTED,
                        11.0,
                    ));
                    if changed {
                        app.save_settings();
                    }
                },
            );
        });
    app.show_preferences = open;
}

#[cfg(target_os = "macos")]
fn menu_bar_preferences(app: &mut App, ui: &mut Ui) {
    use open_gdu::model::MenuIndicator;
    egui::CollapsingHeader::new("Menu bar storage monitor").default_open(true).show(ui, |ui| {
        ui.add_enabled_ui(app.settings_error.is_none(), |ui| {
            let settings = &mut app.settings.menu_bar;
            let previous = *settings;
            ui.checkbox(&mut settings.enabled, "Show storage in the menu bar");
            ui.add_enabled_ui(settings.enabled, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Menu bar indicator");
                    egui::ComboBox::from_id_salt("menu-indicator")
                        .selected_text(settings.indicator.label())
                        .show_ui(ui, |ui| {
                            for mode in MenuIndicator::ALL {
                                ui.selectable_value(&mut settings.indicator, mode, mode.label());
                            }
                        });
                });
                ui.checkbox(&mut settings.keep_running, "Keep the monitor running when the window closes");
                ui.horizontal_wrapped(|ui| {
                    ui.label("Low space at or below");
                    ui.add(egui::DragValue::new(&mut settings.warning_gib).range(1..=4096).suffix(" GiB available"));
                });
                ui.checkbox(&mut settings.notify_low_space, "Notify me when space is low");
                ui.checkbox(&mut settings.notify_growth, "Notify me about unusual storage growth");
                if settings.notify_growth {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Notify when occupied space increases by");
                        ui.add(egui::DragValue::new(&mut settings.growth_gib).range(1..=4096).suffix(" GiB"));
                        ui.label("over 24 hours");
                    });
                }
            });
            if previous != *settings {
                app.save_settings();
            }
            let settings = app.settings.menu_bar;
            if settings.enabled && (settings.notify_low_space || settings.notify_growth) {
                if let Some(notifications) = app.security.notifications() {
                    let opted_in = (!previous.notify_low_space && settings.notify_low_space)
                        || (!previous.notify_growth && settings.notify_growth);
                    if opted_in {
                        notifications.authorize();
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.label(label(notifications.caption(), MUTED, 11.0));
                        if notifications.requestable() && ui.button("Allow macOS notifications…").clicked() {
                            notifications.authorize();
                        }
                    });
                } else {
                    ui.label(label("Native notifications require the installed macOS app.", MUTED, 11.0));
                }
            }
            if !app.menu_bar.monitor_error.is_empty() {
                ui.label(label(&app.menu_bar.monitor_error, SILVER, 11.0));
            }
            if let Some(status) = crate::menu_bar::login_status() {
                let enabled = matches!(status, 1 | 2);
                if ui.button(if enabled { "Remove from Login Items" } else { "Open at login…" }).clicked() {
                    app.menu_bar.login_error = crate::menu_bar::set_login(!enabled).err().unwrap_or_default();
                }
                if status == 2 {
                    ui.label(label("Review Open-GDU in macOS Login Items to approve the request.", MUTED, 11.0));
                }
                if !app.menu_bar.login_error.is_empty() {
                    ui.label(label(&app.menu_bar.login_error, SILVER, 11.0));
                }
            }
            ui.label(label("Uses the same live volume measurement as Overview. Workspace totals come from the last completed scan.", MUTED, 11.0));
        });
    });
}

fn privacy_panel(app: &mut App, ui: &mut Ui) {
    use open_gdu::history::StoredData;
    egui::CollapsingHeader::new("Privacy and stored data").default_open(true).show(ui, |ui| {
        ui.label("Saved scans, removal history and optional fingerprints stay on this Mac. ChatGPT receives information only after you review a request.");
        let idle = app.stored_data_idle();
        let settings_ready = app.settings_error.is_none();
        ui.add_enabled_ui(idle && settings_ready, |ui| {
            let retention = &mut app.settings.retention;
            let mut changed = ui.checkbox(&mut retention.remember_cleanup_queue, "Remember cleanup basket between launches").changed();
            changed |= ui.checkbox(&mut retention.cache_fingerprints, "Cache duplicate fingerprints").changed();
            ui.horizontal_wrapped(|ui| {
                changed |= ui.add(egui::DragValue::new(&mut retention.snapshot_limit).range(1..=100).prefix("Saved scan limit ")).changed();
                changed |= ui.add(egui::DragValue::new(&mut retention.journal_entries).range(32..=4096).prefix("Keep recent removal records ")).changed();
            });
            if changed { app.save_settings(); }
        });
        ui.label(label("The latest scan and saved history each have a 1 GiB limit. Clearing saved scans removes both.", MUTED, 11.0));
        ui.add_enabled_ui(idle, |ui| {
            ui.horizontal_wrapped(|ui| {
                for kind in [StoredData::Scans, StoredData::Journal, StoredData::Fingerprints, StoredData::Basket] {
                    if ui.button(format!("Clear {}…", kind.name().to_lowercase())).clicked() {
                        app.privacy_confirmation = Some(kind);
                    }
                }
            });
        });
    });
    let Some(kind) = app.privacy_confirmation else {
        return;
    };
    let mut confirmed = false;
    let mut cancelled = false;
    let modal = egui::Modal::new(WidgetId::unique("clear-local-state"))
        .frame(visual::surface(PANEL))
        .show(ui.ctx(), |ui| {
            ui.heading(format!("Clear {}?", kind.name().to_lowercase()));
            ui.label("This removes Open-GDU’s stored records for this category from this Mac.");
            ui.horizontal(|ui| {
                confirmed = ui
                    .add_enabled(
                        app.stored_data_idle(),
                        visual::destructive("Clear stored records"),
                    )
                    .clicked();
                cancelled = ui.button("Cancel").clicked();
            });
        });
    if confirmed {
        app.clear_stored_data(ui.ctx(), kind);
    }
    if confirmed || cancelled || modal.should_close() {
        app.privacy_confirmation = None;
    }
}

fn coverage(app: &mut App, ctx: &Context, scan: &Scan) {
    let mut open = app.show_coverage;
    #[cfg(target_os = "macos")]
    let mut review_access = false;
    #[cfg(not(target_os = "macos"))]
    let review_access = false;
    let index = &scan.index;
    dialog(ctx, "Scan coverage", 670.0).open(&mut open).show(ctx, |ui| {
        section(ui, "Indexed locations", &format!("{} entries · {:.2}s end to end · GDU {} · scan {:.2}s · classification {:.2}s", commas(index.nodes.len()), scan.duration.as_secs_f64(), open_gdu::gdu::VERSION, scan.engine_time.as_secs_f64(), scan.classification_time.as_secs_f64()));
        ui.label(format!("{} GDU allocated · {} apparent · {} reported shared", size(index.summary.allocated), size(index.summary.apparent), size(index.summary.reported_shared)));
        ui.label(format!("{} direct GDU cleanup matches", commas(index.matches.len())));
        ScrollArea::vertical().id_salt("coverage-roots").max_height(90.0).show(ui, |ui| {
            for root in &scan.roots {
                let display = root.display().to_string();
                line(ui, &display, SILVER, 11.0).on_hover_text(display);
            }
        });
        if !scan.drives.is_empty() { ui.collapsing("Volume capacity and scan selection", |ui| {
            for d in &scan.drives {
                let label_text = if scan.roots.iter().any(|p| platform::beneath(p, &d.mount)) { "Contains a selected root" } else { "No directly selected root" };
                ui.label(label(format!("{} · {} free of {} · {label_text}", d.mount.display(), open_gdu::model::disk_gb(d.free), open_gdu::model::disk_gb(d.total)), MUTED, 11.0));
            }
        }); }
        ui.separator();
        #[cfg(target_os = "macos")]
        if ui.button("Review scan access…").clicked() { app.scan_access.review(ctx); review_access = true; }
        ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
            for warning in &scan.warnings { ui.label(label(warning, WHITE, 11.0)); }
            if scan.no_delete { ui.label("GDU policy disables changes or could not be verified."); }
            if index.summary.errors.is_empty() { ui.label(label("GDU exported no directory read errors for the selected locations.", MUTED, 11.0)); }
            else {
                visual::notice(ui, "Some directories could not be read", "The scan completed. Its totals cover the locations GDU could read. Individual folders can remain restricted even with Full Disk Access.");
                ui.label(counted(index.summary.errors.len(), "directory reported a read error", "directories reported read errors"));
                ScrollArea::vertical().id_salt("coverage-errors").max_height(210.0)
                    .show_rows(ui, 18.0, index.summary.errors.len(), |ui, rows| {
                        for &id in &index.summary.errors[rows] {
                            let path = index.path(id).to_string_lossy().escape_debug().to_string();
                            ui.allocate_ui_with_layout(vec2(ui.available_width(), 18.0), Layout::left_to_right(Align::Center), |ui| {
                                line(ui, &path, SILVER, 11.0).on_hover_text(path);
                            });
                        }
                    });
            }
            if let Some(report) = &app.dup {
                ui.separator();
                ui.label(format!("Duplicate verification skipped {} protected or inaccessible candidates and {} hard-linked paths.", report.skipped, report.hard_links));
                for example in &report.examples { ui.label(label(example, MUTED, 11.0)); }
            }
        });
    });
    app.show_coverage = open && !review_access;
}
