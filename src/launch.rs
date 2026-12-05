use crate::{
    app::{App, Job, label},
    charts::{BRIGHT, EDGE, GREEN, MUTED, PANEL, SILVER, WHITE},
    views, visual,
};
use eframe::egui::{self, Align, Align2, Button, FontId, Layout, ScrollArea, Stroke, Ui, vec2};
use open_gdu::gdu::{Scan, ScanProgress};
use std::time::Duration;

fn centered_page(
    ui: &mut Ui,
    id: &'static str,
    width: f32,
    content_height: f32,
    add: impl FnOnce(&mut Ui),
) {
    let top = ((ui.available_height() - content_height) * 0.37).max(10.0);
    ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let width = ui.available_width().min(width);
            ui.add_space(top);
            ui.vertical_centered(|ui| visual::pane(ui, width, add));
        });
}

#[cfg(target_os = "macos")]
pub(crate) fn onboarding(app: &mut App, ui: &mut Ui) {
    centered_page(ui, "setup", 580.0, 430.0, |ui| {
        ui.spacing_mut().item_spacing.y = 9.0;
        ui.heading(label("Set up Open-GDU", WHITE, 29.0));
        ui.label(label(
            "Set disk access for scanning. You can connect the assistant now or later in Preferences.",
            MUTED,
            13.0,
        ));
        ui.add_space(7.0);
        visual::full_card(ui, |ui| permissions(app, ui));
        visual::full_card(ui, |ui| ai_connection(app, ui));
        if let Some(error) = &app.setup_error {
            ui.label(label(error, crate::charts::AMBER, 12.0));
            if ui
                .button("Continue for this launch")
                .on_hover_text("Setup will appear again if it could not be saved.")
                .clicked()
            {
                app.continue_setup_this_session(ui.ctx());
            }
        }
        ui.add_space(4.0);
        let next = if app.system_scope || !app.roots.is_empty() {
            "Continue and start requested scan"
        } else {
            "Continue to scan selection"
        };
        if ui.add(visual::command(true, next)).clicked() {
            app.finish_setup(ui.ctx());
        }
    });
}

#[cfg(target_os = "macos")]
pub(crate) fn permissions(app: &mut App, ui: &mut Ui) {
    use open_gdu::scan_access::Access;
    let report = app.scan_access.report;
    ui.label(label("Full Disk Access", WHITE, 16.0).strong());
    ui.label(label("Allows the app and scanner to read protected folders. You can also scan with limited access.", SILVER, 12.0));
    for (name, access) in [("Open-GDU", report.app), ("GDU scanner", report.helper)] {
        let (value, color) = if app.scan_access.checking() {
            ("Checking…", MUTED)
        } else {
            match access {
                Access::Verified => ("Verified", GREEN),
                Access::Restricted => ("Restricted", crate::charts::AMBER),
                Access::Unknown => ("Unverified", MUTED),
            }
        };
        ui.horizontal(|ui| {
            ui.label(label(name, SILVER, 12.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(label(value, color, 12.0))
            });
        });
    }
    if report.status() == Access::Unknown
        && app.scan_access.last_known == Access::Verified
        && !app.scan_access.checking()
    {
        ui.label(label(
            "Previously verified. The current check is inconclusive.",
            MUTED,
            11.5,
        ));
    }
    let verified = report.status() == Access::Verified;
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!app.scan_access.checking(), Button::new("Recheck access"))
            .clicked()
        {
            app.scan_access.refresh(ui.ctx());
        }
        let title = if verified {
            "Open Full Disk Access"
        } else {
            "Grant All Permissions"
        };
        if ui.add(visual::command(!verified, title)).clicked()
            && app.scan_access.open_settings(ui.ctx()).is_err()
        {
            app.status = "Open System Settings → Privacy & Security → Full Disk Access.".into();
        }
    });
    let hint = if verified {
        "Both processes can read the sample locations. Individual folders may have additional restrictions."
    } else {
        "In System Settings, enable open-gdu under Full Disk Access. Access is checked again when you return."
    };
    ui.label(label(hint, MUTED, 11.5));
}

#[cfg(target_os = "macos")]
pub(crate) fn ai_connection(app: &mut App, ui: &mut Ui) {
    let (status, color) = app.assistant.connection_status();
    ui.horizontal_wrapped(|ui| {
        ui.label(label("AI Assistant", WHITE, 16.0).strong());
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(label(status, color, 12.0))
        });
    });
    ui.label(label(
        "Optional. Connect ChatGPT for help interpreting your storage.",
        SILVER,
        12.0,
    ));
    app.assistant.connection_controls(ui);
}

pub(crate) fn selection(app: &mut App, ui: &mut Ui) {
    centered_page(ui, "scan-selection", 620.0, 350.0, |ui| {
        ui.spacing_mut().item_spacing.y = 9.0;
        ui.heading(label("Scan your storage", WHITE, 28.0));
        #[cfg(target_os = "macos")]
        if let Some(v) = app
            .capacity
            .as_ref()
            .and_then(|m| m.select(std::path::Path::new("/"), None))
        {
            use open_gdu::model::disk_gb;
            ui.label(label(
                format!(
                    "Startup disk · {} available of {}",
                    disk_gb(v.available),
                    disk_gb(v.total)
                ),
                MUTED,
                12.0,
            ));
        }
        ui.add_space(6.0);
        if app.scan_error.is_some() {
            visual::full_card(ui, |ui| views::scan_failure(ui, app, false));
        }
        #[cfg(target_os = "macos")]
        {
            let checking = app.scan_access.checking_scan();
            if ui
                .add_enabled_ui(!checking, |ui| {
                    scope_button(
                        ui,
                        "Scan Entire System",
                        "All accessible local volumes on this Mac.",
                    )
                })
                .inner
                .clicked()
            {
                app.start_system_scan(ui.ctx());
            }
            if checking {
                ui.label(label("Checking disk access…", MUTED, 12.0));
            }
        }
        if scope_button(
            ui,
            "Scan Selected Locations",
            "Choose drives, volumes or common locations.",
        )
        .clicked()
        {
            app.open_scope(ui.ctx());
        }
        if scope_button(
            ui,
            "Scan Specific Folders",
            "Pick one or more folders in the file picker.",
        )
        .clicked()
        {
            views::scan_chosen_folders(app, ui.ctx());
        }
        if !app.snapshots.is_empty() && ui.button("Open saved scan history").clicked() {
            app.show_snapshot = true;
        }
    });
}

fn scope_button(ui: &mut Ui, title: &str, description: &str) -> egui::Response {
    let mut text = egui::text::LayoutJob::default();
    text.append(
        title,
        0.0,
        egui::TextFormat::simple(FontId::monospace(16.0), WHITE),
    );
    text.append(
        &format!("\n{description}"),
        0.0,
        egui::TextFormat::simple(FontId::monospace(12.0), SILVER),
    );
    let button = Button::new(text)
        .right_text(label("›", GREEN, 20.0))
        .fill(PANEL)
        .min_size(vec2(ui.available_width(), 68.0))
        .stroke(Stroke::new(1.0, EDGE));
    let response = ui
        .scope(|ui| {
            ui.spacing_mut().button_padding.x = 16.0;
            ui.add(button)
        })
        .inner;
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), title));
    response.on_hover_text(description)
}

pub(crate) fn loading(ui: &mut Ui, job: &Job<Scan, ScanProgress>) {
    let elapsed = job.started.elapsed();
    let p = &job.label;
    let cancelling = job.cancelling();
    centered_page(ui, "active-scan", 700.0, 340.0, |ui| {
        visual::full_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(label(
                    if cancelling {
                        "Cancelling scan…"
                    } else {
                        p.stage.title()
                    },
                    WHITE,
                    17.0,
                ));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let seconds = elapsed.as_secs();
                    ui.label(label(
                        format!("{}:{:02} elapsed", seconds / 60, seconds % 60),
                        MUTED,
                        12.0,
                    ));
                });
            });
            if let Some(count) = p.discovered {
                ui.label(label(
                    format!(
                        "{} files and folders discovered",
                        views::commas(count as usize)
                    ),
                    SILVER,
                    13.0,
                ));
            }
            if let Some(path) = &p.location {
                let root = path.display().to_string();
                let location = if p.locations > 1 {
                    format!("Location {} of {} · {root}", p.location_number, p.locations)
                } else {
                    format!("Location · {root}")
                };
                visual::line(ui, &location, MUTED, 12.0).on_hover_text(root);
            }
        });
        ui.add_space(48.0);
        ui.vertical_centered(|ui| {
            let t = elapsed.as_secs_f32() % 18.0;
            let animate = !cancelling
                && t < 3.2
                && ui.is_visible()
                && ui.input(|i| {
                    i.viewport().minimized != Some(true) && i.viewport().focused != Some(false)
                })
                && !reduce_motion();
            loading_message(ui, t, animate);
            ui.add_space(5.0);
            ui.label(label("This may take a few minutes.", MUTED, 13.0));
            if animate {
                ui.ctx().request_repaint_after(Duration::from_millis(50));
            }
        });
    });
    ui.ctx().request_repaint_after(Duration::from_secs(1));
}

fn reduce_motion() -> bool {
    #[cfg(target_os = "macos")]
    {
        objc2_app_kit::NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

const MESSAGE: &str = "Sit Back & Relax";

fn loading_message(ui: &mut Ui, elapsed: f32, animate: bool) {
    let points = (ui.available_width() / 11.0).clamp(18.0, 43.0);
    let response = ui.label(label(MESSAGE, GREEN, points));
    if !animate {
        return;
    }
    let width = response.rect.width() / MESSAGE.len() as f32;
    let height = response.rect.height() * 0.68;
    let origin = response.rect.left_center() - vec2(0.0, height * 0.5);
    let symbols = [";", "/", "{", "}", ":", "=", "+"];
    for (i, letter) in MESSAGE.bytes().enumerate() {
        let phase = (elapsed - i as f32 * 0.135) / 0.94;
        if !(0.0..1.0).contains(&phase) || letter == b' ' {
            continue;
        }
        // Fragments follow the strokes of each letter, then settle into the
        // underlying monospace glyph. Only the current few letters are painted.
        let mask = glyph_strokes(letter);
        let intensity = (phase * std::f32::consts::PI).sin();
        let tint = BRIGHT.gamma_multiply(intensity * 0.77);
        for (row, bits) in mask.into_iter().enumerate() {
            for col in 0..5 {
                if bits & (16 >> col) == 0 {
                    continue;
                }
                let seed = i * 13 + row * 5 + col;
                let drift = (1.0 - phase).powi(2);
                let x = width * (i as f32 + 0.14 + col as f32 * 0.17);
                let y = height * (row as f32 + 0.5) / 7.0;
                let pos =
                    origin + vec2(x + (seed % 9) as f32 * drift - 4.0 * drift, y + 8.0 * drift);
                ui.painter().text(
                    pos,
                    Align2::CENTER_CENTER,
                    symbols[seed % symbols.len()],
                    FontId::monospace((points * 0.135).max(3.0)),
                    tint,
                );
            }
        }
    }
}

fn glyph_strokes(c: u8) -> [u8; 7] {
    match c {
        b'S' => [14, 17, 16, 14, 1, 17, 14],
        b'i' => [4, 0, 12, 4, 4, 4, 14],
        b't' => [4, 4, 14, 4, 4, 4, 3],
        b'B' => [30, 17, 17, 30, 17, 17, 30],
        b'a' => [0, 0, 14, 1, 15, 17, 15],
        b'c' => [0, 0, 14, 17, 16, 17, 14],
        b'k' => [16, 16, 18, 20, 24, 20, 18],
        b'&' => [12, 18, 20, 8, 21, 18, 13],
        b'R' => [30, 17, 17, 30, 20, 18, 17],
        b'e' => [0, 0, 14, 17, 31, 16, 14],
        b'l' => [12, 4, 4, 4, 4, 4, 14],
        b'x' => [0, 0, 17, 10, 4, 10, 17],
        _ => [0; 7],
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::app::View;
    use eframe::egui::{Context, Event, FullOutput, Pos2, Rect, Vec2};
    use std::{fs, process::Command, time::Instant};

    fn render(app: &mut App, ctx: &Context, size: Vec2, events: Vec<Event>) -> FullOutput {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                events,
                ..Default::default()
            },
            |ui| views::render(app, ui),
        )
    }

    fn text_rect(output: &FullOutput, text: &str) -> Option<Rect> {
        output.shapes.iter().find_map(|shape| {
            if let egui::Shape::Text(t) = &shape.shape
                && t.galley.job.text.contains(text)
                && shape.clip_rect.contains_rect(t.visual_bounding_rect())
            {
                Some(t.visual_bounding_rect())
            } else {
                None
            }
        })
    }

    fn click(app: &mut App, ctx: &Context, size: Vec2, pos: Pos2) {
        for pressed in [true, false] {
            render(
                app,
                ctx,
                size,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    #[test]
    fn unreadable_basket_offers_recovery_before_showing_an_empty_state() {
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![], View::Cleanup, None);
        app.setup_pending = false;
        app.history_ready(&ctx);
        crate::app::navigation_tests::wait(&mut app, &ctx, 1100.0, App::stored_data_idle);
        app.first_scan = false;
        app.cleanup_review.basket = Default::default();
        app.cleanup_review.save_error = Some("Could not read the saved cleanup basket".into());
        let size = Vec2::new(1100.0, 800.0);
        let _ = render(&mut app, &ctx, size, vec![]);
        let frame = render(&mut app, &ctx, size, vec![]);
        assert!(text_rect(&frame, "Retry basket storage").is_some());
        assert!(text_rect(&frame, "Your Cleanup Basket is empty").is_none());
        app.cleanup_review.save_error = None;
        let frame = render(&mut app, &ctx, size, vec![]);
        assert!(text_rect(&frame, "Your Cleanup Basket is empty").is_some());
    }

    #[test]
    fn explore_routes_suggestions_and_duplicates_from_the_same_scan() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        fs::write(root.join("fixture.txt"), b"fixture").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Explore, None);
        crate::app::navigation_tests::wait(&mut app, &ctx, 1120.0, App::results_current);
        let size = Vec2::new(1120.0, 800.0);
        let scan = app.scan.clone().unwrap();
        for (caption, view) in [
            ("Suggestions", View::Suggestions),
            ("Verified Duplicates", View::Duplicates),
        ] {
            let _ = render(&mut app, &ctx, size, vec![]);
            let frame = render(&mut app, &ctx, size, vec![]);
            let button = text_rect(&frame, caption).expect("Explore tab").center();
            click(&mut app, &ctx, size, button);
            assert!(app.view == view);
            assert!(std::sync::Arc::ptr_eq(app.scan.as_ref().unwrap(), &scan));
        }
        app.change_view(View::Cleanup, &ctx);
        let _ = render(&mut app, &ctx, size, vec![]);
        let frame = render(&mut app, &ctx, size, vec![]);
        assert!(text_rect(&frame, "Verified Duplicates").is_none());
        let basket = text_rect(&frame, "Cleanup Basket").expect("basket navigation");
        let action = text_rect(&frame, "Select all")
            .or_else(|| text_rect(&frame, "Your Cleanup Basket is empty"))
            .expect("basket content");
        assert!(basket.left() < action.left());
    }

    #[test]
    fn verified_access_keeps_settings_and_manual_recheck_available() {
        use open_gdu::scan_access::{Access, Report};
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![], View::Overview, None);
        let until = Instant::now() + Duration::from_secs(5);
        while app.scan_access.checking() && Instant::now() < until {
            app.scan_access.tick(&ctx, true);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!app.scan_access.checking());
        app.scan_access.report = Report {
            app: Access::Verified,
            helper: Access::Verified,
        };
        let draw = |app: &mut App, events| {
            ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| permissions(app, ui),
            )
        };
        let _ = draw(&mut app, vec![]);
        let frame = draw(&mut app, vec![]);
        assert!(text_rect(&frame, "Open Full Disk Access").is_some());
        let pos = text_rect(&frame, "Recheck access").unwrap().center();
        for pressed in [true, false] {
            let _ = draw(
                &mut app,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert!(app.scan_access.checking());
        assert!(!app.scan_access.requested());
    }

    #[test]
    fn application_multiselect_queues_only_visible_bundles_with_locations() {
        use crate::app::navigation_tests::wait;
        use open_gdu::inventory::Application;
        let temp = tempfile::tempdir().unwrap();
        let paths: Vec<_> = ["First.app", "Second.app"]
            .map(|name| temp.path().join(name))
            .into();
        for path in &paths {
            fs::create_dir(path).unwrap();
        }
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![temp.path().to_owned()], View::Explore, None);
        wait(&mut app, &ctx, 1120., App::results_current);
        app.history_ready(&ctx);
        app.view = View::Applications;
        app.inventory = Some(
            paths
                .iter()
                .map(|p| Application {
                    name: p.file_name().unwrap().to_string_lossy().into(),
                    location: Some(p.clone()),
                    ..Default::default()
                })
                .chain([Application {
                    name: "Unlocated".into(),
                    ..Default::default()
                }])
                .collect(),
        );
        app.app_rows_dirty = true;
        let size = vec2(1120., 760.);
        for caption in ["Select all shown", "Add to cleanup (2)"] {
            let frame = render(&mut app, &ctx, size, vec![]);
            click(
                &mut app,
                &ctx,
                size,
                text_rect(&frame, caption).expect(caption).center(),
            );
        }
        wait(&mut app, &ctx, 1120., |app| {
            paths
                .iter()
                .all(|p| app.cleanup_review.basket.get(p).is_some())
        });
        assert!(paths.iter().all(|p| p.is_dir()));
        assert!(app.cleanup_review.checked.is_empty());
    }

    #[test]
    fn first_launch_and_update_use_isolated_profiles() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let home = dir.join("home");
        fs::create_dir_all(&home).unwrap();
        for phase in ["new", "interrupted", "completed", "cli"] {
            let profile = if phase == "cli" {
                dir.join("cli")
            } else {
                dir.join("profile")
            };
            let run = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "launch::tests::first_launch_child",
                    "--nocapture",
                ])
                .env("OPEN_GDU_LAUNCH_TEST", phase)
                .env("OPEN_GDU_DATA", profile)
                .env("HOME", &home)
                .output()
                .unwrap();
            assert!(
                run.status.success(),
                "{phase}: {} {}",
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            );
        }
    }

    #[test]
    fn first_launch_child() {
        let Ok(phase) = std::env::var("OPEN_GDU_LAUNCH_TEST") else {
            return;
        };
        let ctx = Context::default();
        let roots = if phase == "cli" {
            vec![dirs::home_dir().unwrap()]
        } else {
            vec![]
        };
        let mut app = App::new(&ctx, roots, View::Overview, None);
        assert!(app.scan_job.is_none());
        assert_eq!(app.setup_pending, phase != "completed");
        if phase == "cli" {
            app.start_scan(&ctx);
            assert!(app.scan_job.is_none());
            app.finish_setup(&ctx);
            assert!(app.scan_job.is_some());
            return;
        }
        for size in [vec2(840.0, 620.0), vec2(1260.0, 820.0)] {
            render(&mut app, &ctx, size, vec![]);
            let frame = render(&mut app, &ctx, size, vec![]);
            let ai = text_rect(&frame, "AI Assistant").unwrap();
            assert!(ai.right() > size.x - 100.0 && ai.center().y < 48.0);
            if app.setup_pending {
                for label in [
                    "Set up Open-GDU",
                    "Full Disk Access",
                    "GDU scanner",
                    "Connect AI",
                    "Continue to scan selection",
                ] {
                    assert!(text_rect(&frame, label).is_some(), "{label} {size}");
                }
                assert!(text_rect(&frame, "Scan Entire System").is_none());
                app.open_scope(&ctx);
                assert!(!app.show_scope);
            }
        }
        if phase == "new" {
            return;
        }
        let size = vec2(840.0, 620.0);
        render(&mut app, &ctx, size, vec![]);
        let frame = render(&mut app, &ctx, size, vec![]);
        if phase == "interrupted" {
            click(
                &mut app,
                &ctx,
                size,
                text_rect(&frame, "Continue to scan selection")
                    .unwrap()
                    .center(),
            );
            assert!(!app.setup_pending);
        }
        let frame = render(&mut app, &ctx, size, vec![]);
        for label in [
            "Scan Entire System",
            "Scan Selected Locations",
            "Scan Specific Folders",
        ] {
            assert!(text_rect(&frame, label).is_some(), "{label}");
        }
        click(
            &mut app,
            &ctx,
            size,
            text_rect(&frame, "Scan Selected Locations")
                .unwrap()
                .center(),
        );
        assert!(app.show_scope && app.scan_job.is_none());
        app.scope_draft.push(dirs::home_dir().unwrap());
        app.show_scope = false;
        assert!(app.roots.is_empty());
        app.open_scope(&ctx);
        assert!(app.scope_draft.is_empty());
        assert!(app.scan_job.is_none());
    }

    #[test]
    fn assistant_stays_at_the_top_right_across_pages_and_scans() {
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        app.setup_pending = false;
        for size in [vec2(840.0, 620.0), vec2(1440.0, 900.0)] {
            for view in View::ALL {
                app.view = view;
                render(&mut app, &ctx, size, vec![]);
                let frame = render(&mut app, &ctx, size, vec![]);
                assert!(
                    text_rect(&frame, "AI Assistant")
                        .is_some_and(|r| r.right() > size.x - 100.0 && r.center().y < 48.0),
                    "{}",
                    view.name()
                );
            }
        }
        app.view = View::Overview;
        app.scan_job = Some(Job::reporting(
            &ctx,
            "Fixture scan",
            ScanProgress::new(open_gdu::gdu::Stage::Scanning),
            |cancel, _| {
                while !cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err("Cancelled".into())
            },
        ));
        let size = vec2(840.0, 620.0);
        render(&mut app, &ctx, size, vec![]);
        let frame = render(&mut app, &ctx, size, vec![]);
        for label in [
            "Cancel scan",
            "Discovering files and folders",
            MESSAGE,
            "This may take a few minutes.",
        ] {
            assert!(text_rect(&frame, label).is_some(), "{label}");
        }
        let ai = text_rect(&frame, "AI Assistant").unwrap().center();
        click(&mut app, &ctx, size, ai);
        assert!(app.assistant.expanded());
        assert!(!app.scan_job.as_ref().unwrap().cancelling());
        click(&mut app, &ctx, size, ai);
        assert!(!app.assistant.expanded());
        let frame = render(&mut app, &ctx, size, vec![]);
        click(
            &mut app,
            &ctx,
            size,
            text_rect(&frame, "Cancel scan").unwrap().center(),
        );
        assert!(app.scan_job.as_ref().unwrap().cancelling());
    }

    #[test]
    fn motion_frame_cost_and_static_rendering() {
        let ctx = Context::default();
        let mut times = Vec::new();
        let mut max_vertices = 0;
        for i in 0..66 {
            let started = Instant::now();
            let output = ctx.run_ui(egui::RawInput::default(), |ui| {
                loading_message(ui, i as f32 * 0.05, i < 64)
            });
            assert!(text_rect(&output, MESSAGE).is_some());
            let shapes = output.shapes.len();
            let mesh = ctx.tessellate(output.shapes, output.pixels_per_point);
            let vertices: usize = mesh
                .iter()
                .map(|c| match &c.primitive {
                    egui::epaint::Primitive::Mesh(m) => m.vertices.len(),
                    _ => 0,
                })
                .sum();
            if i > 0 {
                times.push(started.elapsed().as_micros());
            }
            max_vertices = max_vertices.max(vertices);
            if i >= 64 {
                assert!(shapes < 6);
            }
        }
        times.sort_unstable();
        println!(
            "Loading text layout and tessellation: p95 {} µs, at most {max_vertices} vertices",
            times[times.len() * 95 / 100]
        );
        assert!(max_vertices < 1800);
    }
}
