#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(target_os = "macos")]
#[path = "scan_access_ui.rs"]
mod access;
mod age_plot;
mod app;
#[cfg(target_os = "macos")]
mod assistant;
mod charts;
mod duplicate_view;
mod intelligence_view;
mod launch;
#[cfg(target_os = "macos")]
mod live_capacity;
#[cfg(target_os = "macos")]
mod menu_bar;
#[cfg(target_os = "macos")]
mod preview_window;
mod rescue_view;
#[cfg(target_os = "macos")]
mod security_inbox_view;
#[cfg(target_os = "macos")]
mod security_notifications;
#[cfg(target_os = "macos")]
mod security_view;
mod selection;
#[cfg(all(target_os = "macos", feature = "sidebar-preview"))]
mod sidebar_preview;
mod views;
mod visual;
mod workspace_view;

use app::{App, View};
use eframe::egui;
use open_gdu::{gdu, model::Settings};
use std::{path::PathBuf, sync::atomic::AtomicBool};

fn main() -> eframe::Result {
    let mut args = std::env::args_os().skip(1);
    let mut roots = Vec::new();
    let mut benchmark = false;
    let mut scan_system = false;
    let mut capture = None;
    let mut capture_manual = false;
    let mut capture_size = None;
    let mut view = View::Overview;
    let mut show_growth = false;
    while let Some(arg) = args.next() {
        if arg == "--benchmark" {
            benchmark = true;
        } else if arg == "--scan-system" {
            scan_system = true;
        } else if arg == "--capture-frame" {
            capture = args.next().map(PathBuf::from);
        } else if arg == "--capture-manual" {
            capture_manual = true;
        } else if arg == "--capture-size" {
            capture_size = args.next().and_then(|size| {
                let text = size.to_str()?;
                let (width, height) = text.split_once('x')?;
                let width = width.parse::<u16>().ok()?.clamp(840, 2400);
                let height = height.parse::<u16>().ok()?.clamp(620, 1500);
                Some([f32::from(width), f32::from(height)])
            });
        } else if arg == "--view" {
            if let Some(next) = args.next() {
                show_growth = next == "growth";
                view = if next == "workspace" {
                    View::Workspace
                } else {
                    View::ALL
                        .into_iter()
                        .find(|v| next == v.slug())
                        .unwrap_or(View::Overview)
                };
            }
        } else if arg == "--version" {
            let suffix = if cfg!(all(target_os = "macos", feature = "sidebar-preview")) {
                " (sidebar preview)"
            } else {
                ""
            };
            println!("open-gdu {}{suffix}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        } else if arg == "--help" {
            let views = View::ALL.map(View::slug).join("|");
            println!(
                "open-gdu [--view {views}|growth|workspace] [DIRECTORY ...]\nopen-gdu --benchmark DIRECTORY\nopen-gdu [--benchmark] --scan-system  (macOS)\nopen-gdu --capture-frame OUTPUT.png [--capture-size WIDTHxHEIGHT] [--capture-manual (F9)]"
            );
            return Ok(());
        } else {
            roots.push(PathBuf::from(arg));
        }
    }
    if scan_system && (!cfg!(target_os = "macos") || !roots.is_empty()) {
        eprintln!("Use --scan-system on macOS without directory arguments.");
        std::process::exit(2);
    }
    if benchmark {
        let cancel = AtomicBool::new(false);
        let settings = Settings::default();
        let measured = if scan_system {
            gdu::scan_system(settings, &cancel, |_| {})
        } else {
            gdu::scan(roots, settings, &cancel, |_| {})
        };
        match measured {
            Ok(scan) => {
                println!(
                    "gdu_seconds,indexed_seconds,items,allocated_bytes,apparent_bytes,read_errors,classification_seconds,cleanup_matches,roots,uncertain_entries"
                );
                println!(
                    "{:.3},{:.3},{},{},{},{},{:.3},{},{},{}",
                    scan.engine_time.as_secs_f64(),
                    scan.duration.as_secs_f64(),
                    scan.index.nodes.len(),
                    scan.index.summary.allocated,
                    scan.index.summary.apparent,
                    scan.index.summary.errors.len(),
                    scan.classification_time.as_secs_f64(),
                    scan.index.matches.len(),
                    scan.roots.len(),
                    scan.index.summary.uncertain_entries
                );
            }
            Err(e) => {
                eprintln!("{e:#}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    let viewport_size = capture
        .as_ref()
        .and(capture_size)
        .unwrap_or([1260.0, 820.0]);
    #[cfg(all(target_os = "macos", feature = "sidebar-preview"))]
    let sidebar =
        std::env::var_os("OPEN_GDU_SIDEBAR").as_deref() == Some(std::ffi::OsStr::new("1"));
    let minimum_size = [840.0, 620.0];
    #[cfg(all(target_os = "macos", feature = "sidebar-preview"))]
    let minimum_size = if sidebar {
        [390.0, 460.0]
    } else {
        minimum_size
    };
    let viewport = egui::ViewportBuilder::default()
        .with_title("open-gdu")
        .with_inner_size(viewport_size)
        .with_min_inner_size(minimum_size);
    #[cfg(all(target_os = "macos", feature = "sidebar-preview"))]
    let viewport = if sidebar && std::env::var_os("OPEN_GDU_SIDEBAR_CHECK").is_some() {
        viewport.with_active(false).with_visible(false)
    } else {
        viewport
    };
    let options = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        "open-gdu",
        options,
        Box::new(move |cc| {
            #[cfg(all(target_os = "macos", feature = "sidebar-preview"))]
            if sidebar {
                sidebar_preview::attach(&cc.egui_ctx);
            }
            let mut app = App::new(&cc.egui_ctx, roots, view, capture);
            #[cfg(target_os = "macos")]
            if scan_system {
                app.system_scope = true;
                app.start_system_scan(&cc.egui_ctx);
            }
            if !scan_system {
                app.restore_last_scan(&cc.egui_ctx);
            }
            app.show_snapshot = show_growth;
            if capture_manual {
                app.wait_for_capture_key();
            }
            Ok(Box::new(app))
        }),
    )
}
