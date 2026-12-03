#[cfg(target_os = "macos")]
use crate::app::{Job, message};
use crate::{
    app::{App, label},
    charts::{AMBER, EDGE, GREEN, MUTED, SILVER, WHITE},
    visual::{dialog, full_card, line, notice},
};
use eframe::egui::{self, Context, ScrollArea, Ui, pos2, vec2};
#[cfg(target_os = "macos")]
use open_gdu::workspace;
use open_gdu::{
    gdu::Scan,
    growth,
    history::{Changes, EventKind, Snapshot},
    model::{Id, Index, date, signed_size, size},
};
use std::path::Path;

#[derive(Default)]
pub struct Intelligence {
    pub history_to: Option<usize>,
    volume_row: usize,
    timeline_metric: Option<TimelineMetric>,
    application_search: String,
    critical_gib: u64,
    pub(crate) catalog: crate::workspace_view::State,
    #[cfg(target_os = "macos")]
    monitor: Option<Monitor>,
    #[cfg(target_os = "macos")]
    monitor_notice: String,
    #[cfg(target_os = "macos")]
    docker_job: Option<Job<workspace::docker::Usage>>,
    #[cfg(target_os = "macos")]
    docker: Option<Result<workspace::docker::Usage, String>>,
    #[cfg(target_os = "macos")]
    docker_group: usize,
}

#[derive(Clone, PartialEq, Eq)]
enum TimelineMetric {
    Category(String),
    Application {
        name: String,
        identifier: String,
        bundle: std::path::PathBuf,
        coverage: u64,
    },
    Workspace(String),
}

impl TimelineMetric {
    fn name(&self) -> &str {
        match self {
            Self::Category(name) | Self::Application { name, .. } | Self::Workspace(name) => name,
        }
    }

    fn measurement(&self, sample: &Snapshot, reference: &Snapshot) -> Option<u64> {
        match self {
            Self::Category(name) if reference.settings.categories == sample.settings.categories => {
                sample.category_bytes(name)
            }
            Self::Category(_) => None,
            Self::Workspace(name) => sample.workspaces.get(name).copied(),
            Self::Application {
                identifier,
                bundle,
                coverage,
                ..
            } => sample
                .applications
                .iter()
                .find(|app| {
                    app.identifier == *identifier
                        && app.bundle == *bundle
                        && app.coverage == *coverage
                })
                .map(|app| app.allocated),
        }
    }
}

#[cfg(target_os = "macos")]
struct Monitor {
    watch: growth::watch::Watch,
    reference: Snapshot,
    reconciled: u64,
    scan_generation: Option<u64>,
    next_sample: std::time::Instant,
    job: Option<Job<Vec<Option<growth::Volume>>>>,
    sample: Vec<Option<growth::Volume>>,
}

impl Intelligence {
    fn threshold(&self) -> u64 {
        (if self.critical_gib == 0 {
            5
        } else {
            self.critical_gib
        }) << 30
    }

    pub fn begin_scan(&mut self) {
        self.catalog.reset();
        #[cfg(target_os = "macos")]
        if let Some(monitor) = &mut self.monitor {
            monitor.scan_generation = Some(monitor.watch.generation());
        }
    }

    pub fn completed_scan(&mut self, _scan: &Scan) {
        #[cfg(target_os = "macos")]
        if let Some(monitor) = &mut self.monitor {
            let measured = Snapshot::measurement(_scan, &[]);
            if monitor.reference.same_scope(&measured) == Some(true) {
                if let Some(generation) = monitor.scan_generation.take() {
                    monitor.reconciled = generation;
                }
                monitor.job = None;
                monitor.next_sample =
                    std::time::Instant::now() + std::time::Duration::from_secs(60);
                monitor.sample.clone_from(&measured.capacity);
                monitor.reference = measured;
            } else {
                self.monitor = None;
                self.monitor_notice =
                    "Monitoring stopped because the scan scope or coverage changed.".into();
            }
        }
    }

    pub fn interrupted_scan(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(monitor) = &mut self.monitor {
            monitor.scan_generation = None;
        }
    }

    pub fn poll(&mut self, _ctx: &Context, _storage_busy: bool) {
        self.catalog.poll();
        #[cfg(target_os = "macos")]
        {
            if let Some(result) = self.docker_job.as_mut().and_then(Job::poll) {
                self.docker_job = None;
                self.docker = Some(result);
            }
            if self
                .monitor
                .as_ref()
                .is_some_and(|m| m.watch.root_changed())
            {
                self.monitor = None;
                self.monitor_notice = "A watched location moved or a mount changed. Rescan before enabling monitoring again.".into();
            }
            if let Some(monitor) = &mut self.monitor {
                use std::time::{Duration, Instant};
                if let Some(result) = monitor.job.as_mut().and_then(Job::poll) {
                    monitor.job = None;
                    monitor.sample = result.unwrap_or_default();
                }
                let now = Instant::now();
                if !_storage_busy && monitor.job.is_none() && now >= monitor.next_sample {
                    monitor.next_sample = now + Duration::from_secs(60);
                    let roots = monitor.reference.roots.clone();
                    let originals = monitor.reference.capacity.clone();
                    monitor.job = Some(Job::spawn(
                        _ctx,
                        "Sampling available storage",
                        move |cancel, _| {
                            Ok(roots
                                .iter()
                                .zip(&originals)
                                .take_while(|_| !cancel.load(std::sync::atomic::Ordering::Relaxed))
                                .map(|(root, original)| {
                                    growth::volume(root).filter(|sample| {
                                        original
                                            .as_ref()
                                            .is_some_and(|current| current.same_root(sample))
                                    })
                                })
                                .collect())
                        },
                    ));
                }
                if !_storage_busy && monitor.job.is_none() {
                    _ctx.request_repaint_after(monitor.next_sample.saturating_duration_since(now));
                }
            }
        }
    }

    pub fn monitoring_alert(&self) -> Option<&'static str> {
        #[cfg(target_os = "macos")]
        {
            let monitor = self.monitor.as_ref()?;
            if monitor
                .sample
                .iter()
                .flatten()
                .any(|v| v.available <= self.threshold())
            {
                return Some("Low storage");
            }
            if monitor.watch.generation() != monitor.reconciled {
                return Some("Storage changes");
            }
        }
        None
    }

    pub fn monitoring(&self) -> bool {
        #[cfg(target_os = "macos")]
        return self.monitor.is_some();
        #[cfg(not(target_os = "macos"))]
        false
    }

    #[cfg(target_os = "macos")]
    pub fn docker_summary(&self) -> Option<serde_json::Value> {
        let report = self.docker.as_ref()?.as_ref().ok()?;
        Some(serde_json::json!({
            "observed_unix_seconds":report.observed,
            "image_layer_bytes":report.layers,
            "images":report.rows[0].len(),"containers":report.rows[1].len(),
            "volumes":report.rows[2].len(),"build_cache_entries":report.rows[3].len(),
            "meaning":"Guest bytes from the manually requested Docker API sample. These figures do not add to GDU host allocation."
        }))
    }
}

fn captured(snapshot: &Snapshot) -> String {
    let capture =
        open_gdu::model::utc_second(snapshot.time).unwrap_or_else(|| "Unknown scan time".into());
    format!("{capture} · {}", size(snapshot.bytes))
}

fn dated_series(
    ui: &mut Ui,
    points: &[(Option<usize>, &Snapshot, u64)],
    heading: &str,
    selected: usize,
) -> Option<usize> {
    if points.len() < 2 {
        return None;
    }
    let (_, first_sample, first_bytes) = points[0];
    let &(_, last_sample, last_bytes) = points.last()?;
    let first = first_sample.time;
    let last = last_sample.time;
    if last <= first {
        return None;
    }
    let low = points.iter().map(|p| p.2).min()?;
    let high = points.iter().map(|p| p.2).max()?;
    ui.horizontal_wrapped(|ui| {
        ui.label(label(heading, WHITE, 12.0).strong());
        ui.label(label(
            format!("{} → {}", size(first_bytes), size(last_bytes)),
            MUTED,
            11.0,
        ));
    });
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), 88.0), egui::Sense::click());
    let chart = rect.shrink(10.0);
    let position = |point: &(Option<usize>, &Snapshot, u64)| {
        let x = point.1.time.saturating_sub(first) as f64 / last.saturating_sub(first) as f64;
        let y = if high == low {
            0.5
        } else {
            (point.2 - low) as f64 / (high - low) as f64
        };
        pos2(
            chart.left() + x as f32 * chart.width(),
            chart.bottom() - y as f32 * chart.height(),
        )
    };
    let mut nearest = None;
    let painter = ui.painter();
    painter.rect_filled(rect, 4, egui::Color32::from_gray(13));
    for pair in points.windows(2) {
        painter.line_segment(
            [position(&pair[0]), position(&pair[1])],
            egui::Stroke::new(1.4, GREEN),
        );
    }
    if let Some(pointer) = response.hover_pos() {
        nearest = points.iter().min_by(|a, b| {
            (position(a).x - pointer.x)
                .abs()
                .total_cmp(&(position(b).x - pointer.x).abs())
        });
    }
    for point in points {
        let p = position(point);
        painter.circle_filled(
            p,
            if point.0 == Some(selected) { 4.5 } else { 3.0 },
            if point.0 == Some(selected) {
                WHITE
            } else {
                GREEN
            },
        );
    }
    let clicked = response.clicked();
    if let Some(point) = nearest {
        let p = position(point);
        painter.line_segment(
            [pos2(p.x, chart.top()), pos2(p.x, chart.bottom())],
            egui::Stroke::new(1.0, EDGE),
        );
        response.on_hover_text(format!("{} · {}", date(Some(point.1.time)), size(point.2)));
        if clicked {
            return point.0;
        }
    }
    None
}

pub fn history(app: &mut App, ctx: &Context, scan: Option<&Scan>) {
    let ready = app.history_ready(ctx);
    let mut shown = app.show_snapshot;
    let mut inspect = None;
    let bounds = ctx.content_rect();
    let width = (bounds.width() - 48.0).clamp(260.0, 744.0);
    dialog(ctx, "Scan history", 744.0)
        .default_pos(pos2(bounds.center().x - width * 0.5, bounds.top() + 36.0))
        .default_height((bounds.height() - 124.0).clamp(360.0, 565.0))
        .open(&mut shown).show(ctx, |ui| {
        if !ready {
            ui.spinner();
            ui.label("Loading local history…");
            return;
        }
        ScrollArea::vertical().max_height((bounds.height() - 136.0).max(180.0)).show(ui, |ui| {
            let current = scan.filter(|_| !app.stale && app.scan_job.is_none() && app.scan_error.is_none());
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(current.is_some() && app.snapshot_job.is_none(), egui::Button::new("Save current scan")).clicked() {
                    app.snapshot(ctx);
                }
                if let Some(job) = &app.snapshot_job {
                    ui.spinner();
                    ui.label(&job.label);
                }
            });
            if let Some(warning) = &app.snapshot_warning {
                ui.colored_label(AMBER, warning);
            }
            if app.snapshots.is_empty() {
                if app.snapshot_warning.is_some() { return; }
                notice(ui, "No saved scans", "Save completed scans of the same locations to see when and where storage changed.");
                return;
            }
            let mut earlier = app.snapshot_number.min(app.snapshots.len() - 1);
            let mut later = app.intelligence.history_to.filter(|&i| i < app.snapshots.len());
            let measure = current.and(app.scan_measurement.clone());
            let current_label = measure.as_deref().map_or_else(|| "Current scan unavailable".into(), |sample| format!("Current · {}", captured(sample)));
            let mut compare_requested = false;
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("growth-earlier")
                    .selected_text(format!("From · {}", captured(&app.snapshots[earlier])))
                    .show_ui(ui, |ui| {
                        for (i, sample) in app.snapshots.iter().enumerate() {
                            if ui.selectable_value(&mut earlier, i, captured(sample)).clicked() {
                                ui.close();
                            }
                        }
                    });
                egui::ComboBox::from_id_salt("growth-later")
                    .selected_text(later.map_or_else(|| format!("To · {current_label}"), |i| format!("To · {}", captured(&app.snapshots[i]))))
                    .show_ui(ui, |ui| {
                        if ui.selectable_value(&mut later, None, &current_label).clicked() {
                            ui.close();
                        }
                        for (i, sample) in app.snapshots.iter().enumerate() {
                            if ui.selectable_value(&mut later, Some(i), captured(sample)).clicked() {
                                ui.close();
                            }
                        }
                    });
                let reference = later.map(|id| &app.snapshots[id]).or(measure.as_deref());
                let available = reference.is_some_and(|end| app.snapshots[earlier].time < end.time && app.snapshots[earlier].same_scope(end) == Some(true));
                compare_requested = ui
                    .add_enabled(available && app.comparison_job.is_none(), egui::Button::new("Compare scans"))
                    .on_disabled_hover_text("Choose two different dates with matching locations, settings and volume identities.")
                    .clicked();
                if let Some(job) = &app.comparison_job {
                    ui.spinner();
                    if ui.button("Cancel comparison").clicked() { job.cancel(); }
                }
            });
            if let Some(reference) = later.map(|id| &app.snapshots[id]).or(measure.as_deref()) {
                ui.label(label(format!("Scan scope · {}", reference.roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")), SILVER, 11.0));
            }
            if let Some(end) = later.map(|i| &app.snapshots[i]).or(measure.as_deref()) && end.time != app.snapshots[earlier].time {
                if app.snapshots[earlier].same_scope(end) != Some(true) { ui.weak("These scans have different or unverified scope. Choose two comparable observations."); }
                else { let days = (end.time - app.snapshots[earlier].time) as f64 / 86400.0; if days > 0. { ui.weak(format!("{days:.1} days between observations")); } }
            }
            if !compare_requested && earlier == app.snapshot_number && later == app.intelligence.history_to
                && let Some(changes) = &app.comparison {
                let percent = changes.percent.map(|p| format!(" · {p:+.1}%")).unwrap_or_default();
                ui.label(label(format!("Net scanned allocation · {}{percent}", signed_size(changes.allocation)), WHITE, 14.0).strong());
                #[cfg(target_os = "macos")]
                if changes.verified_scope && ui.small_button("Ask about this change…").clicked() {
                    let question = format!("Between two comparable scans, the net change in allocated storage was {}{percent}. Explain what this measures and how I can investigate the change.",signed_size(changes.allocation));
                    app.assistant.prefill(ctx,&question);
                }
            }
            app.select_history_range(earlier, later);
            if compare_requested {
                app.compare(ctx);
            }
            if let Some(changes) = &app.comparison {
                inspect = comparison(ui, changes, current.map(|s| s.index.as_ref()));
            }
            ui.collapsing("Trends and forecasts", |ui| {
            let reference = later.map(|id| &app.snapshots[id]).or(measure.as_deref());
            if let Some(reference) = reference {
                let mut points = growth::series(reference, &app.snapshots).into_iter()
                    .map(|(i, snap)| (Some(i), snap)).collect::<Vec<_>>();
                if later.is_none() && points.last().is_none_or(|(_, last)| reference.time != last.time) {
                    points.push((None, reference));
                }
                let allocation: Vec<_> = points.iter().map(|&(i, sample)| (i, sample, sample.bytes)).collect();
                if let Some(selected) = dated_series(ui, &allocation, "Scanned allocation", earlier) {
                    earlier = selected;
                }
                if points.len() > 1 {
                    let mut seen = std::collections::HashSet::new();
                    let roots = reference.capacity.iter().enumerate()
                        .filter_map(|(i, volume)| seen.insert(volume.as_ref()?.uuid).then_some(i))
                        .collect::<Vec<_>>();
                    if let Some(&fallback) = roots.first() {
                        if !roots.contains(&app.intelligence.volume_row) {
                            app.intelligence.volume_row = fallback;
                        }
                        if roots.len() > 1 {
                            egui::ComboBox::from_id_salt("growth-volume")
                                .selected_text(short_root(&reference.roots[app.intelligence.volume_row]))
                                .show_ui(ui, |ui| {
                                    for i in roots {
                                        ui.selectable_value(&mut app.intelligence.volume_row, i, short_root(&reference.roots[i]));
                                    }
                                });
                        }
                        let volume = app.intelligence.volume_row;
                        let available: Vec<_> = points.iter().filter_map(|&(i, s)| {
                            Some((i, s, s.capacity.get(volume)?.as_ref()?.available))
                        }).collect();
                        if let Some(selected) = dated_series(ui, &available, "Available on selected volume", earlier) {
                            earlier = selected;
                        }
                        let samples: Vec<_> = points.iter().map(|(_, snap)| *snap).collect();
                        if let Some(trend) = growth::analyse(&samples, volume, app.intelligence.threshold()) {
                            trend_summary(ui, &trend);
                        }
                    }
                    if let Some(selected) = breakdown_timeline(ui, &mut app.intelligence, &points, earlier) {
                        earlier = selected;
                    }
                } else {
                    ui.label(label("A timeline needs two complete scans with verified volume identity.", MUTED, 11.0));
                }
            }
            });
            if let Some(scan) = current {
                ui.collapsing("Inspect snapshot dates", |ui| {
                    let plot = app.age_plot.get_or_insert_with(Default::default);
                    if let Some(crate::age_plot::PlotAction::Snapshot(id)) = plot.history(ui, scan, &app.snapshots) {
                        earlier = id;
                    }
                });
            }
            app.select_history_range(earlier, later);
            ui.label(label(&app.status, MUTED, 11.0));
        });
    });
    app.show_snapshot = shown;
    if let Some(id) = inspect
        && let Some(scan) = scan
    {
        app.show_snapshot = false;
        app.open_explorer(&scan.index, id);
    }
}

fn breakdown_timeline(
    ui: &mut Ui,
    state: &mut Intelligence,
    samples: &[(Option<usize>, &Snapshot)],
    selected: usize,
) -> Option<usize> {
    let (_, reference) = *samples.last()?;
    let mut selection = None;
    ui.collapsing("Category and application timelines", |ui| {
        let saved = samples
            .iter()
            .rev()
            .find(|(id, _)| id.is_some())
            .map(|(_, s)| *s);
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("growth-breakdown")
                .selected_text(
                    state
                        .timeline_metric
                        .as_ref()
                        .map_or("Choose a series", TimelineMetric::name),
                )
                .show_ui(ui, |ui| {
                    ui.label("Categories");
                    for name in reference.categories.keys() {
                        ui.selectable_value(
                            &mut state.timeline_metric,
                            Some(TimelineMetric::Category(name.clone())),
                            name,
                        );
                    }
                    let Some(saved) = saved else { return };
                    if !saved.workspaces.is_empty() {
                        ui.separator();
                        ui.label("Developer & AI");
                        for (name, bytes) in &saved.workspaces {
                            if *bytes > 0 {
                                ui.selectable_value(
                                    &mut state.timeline_metric,
                                    Some(TimelineMetric::Workspace(name.clone())),
                                    name,
                                );
                            }
                        }
                    }
                    if !saved.applications.is_empty() {
                        ui.separator();
                        ui.add(
                            egui::TextEdit::singleline(&mut state.application_search)
                                .hint_text("Find an application…"),
                        );
                        let query = state.application_search.trim().to_lowercase();
                        ScrollArea::vertical().max_height(130.0).show(ui, |ui| {
                            for app in saved
                                .applications
                                .iter()
                                .filter(|app| {
                                    query.is_empty() || app.name.to_lowercase().contains(&query)
                                })
                                .take(60)
                            {
                                ui.selectable_value(
                                    &mut state.timeline_metric,
                                    Some(TimelineMetric::Application {
                                        name: app.name.clone(),
                                        identifier: app.identifier.clone(),
                                        bundle: app.bundle.clone(),
                                        coverage: app.coverage,
                                    }),
                                    &app.name,
                                )
                                .on_hover_text(app.bundle.display().to_string());
                            }
                        });
                    }
                });
        });
        if let Some(metric) = &state.timeline_metric {
            let rows = samples
                .iter()
                .filter_map(|&(id, sample)| {
                    Some((id, sample, metric.measurement(sample, reference)?))
                })
                .collect::<Vec<_>>();
            if rows.len() < 2 {
                ui.label(label(
                    "This series needs two observations with matching coverage.",
                    MUTED,
                    11.0,
                ));
            } else {
                selection = dated_series(ui, &rows, metric.name(), selected);
            }
            if !matches!(metric, TimelineMetric::Category(_)) {
                ui.label(label(
                    "These observations are recorded when you save a scan.",
                    MUTED,
                    11.0,
                ));
            }
        }
    });
    selection
}

fn short_root(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

fn trend_summary(ui: &mut Ui, trend: &growth::Trend) {
    ui.horizontal_wrapped(|ui| {
        for change in &trend.windows {
            let percent = change
                .percent
                .map(|p| format!(" · {p:+.1}%"))
                .unwrap_or_default();
            ui.label(label(
                format!(
                    "{}d · {}{}",
                    change.days,
                    signed_size(change.allocated_delta),
                    percent
                ),
                SILVER,
                11.0,
            ))
            .on_hover_text(format!(
                "Compared scans {:.1} days apart",
                change.observed_days
            ));
        }
    });
    if trend.unusual_growth {
        ui.label(label(
            "The latest scan grew unusually quickly compared with earlier scans.",
            WHITE,
            12.0,
        ));
    } else if trend.recurring_growth {
        ui.label(label(
            "Scanned storage grew repeatedly across the observed periods.",
            SILVER,
            11.0,
        ));
    }
    if let Some(estimate) = &trend.forecast {
        full_card(ui, |ui| {
            ui.label(label(
                format!(
                    "Estimated time to {} free · {:.0} days",
                    size(estimate.threshold_bytes),
                    estimate.central_days
                ),
                WHITE,
                12.0,
            ));
            ui.label(label(
                format!(
                    "{:.0}–{:.0} days at observed rates · {} samples",
                    estimate.earliest_days, estimate.latest_days, estimate.samples
                ),
                MUTED,
                11.0,
            ));
        });
    }
}

fn comparison(ui: &mut Ui, changes: &Changes, active: Option<&Index>) -> Option<Id> {
    let mut inspect = None;
    ui.separator();
    if !changes.verified_scope {
        ui.label(label(
            "Legacy comparison. Volume identity was unavailable for these measurements.",
            MUTED,
            11.0,
        ));
    }
    ui.label(label(
        format!(
            "{} to {} · {} appeared · {} disappeared · {} modified · {} verified relocations",
            date(Some(changes.before)),
            date(Some(changes.after)),
            changes.counts[0],
            changes.counts[1],
            changes.counts[2],
            changes.counts[3]
        ),
        SILVER,
        11.0,
    ));
    for (heading, rows) in [
        ("Category changes", &changes.categories),
        ("Developer & AI changes", &changes.workspaces),
    ] {
        if !rows.is_empty() {
            ui.collapsing(heading, |ui| {
                for (name, bytes) in rows.iter().take(20) {
                    line(ui, format!("{}  {name}", signed_size(*bytes)), SILVER, 11.0);
                }
            });
        }
    }
    if !changes.applications.is_empty() {
        ui.collapsing("Application changes", |ui| {
            for app in &changes.applications {
                let details = format!("{}  {}", signed_size(app.allocated_delta), app.name);
                if let Some(id) = change_row(ui, &details, &app.bundle, active) {
                    inspect = Some(id);
                }
            }
        });
    }
    ui.collapsing("Largest directory changes", |ui| {
        ui.label(label(
            "Parent directories can include the same changes as their children.",
            MUTED,
            11.0,
        ));
        for (path, bytes) in &changes.dirs {
            if let Some(id) = change_row(
                ui,
                &format!("{}  {}", signed_size(*bytes), path.display()),
                path,
                active,
            ) {
                inspect = Some(id);
            }
        }
    });
    ui.collapsing("Significant file events", |ui| {
        for event in &changes.events {
            let details = if let Some(from) = &event.previous_path {
                format!("Moved from {}", from.display())
            } else {
                format!("{} allocated", signed_size(event.delta))
            };
            if let Some(id) = change_row(
                ui,
                &format!(
                    "{} · {} · {}",
                    event.kind.label(),
                    details,
                    event.path.display()
                ),
                &event.path,
                active,
            ) {
                inspect = Some(id);
            }
        }
        ui.label(label(
            "Appeared paths can be new files or moves without identity evidence.",
            MUTED,
            11.0,
        ));
    });
    if changes.counts[EventKind::Appeared as usize] != 0
        && changes
            .events
            .iter()
            .any(|event| event.kind == EventKind::Appeared && event.delta >= 1 << 30)
    {
        ui.label(label(
            "A file of at least 1 GiB appeared between these scans.",
            WHITE,
            12.0,
        ));
    }
    inspect
}

fn change_row(ui: &mut Ui, text: &str, path: &Path, active: Option<&Index>) -> Option<Id> {
    let id = active.and_then(|index| index.find_alias(path));
    ui.horizontal(|ui| {
        let target = id.filter(|_| {
            ui.small_button("Explore")
                .on_hover_text("Locate this path in the current scan")
                .clicked()
        });
        line(ui, text, SILVER, 11.0).on_hover_text(path.display().to_string());
        target
    })
    .inner
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn monitoring(_: &mut App, _: &mut Ui, _: &Scan) {}

#[cfg(target_os = "macos")]
pub(crate) fn monitoring(app: &mut App, ui: &mut Ui, scan: &Scan) {
    let state = &mut app.intelligence;
    let mut rescan = None;
    ui.collapsing("Storage monitoring", |ui| {
        let mut enabled = state.monitor.is_some();
        if ui.checkbox(&mut enabled, "Watch scanned locations").changed() {
            state.monitor_notice.clear();
            state.monitor = if enabled {
                let reference = Snapshot::measurement(scan, &[]);
                if reference.same_scope(&reference) != Some(true) {
                    state.monitor_notice = "Complete a local scan with verified volume identity first.".into();
                    None
                } else {
                    let mut exclusions = reference.effective_exclusions.iter().chain(&reference.skipped_mounts)
                        .filter(|path| reference.roots.iter().any(|root| path.starts_with(root)))
                        .cloned().collect::<Vec<_>>();
                    if let Ok(data) = open_gdu::history::data_dir()
                        && reference.roots.iter().any(|root| data.starts_with(root)) {
                        exclusions.push(data);
                    }
                    let repaint = ui.ctx().clone();
                    match growth::watch::Watch::notifying(&reference.roots, &exclusions, Some(Box::new(move || repaint.request_repaint()))) {
                        Ok(watch) => Some(Monitor {
                            watch, sample: reference.capacity.clone(), reference,
                            reconciled: 0, scan_generation: None,
                            next_sample: std::time::Instant::now(),
                            job: None,
                        }),
                        Err(error) => { state.monitor_notice = message(error); None }
                    }
                }
            } else {
                None
            };
        }
        ui.label(label("While open, macOS signals changes and free space is checked once a minute. Rescan to measure changes.", MUTED, 11.0));
        let mut gib = state.threshold() >> 30;
        egui::ComboBox::from_id_salt("low-storage-threshold")
            .selected_text(format!("Low storage below {gib} GiB"))
            .show_ui(ui, |ui| {
                for limit in [1, 5, 10, 20] {
                    ui.selectable_value(&mut gib, limit, format!("{limit} GiB"));
                }
            });
        state.critical_gib = gib;
        if !state.monitor_notice.is_empty() {
            ui.label(label(&state.monitor_notice, SILVER, 11.0));
        }
        if let Some(monitor) = state.monitor.as_ref() {
            if monitor.watch.generation() != monitor.reconciled {
                ui.label(label("Changes observed since the last reconciled scan.", WHITE, 12.0));
                if ui.small_button("Rescan watched locations").clicked() {
                    rescan = Some(monitor.reference.roots.clone());
                }
            }
            let mut volumes = std::collections::HashSet::new();
            for (i, sample) in monitor.sample.iter().enumerate() {
                if let Some(sample) = sample
                    && volumes.insert(sample.uuid)
                    && sample.available <= state.threshold() {
                    ui.label(label(format!("Low space · {} · {} available",
                        short_root(&monitor.reference.roots[i]), size(sample.available)), WHITE, 12.0));
                }
            }
            if monitor.sample.iter().any(Option::is_none) || monitor.sample.is_empty() {
                ui.label(label("Capacity is unavailable for part of this scope.", MUTED, 11.0));
            }
        }
    });
    if let Some(roots) = rescan {
        app.system_scope = false;
        app.roots = roots;
        app.start_scan(ui.ctx());
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn docker(state: &mut Intelligence, ui: &mut Ui) {
    ui.collapsing("Docker images, containers & volumes", |ui| {
        let busy = state.docker_job.is_some();
        let refresh = ui
            .horizontal_wrapped(|ui| {
                let refresh = ui
                    .add_enabled(!busy, egui::Button::new("Refresh inventory"))
                    .clicked();
                if busy {
                    ui.spinner();
                    ui.label("Reading local engine…");
                } else if let Some(Ok(data)) = &state.docker {
                    ui.label(label(
                        format!("{} · {} UTC", data.source, date(Some(data.observed))),
                        SILVER,
                        11.0,
                    ));
                }
                refresh
            })
            .inner;
        if !busy && (refresh || state.docker.is_none()) {
            state.docker_job = Some(Job::spawn(
                ui.ctx(),
                "Reading local Docker usage",
                |cancel, _| workspace::docker::inspect(cancel).map_err(message),
            ));
        }
        let Some(result) = &state.docker else { return };
        let data = match result {
            Ok(data) => data,
            Err(error) => {
                ui.label(label(error, MUTED, 12.0));
                return;
            }
        };
        let groups = ["Images", "Containers", "Volumes", "Build cache"];
        ui.horizontal_wrapped(|ui| {
            for (i, title) in groups.iter().enumerate() {
                ui.selectable_value(
                    &mut state.docker_group,
                    i,
                    format!("{title} ({})", data.rows[i].len()),
                );
            }
        });
        let i = state.docker_group;
        let info = match i {
            0 => data.layers.map_or_else(
                || "Images can share layers.".into(),
                |n| format!("{} in image layers, counting shared layers once.", size(n)),
            ),
            1 => "Size of each container’s writable layer.".into(),
            2 => "Volume sizes come from the engine when available.".into(),
            _ => "Build cache can share storage with images.".into(),
        };
        ui.label(label(
            format!("{info} Host allocation appears below."),
            MUTED,
            11.0,
        ));
        let rows = &data.rows[i];
        if rows.is_empty() {
            ui.label(label("No items reported in this group.", SILVER, 12.0));
            return;
        }
        ScrollArea::vertical()
            .id_salt(("docker-inventory", i))
            .max_height(210.0)
            .show_rows(ui, 22.0, rows.len(), |ui, range| {
                for row in &rows[range] {
                    let amount = row.bytes.map_or_else(|| "Unknown".into(), size);
                    let shared = row
                        .shared
                        .filter(|n| *n > 0)
                        .map(|n| format!(" · {} shared", size(n)))
                        .unwrap_or_default();
                    ui.allocate_ui_with_layout(
                        vec2(ui.available_width(), 22.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            ui.label(label(format!("{amount}{shared}"), SILVER, 11.0));
                            ui.with_layout(
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    line(ui, &row.name, WHITE, 12.0).on_hover_text(
                                        format!(
                                            "{}
{}",
                                            row.name, row.detail
                                        )
                                        .trim(),
                                    );
                                },
                            );
                        },
                    );
                }
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeline_selects_the_nearest_saved_scan_at_both_window_widths() {
        let early = Snapshot {
            time: 1,
            ..Snapshot::default()
        };
        let late = Snapshot {
            time: 2,
            ..Snapshot::default()
        };
        let samples = [(Some(2), &early, 1_200), (Some(1), &late, 400)];
        for width in [840.0, 1_260.0] {
            let ctx = Context::default();
            let mut picked = None;
            let mut frame = |events| {
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            pos2(0.0, 0.0),
                            vec2(width, 620.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ui| picked = dated_series(ui, &samples, "Allocated", 2),
                );
                output.textures_delta.clear();
                output
            };
            let initial = frame(Vec::new());
            let expected = format!("{} → {}", size(1_200), size(400));
            assert!(initial.shapes.iter().any(|shape| matches!(&shape.shape,
                egui::Shape::Text(text) if text.galley.job.text == expected)));
            let circle = initial
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Circle(circle) if circle.fill == GREEN => Some(circle.center),
                    _ => None,
                })
                .next()
                .expect("second scan point");
            let click = |pressed| egui::Event::PointerButton {
                pos: circle,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(vec![egui::Event::PointerMoved(circle), click(true)]);
            frame(vec![click(false)]);
            assert_eq!(picked, Some(1));
        }
    }
}
