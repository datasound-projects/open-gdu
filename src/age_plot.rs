use crate::{
    app::{Job, label},
    charts::{AMBER, BRIGHT, EDGE, GREEN, MUTED, SILVER, WHITE, category_color, mono},
    selection::Selection,
};
use eframe::egui::{
    self, Align2, Color32, CursorIcon, Pos2, Rect, ScrollArea, Sense, Stroke, StrokeKind, Ui, pos2,
    vec2,
};
use open_gdu::{
    age_clusters::{self, Cluster, Dimension},
    age_index::{Bounds, Cell, Spatial},
    analytics::{DateField, GroupBy, Rows},
    duplicates::Report,
    gdu::Scan,
    growth,
    history::Snapshot,
    inventory::Application,
    model::{DAY, Id, Index, date, now, size},
    workspace::catalog::Rule,
};
use std::sync::Arc;
use time::{Date, Duration, Month, OffsetDateTime};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Timeline,
    Density,
    Distribution,
    Clusters,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Span {
    low: f64,
    high: f64,
}

impl Span {
    fn fit(low: f64, high: f64, minimum: f64) -> Self {
        let pad = ((high - low) * 0.035).max(minimum);
        Self {
            low: low - pad,
            high: high + pad,
        }
    }

    fn width(self) -> f64 {
        self.high - self.low
    }

    fn at(self, fraction: f64) -> f64 {
        self.low + fraction * self.width()
    }

    fn fraction(self, value: f64) -> f64 {
        (value - self.low) / self.width()
    }

    fn shifted(self, delta: f64) -> Self {
        Self {
            low: self.low + delta,
            high: self.high + delta,
        }
    }

    fn zoom(self, range: Self, factor: f64, anchor: f64, minimum: f64) -> Self {
        let width = (self.width() / factor).clamp(minimum.min(range.width()), range.width());
        let low = self.at(anchor) - anchor * width;
        Self {
            low,
            high: low + width,
        }
        .constrain(range)
    }

    fn constrain(self, limit: Self) -> Self {
        if self.width() >= limit.width() {
            return limit;
        }
        let low = self.low.clamp(limit.low, limit.high - self.width());
        Self {
            low,
            high: low + self.width(),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct View {
    time: Span,
    size: Span,
}

#[derive(Clone, Copy)]
struct DatePeriods {
    calendar: Span,
    latest: i64,
}

impl DatePeriods {
    fn from_file_dates(full: Span, [first, latest]: [i64; 2]) -> Self {
        Self {
            calendar: Span::fit(first as f64, latest as f64, 60.0).constrain(full),
            latest,
        }
    }
}

impl View {
    fn fit(bounds: Bounds, log: bool) -> Self {
        Self {
            time: Span::fit(bounds.time[0] as f64, bounds.time[1] as f64, 60.0),
            size: Span::fit(
                y(bounds.bytes[0], log),
                y(bounds.bytes[1], log),
                if log { 0.2 } else { 1.0 },
            ),
        }
    }

    fn position(self, rect: Rect, timestamp: i64, bytes: u64, log: bool) -> Pos2 {
        pos2(
            rect.left() + rect.width() * self.time.fraction(timestamp as f64) as f32,
            rect.bottom() - rect.height() * self.size.fraction(y(bytes, log)) as f32,
        )
    }

    fn project(self, rect: Rect, bounds: Bounds, log: bool) -> Rect {
        Rect::from_two_pos(
            self.position(rect, bounds.time[0], bounds.bytes[0], log),
            self.position(rect, bounds.time[1], bounds.bytes[1], log),
        )
    }

    fn region(self, canvas: Rect, area: Rect, log: bool) -> Option<Bounds> {
        let start = self
            .time
            .at(f64::from((area.left() - canvas.left()) / canvas.width()))
            .ceil() as i64;
        let end = self
            .time
            .at(f64::from((area.right() - canvas.left()) / canvas.width()))
            .floor() as i64;
        let low = bytes(
            self.size.at(f64::from(
                (canvas.bottom() - area.bottom()) / canvas.height(),
            )),
            log,
        );
        let high = bytes(
            self.size
                .at(f64::from((canvas.bottom() - area.top()) / canvas.height())),
            log,
        );
        (start <= end && low <= high && high >= 0.0).then_some(Bounds {
            time: [start, end],
            bytes: [low.ceil() as u64, high.floor() as u64],
        })
    }
}

fn y(value: u64, log: bool) -> f64 {
    if log {
        (value as f64).ln_1p() / std::f64::consts::LN_2
    } else {
        value as f64
    }
}

fn bytes(value: f64, log: bool) -> f64 {
    if log {
        (value * std::f64::consts::LN_2).exp_m1()
    } else {
        value
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Axis {
    #[default]
    Both,
    Time,
    Size,
}

#[derive(Clone, Copy)]
struct Drag {
    origin: Pos2,
    pan: Option<View>,
}

pub enum PlotAction {
    Click(Id),
    Select(Arc<Spatial>, Bounds),
    AgeBand(Arc<Spatial>, Bounds, u8),
    GroupMembers(Arc<Vec<Cluster>>, usize),
    ClearMatches,
    Explore(Id),
    Snapshot(usize),
    LoadApplications,
    #[cfg(target_os = "macos")]
    AskMembers(Vec<Id>),
    Cluster(usize),
}

pub struct RelationshipSources<'a> {
    pub rules: &'a [Rule],
    pub duplicates: Option<Arc<Report>>,
    pub applications: Option<&'a [Application]>,
    pub inventory_failed: bool,
}

struct History {
    samples: Vec<(usize, i64, u64)>,
}

#[derive(Default)]
enum Scale {
    #[default]
    Logarithmic,
    Linear,
}

struct CachedCells {
    view: View,
    size: eframe::egui::Vec2,
    cells: Vec<Cell>,
    peak: u64,
    count: usize,
    allocated: u64,
}

#[derive(Default)]
pub struct AgePlot {
    pub mode: Mode,
    pub elapsed: bool,
    pub age_at: Option<i64>,
    scale: Scale,
    cached_cells: Option<CachedCells>,
    age_bands: Option<(i64, Vec<Cell>)>,
    select: bool,
    axis: Axis,
    view: Option<View>,
    limits: Option<View>,
    initial: Option<View>,
    history_view: Option<View>,
    drag: Option<Drag>,
    zoom_job: Option<(u64, Job<Option<Bounds>>)>,
    zoom_error: Option<&'static str>,
    history_range: [String; 2],
    history_range_error: bool,
    source: Option<Arc<Spatial>>,
    dimension: Dimension,
    app_source_count: Option<usize>,
    cluster_rules: Vec<Rule>,
    clusters: Option<Arc<Vec<Cluster>>>,
    cluster_job: Option<Job<Vec<Cluster>>>,
    cluster_error: Option<String>,
    cluster: Option<usize>,
    drill: Option<Arc<Spatial>>,
    drill_job: Option<Job<Spatial>>,
    drill_error: Option<String>,
    history: Option<History>,
}

impl AgePlot {
    pub fn log_scale(&self) -> bool {
        matches!(self.scale, Scale::Logarithmic)
    }

    pub fn sync(&mut self, rows: &Rows) {
        if self
            .source
            .as_ref()
            .zip(rows.spatial.as_ref())
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
        {
            return;
        }
        self.source.clone_from(&rows.spatial);
        self.age_bands = None;
        self.clusters = None;
        self.cluster_job = None;
        self.cluster_error = None;
        self.clear_cluster();
        self.drag = None;
        self.zoom_job = None;
        self.zoom_error = None;
        self.update_limits(false);
    }

    fn spatial(&self) -> Option<&Arc<Spatial>> {
        self.drill.as_ref().or(self.source.as_ref())
    }

    fn update_limits(&mut self, fit: bool) {
        self.cached_cells = None;
        let follow_initial = self.view.is_none() || self.view == self.initial;
        let log = self.log_scale();
        let (limits, initial) = self
            .spatial()
            .and_then(|data| Some((data.summary()?.bounds, data.calendar())))
            .map_or((None, None), |(bounds, calendar)| {
                let full = View::fit(bounds, log);
                let initial = View {
                    time: calendar.map_or(full.time, |[_, latest]| {
                        calendar_window(full.time, latest, 365)
                    }),
                    ..full
                };
                (Some(full), Some(initial))
            });
        self.limits = limits;
        self.initial = initial;
        if fit || follow_initial {
            self.view = initial;
        } else if let (Some(view), Some(limit)) = (self.view, limits) {
            self.view = if view.time.high < limit.time.low
                || view.time.low > limit.time.high
                || view.size.high < limit.size.low
                || view.size.low > limit.size.high
            {
                initial
            } else {
                Some(View {
                    time: view.time.constrain(limit.time),
                    size: view.size.constrain(limit.size),
                })
            };
        } else {
            self.view = initial;
        }
    }

    pub fn change_mode(&mut self, mode: Mode) {
        if self.mode == Mode::Clusters {
            let drilled = self.cluster.is_some();
            self.clear_cluster();
            self.update_limits(drilled);
        }
        self.mode = mode;
        self.drag = None;
        self.cached_cells = None;
    }

    fn clear_cluster(&mut self) {
        self.cluster = None;
        self.zoom_job = None;
        self.zoom_error = None;
        self.drill_job = None;
        self.drill_error = None;
        self.drill = None;
    }

    fn start_drill(&mut self, ui: &Ui, index: Arc<Index>, rows: &Rows, by: DateField, at: usize) {
        let Some(groups) = self.clusters.clone() else {
            return;
        };
        self.clear_cluster();
        self.cluster = Some(at);
        let dates = rows.metadata_dates(by);
        self.drill_job = Some(Job::spawn(ui.ctx(), "Opening group", move |cancel, _| {
            Spatial::from_index(
                &index,
                &groups[at].members,
                |id| age_clusters::timestamp(&index, id, by, dates.as_deref()),
                cancel,
            )
        }));
    }

    pub fn clusters(
        &mut self,
        ui: &mut Ui,
        index: &Arc<Index>,
        rows: &Rows,
        by: DateField,
        relationship_sources: RelationshipSources<'_>,
        selection: &Selection,
    ) -> Option<PlotAction> {
        let RelationshipSources {
            rules,
            duplicates,
            applications,
            inventory_failed,
        } = relationship_sources;
        let previous = self.dimension;
        let previous_group = self.cluster;
        ui.horizontal_wrapped(|ui| {
            eframe::egui::ComboBox::from_id_salt("relationship-dimension")
                .selected_text(self.dimension.label())
                .show_ui(ui, |ui| {
                    for dimension in Dimension::ALL {
                        ui.selectable_value(&mut self.dimension, dimension, dimension.label());
                    }
                });
            if self.cluster.is_some() && ui.button("← All groups").clicked() {
                self.clear_cluster();
                self.update_limits(true);
            }
        });
        let app_source_count = applications.map(<[Application]>::len);
        if previous != self.dimension
            || self.cluster_rules != rules
            || (matches!(
                self.dimension,
                Dimension::Cohorts | Dimension::Hybrid | Dimension::Applications
            ) && self.app_source_count != app_source_count)
        {
            self.cluster_rules = rules.to_vec();
            self.app_source_count = app_source_count;
            self.clusters = None;
            self.cluster_job = None;
            self.cluster_error = None;
            self.clear_cluster();
            self.update_limits(true);
        }
        if previous_group.is_some() && self.cluster.is_none() {
            return Some(PlotAction::ClearMatches);
        }
        if matches!(
            self.dimension,
            Dimension::Cohorts | Dimension::Hybrid | Dimension::Applications
        ) && applications.is_none()
            && !inventory_failed
        {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading application inventory…");
            });
            return Some(PlotAction::LoadApplications);
        }
        if self.dimension == Dimension::Duplicates
            && duplicates
                .as_ref()
                .is_none_or(|report| report.membership.is_empty())
        {
            ui.label(if duplicates.is_none() {
                "Verify files on the Duplicates page to see duplicate groups."
            } else {
                "The last check found no verified duplicates."
            });
            return None;
        }
        if self.clusters.is_none() && self.cluster_job.is_none() && self.cluster_error.is_none() {
            let index = index.clone();
            let ids = rows.ids.clone();
            let dates = rows.metadata_dates(by);
            let observed_categories = rows.observed_categories.clone();
            let dimension = self.dimension;
            let rules = rules.to_vec();
            let applications = if matches!(
                dimension,
                Dimension::Cohorts | Dimension::Hybrid | Dimension::Applications
            ) {
                applications.unwrap_or_default().to_vec()
            } else {
                Vec::new()
            };
            self.cluster_job = Some(Job::spawn(
                ui.ctx(),
                "Grouping indexed items",
                move |cancel, _| {
                    age_clusters::build(
                        age_clusters::Input {
                            index: &index,
                            ids: &ids,
                            date_field: by,
                            metadata_dates: dates.as_deref(),
                            dimension,
                            observed_categories: Some(&observed_categories),
                            rules: &rules,
                            duplicates: duplicates.as_deref(),
                            applications: &applications,
                            home: dirs::home_dir().as_deref(),
                        },
                        cancel,
                    )
                },
            ));
        }
        if let Some(result) = self.cluster_job.as_mut().and_then(Job::poll) {
            self.cluster_job = None;
            match result {
                Ok(groups) => self.clusters = Some(Arc::new(groups)),
                Err(error) => self.cluster_error = Some(error),
            }
        }
        if let Some(result) = self.drill_job.as_mut().and_then(Job::poll) {
            self.drill_job = None;
            match result {
                Ok(data) => {
                    self.drill = Some(Arc::new(data));
                    self.update_limits(true);
                }
                Err(error) => self.drill_error = Some(error),
            }
        }
        if self.cluster_job.is_some() || self.drill_job.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if self.drill_job.is_some() {
                    "Opening group…"
                } else {
                    "Finding relationships…"
                });
            });
            return None;
        }
        if let Some(error) = self.cluster_error.as_ref().or(self.drill_error.as_ref()) {
            ui.label(label(error.clone(), SILVER, 11.0));
            if ui.button("Retry grouping").clicked() {
                self.cluster_error = None;
                self.clear_cluster();
            }
            return None;
        }
        let groups = self.clusters.clone()?;
        let action = self.map(ui, index, selection, by, &groups, rows);
        let action = match action {
            Some(PlotAction::Cluster(at)) => {
                self.start_drill(ui, index.clone(), rows, by, at);
                Some(PlotAction::GroupMembers(groups.clone(), at))
            }
            action => action,
        };
        if let Some(at) = self.cluster {
            let group = &groups[at];
            ui.label(label(cluster_summary(group, by), SILVER, 11.0));
            ui.label(label(group.evidence, MUTED, 10.5));
            let mut member = None;
            #[cfg(target_os = "macos")]
            {
                let count = group.members.len().min(crate::assistant::MAX_ITEMS);
                let caption = if count < group.members.len() {
                    format!("Ask AI about {count} sample members…")
                } else {
                    "Ask AI about this group…".into()
                };
                if ui.small_button(caption).clicked() {
                    member = Some(PlotAction::AskMembers(group.members[..count].to_vec()));
                }
            }
            ScrollArea::vertical()
                .id_salt(("relationship-members", at))
                .max_height(112.0)
                .auto_shrink([false, true])
                .show_rows(ui, 22.0, group.members.len(), |ui, range| {
                    for &id in &group.members[range] {
                        let path = index.path(id).to_string_lossy().escape_debug().to_string();
                        let node = index.get(id);
                        let title = format!(
                            "{}  ·  {}{}",
                            index.label(id).escape_debug(),
                            size(node.a.counted_allocation()),
                            if node.folder { " with contents" } else { "" }
                        );
                        let response = ui
                            .selectable_label(selection.contains(&id), title)
                            .on_hover_text(path);
                        if response.double_clicked() {
                            member = Some(PlotAction::Explore(id));
                        } else if response.clicked() {
                            member = Some(PlotAction::Click(id));
                        }
                    }
                });
            action.or(member)
        } else {
            let mut chosen = None;
            ui.label(label(
                format!(
                    "{} groups · Largest first",
                    crate::views::commas(groups.len())
                ),
                SILVER,
                11.0,
            ));
            ui.label(label(
                "Markers show up to 256 largest groups with dates. Select a group for its members.",
                MUTED,
                10.5,
            ));
            ScrollArea::vertical()
                .id_salt("relationship-groups")
                .max_height(120.0)
                .auto_shrink([false, true])
                .show_rows(ui, 22.0, groups.len(), |ui, range| {
                    for at in range {
                        let group = &groups[at];
                        let text = format!(
                            "{}  ·  {}  ·  {} items",
                            group.name.escape_debug(),
                            size(group.allocated),
                            group.members.len()
                        );
                        let response = ui
                            .add(eframe::egui::Button::new(text).truncate())
                            .on_hover_text(format!(
                                "{}\n{}\n{}",
                                cluster_summary(group, by),
                                group.evidence,
                                group.detail
                            ));
                        if response.clicked() {
                            chosen = Some(at);
                        }
                    }
                });
            if let Some(at) = chosen {
                self.start_drill(ui, index.clone(), rows, by, at);
                return Some(PlotAction::GroupMembers(groups, at));
            }
            action
        }
    }

    pub fn map(
        &mut self,
        ui: &mut Ui,
        index: &Arc<Index>,
        selected: &Selection,
        by: DateField,
        groups: &[Cluster],
        rows: &Rows,
    ) -> Option<PlotAction> {
        let data = self.spatial()?.clone();
        let Some(summary) = data.summary() else {
            ui.label(if data.undated == 0 {
                "No matching items"
            } else {
                "Matching items have no available date"
            });
            if data.undated > 0 {
                ui.label(label(
                    format!("{} undated · {}", data.undated, size(data.undated_bytes)),
                    SILVER,
                    11.0,
                ));
            }
            return None;
        };
        let mut viewport = self.view?;
        let fitted = self.limits?;
        let logarithmic = self.log_scale();
        if let Some((revision, _)) = self.zoom_job.as_ref()
            && *revision != selected.revision
        {
            self.zoom_job = None;
        }
        if let Some(result) = self.zoom_job.as_mut().and_then(|(_, job)| job.poll()) {
            self.zoom_job = None;
            match result {
                Ok(Some(bounds)) => {
                    viewport = View::fit(bounds, logarithmic);
                    self.zoom_error = None;
                }
                Ok(None) => {
                    self.zoom_error =
                        Some("No selected items with available dates in this group or view.")
                }
                Err(_) => self.zoom_error = Some("Could not calculate the selection bounds."),
            }
        }
        let zoom = self.controls(
            ui,
            &mut viewport,
            (fitted, self.initial?),
            data.calendar()
                .map(|dates| DatePeriods::from_file_dates(fitted.time, dates)),
            false,
            !selected.is_empty() && self.zoom_job.is_none(),
        );
        if zoom {
            self.zoom_error = None;
            let index = index.clone();
            let ids = selected.shared_ids();
            let dates = rows.metadata_dates(by);
            let groups = self.clusters.clone().zip(self.cluster);
            let revision = selected.revision;
            self.zoom_job = Some((
                revision,
                Job::spawn(ui.ctx(), "Finding chart selection", move |cancel, _| {
                    use std::sync::atomic::Ordering;
                    // Members are in the table's display order. Use the cluster's
                    // own member list to intersect it with a selection from the table.
                    let mut bounds: Option<Bounds> = None;
                    let mut include = |id| {
                        if let Some(time) =
                            age_clusters::timestamp(&index, id, by, dates.as_deref())
                        {
                            let bytes = index.direct_allocation(id);
                            let point = Bounds {
                                time: [time; 2],
                                bytes: [bytes; 2],
                            };
                            bounds = Some(bounds.map_or(point, |old| old.join(point)));
                        }
                    };
                    let source = if let Some((groups, at)) = &groups {
                        &*groups[*at].members
                    } else {
                        ids.as_slice()
                    };
                    for (n, &id) in source.iter().enumerate() {
                        if n.is_multiple_of(4096) && cancel.load(Ordering::Relaxed) {
                            return Err("Cancelled".into());
                        }
                        if groups.is_none() || ids.binary_search(&id).is_ok() {
                            include(id);
                        }
                    }
                    Ok(bounds)
                }),
            ));
        }
        let reserve = if self.mode == Mode::Clusters {
            224.0
        } else {
            115.0
        };
        let (rect, response) = canvas(ui, "space-age-map", self.select, reserve);
        let (viewport, region, active_region) =
            self.interact(ui, rect, &response, viewport, fitted, self.select);
        self.view = Some(viewport);
        let caption = if self.elapsed {
            match by {
                DateField::Modified => "Since modification",
                DateField::Created => "Since creation",
                DateField::Accessed => "Since last access",
            }
        } else {
            by.label()
        };
        grid(
            ui,
            rect,
            viewport,
            logarithmic,
            self.elapsed.then(|| self.age_at.unwrap_or_else(now)),
            caption,
        );
        let painter = ui.painter().with_clip_rect(rect);
        let dimensions = rect.size();
        if self
            .cached_cells
            .as_ref()
            .is_none_or(|cache| cache.view != viewport || cache.size != dimensions)
        {
            let density = self.mode == Mode::Density;
            let cells = visible_bins(&data, viewport, rect, logarithmic, density);
            let mut cached = CachedCells {
                view: viewport,
                size: dimensions,
                cells,
                peak: 0,
                count: 0,
                allocated: 0,
            };
            for cell in &cached.cells {
                cached.peak = cached.peak.max(cell.bytes);
                cached.count += cell.count as usize;
                cached.allocated = cached.allocated.saturating_add(cell.bytes);
            }
            self.cached_cells = Some(cached);
        }
        let cached = self.cached_cells.as_ref().expect("current chart cells");
        let (peak, total, aggregate_bytes) = (cached.peak, cached.count, cached.allocated);
        let cursor = response.hover_pos().filter(|p| rect.contains(*p));
        let mut hit: Option<(f32, Cell)> = None;
        let group_overview = !groups.is_empty() && self.cluster.is_none();
        for &cell in cached.cells.iter().filter(|_| !group_overview) {
            let shape = viewport.project(rect, cell.bounds, logarithmic);
            let dist = cursor.map_or(f32::MAX, |p| p.distance(shape.center()));
            if cell.single.is_some() {
                let chosen = cell.single.is_some_and(|id| selected.contains(&id));
                if let Some(id) = cell.single {
                    let node = index.get(id);
                    let distinct = node.unsafe_name || node.a.read_error || node.a.notreg;
                    let tint = if chosen {
                        BRIGHT
                    } else if distinct {
                        AMBER
                    } else if self.mode == Mode::Density {
                        green_heat(intensity(cell.bytes, peak))
                    } else {
                        category_color(
                            rows.observed_categories
                                .get(&id)
                                .copied()
                                .unwrap_or(node.category),
                        )
                    };
                    painter.circle_filled(shape.center(), if chosen { 4.0 } else { 2.4 }, tint);
                }
                if dist < 8.0 && hit.is_none_or(|(score, _)| dist < score) {
                    hit = Some((dist, cell));
                }
            } else {
                let heat = if peak == 0 {
                    intensity(u64::from(cell.count), summary.count.into())
                } else {
                    intensity(cell.bytes, peak)
                };
                if self.mode == Mode::Density {
                    painter.rect_filled(
                        Rect::from_center_size(shape.center(), vec2(7.0, 7.0)),
                        1.5,
                        green_heat(heat),
                    );
                } else {
                    painter.circle_filled(shape.center(), 3.2, green_heat(heat));
                }
                if dist < 8.0 {
                    // A precise point takes priority over a nearby aggregate.
                    let score = 8.0 + dist;
                    if hit.is_none_or(|(old, _)| score < old) {
                        hit = Some((score, cell));
                    }
                }
            }
        }
        let mut group_hit = None;
        if group_overview {
            let mut closest = f32::MAX;
            let peak = groups.first().map_or(1, |group| group.allocated);
            for (at, group) in groups.iter().take(256).enumerate() {
                let Some(bounds) = group.bounds else { continue };
                let extent = viewport.project(rect, bounds, logarithmic);
                let center = extent.center();
                if !rect.contains(center) {
                    continue;
                }
                let radius = 3. + 8. * (group.allocated as f64 / peak.max(1) as f64).sqrt() as f32;
                painter.circle(
                    center,
                    radius,
                    GREEN.gamma_multiply(0.52),
                    Stroke::new(1., GREEN),
                );
                if let Some(cursor) = cursor {
                    let distance = cursor.distance(center);
                    if distance <= radius + 3. && distance < closest {
                        closest = distance;
                        group_hit = Some(at);
                    }
                }
            }
        }
        if let Some(area) = active_region {
            painter.rect_filled(area, 0.0, GREEN.gamma_multiply(0.18));
            painter.rect_stroke(area, 0.0, Stroke::new(1.0, BRIGHT), StrokeKind::Inside);
        }
        let clicked = region.is_none() && (response.clicked() || response.double_clicked());
        let mut action = region
            .and_then(|region| viewport.region(rect, region, logarithmic))
            .map(|bounds| PlotAction::Select(data.clone(), bounds));
        if let Some(at) = group_hit {
            let group = &groups[at];
            if clicked {
                action = Some(PlotAction::Cluster(at));
            }
            response.on_hover_text(format!(
                "{}\n{}\nMarker at the center of the group's date and size ranges. Area scales with group allocation.",
                cluster_summary(group, by),
                group.evidence
            ));
        } else if let Some((_, cell)) = hit {
            if let Some(id) = cell.single {
                let node = index.get(id);
                let path = index.path(id).to_string_lossy().escape_debug().to_string();
                if clicked {
                    action = Some(if response.double_clicked() {
                        PlotAction::Explore(id)
                    } else {
                        PlotAction::Click(id)
                    });
                }
                response.on_hover_text(format!(
                    "{path}\n{} directly attributed · {} logical (including contents for folders)\n{} {}\nIndexed modification {}",
                    size(cell.bytes),
                    size(node.a.apparent),
                    by.label(),
                    timestamp_label(cell.bounds.time[0]),
                    date(node.a.mtime),
                ));
            } else {
                if clicked && response.double_clicked() {
                    let expanded = View::fit(cell.bounds, logarithmic);
                    self.view = Some(View {
                        time: expanded.time.constrain(fitted.time),
                        size: expanded.size.constrain(fitted.size),
                    });
                } else if clicked {
                    action = Some(PlotAction::Select(data.clone(), cell.bounds));
                }
                response.on_hover_text(format!("{} items · {} allocated\n{} to {}\nClick to review matching items. Double-click to zoom.",
                    cell.count, size(cell.bytes), timestamp_label(cell.bounds.time[0]), timestamp_label(cell.bounds.time[1])));
            }
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(label(
                format!(
                    "{total} of {} dated items in view · {} allocated",
                    summary.count,
                    size(aggregate_bytes)
                ),
                SILVER,
                11.0,
            ));
            ui.label(label("· Direct allocation", MUTED, 10.5)).on_hover_text("Folder points count storage attributed to the folder itself. Table rows include folder contents. GDU folder modification dates include changes in descendants. History shows totals measured by saved scans.");
            if self.mode == Mode::Density {
                ui.label(label(
                    if peak == 0 {
                        "· Brighter means more items"
                    } else {
                        "· Brighter means more allocated storage"
                    },
                    MUTED,
                    10.5,
                ));
            }
            if data.undated != 0 {
                ui.label(label(
                    format!("· {} undated · {}", data.undated, size(data.undated_bytes)),
                    MUTED,
                    10.5,
                ));
            }
            if data.calendar().is_none() {
                ui.label(label("Only archive-default or future dates in these results.", MUTED, 10.5));
            }
        });
        if let Some(message) = self.zoom_error {
            ui.label(label(message, AMBER, 10.5));
        }
        action
    }

    pub fn distribution(
        &mut self,
        ui: &mut Ui,
        at: i64,
        matched: usize,
        date_field: DateField,
        bands: u8,
        ready: bool,
    ) -> Option<PlotAction> {
        let source = self.source.as_ref()?;
        let Some(total) = source.summary() else {
            ui.label("No dated items in this scope.");
            return None;
        };
        let thresholds = [
            at.saturating_sub(365 * DAY),
            at.saturating_sub(90 * DAY),
            at.saturating_sub(30 * DAY),
            at,
        ];
        let band = |time| thresholds.partition_point(|&boundary| time > boundary);
        let names = [
            "1 year or older",
            "90 days to 1 year",
            "30 to 90 days",
            "Last 30 days",
            "After scan date",
        ];
        if self.age_bands.as_ref().is_none_or(|(time, _)| *time != at) {
            self.age_bands = Some((at, source.bins(total.bounds, names.len(), |t, _| band(t))));
        }
        ui.label(
            label(
                format!("Allocation by age · {}", date_field.label()),
                WHITE,
                15.0,
            )
            .strong(),
        );
        ui.label(label(
            format!(
                "At {} · {} dated items · {} with unknown dates",
                date(Some(at)),
                crate::views::commas(total.count as usize),
                crate::views::commas(matched.saturating_sub(total.count as usize))
            ),
            MUTED,
            11.0,
        ));
        let mut action = None;
        let binned = &self.age_bands.as_ref()?.1;
        for (i, name) in names.into_iter().enumerate() {
            let cell = binned.iter().find(|cell| band(cell.bounds.time[0]) == i);
            let active = bands & (1 << i) != 0;
            if cell.is_none() && !active {
                continue;
            }
            let count = cell.map_or(0, |cell| cell.count);
            let bytes = cell.map_or(0, |cell| cell.bytes);
            let bounds = Bounds {
                time: [
                    i.checked_sub(1)
                        .map_or(i64::MIN, |j| thresholds[j].saturating_add(1)),
                    thresholds.get(i).copied().unwrap_or(i64::MAX),
                ],
                bytes: [0, u64::MAX],
            };
            ui.horizontal(|ui| {
                let button = ui.add_enabled(
                    ready,
                    egui::Button::selectable(active, name)
                        .min_size(vec2(ui.available_width().clamp(90.0, 145.0), 24.0))
                        .truncate(),
                );
                if button
                    .on_hover_text(if active {
                        "Clear this age band"
                    } else {
                        "Show matches and select eligible entries"
                    })
                    .clicked()
                {
                    action = Some(PlotAction::AgeBand(source.clone(), bounds, i as u8));
                }
                let share = bytes as f64 / total.bytes.max(1) as f64;
                ui.add(
                    egui::ProgressBar::new(share as f32)
                        .desired_width((ui.available_width() - 156.0).clamp(32.0, 480.0))
                        .desired_height(7.0)
                        .fill(GREEN),
                );
                ui.label(label(
                    format!(
                        "{} · {} items",
                        size(bytes),
                        crate::views::commas(count as usize)
                    ),
                    SILVER,
                    11.5,
                ));
            });
        }
        action
    }

    pub fn invalidate_history(&mut self) {
        self.history = None;
        self.history_view = None;
    }

    pub fn history(
        &mut self,
        ui: &mut Ui,
        scan: &Scan,
        snapshots: &[Snapshot],
    ) -> Option<PlotAction> {
        if self.history.is_none() {
            let reference = Snapshot::measurement(scan, &[]);
            let samples = growth::series(&reference, snapshots)
                .into_iter()
                .filter(|(_, sample)| OffsetDateTime::from_unix_timestamp(sample.time).is_ok())
                .map(|(id, sample)| (id, sample.time, sample.bytes))
                .collect();
            self.history = Some(History { samples });
        }
        self.options(ui, None);
        let samples = &self.history.as_ref()?.samples;
        let (Some(first), Some(last)) = (samples.first(), samples.last()) else {
            ui.label(if scan.index.summary.uncertain_entries > 0 { "This scan has incomplete coverage. Growth comparisons require complete scans of the same locations." } else { "No comparable saved snapshots for this scan scope." });
            return None;
        };
        let bounds = Bounds {
            time: [first.1, last.1],
            bytes: [
                samples.iter().map(|p| p.2).min()?,
                samples.iter().map(|p| p.2).max()?,
            ],
        };
        let fitted = View::fit(bounds, self.log_scale());
        let mut viewport = self.history_view.unwrap_or(fitted);
        self.controls(
            ui,
            &mut viewport,
            (fitted, fitted),
            Some(DatePeriods {
                calendar: fitted.time,
                latest: bounds.time[1],
            }),
            true,
            false,
        );
        ui.menu_button("Snapshot dates", |ui| {
            for (value, hint) in self
                .history_range
                .iter_mut()
                .zip(["From YYYY-MM-DD", "To YYYY-MM-DD"])
            {
                ui.add(
                    eframe::egui::TextEdit::singleline(value)
                        .hint_text(hint)
                        .desired_width(145.0),
                );
            }
            if ui.button("Apply").clicked() {
                let start = open_gdu::model::parse_date(self.history_range[0].trim());
                let end = open_gdu::model::parse_date(self.history_range[1].trim());
                match (start, end) {
                    (Some(start), Some(end)) if start <= end => {
                        let seconds = |d: Date| d.midnight().assume_utc().unix_timestamp() as f64;
                        viewport.time = Span {
                            low: seconds(start),
                            high: seconds(end) + DAY as f64 - 1.0,
                        };
                        self.history_range_error = false;
                        ui.close();
                    }
                    _ => self.history_range_error = true,
                }
            }
            if self.history_range_error {
                ui.label(label("Enter two valid dates in order.", AMBER, 11.0));
            }
        });
        let (rect, response) = canvas(ui, "space-age-history", false, 108.0);
        let (viewport, _, _) = self.interact(ui, rect, &response, viewport, fitted, false);
        self.history_view = Some(viewport);
        grid(
            ui,
            rect,
            viewport,
            self.log_scale(),
            None,
            "Snapshot captured · UTC",
        );
        let samples = &self.history.as_ref()?.samples;
        let paint = ui.painter().with_clip_rect(rect);
        let to_screen = |sample: &(usize, i64, u64)| {
            viewport.position(rect, sample.1, sample.2, self.log_scale())
        };
        for pair in samples.windows(2) {
            // A line guides the eye between recorded observations. Only the dots
            // are measurements.
            paint.line_segment(
                [to_screen(&pair[0]), to_screen(&pair[1])],
                Stroke::new(1.0, GREEN),
            );
        }
        let mut hit = None;
        let mut visible = 0;
        let mut distance = 9.0f32;
        for sample in samples {
            let p = to_screen(sample);
            if !rect.contains(p) {
                continue;
            }
            visible += 1;
            paint.circle_filled(p, 3.8, BRIGHT);
            if let Some(mouse) = response.hover_pos() {
                let d = mouse.distance(p);
                if d < distance {
                    distance = d;
                    hit = Some(sample);
                }
            }
        }
        let clicked = response.clicked();
        if let Some(&(id, timestamp, bytes)) = hit {
            response.on_hover_text(format!(
                "{} UTC\n{} allocated",
                timestamp_label(timestamp),
                size(bytes)
            ));
            if clicked {
                return Some(PlotAction::Snapshot(id));
            }
        }
        ui.label(label(
            format!(
                "{visible} of {} recorded snapshots in view · Whole verified scan scope",
                samples.len()
            ),
            SILVER,
            10.5,
        ));
        None
    }

    fn controls(
        &mut self,
        ui: &mut Ui,
        view: &mut View,
        (fit, initial): (View, View),
        periods: Option<DatePeriods>,
        history: bool,
        zoom_selection: bool,
    ) -> bool {
        let mut zoom = false;
        ui.horizontal_wrapped(|ui| {
            let period = if !history && periods.is_some() && view.time == initial.time {
                "Latest 12 months"
            } else if view.time == fit.time {
                "Full history"
            } else if periods.is_some_and(|p| view.time == p.calendar) {
                "Calendar dates"
            } else {
                "Current range"
            };
            eframe::egui::ComboBox::from_id_salt("age-period")
                .selected_text(period)
                .show_ui(ui, |ui| {
                    if !history && let Some(p) = periods
                        && ui.button("Calendar dates")
                            .on_hover_text("Fit recorded dates, allowing for archive timestamps, future dates and sparse historical outliers.")
                            .clicked()
                    {
                        view.time = p.calendar;
                        ui.close();
                    }
                    if ui.button("Full history").on_hover_text("Show every recorded date, including timestamps preserved by packages and archives.").clicked() {
                        view.time = fit.time;
                        ui.close();
                    }
                    if let Some(p) = periods {
                        for (name, days) in [("Latest 12 months", 365), ("Last month", 30), ("Last week", 7)] {
                            if ui.button(name).on_hover_text("Relative to the latest date in the calendar range.").clicked() {
                                view.time = calendar_window(fit.time, p.latest, days);
                                ui.close();
                            }
                        }
                    }
                });
            if !history {
                ui.selectable_value(&mut self.select, false, "Pan");
                ui.selectable_value(&mut self.select, true, "Select area");
            }
            if ui.button("−").on_hover_text("Zoom out").clicked() {
                *view = self.zoom(*view, fit, 1.0 / 1.6, 0.5, 0.5);
            }
            if ui.button("+").on_hover_text("Zoom in").clicked() {
                *view = self.zoom(*view, fit, 1.6, 0.5, 0.5);
            }
            if !history {
                zoom = ui
                    .add_enabled(
                        zoom_selection,
                        eframe::egui::Button::new("Zoom to selection"),
                    )
                    .on_hover_text("Fit the dated items in the current selection")
                    .clicked();
            }
        });
        zoom
    }

    pub fn options(&mut self, ui: &mut Ui, grouping: Option<&mut GroupBy>) {
        let history = grouping.is_none();
        ui.menu_button("Chart options", |ui| {
            if ui
                .button(if self.log_scale() {
                    "Use linear size"
                } else {
                    "Use log size"
                })
                .clicked()
            {
                self.change_scale();
                ui.close();
            }
            if let Some(grouping) = grouping {
                ui.label("Group table rows");
                ui.menu_button(grouping.label(), |ui| {
                    crate::views::table_groups(ui, grouping)
                });
            }
            ui.label("Zoom axis");
            ui.menu_button(
                match self.axis {
                    Axis::Both => "Both axes",
                    Axis::Time => "Time axis",
                    Axis::Size => "Size axis",
                },
                |ui| {
                    ui.selectable_value(&mut self.axis, Axis::Both, "Both axes");
                    ui.selectable_value(&mut self.axis, Axis::Time, "Time axis");
                    ui.selectable_value(&mut self.axis, Axis::Size, "Size axis");
                },
            );
            if ui.button("Fit all data").clicked() {
                if history {
                    self.history_view = None;
                } else {
                    self.view = self.limits;
                }
                ui.close();
            }
            if ui.button("Reset view").clicked() {
                self.axis = Axis::Both;
                self.select = false;
                if history {
                    self.history_view = None;
                } else {
                    self.view = self.initial;
                }
                ui.close();
            }
        });
    }

    pub fn change_scale(&mut self) {
        self.scale = if self.log_scale() {
            Scale::Linear
        } else {
            Scale::Logarithmic
        };
        let log = self.log_scale();
        let convert_axis = |value: f64| {
            let raw = bytes(value, !log);
            if log {
                raw.max(0.0).ln_1p() / std::f64::consts::LN_2
            } else {
                raw
            }
        };
        let convert = |view: View| View {
            time: view.time,
            size: Span {
                low: convert_axis(view.size.low),
                high: convert_axis(view.size.high),
            },
        };
        self.view = self
            .view
            .map(convert)
            .filter(|view| view.size.width() > 0.0);
        self.initial = self.initial.map(convert);
        self.history_view = self
            .history_view
            .map(convert)
            .filter(|view| view.size.width() > 0.0);
        self.update_limits(false);
    }

    fn zoom(&self, mut view: View, fit: View, factor: f64, time: f64, size: f64) -> View {
        if self.axis != Axis::Size {
            view.time = view.time.zoom(fit.time, factor, time, 2.0);
        }
        if self.axis != Axis::Time {
            view.size = view.size.zoom(
                fit.size,
                factor,
                size,
                if self.log_scale() { 0.01 } else { 1.0 },
            );
        }
        view
    }

    fn interact(
        &mut self,
        ui: &Ui,
        rect: Rect,
        response: &eframe::egui::Response,
        mut view: View,
        fit: View,
        selecting: bool,
    ) -> (View, Option<Rect>, Option<Rect>) {
        let clamped = |p: Pos2| p.clamp(rect.min, rect.max);
        if let Some(position) = response.hover_pos().filter(|p| rect.contains(*p)) {
            let factor = ui.input_mut(|input| {
                let pinch = input.zoom_delta();
                let scroll = input.smooth_scroll_delta.y;
                input.smooth_scroll_delta.y = 0.0;
                if pinch != 1.0 {
                    pinch
                } else {
                    (scroll * 0.005).exp()
                }
            });
            if (factor - 1.0).abs() > f32::EPSILON {
                let x = f64::from((position.x - rect.left()) / rect.width());
                let yy = f64::from((rect.bottom() - position.y) / rect.height());
                view = self.zoom(view, fit, f64::from(factor.clamp(0.25, 4.0)), x, yy);
            }
        }
        // Pointer transitions can arrive together on a fast drag. Handle both
        // events so a release outside the chart completes a bounded selection.
        let (press, release, pointer, cancel) = ui.input(|input| {
            use eframe::egui::{Event, Key, PointerButton};
            let mut press = None;
            let mut release = None;
            for event in &input.events {
                if let Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers,
                } = event
                {
                    if *pressed {
                        press = Some((*pos, modifiers.shift));
                    } else {
                        release = Some(*pos);
                    }
                }
            }
            let cancel = input.key_pressed(Key::Escape)
                || (release.is_none() && !input.pointer.primary_down());
            (press, release, input.pointer.interact_pos(), cancel)
        });
        if let Some((origin, pan_override)) = press
            && rect.contains(origin)
            && ui.ctx().layer_id_at(origin) == Some(response.layer_id)
        {
            self.drag = Some(Drag {
                origin,
                pan: (!selecting || pan_override).then_some(view),
            });
        }
        if cancel {
            self.drag = None;
        }
        let drag = if release.is_some() {
            self.drag.take()
        } else {
            self.drag
        };
        let mut selected = None;
        let mut active_region = None;
        if let Some((drag, pointer)) = drag.zip(release.or(pointer))
            && drag.origin.distance_sq(pointer) >= 16.0
        {
            if let Some(from) = drag.pan {
                let delta = pointer - drag.origin;
                view.time = from
                    .time
                    .shifted(-f64::from(delta.x / rect.width()) * from.time.width())
                    .constrain(fit.time);
                view.size = from
                    .size
                    .shifted(f64::from(delta.y / rect.height()) * from.size.width())
                    .constrain(fit.size);
            } else {
                let area = Rect::from_two_pos(drag.origin, clamped(pointer));
                active_region = Some(area);
                if release.is_some() && area.width() >= 3.0 && area.height() >= 3.0 {
                    selected = Some(area);
                }
            }
        }
        (view, selected, active_region)
    }
}

fn calendar_window(limit: Span, latest: i64, days: i64) -> Span {
    let Ok(end) = OffsetDateTime::from_unix_timestamp(latest) else {
        return limit;
    };
    let day = end.date();
    let start = if days == 7 {
        day.checked_sub(Duration::days(6))
    } else if days == 30 {
        let (year, month) = if day.month() == Month::January {
            (day.year() - 1, Month::December)
        } else {
            (day.year(), day.month().previous())
        };
        (1..=day.day())
            .rev()
            .find_map(|d| Date::from_calendar_date(year, month, d).ok())
    } else {
        (1..=day.day())
            .rev()
            .find_map(|d| Date::from_calendar_date(day.year() - 1, day.month(), d).ok())
    };
    start.map_or(limit, |start| {
        let low = (start.midnight().assume_utc().unix_timestamp() as f64).max(limit.low);
        let end_of_day = (latest.div_euclid(DAY) + 1) * DAY - 1;
        let high = (latest as f64 + ((latest as f64 - low) * 0.035).max(60.0))
            .min(end_of_day as f64)
            .min(limit.high);
        if low < high {
            Span { low, high }
        } else {
            limit
        }
    })
}

fn timestamp_label(timestamp: i64) -> String {
    OffsetDateTime::from_unix_timestamp(timestamp).map_or_else(
        |_| "Unavailable".into(),
        |time| {
            format!(
                "{} {:02}:{:02}:{:02}",
                time.date(),
                time.hour(),
                time.minute(),
                time.second()
            )
        },
    )
}

fn cluster_summary(cluster: &Cluster, by: DateField) -> String {
    let period = cluster.bounds.map_or_else(
        || "No verified dates".into(),
        |b| {
            format!(
                "Members · {} · {} to {}",
                by.label(),
                date(Some(b.time[0])),
                date(Some(b.time[1]))
            )
        },
    );
    let undated = if cluster.undated == 0 {
        String::new()
    } else {
        format!(" · {} undated", cluster.undated)
    };
    format!(
        "{} · {} allocated · {} items · {period}{undated}",
        cluster.name.escape_debug(),
        size(cluster.allocated),
        cluster.members.len()
    )
}

fn intensity(amount: u64, maximum: u64) -> f64 {
    (amount as f64).ln_1p() / (maximum.max(1) as f64).ln_1p()
}

fn green_heat(intensity: f64) -> Color32 {
    Color32::from_rgba_unmultiplied(49, 178, 126, (24.0 + 145.0 * intensity) as u8)
}

fn canvas(ui: &mut Ui, id: &str, select: bool, reserved: f32) -> (Rect, eframe::egui::Response) {
    let width = ui.available_width().max(90.0);
    let height = (ui.ctx().content_rect().height() * 0.43)
        .clamp(215.0, 415.0)
        .min((ui.available_height() - reserved).max(146.0));
    let (_, outer) = ui.allocate_space(vec2(width, height));
    let canvas = Rect::from_min_max(
        outer.min + vec2((width * 0.22).min(68.0), 7.0),
        outer.max - vec2(14.0, 44.0),
    );
    let response = ui.interact(canvas, ui.make_persistent_id(id), Sense::click_and_drag());
    let icon = if select {
        CursorIcon::Crosshair
    } else if response.dragged() {
        CursorIcon::Grabbing
    } else {
        CursorIcon::Grab
    };
    (canvas, response.on_hover_cursor(icon))
}

fn visible_bins(data: &Spatial, view: View, rect: Rect, log: bool, density: bool) -> Vec<Cell> {
    let Some(bounds) = view.region(rect, rect, log) else {
        return Vec::new();
    };
    let (target, minimum) = if density {
        (1400.0, 12.0)
    } else {
        (2600.0, 6.0)
    };
    let diameter = (rect.width() * rect.height() / target).sqrt().max(minimum);
    let columns = (rect.width() / diameter).floor().max(1.0) as usize;
    let rows = (rect.height() / diameter).floor().max(1.0) as usize;
    let time_scale = columns as f64 / view.time.width();
    // Invert the size scale once per row, rather than taking a logarithm for
    // every file when several projected rows cross a spatial-index leaf.
    let size_edges: Vec<_> = (1..rows)
        .map(|row| {
            let edge = view.size.at(row as f64 / rows as f64);
            let lower = bytes(edge, log).floor() as u64;
            u128::from(lower) + u128::from(y(lower, log) < edge)
        })
        .collect();
    data.bins(bounds, columns * rows, |time, bytes| {
        let column = ((time as f64 - view.time.low) * time_scale) as usize;
        let row = size_edges.partition_point(|&edge| edge <= u128::from(bytes));
        row * columns + column.min(columns - 1)
    })
}

fn grid(ui: &Ui, rect: Rect, view: View, log: bool, age_at: Option<i64>, caption: &str) {
    let paint = ui.painter();
    paint.rect_filled(rect, 5.0, Color32::from_rgb(8, 15, 12));
    paint.rect_stroke(rect, 5.0, Stroke::new(1.0, EDGE), StrokeKind::Inside);
    for (t, text) in time_ticks(
        view.time,
        (rect.width() / 100.0).clamp(2.0, 9.0) as usize,
        age_at,
    ) {
        let x = rect.left() + rect.width() * view.time.fraction(t as f64) as f32;
        paint.vline(x, rect.y_range(), Stroke::new(0.7, EDGE));
        if x > rect.left() + 19.0 && x < rect.right() - 14.0 {
            paint.text(
                pos2(x, rect.bottom() + 7.0),
                Align2::CENTER_TOP,
                text,
                mono(10.0),
                SILVER,
            );
        }
    }
    let goal = f64::from((rect.height() / 44.0).clamp(3.0, 9.0));
    let logarithmic_ticks = log && view.size.width() >= 1.5;
    let tick_range = if logarithmic_ticks {
        view.size
    } else {
        Span {
            low: bytes(view.size.low, log).max(0.0),
            high: bytes(view.size.high, log),
        }
    };
    let step = if logarithmic_ticks {
        (tick_range.width() / goal).ceil().max(1.0)
    } else {
        nice_step(tick_range.width() / goal).max(1.0)
    };
    let first = (tick_range.low / step).ceil().max(0.0) * step;
    for i in 0..15 {
        let value = first + f64::from(i) * step;
        if value > tick_range.high {
            break;
        }
        let measurement = if logarithmic_ticks {
            if value == 0.0 {
                0
            } else {
                1u64.checked_shl(value as u32).unwrap_or(u64::MAX)
            }
        } else {
            value.round() as u64
        };
        let fraction = view.size.fraction(y(measurement, log));
        if !(0.0..=1.0).contains(&fraction) {
            continue;
        }
        let line_y = rect.bottom() - rect.height() * fraction as f32;
        paint.hline(rect.x_range(), line_y, Stroke::new(0.7, EDGE));
        paint.text(
            pos2(rect.left() - 6.0, line_y),
            Align2::RIGHT_CENTER,
            size(measurement),
            mono(10.0),
            SILVER,
        );
    }
    paint.text(
        pos2(rect.center().x, rect.bottom() + 24.0),
        Align2::CENTER_TOP,
        if age_at.is_none()
            && (view.time.low.floor() as i64).div_euclid(DAY)
                == (view.time.high.floor() as i64).div_euclid(DAY)
            && let Ok(stamp) = OffsetDateTime::from_unix_timestamp(view.time.low.floor() as i64)
        {
            format!("{caption} · {}", stamp.date())
        } else {
            caption.to_owned()
        },
        mono(10.0),
        MUTED,
    );
}

fn nice_step(step: f64) -> f64 {
    let power = 10f64.powf(step.log10().floor());
    let ratio = step / power;
    power
        * if ratio <= 1.0 {
            1.0
        } else if ratio <= 2.0 {
            2.0
        } else if ratio <= 5.0 {
            5.0
        } else {
            10.0
        }
}

fn time_ticks(span: Span, goal: usize, age_at: Option<i64>) -> Vec<(i64, String)> {
    let need = span.width() / goal as f64;
    let low = span.low.ceil() as i64;
    let high = span.high.floor() as i64;
    let mut output = Vec::new();
    let mut push = |t, fallback: String| {
        let label = if let Some(current) = age_at {
            let difference: i64 = current.saturating_sub(t);
            if difference.abs() < DAY {
                format!(
                    "{}{} hr",
                    if difference < 0 { "+" } else { "" },
                    difference.abs() / 3600
                )
            } else {
                format!(
                    "{}{} d",
                    if difference < 0 { "+" } else { "" },
                    difference.abs() / DAY
                )
            }
        } else {
            fallback
        };
        output.push((t, label));
    };
    if need >= 22.0 * DAY as f64 {
        let Ok(date) = OffsetDateTime::from_unix_timestamp(low) else {
            return output;
        };
        let months = need / (30.44 * DAY as f64);
        let step = if months >= 10.0 {
            12 * nice_step((months / 12.0).max(1.0)) as i64
        } else {
            [1, 2, 3, 6, 12]
                .into_iter()
                .find(|&step| step as f64 >= months)
                .unwrap_or(12)
        };
        let first = i64::from(date.year()) * 12 + i64::from(date.month() as u8) - 1;
        let aligned = (first - 1).div_euclid(step) * step + step;
        for i in 0..24 {
            let month = aligned + i * step;
            let Ok(day) = Date::from_calendar_date(
                month.div_euclid(12) as i32,
                Month::try_from((month.rem_euclid(12) + 1) as u8).expect("valid month"),
                1,
            ) else {
                break;
            };
            let t = day.midnight().assume_utc().unix_timestamp();
            if t > high {
                break;
            }
            if t >= low {
                let label = if step >= 12 {
                    day.year().to_string()
                } else {
                    format!("{}-{:02}", day.year(), day.month() as u8)
                };
                push(t, label);
            }
        }
    } else {
        let step = [
            1,
            5,
            15,
            30,
            60,
            300,
            900,
            1800,
            3600,
            10800,
            21600,
            43200,
            DAY,
            2 * DAY,
            7 * DAY,
            14 * DAY,
            21 * DAY,
        ]
        .into_iter()
        .find(|&s| s as f64 >= need)
        .unwrap_or(21 * DAY);
        let offset = if step % (7 * DAY) == 0 { 4 * DAY } else { 0 };
        let first = (low - offset - 1).div_euclid(step) * step + step + offset;
        for t in (0..24).map(|i| first + i * step).take_while(|&t| t <= high) {
            if let Ok(d) = OffsetDateTime::from_unix_timestamp(t) {
                let same_day = low.div_euclid(DAY) == high.div_euclid(DAY);
                let label = if step < 60 {
                    format!("{:02}:{:02}:{:02}", d.hour(), d.minute(), d.second())
                } else if span.width() < DAY as f64 * 1.5 {
                    if same_day {
                        format!("{:02}:{:02}", d.hour(), d.minute())
                    } else {
                        format!(
                            "{:02}-{:02} {:02}:{:02}",
                            d.month() as u8,
                            d.day(),
                            d.hour(),
                            d.minute()
                        )
                    }
                } else {
                    d.date().to_string()
                };
                push(t, label);
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_cluster_opens_its_dated_and_undated_members() {
        use eframe::egui::{Context, Event, Modifiers, PointerButton, RawInput};
        use open_gdu::analytics::{Filter, query};
        use std::{
            path::Path,
            sync::atomic::AtomicBool,
            time::{Duration, Instant},
        };

        let export = serde_json::json!([1,2,{"progname":"gdu","progver":open_gdu::gdu::VERSION},
            [{"name":"/sample","dsize":16},[{"name":"Demo.app","dsize":16,"mtime":100},
              {"name":"undated.bin","dsize":12}]]]);
        let mut index = Index::default();
        index
            .ingest(export.to_string().as_bytes(), Path::new("/sample"))
            .unwrap();
        let index = Arc::new(index);
        let rows = query(
            &index,
            &Filter {
                global: true,
                chart: true,
                ..Filter::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        let ctx = Context::default();
        let mut chart = AgePlot {
            dimension: Dimension::Applications,
            mode: Mode::Clusters,
            ..Default::default()
        };
        chart.sync(&rows);
        let mut frame = |events| {
            ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1100., 760.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    chart.clusters(
                        ui,
                        &index,
                        &rows,
                        DateField::Modified,
                        RelationshipSources {
                            rules: &[],
                            duplicates: None,
                            applications: Some(&[]),
                            inventory_failed: false,
                        },
                        &Selection::default(),
                    );
                },
            )
        };
        let mut find_text = |prefix: &str, events| {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut output = frame(events);
            loop {
                if let Some(point) = output.shapes.iter().find_map(|s| match &s.shape {
                    eframe::egui::Shape::Text(t) if t.galley.job.text.starts_with(prefix) => {
                        Some(t.pos + t.galley.size() * 0.5)
                    }
                    _ => None,
                }) {
                    break point;
                }
                assert!(
                    Instant::now() < deadline,
                    "Missing group or member: {prefix}"
                );
                std::thread::sleep(Duration::from_millis(2));
                output = frame(vec![]);
            }
        };
        let pos = find_text("Demo.app  ·  16 B  ·  2 items", vec![]);
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        find_text(
            "undated.bin  ·  12 B",
            vec![Event::PointerMoved(pos), button(true), button(false)],
        );
        let drill = chart.drill.as_ref().unwrap();
        assert_eq!(
            (drill.summary().unwrap().bytes, drill.undated_bytes),
            (4, 12)
        );
    }

    #[test]
    fn viewport_round_trips_and_zooms_around_cursor() {
        let bounds = Bounds {
            time: [-20_000, 20_000],
            bytes: [0, 16 << 20],
        };
        let limits = View::fit(bounds, true);
        let mut plot = AgePlot::default();
        let zoomed = plot.zoom(limits, limits, 4.0, 0.3, 0.7);
        assert!((limits.time.at(0.3) - zoomed.time.at(0.3)).abs() < 0.001);
        assert!((limits.size.at(0.7) - zoomed.size.at(0.7)).abs() < 0.001);
        plot.axis = Axis::Time;
        assert_eq!(plot.zoom(limits, limits, 4.0, 0.3, 0.7).size, limits.size);
        let rect = Rect::from_min_max(pos2(0.0, 0.0), pos2(800.0, 350.0));
        assert!(limits.region(rect, rect, true).unwrap().contains(bounds));
    }

    #[test]
    fn pointer_zoom_and_same_frame_rectangular_selection_are_exact() {
        use eframe::egui::{Context, Event, Modifiers, PointerButton, RawInput};
        use open_gdu::{
            analytics::{Filter, query},
            model::{Attributes, CategoryRule, Node},
        };
        use std::sync::atomic::AtomicBool;
        let mut index = Index::default();
        for (id, (timestamp, allocation)) in [(-45_000, 12_000), (20_000, 11_000_000)]
            .into_iter()
            .enumerate()
        {
            index.nodes.push(Node {
                a: Attributes {
                    name: format!("/fixture-{id}"),
                    mtime: Some(timestamp),
                    allocated: allocation,
                    ..Default::default()
                },
                parent: None,
                end: id as Id + 1,
                folder: false,
                category: 0,
                rule: CategoryRule::Pending,
                cleanup: None,
                unsafe_name: false,
            });
            index.roots.push(id as Id);
        }
        let index = Arc::new(index);
        let cancel = AtomicBool::new(false);
        let rows = query(
            &index,
            &Filter {
                chart: true,
                ..Default::default()
            },
            &cancel,
        )
        .unwrap();
        let mut plot = AgePlot::default();
        plot.sync(&rows);
        let selected = Selection::default();
        let context = Context::default();
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(840.0, 640.0));
        let frame = |plot: &mut AgePlot, events| {
            let mut action = None;
            let mut rect = Rect::NOTHING;
            let _ = context.run_ui(
                RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    let id = ui.make_persistent_id("space-age-map");
                    action = plot.map(ui, &index, &selected, DateField::Modified, &[], &rows);
                    rect = ui.ctx().read_response(id).unwrap().rect;
                },
            );
            (action, rect)
        };
        let (_, rect) = frame(&mut plot, vec![]);
        let inside = rect.center();
        frame(&mut plot, vec![Event::PointerMoved(inside)]);
        let fitted = plot.view.unwrap();
        frame(&mut plot, vec![Event::Zoom(2.0)]);
        assert!(plot.view.unwrap().time.width() < fitted.time.width());

        plot.view = Some(fitted);
        plot.select = true;
        let from = rect.left_top() + vec2(1.0, 1.0);
        let to = rect.right_bottom() + vec2(20.0, 20.0);
        let button = |pos, pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let (action, _) = frame(
            &mut plot,
            vec![
                Event::PointerMoved(from),
                button(from, true),
                Event::PointerMoved(to),
                button(to, false),
            ],
        );
        let Some(PlotAction::Select(data, view)) = action else {
            panic!("expected a rectangle selection")
        };
        let mut ids = data.select(view, &cancel).unwrap();
        ids.sort_unstable();
        assert_eq!(ids, [0, 1]);
    }

    #[test]
    fn dense_view_keeps_archive_dates_without_painting_across_empty_years() {
        use open_gdu::model::{Attributes, CategoryRule, Node};
        use std::sync::atomic::AtomicBool;

        let old = 940_000_000;
        let recent = 1_700_000_000;
        let future = now() + 2 * DAY;
        let dates = [
            -315_619_200,
            0,
            1,
            123_456_789,
            315_532_800,
            499_162_500,
            old,
            recent,
            recent - 170 * DAY,
            future,
        ];
        let count = 12_000;
        let cancel = AtomicBool::new(false);
        let index = Index {
            nodes: (0..count)
                .map(|id| Node {
                    a: Attributes {
                        mtime: Some(dates[id as usize % dates.len()]),
                        allocated: 4096 * (1 + u64::from(id % 511)),
                        ..Default::default()
                    },
                    parent: None,
                    end: id + 1,
                    folder: false,
                    category: 0,
                    rule: CategoryRule::Pending,
                    cleanup: None,
                    unsafe_name: false,
                })
                .collect(),
            ..Default::default()
        };
        let ids = (0..count).collect::<Vec<_>>();
        let data = Arc::new(
            Spatial::from_index(&index, &ids, |id| index.get(id).a.mtime, &cancel).unwrap(),
        );
        // Repeated historical dates can survive the percentile-based calendar fit.
        assert_eq!(data.calendar(), Some([dates[0], recent]));
        let mut chart = AgePlot {
            source: Some(data.clone()),
            ..Default::default()
        };
        chart.update_limits(true);
        let rect = Rect::from_min_size(Pos2::ZERO, vec2(1400.0, 360.0));
        let initial = chart.view.unwrap();
        assert!(initial.time.low > (recent - 367 * DAY) as f64);
        assert!(initial.time.high < future as f64);
        let full = chart.limits.unwrap();
        for density in [false, true] {
            let preferred = visible_bins(&data, initial, rect, true, density);
            assert_eq!(
                preferred.iter().map(|cell| cell.count).sum::<u32>(),
                2 * count / dates.len() as u32
            );
            assert!(
                preferred
                    .iter()
                    .all(|cell| cell.bounds.time[0] >= recent - 170 * DAY)
            );
            let bins = visible_bins(&data, full, rect, true, density);
            assert_eq!(bins.iter().map(|cell| cell.count).sum::<u32>(), count);
            assert_eq!(
                bins.iter().map(|cell| cell.bytes).sum::<u64>(),
                data.summary().unwrap().bytes
            );
            // Nearby stamps can share a screen cell, even a second apart at the Unix epoch.
            assert!(bins.iter().all(|cell| {
                let [first, last] = cell.bounds.time;
                first == last
                    || [first, last] == [0, 1]
                    || [first, last] == [recent - 170 * DAY, recent]
            }));
        }
        let archive_and_future_ids = [1, 2, 3, 4, 5, 9];
        let data = Spatial::from_index(
            &index,
            &archive_and_future_ids,
            |id| index.get(id).a.mtime,
            &cancel,
        )
        .unwrap();
        assert!(data.calendar().is_none());
        chart.source = Some(Arc::new(data));
        chart.update_limits(true);
        assert_eq!(chart.view.unwrap().time, chart.limits.unwrap().time);
    }

    #[test]
    fn calendar_period_uses_leap_year_and_utc_year_boundary() {
        let stamp = |year, month, day| {
            Date::from_calendar_date(year, month, day)
                .unwrap()
                .midnight()
                .assume_utc()
                .unix_timestamp() as f64
        };
        let span = Span {
            low: stamp(1960, Month::January, 1),
            high: stamp(2024, Month::March, 31),
        };
        assert_eq!(
            calendar_window(span, span.high as i64, 30).low,
            stamp(2024, Month::February, 29)
        );
        assert_eq!(
            calendar_window(span, span.high as i64, 365).low,
            stamp(2023, Month::March, 31)
        );
        let future = Span {
            low: stamp(2025, Month::January, 1),
            high: stamp(2026, Month::January, 1),
        };
        assert_eq!(calendar_window(future, span.high as i64, 7), future);
        let ticks = time_ticks(span, 8, None);
        assert!(ticks.iter().any(|(time, _)| *time < 0));
        assert!(
            ticks
                .iter()
                .all(|(t, _)| OffsetDateTime::from_unix_timestamp(*t).unwrap().ordinal() == 1)
        );
    }
    #[test]
    #[ignore = "opt-in benchmark for million-file chart frames"]
    fn renders_million_file_viewports() {
        use eframe::egui::{Context, RawInput};
        use open_gdu::model::{Attributes, CategoryRule, Node};
        use std::{sync::atomic::AtomicBool, time::Instant};

        let count: Id = std::env::var("OPEN_GDU_BENCH_FILES")
            .unwrap_or_else(|_| "1000000".into())
            .parse()
            .unwrap();
        assert!((1_000_000..=10_000_000).contains(&count));
        let cancel = AtomicBool::new(false);
        let source = Instant::now();
        let index = Arc::new(Index {
            nodes: (0..count)
                .map(|id| Node {
                    a: Attributes {
                        mtime: Some(1_700_000_000 - i64::from(id % 2099) * DAY),
                        allocated: 4096 << ((id / 2099) % 14),
                        ..Default::default()
                    },
                    parent: None,
                    end: id + 1,
                    folder: false,
                    category: (id % 4) as u16,
                    rule: CategoryRule::Pending,
                    cleanup: None,
                    unsafe_name: false,
                })
                .collect(),
            ..Default::default()
        });
        let mut rows = Rows::default();
        rows.ids = Arc::new((0..count).collect());
        rows.spatial = Some(Arc::new(
            Spatial::from_index(&index, &rows.ids, |id| index.get(id).a.mtime, &cancel).unwrap(),
        ));
        assert_eq!(
            rows.spatial.as_ref().unwrap().summary().unwrap().count,
            count
        );
        let setup = source.elapsed();
        let context = Context::default();
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 760.0));
        let mut chart = AgePlot::default();
        chart.sync(&rows);
        let selection = Selection::default();
        let fitted = chart.limits.unwrap();

        for (mode, label) in [(Mode::Timeline, "timeline"), (Mode::Density, "density")] {
            chart.change_mode(mode);
            let mut elapsed = Vec::new();
            for step in 0..81 {
                let center = f64::from(step) / 81.0;
                chart.view = Some(View {
                    time: fitted.time.zoom(fitted.time, 2.5, center, 2.0),
                    size: fitted.size.zoom(fitted.size, 1.8, 1.0 - center, 0.01),
                });
                let start = Instant::now();
                let output = context.run_ui(
                    RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| {
                        chart.map(ui, &index, &selection, DateField::Modified, &[], &rows);
                    },
                );
                let painted = context.tessellate(output.shapes, output.pixels_per_point);
                assert!(!painted.is_empty());
                if step != 0 {
                    elapsed.push(start.elapsed().as_secs_f64() * 1000.0);
                }
            }
            elapsed.sort_unstable_by(f64::total_cmp);
            println!(
                "files={count} mode={label} setup_s={:.3} frame_median_ms={:.3} frame_p95_ms={:.3}",
                setup.as_secs_f64(),
                elapsed[elapsed.len() / 2],
                elapsed[elapsed.len() * 95 / 100]
            );
        }
    }
}
