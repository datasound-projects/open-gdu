use crate::{age_plot::AgePlot, charts::*, duplicate_view, rescue_view, selection, views};
use eframe::egui::{
    self, Color32, Context, FontFamily, FontId, Key, Modifiers, RichText, Stroke, TextStyle, Ui,
};
use open_gdu::{
    analytics::{Filter, RowGroup, Rows},
    duplicates,
    gdu::{self, Drive, Scan},
    history::{self, Changes, Impact, Snapshot},
    inspection::{self, Inspection, PreviewCopy},
    inventory::{self, Application},
    model::{Id, Index, Settings},
    operations::{
        self, BasketBatch, BasketReconciliation, FinderBatch, Method, Outcome,
        State as BasketState, Target,
    },
    platform,
};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View {
    Overview,
    Explore,
    Age,
    Duplicates,
    Suggestions,
    Applications,
    Workspace,
    Cleanup,
    PastActions,
    #[cfg(target_os = "macos")]
    Cybersecurity,
    Rescue,
}

impl View {
    pub const ALL: [Self; 7 + cfg!(target_os = "macos") as usize] = [
        Self::Overview,
        Self::Explore,
        Self::Age,
        Self::Duplicates,
        Self::Applications,
        Self::Cleanup,
        #[cfg(target_os = "macos")]
        Self::Cybersecurity,
        Self::Rescue,
    ];
    pub fn routes() -> impl Iterator<Item = Self> {
        Self::ALL.into_iter().chain([
            Self::Workspace,
            Self::Suggestions,
            Self::Duplicates,
            Self::PastActions,
        ])
    }
    pub fn section(self) -> Self {
        match self {
            Self::Applications
            | Self::Workspace
            | Self::Age
            | Self::Suggestions
            | Self::Duplicates => Self::Explore,
            Self::PastActions | Self::Rescue => Self::Cleanup,
            other => other,
        }
    }

    fn shows_files(self) -> bool {
        matches!(self, Self::Explore | Self::Age)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Explore => "Explore",
            Self::Age => "Size over time",
            Self::Duplicates => "Duplicates",
            Self::Suggestions => "Suggestions",
            Self::Applications => "Applications",
            Self::Workspace => "Developer & AI",
            Self::Cleanup => "Cleanup",
            Self::PastActions => "Past actions",
            #[cfg(target_os = "macos")]
            Self::Cybersecurity => "Security Inbox",
            Self::Rescue => "Free up space",
        }
    }
    pub fn slug(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Explore => "explore",
            Self::Age => "age",
            Self::Duplicates => "duplicates",
            Self::Suggestions => "suggestions",
            Self::Applications => "applications",
            Self::Workspace => "workspace",
            Self::Cleanup => "cleanup",
            Self::PastActions => "past-actions",
            #[cfg(target_os = "macos")]
            Self::Cybersecurity => "cybersecurity",
            Self::Rescue => "rescue",
        }
    }
}

pub enum Action {
    Explore(Id),
    Open(Id),
    Reveal(Id),
    SelectForRemoval(Id),
    ReviewRemoval(Id, Method),
    #[cfg(target_os = "macos")]
    AskAi(Id, &'static str),
    Copy(Id),
    Preview(Id),
    Stage(Id),
    ScanFolder(Id),
}

pub struct Job<T, P = String> {
    rx: Receiver<Result<T, String>>,
    progress: Arc<Mutex<Option<P>>>,
    cancel: Arc<AtomicBool>,
    pub label: P,
    pub started: Instant,
}

impl<T: Send + 'static> Job<T> {
    pub(crate) fn spawn(
        ctx: &Context,
        label: &str,
        task: impl FnOnce(&AtomicBool, &dyn Fn(String)) -> Result<T, String> + Send + 'static,
    ) -> Self {
        Self::reporting(ctx, label, label.to_owned(), task)
    }
}

impl<T: Send + 'static, P: Send + 'static> Job<T, P> {
    pub(crate) fn reporting(
        ctx: &Context,
        name: &str,
        label: P,
        task: impl FnOnce(&AtomicBool, &dyn Fn(P)) -> Result<T, String> + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let token = cancel.clone();
        let progress = Arc::new(Mutex::new(None));
        let latest = progress.clone();
        let repaint = ctx.clone();
        let start = thread::Builder::new().name(name.into()).spawn(move || {
            let progress = |message| {
                if let Ok(mut slot) = latest.lock() {
                    *slot = Some(message);
                }
                repaint.request_repaint();
            };
            let result = task(&token, &progress);
            let _ = tx.send(result);
            repaint.request_repaint();
        });
        let _ = start; // A failed spawn drops the sender and is reported by poll.
        Self {
            rx,
            progress,
            cancel,
            label,
            started: Instant::now(),
        }
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn cancelling(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn wait_until(&self, deadline: Instant) -> Option<Result<T, String>> {
        match self
            .rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Some(Err("Background worker stopped unexpectedly".into()))
            }
        }
    }

    pub(crate) fn poll(&mut self) -> Option<Result<T, String>> {
        if let Ok(mut progress) = self.progress.try_lock()
            && let Some(label) = progress.take()
        {
            self.label = label;
        }
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err("Background worker stopped unexpectedly".into()))
            }
        }
    }
}

impl<T, P> Drop for Job<T, P> {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Projection {
    #[default]
    Location,
    Sunburst,
    Category,
    Age,
    Cleanup,
    Relationships,
}
impl Projection {
    pub const ALL: [Self; 6] = [
        Self::Location,
        Self::Sunburst,
        Self::Category,
        Self::Age,
        Self::Cleanup,
        Self::Relationships,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Location => "Treemap",
            Self::Sunburst => "Sunburst",
            Self::Category => "Categories",
            Self::Age => "Timeline",
            Self::Cleanup => "Cleanup",
            Self::Relationships => "Relationships",
        }
    }
}

pub struct InspectionUi {
    pub id: Id,
    pub path: PathBuf,
    pub result: Option<Result<Inspection, String>>,
    pub texture: Option<egui::TextureHandle>,
}

// Atomic basket replacements, journal appends and snapshot directory changes
// have independent identities. A notification alone is not a reason to reread all three.
#[cfg(target_os = "macos")]
struct ProfileWatch {
    stream: Option<open_gdu::growth::watch::Watch>,
    focused: bool,
    dir: PathBuf,
    generation: u64,
    stamps: [Option<(u64, u64, i64, i64)>; 6],
}

#[cfg(target_os = "macos")]
impl ProfileWatch {
    fn stamps(dir: &std::path::Path) -> [Option<(u64, u64, i64, i64)>; 6] {
        use std::os::unix::fs::MetadataExt;
        [
            history::BASKET_FILE,
            history::JOURNAL_NAME,
            "snapshots",
            "settings.json",
            open_gdu::security::inbox::FILE,
            "security.json",
        ]
        .map(|name| {
            let m = std::fs::symlink_metadata(dir.join(name)).ok()?;
            Some((m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
        })
    }

    fn start(ctx: &Context) -> Option<Self> {
        let dir = history::data_dir().ok()?;
        let ctx = ctx.clone();
        let stream = open_gdu::growth::watch::Watch::notifying(
            std::slice::from_ref(&dir),
            &[],
            Some(Box::new(move || ctx.request_repaint())),
        )
        .ok();
        let generation = stream.as_ref().map_or(0, |w| w.generation());
        let stamps = Self::stamps(&dir);
        Some(Self {
            stream,
            focused: false,
            dir,
            generation,
            stamps,
        })
    }

    fn changes(&mut self, focused: bool) -> [bool; 6] {
        let gained_focus = focused && !self.focused;
        self.focused = focused;
        let next = self.stream.as_ref().map_or(0, |w| w.generation());
        if self.generation == next && !gained_focus {
            return [false; 6];
        }
        self.generation = next;
        let stamps = Self::stamps(&self.dir);
        let previous = std::mem::replace(&mut self.stamps, stamps);
        std::array::from_fn(|i| previous[i] != stamps[i])
    }
}

struct LocalHistory {
    snapshots: Option<Result<history::SnapshotCatalog, String>>,
    outcomes: Option<Result<Vec<Outcome>, String>>,
    basket: Option<(u64, Result<selection::Basket, String>)>,
    maintenance_error: Option<String>,
}

#[derive(Default)]
pub(crate) struct DuplicateScope {
    retained: Arc<Vec<Id>>,
}

pub(crate) struct FinderHandoff {
    batch: FinderBatch,
    checked_at: Instant,
    logs: Vec<(String, Outcome)>,
    basket: Vec<Target>,
    authorization: Vec<Target>,
    left_app: bool,
    removal_lock: std::fs::File,
}

#[derive(Default)]
pub struct FileResults {
    pub filter: Filter,
    parked: Option<(Filter, selection::Selection)>,
    pub rows: Rows,
    requested: Option<Filter>,
    applied: Option<Filter>,
    job: Option<Job<FileQuery>>,
    pub error: Option<String>,
    chart_job: Option<Job<open_gdu::age_index::Spatial>>,
    pub chart_error: Option<String>,
}

struct FileQuery {
    rows: Rows,
    narrowed: Option<(selection::Selection, selection::Selection)>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AgeTable {
    #[default]
    All,
    Matches,
    Selected,
}

#[derive(Default)]
struct AgeReview {
    mode: AgeTable,
    matches: selection::Selection,
    bands: u8,
    projected: Option<(AgeTable, u64, AgeRows)>,
    job: Option<(AgeTable, u64, Job<AgeRows>)>,
}

struct AgeRows {
    ids: Arc<Vec<Id>>,
    groups: Vec<RowGroup>,
    headers: Vec<usize>,
}

impl AgeRows {
    fn project(
        index: &Index,
        base: &[Id],
        groups: Vec<RowGroup>,
        selection: &selection::Selection,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let ids = selection.in_table_order(base, cancel)?;
        let mut result = Self {
            ids: Arc::new(ids),
            groups: Vec::new(),
            headers: Vec::new(),
        };
        let mut next = 0;
        for (start, name, count, _) in groups {
            let first = next;
            let mut bytes = 0u64;
            for chunk in base[start..start + count].chunks(8192) {
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cancelled".into());
                }
                for id in chunk {
                    if result.ids.get(next) == Some(id) {
                        bytes = bytes.saturating_add(index.direct_allocation(*id));
                        next += 1;
                    }
                }
            }
            if next != first {
                result.headers.push(first + result.groups.len());
                result.groups.push((first, name, next - first, Some(bytes)));
            }
        }
        Ok(result)
    }
}

fn age_candidate(
    scan: &Scan,
    settings: &Settings,
    retained: &[Id],
    id: Id,
    individual: bool,
) -> bool {
    let node = scan.index.get(id);
    // Folding the selection into an ancestor would include paths outside the chart query.
    (!node.folder || individual)
        && !retained
            .get(retained.partition_point(|&item| item < id))
            .is_some_and(|&item| item < node.end)
        && operations::suggestion_restriction(scan, id, settings).is_ok()
}

pub struct SelectionChange {
    selected: selection::Selection,
    chart: Option<(selection::Selection, u8)>,
}

impl From<selection::Selection> for SelectionChange {
    fn from(selected: selection::Selection) -> Self {
        Self {
            selected,
            chart: None,
        }
    }
}

impl FileResults {
    pub fn updating(&self) -> bool {
        self.job.is_some()
    }
    fn prepare_chart(&mut self, ctx: &Context, index: Arc<Index>) {
        if self.job.is_some()
            || self.error.is_some()
            || self.rows.spatial.is_some()
            || self.chart_job.is_some()
            || self.chart_error.is_some()
        {
            return;
        }
        let ids = self.rows.ids.clone();
        let field = self.filter.date_field;
        let dates = self.rows.metadata_dates(field);
        self.chart_job = Some(Job::spawn(ctx, "Preparing chart", move |cancel, _| {
            open_gdu::age_index::Spatial::from_index(
                &index,
                &ids,
                |id| open_gdu::age_clusters::timestamp(&index, id, field, dates.as_deref()),
                cancel,
            )
        }));
    }
}

pub struct PresetPreview {
    pub name: String,
    pub files: Vec<(Id, bool)>,
}

#[derive(Default)]
pub struct CleanupReview {
    pub basket: selection::Basket,
    pub checked: HashSet<PathBuf>,
    pub selection_summary: Option<selection::BasketTotals>,
    pub basket_order: usize,
    pub sorted_basket: Option<(u64, usize, Vec<usize>)>,
    pub suggestion_filter: usize,
    pub recovery_confirmation: Option<(String, PathBuf)>,
    pub journal_filter: usize,
    pub journal_method: usize,
    pub journal_days: i64,
    staging: Option<Job<StagedTargets>>,
    dirty: bool,
    edits: history::BasketEdits,
    states: history::BasketStates,
    pub lifecycle: Option<Arc<std::sync::Mutex<BasketBatch>>>,
    pub(crate) latest_batch: Option<operations::BasketCounts>,
    validating_only: bool,
    pub reconciling: Option<Job<BasketReconciliation>>,
    saving: Option<BasketSave>,
    pub save_error: Option<String>,
    pub finding: Option<Job<(Vec<Id>, String)>>,
    pub preview: Option<PresetPreview>,
}

struct BasketSave {
    revision: u64,
    edits: Arc<history::BasketEdits>,
    states: Arc<history::BasketStates>,
    job: Job<Option<Vec<Target>>>,
}

impl CleanupReview {
    pub fn lifecycle_for<'a>(
        item: &'a Target,
        batch: Option<&'a BasketBatch>,
    ) -> &'a operations::Lifecycle {
        batch
            .and_then(|batch| batch.get(&item.id))
            .filter(|active| active.lifecycle.at > item.lifecycle.at)
            .map_or(&item.lifecycle, |active| &active.lifecycle)
    }

    pub fn batch_counts(&self) -> Option<operations::BasketCounts> {
        let batch = self.lifecycle.as_ref()?.try_lock().ok()?;
        Some(operations::BasketCounts::of(
            batch.members().map(|item| item.lifecycle.state),
        ))
    }

    fn replace_basket(&mut self, basket: selection::Basket, revision: u64) -> bool {
        if self.basket.revision != revision {
            return false;
        }
        // Selection is tied to the bookmarked identity, even when a replacement has the same path.
        self.checked.retain(|path| {
            self.basket
                .get(path)
                .zip(basket.get(path))
                .is_some_and(|(previous, current)| previous.id == current.id)
        });
        self.basket = basket;
        self.selection_summary = None;
        self.sorted_basket = None;
        true
    }

    fn restore_unsaved_edits(
        &mut self,
        edits: Arc<history::BasketEdits>,
        states: Arc<history::BasketStates>,
    ) {
        for (id, state) in Arc::unwrap_or_clone(states) {
            self.states.entry(id).or_insert(state);
        }
        for (path, edit) in Arc::unwrap_or_clone(edits) {
            self.edits.entry(path).or_insert(edit);
        }
    }
}

struct StagedTargets {
    entries: Vec<Target>,
    skipped: usize,
    issue: Option<String>,
}

pub(crate) enum RemovalApproval {
    Finder(FinderHandoff),
    #[cfg(target_os = "macos")]
    Local(
        operations::LocalRemoval,
        BasketReconciliation,
        Option<operations::BasketCounts>,
    ),
}

#[derive(Clone)]
struct Place {
    view: View,
    workspace_module: Option<open_gdu::workspace::catalog::Module>,
    folder: Option<Id>,
    focus: Option<Id>,
    category: Option<u16>,
    search: String,
    file_filter: Filter,
}

impl Place {
    fn remap(&mut self, before: &Index, after: &Index) {
        self.file_filter.expanded = Arc::default();
        self.folder = self.folder.and_then(|id| {
            before
                .path(id)
                .ancestors()
                .find_map(|path| after.find_alias(path).filter(|&id| after.get(id).folder))
        });
        self.focus = self.focus.and_then(|id| after.find_alias(&before.path(id)));
        self.category = self.category.filter(|&id| {
            usize::from(id) < open_gdu::model::CATEGORIES.len() + after.custom.len()
                && before.category(id) == after.category(id)
        });
    }
}

#[derive(Default)]
struct Navigation {
    back: Vec<Place>,
    forward: Vec<Place>,
    replayed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LargestSort {
    Size,
    Name,
    Modified,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum AppStorage {
    #[default]
    Bundle,
    Related,
    Combined,
}
impl AppStorage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bundle => "Bundle size",
            Self::Related => "Related data",
            Self::Combined => "Bundle + related",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct BundleStorage {
    pub bundle: Option<u64>,
    pub related: Option<u64>,
}

pub struct App {
    #[cfg(target_os = "macos")]
    pub capacity: Option<crate::live_capacity::Monitor>,
    pub view: View,
    navigation: Navigation,
    removal_target: Option<(View, Id)>,
    pub compact_navigation: bool,
    capture: Option<(PathBuf, u8)>,
    waiting_for_capture: bool,
    close_after_capture: bool,
    pub scan: Option<Arc<Scan>>,
    pub rescue: rescue_view::State,
    pub roots: Vec<PathBuf>,
    pub system_scope: bool,
    initial_scan_view: Option<View>,
    pub drives: Vec<Drive>,
    pub drive_error: Option<String>,
    pub settings: Settings,
    saved_settings: Settings,
    pub settings_error: Option<String>,
    pub scan_job: Option<Job<Scan, gdu::ScanProgress>>,
    drive_job: Option<Job<Vec<Drive>>>,
    pub dup_job: Option<Job<(duplicates::Report, DuplicateScope)>>,
    pub dup: Option<Arc<duplicates::Report>>,
    duplicate_scope: DuplicateScope,
    pub inventory_job: Option<Job<Vec<Application>>>,
    pub inventory: Option<Vec<Application>>,
    pub inventory_error: Option<String>,
    pub app_query: String,
    pub app_selected: Option<usize>,
    pub app_checked: HashSet<usize>,
    pub app_rows: Vec<(usize, Option<u64>)>,
    pub app_rows_dirty: bool,
    pub app_sort: (inventory::SortBy, bool),
    pub app_storage: AppStorage,
    pub app_footprints: Option<HashMap<PathBuf, BundleStorage>>,
    app_footprint_job: Option<Job<HashMap<PathBuf, BundleStorage>>>,
    pub app_measured_summary: (usize, u64),
    pub running_apps: HashSet<PathBuf>,
    pub app_size_job: Option<Job<inventory::BundleMeasurements>>,
    pub app_sizes: inventory::BundleMeasurements,
    pub projection: Projection,
    pub largest_folders: bool,
    pub largest_sort: LargestSort,
    map_key: Option<(Option<Id>, bool)>,
    pub directory_map: Option<Result<DirectoryMap, String>>,
    directory_map_job: Option<Job<DirectoryMap>>,
    pub folder: Option<Id>,
    pub selected: selection::Selection,
    pub show_selection: bool,
    pub show_explorer_filters: bool,
    pub selection_totals: Option<selection::Totals>,
    pub selection_merge: Option<Job<SelectionChange>>,
    age_review: AgeReview,
    selection_summary: Option<Job<selection::Totals>>,
    selection_revision: u64,
    selection_anchor: Option<usize>,
    pub focus: Option<Id>,
    pub reveal_row: Option<Id>,
    pub category: Option<u16>,
    pub search: String,
    pub files: FileResults,
    pub age_plot: Option<AgePlot>,
    observed_categories: Arc<HashMap<Id, u16>>,
    pub cleanup_review: CleanupReview,
    pub privacy_confirmation: Option<history::StoredData>,
    privacy_job: Option<Job<history::StoredData>>,
    pub cleanup_events: Vec<Outcome>,
    pub journal_error: Option<String>,
    pub impact: Option<Impact>,
    pending_impact: Option<(Arc<Scan>, usize)>,
    pub snapshots: Vec<Snapshot>,
    pub snapshot_warning: Option<String>,
    pub intelligence: crate::intelligence_view::Intelligence,
    #[cfg(target_os = "macos")]
    profile_watch: Option<ProfileWatch>,
    history_loaded: bool,
    journal_changed: bool,
    history_job: Option<Job<LocalHistory>>,
    pub snapshot_number: usize,
    pub(crate) scan_measurement: Option<Arc<Snapshot>>,
    pub(crate) previous_measurement: Option<usize>,
    pub snapshot_job: Option<Job<Snapshot>>,
    pub comparison_job: Option<Job<Changes>>,
    pub comparison: Option<Changes>,
    pub(crate) explore_destination: View,
    pub(crate) cleanup_destination: View,
    pub stale: bool,
    pub status: String,
    pub scan_error: Option<String>,
    #[cfg(target_os = "macos")]
    pub last_scan_cancelled: bool,
    pub setup_pending: bool,
    pub first_scan: bool,
    #[cfg(target_os = "macos")]
    pub setup_error: Option<String>,
    pub show_scope: bool,
    pub scope_draft: Vec<PathBuf>,
    #[cfg(target_os = "macos")]
    pub(crate) scan_access: crate::access::State,
    pub scope_add: String,
    pub show_preferences: bool,
    pub preferences_category: usize,
    #[cfg(target_os = "macos")]
    pub menu_bar: crate::menu_bar::Monitor,
    pub show_coverage: bool,
    pub show_snapshot: bool,
    pub finder_review: Option<Result<FinderBatch, String>>,
    pub finder_review_job: Option<Job<FinderBatch>>,
    pub finder_approval_method: Method,
    pub finder_rescue: bool,
    pub finder_confirmation: String,
    pub finder_approval_job: Option<Job<RemovalApproval>>,
    finder_handoff: Option<FinderHandoff>,
    finder_verify: Option<Job<(Vec<Outcome>, BasketReconciliation)>>,
    pub finder_outcomes: Vec<Outcome>,
    pub show_finder_outcomes: bool,
    pub preview: Option<InspectionUi>,
    preview_job: Option<Job<Inspection>>,
    pub quick_look_job: Option<Job<PreviewCopy>>,
    #[cfg(target_os = "macos")]
    preview_window: Option<crate::preview_window::PreviewWindow>,
    pub duplicates_view: duplicate_view::State,
    pub settings_path: String,
    pub settings_category: String,
    #[cfg(target_os = "macos")]
    pub assistant: crate::assistant::Assistant,
    #[cfg(target_os = "macos")]
    pub security: crate::security_view::SecurityUi,
}

impl App {
    pub fn new(ctx: &Context, roots: Vec<PathBuf>, view: View, capture: Option<PathBuf>) -> Self {
        theme(ctx);
        #[cfg(target_os = "macos")]
        let (setup_pending, setup_error) = match history::setup_completed() {
            Ok(complete) => (!complete, None),
            Err(error) => (
                true,
                Some(format!("Could not read setup preferences. {error:#}")),
            ),
        };
        #[cfg(not(target_os = "macos"))]
        let setup_pending = false;
        #[cfg(target_os = "macos")]
        let profile_watch = ProfileWatch::start(ctx);
        let (settings, settings_error) = match history::read_settings() {
            Ok(settings) => (settings, None),
            Err(error) => (Settings::default(), Some(message(error))),
        };
        let start = !roots.is_empty();
        #[cfg(target_os = "macos")]
        let restore_scan = !setup_pending && !start && capture.is_none();
        let mut app = Self {
            view,
            navigation: Navigation::default(),
            removal_target: None,
            compact_navigation: false,
            capture: capture.map(|p| (p, 0)),
            waiting_for_capture: false,
            close_after_capture: true,
            scan: None,
            #[cfg(target_os = "macos")]
            capacity: None,
            roots,
            system_scope: false,
            initial_scan_view: start.then_some(view),
            drives: vec![],
            drive_error: None,
            saved_settings: settings.clone(),
            settings,
            settings_error,
            scan_job: None,
            rescue: rescue_view::State::default(),
            drive_job: None,
            dup_job: None,
            dup: None,
            duplicate_scope: DuplicateScope::default(),
            inventory_job: None,
            inventory: None,
            inventory_error: None,
            app_query: String::new(),
            app_selected: None,
            app_checked: HashSet::new(),
            app_rows: Vec::new(),
            app_rows_dirty: true,
            app_sort: (inventory::SortBy::Size, true),
            app_storage: Default::default(),
            app_footprints: None,
            app_footprint_job: None,
            app_measured_summary: (0, 0),
            running_apps: HashSet::new(),
            app_size_job: None,
            app_sizes: inventory::BundleMeasurements::default(),
            projection: Projection::default(),
            largest_folders: false,
            largest_sort: LargestSort::Size,
            map_key: None,
            directory_map: None,
            directory_map_job: None,
            folder: None,
            selected: selection::Selection::default(),
            show_selection: false,
            show_explorer_filters: false,
            selection_totals: Some(selection::Totals::default()),
            selection_merge: None,
            age_review: AgeReview::default(),
            selection_summary: None,
            selection_revision: 0,
            selection_anchor: None,
            focus: None,
            reveal_row: None,
            category: None,
            search: String::new(),
            files: FileResults {
                filter: Filter {
                    global: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            age_plot: None,
            observed_categories: Arc::default(),
            cleanup_review: CleanupReview::default(),
            privacy_confirmation: None,
            privacy_job: None,
            cleanup_events: Vec::new(),
            journal_error: None,
            impact: history::read("last-impact.json"),
            pending_impact: None,
            snapshots: Vec::new(),
            snapshot_warning: None,
            intelligence: Default::default(),
            #[cfg(target_os = "macos")]
            profile_watch,
            history_loaded: false,
            journal_changed: false,
            history_job: None,
            snapshot_number: 0,
            scan_measurement: None,
            previous_measurement: None,
            snapshot_job: None,
            comparison_job: None,
            comparison: None,
            explore_destination: View::Explore,
            cleanup_destination: View::Cleanup,
            stale: false,
            status: String::new(),
            scan_error: None,
            #[cfg(target_os = "macos")]
            last_scan_cancelled: false,
            setup_pending,
            first_scan: false,
            #[cfg(target_os = "macos")]
            setup_error,
            show_scope: false,
            scope_draft: Vec::new(),
            #[cfg(target_os = "macos")]
            scan_access: crate::access::State::new(ctx, restore_scan),
            scope_add: String::new(),
            show_preferences: false,
            preferences_category: if cfg!(target_os = "macos") { 0 } else { 2 },
            #[cfg(target_os = "macos")]
            menu_bar: Default::default(),
            show_coverage: false,
            show_snapshot: false,
            finder_review: None,
            finder_review_job: None,
            finder_approval_method: Method::Trash,
            finder_rescue: false,
            finder_confirmation: String::new(),
            finder_approval_job: None,
            finder_handoff: None,
            finder_verify: None,
            finder_outcomes: Vec::new(),
            show_finder_outcomes: false,
            preview: None,
            preview_job: None,
            quick_look_job: None,
            #[cfg(target_os = "macos")]
            preview_window: None,
            duplicates_view: duplicate_view::State::default(),
            settings_path: String::new(),
            settings_category: String::new(),
            #[cfg(target_os = "macos")]
            assistant: crate::assistant::Assistant::restored(ctx),
            #[cfg(target_os = "macos")]
            security: Default::default(),
        };
        if start && !setup_pending {
            app.start_scan(ctx);
        }
        if !setup_pending && view == View::Applications {
            app.load_inventory(ctx);
        }
        if let Some(error) = &app.settings_error {
            app.status = error.clone();
        }
        let remember =
            app.settings_error.is_none() && app.settings.retention.remember_cleanup_queue;
        let revision = app.cleanup_review.basket.revision;
        app.history_job = Some(Job::spawn(ctx, "Checking local history", move |_, _| {
            let maintenance_error = [open_gdu::scratch::reclaim(), history::recover_pending_snapshots()]
                .into_iter()
                .find_map(|result| result.err())
                .map(|error| format!("Could not recover temporary app data. Check access and available disk space. {}", message(error)));
            let outcomes = history::reconcile_finder_handoffs()
                .and_then(|()| history::operations())
                .map_err(message);
            let basket = remember.then(|| {
                if outcomes.is_ok() {
                    history::reconcile_basket()
                } else {
                    history::read_basket()
                }
                .map(selection::Basket::from_entries)
                .map_err(message)
            });
            Ok(LocalHistory {
                snapshots: Some(history::list().map_err(message)),
                outcomes: Some(outcomes),
                basket: basket.map(|result| (revision, result)),
                maintenance_error,
            })
        }));
        app
    }

    pub fn restore_last_scan(&mut self, ctx: &Context) {
        if !self.setup_pending
            && self.scan_job.is_none()
            && self.roots.is_empty()
            && self.capture.is_none()
            && history::data_dir().is_ok_and(|dir| dir.join(gdu::last_scan::FILE_NAME).is_file())
        {
            self.initial_scan_view = Some(self.view);
            self.scan_job = Some(Job::reporting(
                ctx,
                "Opening last scan",
                gdu::ScanProgress::new(gdu::Stage::Restoring),
                |cancel, _| {
                    gdu::last_scan::restore(cancel).map_err(|e| {
                        format!(
                            "Could not open the saved scan. Choose a location to scan again. {e:#}"
                        )
                    })
                },
            ));
        }
    }

    #[cfg(target_os = "macos")]
    pub fn finish_setup(&mut self, ctx: &Context) {
        if let Err(error) = history::complete_setup() {
            self.setup_error = Some(format!(
                "Could not save setup. Check available disk space and try again. {error:#}"
            ));
            return;
        }
        self.continue_setup_this_session(ctx);
    }

    #[cfg(target_os = "macos")]
    pub fn continue_setup_this_session(&mut self, ctx: &Context) {
        self.setup_pending = false;
        self.first_scan = true;
        self.setup_error = None;
        self.scan_access.proceed_with_current_access();
        if self.system_scope || !self.roots.is_empty() {
            // Only an explicit command-line scope can be waiting behind first-run setup.
            self.start_scan(ctx);
        } else if self.view == View::Applications {
            self.load_inventory(ctx);
        }
    }

    pub fn load_drives(&mut self, ctx: &Context) {
        if self.drive_job.is_none() {
            self.drive_error = None;
            self.drive_job = Some(Job::spawn(ctx, "Loading drives", |_, _| {
                gdu::drives().map_err(message)
            }));
        }
    }

    pub fn loading_drives(&self) -> bool {
        self.drive_job.is_some()
    }

    pub(crate) fn wait_for_capture_key(&mut self) {
        self.waiting_for_capture = self.capture.is_some();
        self.close_after_capture = false;
    }

    pub fn open_scope(&mut self, ctx: &Context) {
        if self.setup_pending || self.scan_job.is_some() {
            return;
        }
        self.scope_draft = if self.system_scope {
            Vec::new()
        } else {
            self.roots.clone()
        };
        self.scope_add.clear();
        self.show_scope = true;
        if self.drives.is_empty() && self.drive_error.is_none() {
            self.load_drives(ctx);
        }
    }

    #[cfg(target_os = "macos")]
    pub fn start_system_scan(&mut self, ctx: &Context) {
        if self.scan_ready(ctx) {
            if self.scan.is_none() {
                self.initial_scan_view = Some(self.view);
            }
            self.show_scope = false;
            self.scan_access.request(ctx);
        }
    }

    fn scan_available(&self) -> bool {
        !self.setup_pending
            && self.finder_handoff.is_none()
            && self.finder_verify.is_none()
            && self.finder_approval_job.is_none()
            && self.scan_job.is_none()
            && self.snapshot_job.is_none()
            && self.app_size_job.is_none()
    }

    fn scan_ready(&mut self, ctx: &Context) -> bool {
        if self.finder_handoff.is_some() {
            self.verify_finder(ctx);
        }
        self.scan_available()
    }

    #[cfg(target_os = "macos")]
    pub fn scan_system_with_current_access(&mut self, ctx: &Context) -> bool {
        if !self.scan_ready(ctx) {
            return false;
        }
        self.scan_access.proceed_with_current_access();
        self.scan_access.refresh(ctx);
        self.start_scan_now(ctx, true);
        true
    }

    pub fn scan_locations(&mut self, ctx: &Context, paths: Vec<PathBuf>) -> bool {
        if paths.is_empty() || !self.scan_ready(ctx) {
            return false;
        }
        self.system_scope = false;
        self.roots = paths;
        self.start_scan(ctx);
        true
    }

    pub fn start_scan(&mut self, ctx: &Context) {
        #[cfg(target_os = "macos")]
        if self.system_scope {
            self.start_system_scan(ctx);
            return;
        }
        if !self.scan_ready(ctx) {
            return;
        }
        if self.roots.is_empty() {
            self.open_scope(ctx);
            return;
        }
        #[cfg(target_os = "macos")]
        {
            self.scan_access.dismiss();
            self.scan_access.refresh(ctx);
        }
        self.start_scan_now(ctx, false);
    }

    fn start_scan_now(&mut self, ctx: &Context, system_scope: bool) {
        self.system_scope = system_scope;
        let roots = self.roots.clone();
        let settings = self.settings.clone();
        self.show_scope = false;
        if self.view == View::Rescue {
            self.initial_scan_view = Some(View::Rescue);
        }
        self.scan_error = None;
        #[cfg(target_os = "macos")]
        {
            self.last_scan_cancelled = false;
            self.security.pause_for_storage();
        }
        let scope = if system_scope {
            gdu::ScanScope::EntireSystem
        } else {
            gdu::ScanScope::Locations(roots)
        };
        self.scan_job = Some(Job::reporting(
            ctx,
            "Storage scan",
            gdu::ScanProgress::new(gdu::Stage::Starting),
            move |cancel, progress| {
                let mut scan =
                    gdu::scan_reporting(scope, settings, cancel, progress).map_err(message)?;
                progress(gdu::ScanProgress::new(gdu::Stage::Retaining));
                if let Err(error) = gdu::last_scan::save(&scan, cancel) {
                    scan.warnings.push(format!(
                        "Could not keep this scan for next launch. {error:#}"
                    ));
                }
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cancelled".into());
                }
                Ok(scan)
            },
        ));
        self.status.clear();
        self.close_finder_review();
        self.close_preview();
        self.clear_visible_selection();
        self.files.parked = None;
        self.stale = self.scan.is_some();
        self.dup_job = None;
        self.duplicates_view.reset();
        self.cleanup_review.finding = None;
        self.cleanup_review.preview = None;
        self.cleanup_review.staging = None;
        self.comparison_job = None;
        self.intelligence.begin_scan();
    }

    pub fn change_view(&mut self, view: View, ctx: &Context) {
        let entering_age = self.view != View::Age && view == View::Age;
        if self.view != view && !(self.view.shows_files() && view.shows_files()) {
            if self.view.shows_files() && self.rows_current() && !self.selected.is_empty() {
                self.files.parked = self
                    .files
                    .requested
                    .clone()
                    .map(|filter| (filter, self.selected.clone()));
            }
            self.clear_visible_selection();
            if self.files.job.take().is_some() {
                self.files.requested = None;
            }
        }
        match view.section() {
            View::Explore => self.explore_destination = view,
            View::Cleanup => self.cleanup_destination = view,
            _ => (),
        }
        self.view = view;
        if view.shows_files()
            && let Some((filter, checks)) = self.files.parked.take()
            && self.row_filter().as_ref() == Some(&filter)
            && self.results_current()
        {
            self.selected = checks;
            self.selection_totals = None;
        }
        if view == View::Applications && self.inventory.is_none() {
            self.load_inventory(ctx);
        }
        if entering_age && self.rows_current() && !self.selected.is_empty() {
            let scan = self.scan.as_ref().expect("current scan").clone();
            let settings = self.settings.clone();
            let retained = self.duplicate_scope.retained.clone();
            let selected = self.selected.clone();
            if selected.len() <= 128 {
                self.selected = selection::Selection::default().merged(
                    selected
                        .ids()
                        .iter()
                        .copied()
                        .filter(|&id| age_candidate(&scan, &settings, &retained, id, false))
                        .collect(),
                );
            } else {
                self.selection_merge = Some(Job::spawn(
                    ctx,
                    "Checking inherited selection",
                    move |cancel, _| {
                        let eligible = Self::age_candidates(
                            &scan,
                            &settings,
                            &retained,
                            selected.ids(),
                            cancel,
                        )?;
                        Ok(selection::Selection::default().merged(eligible).into())
                    },
                ));
            }
        }
    }

    fn place(&self) -> Place {
        Place {
            view: self.view,
            workspace_module: (self.view == View::Workspace)
                .then(|| self.intelligence.catalog.module()),
            folder: self.folder,
            focus: self.focus,
            category: self.category,
            search: self.search.clone(),
            file_filter: self.files.filter.clone(),
        }
    }

    fn note_navigation(&mut self, previous: Place) {
        if std::mem::take(&mut self.navigation.replayed) {
            return;
        }
        if previous.view != self.view
            || (matches!(self.view, View::Overview | View::Explore)
                && previous.folder != self.folder)
            || (self.view == View::Age && previous.folder != self.folder)
        {
            if self.navigation.back.len() == 48 {
                self.navigation.back.remove(0);
            }
            self.navigation.back.push(previous);
            self.navigation.forward.clear();
        }
    }

    pub fn can_navigate(&self, forward: bool) -> bool {
        if forward {
            !self.navigation.forward.is_empty()
        } else {
            !self.navigation.back.is_empty()
        }
    }

    pub fn navigate(&mut self, ctx: &Context, forward: bool) {
        let current = self.place();
        let destination = if forward {
            self.navigation
                .forward
                .pop()
                .inspect(|_| self.navigation.back.push(current))
        } else {
            self.navigation
                .back
                .pop()
                .inspect(|_| self.navigation.forward.push(current))
        };
        if let Some(place) = destination {
            self.close_preview();
            if !(self.view.shows_files()
                && place.view.shows_files()
                && self.folder == place.folder
                && self.search == place.search
                && self.category == place.category)
            {
                self.clear_visible_selection();
            }
            self.change_view(place.view, ctx);
            if let Some(module) = place.workspace_module
                && module != self.intelligence.catalog.module()
            {
                self.intelligence.catalog.open_module(module);
            }
            self.folder = place.folder;
            self.focus = place.focus;
            self.category = place.category;
            self.search = place.search;
            self.files.filter = place.file_filter;
            self.selection_anchor = None;
            self.reveal_row = place.focus;
            self.navigation.replayed = true;
        }
    }

    pub fn select_for_removal(&mut self, id: Id) {
        if !self.results_current() {
            return;
        }
        if matches!(self.view, View::Overview | View::Suggestions) {
            self.close_finder_review();
            self.removal_target = Some((self.view, id));
            self.focus = Some(id);
        } else if matches!(self.view, View::Explore | View::Age) {
            self.select(id, false);
        }
    }

    pub fn page_item_selected(&self, id: Id) -> bool {
        self.removal_target == Some((self.view, id))
    }

    pub fn current_removal_count(&self) -> usize {
        if !self.results_current() {
            return 0;
        }
        match self.view {
            View::Cleanup => self.cleanup_review.checked.len(),
            View::Overview | View::Suggestions => usize::from(
                self.removal_target
                    .is_some_and(|(view, _)| view == self.view),
            ),
            View::Explore | View::Age if self.rows_current() => self.selected.len(),
            View::Explore | View::Age => 0,
            View::Duplicates => self.duplicates_view.selected_count(),
            View::Applications => {
                usize::from(self.app_checked.is_empty() && self.app_selected.is_some())
            }
            #[cfg(target_os = "macos")]
            View::Cybersecurity => 0,
            View::Rescue | View::Workspace | View::PastActions => 0,
        }
    }

    pub fn review_current_page(&mut self, ctx: &Context, method: Method) {
        match self.view {
            View::Cleanup => self.review_basket_selection(ctx, method),
            View::Overview | View::Suggestions => {
                if let Some((view, id)) = self.removal_target
                    && view == self.view
                {
                    self.review_one(ctx, id, method);
                }
            }
            View::Explore | View::Age => self.review_selected(ctx, method),
            View::Duplicates => {
                let ids = self.duplicates_view.selected_ids();
                self.review_duplicate_items(ctx, ids, method);
            }
            #[cfg(target_os = "macos")]
            View::Applications => {
                if self.app_checked.is_empty()
                    && let Some(item) = self
                        .app_selected
                        .and_then(|id| self.inventory.as_ref()?.get(id))
                        .cloned()
                {
                    self.review_application(ctx, item);
                }
            }
            #[cfg(not(target_os = "macos"))]
            View::Applications => (),
            #[cfg(target_os = "macos")]
            View::Cybersecurity => (),
            View::Rescue | View::Workspace | View::PastActions => (),
        }
    }

    pub fn load_directory_map(
        &mut self,
        ctx: &Context,
        index: &Arc<Index>,
        folder: Option<Id>,
        rings: bool,
    ) {
        let key = (folder, rings);
        if self.map_key == Some(key) {
            return;
        }
        self.map_key = Some(key);
        self.directory_map = None;
        let index = index.clone();
        self.directory_map_job = Some(Job::spawn(
            ctx,
            "Laying out storage map",
            move |cancel, _| directory_map(&index, folder, rings, cancel),
        ));
    }

    pub(crate) fn application_footprints(&mut self, ctx: &Context) {
        if self.app_footprints.is_some()
            || self.app_footprint_job.is_some()
            || !self.results_current()
        {
            return;
        }
        let (Some(scan), Some(apps)) = (&self.scan, &self.inventory) else {
            return;
        };
        let index = scan.index.clone();
        let apps = apps.clone();
        self.app_footprint_job = Some(Job::spawn(
            ctx,
            "Matching measured application data",
            move |cancel, _| {
                let footprints = inventory::footprints_checked(&index, &apps, cancel)?;
                let mut sizes: HashMap<_, _> = footprints
                    .into_iter()
                    .map(|f| {
                        (
                            f.bundle,
                            BundleStorage {
                                bundle: f.bundle_bytes,
                                related: Some(f.related_bytes),
                            },
                        )
                    })
                    .collect();
                for path in apps.iter().filter_map(|app| app.location.as_ref()) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err("Cancelled".into());
                    }
                    sizes.entry(path.clone()).or_insert_with(|| BundleStorage {
                        bundle: inventory::indexed_bundle_size(&index, path),
                        related: None,
                    });
                }
                Ok(sizes)
            },
        ));
    }

    pub fn load_inventory(&mut self, ctx: &Context) {
        if self.inventory_job.is_none() {
            self.inventory_error = None;
            self.inventory_job = Some(Job::spawn(
                ctx,
                "Reading application inventory",
                |cancel, _| inventory::applications(cancel).map_err(message),
            ));
        }
    }

    #[cfg(target_os = "macos")]
    pub fn measure_app_sizes(&mut self, ctx: &Context, selected: Option<PathBuf>) {
        if self.scan_job.is_some() || self.app_size_job.is_some() || self.inventory_job.is_some() {
            return;
        }
        let Some(apps) = &self.inventory else {
            return;
        };
        let bundles: Vec<_> = apps.iter().filter_map(|app| app.location.clone()).collect();
        let roots = if let Some(path) = selected {
            vec![path]
        } else {
            let mut roots = vec![
                PathBuf::from("/Applications"),
                PathBuf::from("/System/Applications"),
                PathBuf::from("/System/Library/CoreServices"),
            ];
            if let Some(home) = dirs::home_dir() {
                roots.push(home.join("Applications"));
            }
            roots.retain(|root| {
                bundles
                    .iter()
                    .any(|path| platform::volume_alias(path).starts_with(root))
            });
            roots
        };
        if roots.is_empty() {
            self.status = "Choose an application to measure its bundle.".into();
            return;
        }
        let settings = self.settings.clone();
        self.security.pause_for_storage();
        self.app_size_job = Some(Job::spawn(
            ctx,
            "Measuring app bundles",
            move |cancel, progress| {
                inventory::bundle_sizes(roots, bundles, settings, cancel, progress).map_err(message)
            },
        ));
    }

    pub fn duplicates_ready(&self) -> bool {
        !self.stale
            && self.privacy_job.is_none()
            && self.scan_job.is_none()
            && self.app_size_job.is_none()
            && self.dup_job.is_none()
            && self.finder_handoff.is_none()
            && self.finder_verify.is_none()
            && self.finder_approval_job.is_none()
    }

    pub fn start_duplicates(&mut self, ctx: &Context) {
        if !self.duplicates_ready() {
            return;
        }
        let Some(scan) = &self.scan else {
            return;
        };
        let index = scan.index.clone();
        let settings = self.settings.clone();
        self.close_finder_review();
        self.duplicates_view.reset();
        let (sender, receiver) = mpsc::sync_channel(64);
        self.duplicates_view.update_stream = Some(receiver);
        let repaint = ctx.clone();
        self.dup_job = Some(Job::spawn(
            ctx,
            "Grouping files by logical size",
            move |cancel, _| {
                let report = duplicates::verify(&index, &settings, cancel, &|event| {
                    if sender.try_send(event).is_ok() {
                        repaint.request_repaint();
                    }
                })
                .map_err(message)?;
                let mut retained: Vec<_> = report
                    .groups
                    .iter()
                    .map(|group| group.files[0].id)
                    .collect();
                retained.sort_unstable();
                Ok((
                    report,
                    DuplicateScope {
                        retained: Arc::new(retained),
                    },
                ))
            },
        ));
    }

    pub fn select(&mut self, id: Id, multi: bool) {
        if !self.results_current() {
            return;
        }
        if self.view == View::Age && !self.selected.contains(&id) && !self.age_item_selectable(id) {
            self.focus = Some(id);
            return;
        }
        self.close_finder_review();
        self.selection_merge = None;
        if multi {
            self.selected.toggle(id);
        } else {
            self.selected.one(id);
        }
        self.focus = Some(id);
    }

    pub fn select_row(&mut self, ctx: &Context, id: Id, row: usize, multi: bool, range: bool) {
        if !self.rows_current()
            || self.visible_file_rows().and_then(|ids| ids.get(row)) != Some(&id)
        {
            return;
        }
        if range && let Some(anchor) = self.selection_anchor {
            self.add_rows(ctx, anchor.min(row)..anchor.max(row).saturating_add(1));
            self.focus = Some(id);
        } else if self.view == View::Age && !multi {
            self.focus = Some(id);
            self.selection_anchor = Some(row);
        } else {
            self.select(id, multi);
            self.selection_anchor = Some(row);
        }
    }

    pub fn select_results(&mut self, ctx: &Context) {
        if let Some(ids) = self.visible_file_rows() {
            self.add_rows(ctx, 0..ids.len());
        }
    }

    fn add_rows(&mut self, ctx: &Context, rows: std::ops::Range<usize>) {
        if !self.rows_current() || self.selection_merge.is_some() {
            return;
        }
        if self
            .visible_file_rows()
            .and_then(|ids| ids.get(rows.clone()))
            .is_none_or(|items| items.is_empty())
        {
            return;
        }
        self.close_finder_review();
        let current = self.selected.clone();
        let age = self.view == View::Age;
        let ids = self.file_rows_handle().expect("visible results");
        if !age && rows.len() <= 2048 && current.len() <= 4096 {
            self.selected = current.merged(ids[rows].to_vec());
            return;
        }
        let scan = self.scan.as_ref().expect("current scan").clone();
        let settings = self.settings.clone();
        let retained = self.duplicate_scope.retained.clone();
        self.selection_merge = Some(Job::spawn(ctx, "Selecting results", move |cancel, _| {
            let ids = if age {
                Self::age_candidates(&scan, &settings, &retained, &ids[rows], cancel)?
            } else {
                ids[rows].to_vec()
            };
            if cancel.load(Ordering::Relaxed) {
                return Err("Selection cancelled".into());
            }
            Ok(current.merged(ids).into())
        }));
    }

    fn age_candidates(
        scan: &Scan,
        settings: &Settings,
        retained: &[Id],
        ids: &[Id],
        cancel: &AtomicBool,
    ) -> Result<Vec<Id>, String> {
        let mut eligible = Vec::new();
        for chunk in ids.chunks(256) {
            if cancel.load(Ordering::Relaxed) {
                return Err("Selection cancelled".into());
            }
            eligible.extend(
                chunk
                    .iter()
                    .copied()
                    .filter(|&id| age_candidate(scan, settings, retained, id, false)),
            );
        }
        Ok(eligible)
    }

    pub(crate) fn age_item_selectable(&self, id: Id) -> bool {
        self.settings_error.is_none()
            && self.scan.as_ref().is_some_and(|scan| {
                age_candidate(
                    scan,
                    &self.settings,
                    &self.duplicate_scope.retained,
                    id,
                    true,
                )
            })
    }

    pub(crate) fn age_actions_ready(&self) -> bool {
        self.view != View::Age || (self.rows_current() && self.selection_merge.is_none())
    }

    pub(crate) fn choose_age_point(&mut self, id: Id, additive: bool) {
        if !self.age_actions_ready() {
            return;
        }
        self.close_finder_review();
        self.selection_anchor = None;
        if !additive {
            self.selected.clear();
            self.age_review.matches.clear();
            self.age_review.bands = 0;
        }
        self.age_review.matches = self.age_review.matches.merged(vec![id]);
        if self
            .scan
            .as_ref()
            .is_some_and(|scan| !scan.index.get(id).folder)
            && self.age_item_selectable(id)
        {
            self.selected.toggle(id);
        }
        self.age_review.mode = AgeTable::Matches;
        self.focus = Some(id);
        self.reveal_row = Some(id);
    }

    pub fn select_age_region(
        &mut self,
        ctx: &Context,
        spatial: Arc<open_gdu::age_index::Spatial>,
        bounds: open_gdu::age_index::Bounds,
        additive: bool,
        band: Option<u8>,
    ) {
        self.select_chart_matches(ctx, additive, band, move |cancel| {
            spatial.select(bounds, cancel)
        });
    }

    pub(crate) fn select_chart_matches(
        &mut self,
        ctx: &Context,
        additive: bool,
        band: Option<u8>,
        ids: impl FnOnce(&AtomicBool) -> Result<Vec<Id>, String> + Send + 'static,
    ) {
        if self.view != View::Age || !self.rows_current() {
            return;
        }
        self.close_finder_review();
        self.selection_anchor = None;
        let (current, matches, bands) = if additive || band.is_some() {
            (
                self.selected.clone(),
                self.age_review.matches.clone(),
                self.age_review.bands,
            )
        } else {
            Default::default()
        };
        let change = band.map_or(0, |band| 1 << band);
        let scan = self.scan.as_ref().expect("current scan").clone();
        let settings = self.settings.clone();
        let retained = self.duplicate_scope.retained.clone();
        let can_select = self.settings_error.is_none();
        self.selection_merge = Some(Job::spawn(
            ctx,
            "Selecting files in chart",
            move |cancel, _| {
                let ids = ids(cancel)?;
                let (selected, matches) = if bands & change != 0 {
                    (current.without(ids.clone()), matches.without(ids))
                } else {
                    let eligible = if can_select {
                        Self::age_candidates(&scan, &settings, &retained, &ids, cancel)?
                    } else {
                        Vec::new()
                    };
                    (current.merged(eligible), matches.merged(ids))
                };
                if cancel.load(Ordering::Relaxed) {
                    return Err("Selection cancelled".into());
                }
                Ok(SelectionChange {
                    selected,
                    chart: Some((matches, bands ^ change)),
                })
            },
        ));
    }

    pub fn clear_selection(&mut self) {
        self.close_finder_review();
        self.selection_merge = None;
        self.selection_anchor = None;
        self.selected.clear();
        self.age_review = AgeReview::default();
    }

    pub(crate) fn clear_visible_selection(&mut self) {
        self.clear_selection();
        self.focus = None;
        self.reveal_row = None;
        self.removal_target = None;
        self.app_selected = None;
        self.app_checked.clear();
        self.duplicates_view.clear_selection();
    }

    pub fn set_folder(&mut self, folder: Option<Id>) {
        if self.folder != folder {
            self.clear_visible_selection();
            self.folder = folder;
        }
    }

    pub fn open_explorer(&mut self, index: &Index, id: Id) {
        if !self.results_current() {
            return;
        }
        self.clear_visible_selection();
        self.files.requested = None;
        self.files.job = None;
        self.search.clear();
        self.category = None;
        self.files.filter = Filter::default();
        let n = index.get(id);
        self.folder = if n.folder { Some(id) } else { n.parent };
        self.focus = Some(id);
        self.reveal_row = (!n.folder).then_some(id);
        self.files.parked = None;
        self.explore_destination = View::Explore;
        self.view = View::Explore;
    }

    pub fn set_scope(&mut self, root: PathBuf) {
        self.system_scope = false;
        self.roots.clear();
        self.roots.push(root);
    }

    pub fn action(&mut self, ctx: &Context, action: Action) {
        if !self.results_current() {
            self.status = "Complete a current scan before acting on these results.".into();
            return;
        }
        let Some(scan) = self.scan.clone() else {
            return;
        };
        if self.view == View::Age
            && let Action::Stage(id) | Action::ReviewRemoval(id, _) | Action::SelectForRemoval(id) =
                &action
            && (!self.age_actions_ready() || !self.age_item_selectable(*id))
        {
            self.status =
                "This item is unavailable for cleanup. You can still inspect its scan evidence."
                    .into();
            return;
        }
        let index = &scan.index;
        match action {
            Action::Explore(id) => self.open_explorer(index, id),
            Action::SelectForRemoval(id) => self.select_for_removal(id),
            Action::ScanFolder(id) => {
                let node = index.get(id);
                if node.folder && !node.unsafe_name && !self.stale && self.scan_job.is_none() {
                    self.set_scope(index.path(id));
                    self.start_scan(ctx);
                }
            }
            Action::Copy(id) => ctx.copy_text(index.path(id).to_string_lossy().into_owned()),
            #[cfg(target_os = "macos")]
            Action::AskAi(id, question) => self.ask_ai(ctx, vec![id], question),
            Action::Open(id) | Action::Reveal(id) => {
                let path = index.path(id);
                let node = index.get(id);
                let reveal = matches!(action, Action::Reveal(_));
                #[cfg(target_os = "macos")]
                if !reveal && self.security.flagged_file(&path) {
                    self.status = "Review this file’s static evidence in Cybersecurity.".into();
                    return;
                }
                if node.unsafe_name || (!reveal && node.a.notreg) || self.stale {
                    self.status = "Scan the current regular path before opening it.".into();
                    return;
                }
                let result = if reveal {
                    if cfg!(target_os = "macos") {
                        platform::select_in_finder(&path, node.folder)
                    } else {
                        platform::reveal(&path)
                    }
                } else {
                    let current = if node.folder {
                        platform::check_chain(&path).and_then(|meta| {
                            anyhow::ensure!(
                                meta.is_dir(),
                                "This folder changed. Scan it again before opening."
                            );
                            Ok(())
                        })
                    } else {
                        platform::capture(&path).and_then(|fp| {
                            anyhow::ensure!(
                                duplicates::matches_scan(index, id, &fp),
                                "This file changed. Scan it again before opening."
                            );
                            Ok(())
                        })
                    };
                    current.and_then(|()| open::that_detached(&path).map_err(Into::into))
                };
                if let Err(e) = result {
                    self.status = message(e);
                }
            }
            Action::Preview(id) => {
                if self.stale || self.scan_job.is_some() {
                    self.status = "Complete a current scan before inspecting this item.".into();
                    return;
                }
                let path = index.path(id);
                #[cfg(target_os = "macos")]
                if self.security.flagged_file(&path) {
                    self.status = "Review this file’s static evidence in Cybersecurity.".into();
                    return;
                }
                self.close_preview();
                self.preview = Some(InspectionUi {
                    id,
                    path,
                    result: None,
                    texture: None,
                });
                let index = index.clone();
                self.preview_job = Some(Job::spawn(ctx, "Inspecting file", move |cancel, _| {
                    inspection::inspect(&index, id, cancel).map_err(message)
                }));
            }
            Action::ReviewRemoval(id, method) => {
                self.review_one(ctx, id, method);
            }
            Action::Stage(id) => {
                self.bookmark_ids(ctx, vec![id], "Selected for review");
            }
        }
    }

    pub fn finder_review_ready(&self) -> bool {
        cfg!(target_os = "macos")
            && self.settings_error.is_none()
            && self.privacy_job.is_none()
            && self.results_current()
            && self.scan.as_ref().is_some_and(|s| !s.no_delete)
            && self.dup_job.is_none()
            && self.finder_handoff.is_none()
            && self.finder_verify.is_none()
            && self.finder_approval_job.is_none()
            && self.snapshot_job.is_none()
    }

    pub fn results_current(&self) -> bool {
        self.scan.is_some() && !self.stale && self.scan_job.is_none() && self.scan_error.is_none()
    }

    pub fn close_preview(&mut self) {
        self.preview_job = None;
        self.quick_look_job = None;
        self.preview = None;
        #[cfg(target_os = "macos")]
        {
            self.preview_window = None;
        }
    }

    #[cfg(target_os = "macos")]
    pub fn open_quick_look(&mut self, ctx: &Context) {
        if self.quick_look_job.is_some() || self.stale {
            return;
        }
        if self
            .preview
            .as_ref()
            .is_some_and(|preview| self.security.flagged_file(&preview.path))
        {
            self.close_preview();
            self.status = "Review this file’s static evidence in Cybersecurity.".into();
            return;
        }
        let Some(staging) = self
            .preview
            .as_ref()
            .and_then(|p| p.result.as_ref())
            .and_then(|result| result.as_ref().ok())
            .and_then(|info| info.quick_look.clone())
        else {
            return;
        };
        self.quick_look_job = Some(Job::spawn(
            ctx,
            "Preparing a private Quick Look copy",
            move |cancel, _| staging.stage(cancel).map_err(message),
        ));
    }

    pub fn category_for(&self, index: &Index, id: Id) -> u16 {
        self.observed_categories
            .get(&id)
            .copied()
            .unwrap_or_else(|| index.get(id).category)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn finder_review_ready_for_scan(&self) -> bool {
        self.finder_handoff.is_none() && self.finder_verify.is_none() && self.snapshot_job.is_none()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn assistant_keeper_ids(&self) -> Arc<Vec<Id>> {
        self.duplicate_scope.retained.clone()
    }

    #[cfg(target_os = "macos")]
    pub fn ask_ai(&mut self, ctx: &Context, items: Vec<Id>, question: &str) {
        use crate::assistant::{MAX_ITEMS, Selection};

        let Some(scan) = self.scan.clone().filter(|_| {
            !self.stale
                && !self.last_scan_cancelled
                && self.scan_error.is_none()
                && self.scan_job.is_none()
        }) else {
            self.status = "Complete a current scan before attaching items to the assistant.".into();
            return;
        };
        if items.is_empty() || items.len() > MAX_ITEMS {
            self.status = format!("Select between 1 and {MAX_ITEMS} items for the assistant.");
            return;
        }
        if items
            .iter()
            .any(|&id| self.security.flagged_file(&scan.index.path(id)))
        {
            self.status = "Use Investigate with AI from the Cybersecurity finding.".into();
            return;
        }
        let duplicates = self.assistant_duplicate_counts(&items);
        self.assistant.attach(
            ctx,
            Selection {
                scan,
                items,
                duplicates,
            },
            question,
        );
    }

    pub fn close_finder_review(&mut self) {
        if self.finder_approval_job.is_some() {
            return;
        }
        if let Some(job) = &self.finder_review_job {
            job.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(review) = self.cleanup_review.lifecycle.take() {
            review.lock().expect("basket lifecycle").cancel_review();
            self.save_basket_lifecycle(&review);
            self.cleanup_review.lifecycle = Some(review);
        }
        self.cleanup_review.validating_only = false;
        self.finder_review_job = None;
        self.finder_review = None;
        self.finder_approval_job = None;
        self.finder_confirmation.clear();
        self.finder_rescue = false;
    }

    pub fn set_duplicate_keeper(&mut self, group: usize, id: Id) {
        if !self.results_current() || self.finder_approval_job.is_some() {
            return;
        }
        self.close_finder_review();
        if let Some(report) = &mut self.dup {
            let report = Arc::make_mut(report);
            if !report
                .membership
                .get(&id)
                .is_some_and(|&(actual, _)| actual == group)
            {
                return;
            }
            let (_, position) = report.membership[&id];
            self.duplicates_view
                .retain(group, &report.groups[group].files[position]);
            if self.selected.contains(&id) {
                self.selected.toggle(id);
            }
            let previous = report.groups[group].files[0].id;
            report.set_keeper(group, id);
            self.duplicates_view.update_estimate(report);
            let retained = Arc::make_mut(&mut self.duplicate_scope.retained);
            if let Ok(position) = retained.binary_search(&previous) {
                retained.remove(position);
            }
            if let Err(position) = retained.binary_search(&id) {
                retained.insert(position, id);
            }
        }
    }

    pub fn review_rescue_selection(&mut self, ctx: &Context, ids: Vec<Id>) {
        if self.finder_review_ready() && self.rescue.approves(self, &ids) {
            self.close_finder_review();
            self.review_duplicate_items(ctx, ids, Method::Trash);
            self.finder_rescue = self.finder_review_job.is_some();
        }
    }

    pub(crate) fn review_duplicate_items(&mut self, ctx: &Context, ids: Vec<Id>, method: Method) {
        let Some(report) = &self.dup else { return };
        if ids.iter().any(|id| {
            !report
                .non_keeper(*id)
                .is_some_and(|(_, copy)| !copy.protected)
        }) {
            self.status = "The selection includes a retained, protected or outdated copy.".into();
            return;
        }
        let selected = selection::Selection::default().merged(ids);
        if let Some(&anchor) = selected.ids().first() {
            self.prepare_review(ctx, selected, anchor, method);
        }
    }

    fn review_one(&mut self, ctx: &Context, id: Id, method: Method) {
        let mut items = selection::Selection::default();
        items.one(id);
        self.prepare_review(ctx, items, id, method);
    }

    pub fn review_basket_selection(&mut self, ctx: &Context, method: Method) {
        self.check_basket_selection(ctx, method, false);
    }

    pub fn validate_basket_selection(&mut self, ctx: &Context) {
        self.check_basket_selection(ctx, Method::Trash, true);
    }

    fn check_basket_selection(&mut self, ctx: &Context, method: Method, validate_only: bool) {
        if self.cleanup_review.staging.is_some()
            || self.cleanup_review.reconciling.is_some()
            || self.finder_review_job.is_some()
            || !self.finder_review_ready()
        {
            return;
        }
        let Some(scan) = self.scan.clone() else {
            return;
        };
        let chosen: Vec<_> = self
            .cleanup_review
            .basket
            .entries()
            .iter()
            .filter(|item| {
                self.cleanup_review.checked.contains(&item.path)
                    && item.lifecycle.state != BasketState::Reconciling
            })
            .cloned()
            .collect();
        if chosen.is_empty() {
            return;
        }
        let unchecked_ancestors: HashSet<PathBuf> = self
            .cleanup_review
            .basket
            .entries()
            .iter()
            .filter(|item| {
                !self.cleanup_review.checked.contains(&item.path)
                    || item.lifecycle.state == BasketState::Reconciling
            })
            .flat_map(|item| {
                platform::volume_alias(&item.path)
                    .ancestors()
                    .map(PathBuf::from)
            })
            .collect();
        let rescue = self.rescue.reviewable_ids(self);
        let duplicates = self.dup.clone();
        let retained = self.duplicate_scope.retained.clone();
        let settings = self.settings.clone();
        self.close_finder_review();
        let batch = match BasketBatch::validate(&chosen) {
            Ok(batch) => Arc::new(std::sync::Mutex::new(batch)),
            Err(error) => {
                self.status = message(error);
                return;
            }
        };
        self.cleanup_review.lifecycle = Some(batch.clone());
        self.cleanup_review.validating_only = validate_only;
        self.finder_approval_method = method;
        self.finder_review_job = Some(Job::spawn(
            ctx,
            "Validating selected basket items",
            move |cancel, _| {
                let ids: Vec<_> = chosen.iter().map(|item| item.id.clone()).collect();
                let result = FinderBatch::review_checked_basket_reporting(
                &scan, chosen, &settings, &retained, method, cancel,
                |id, item| {
                    anyhow::ensure!(!unchecked_ancestors.contains(platform::volume_alias(&item.path)),
                        "This folder contains an unchecked or unresolved basket item. Review the folder’s other contents separately.");
                    anyhow::ensure!(!item.rescue_copy || rescue.contains(&id),
                        "Reopen the free-space plan to verify this installer copy");
                    anyhow::ensure!(!item.verified_copy || duplicates.as_ref().is_some_and(|report|
                        report.non_keeper(id).is_some_and(|(_, copy)| !copy.protected)),
                        "Verify duplicates and choose a keeper before removing this copy");
                    Ok(())
                },
                |item, reason| batch.lock().expect("basket lifecycle").finish_review(&item.id, Err(reason), validate_only),
            ).map_err(message);
                let mut lifecycle = batch.lock().expect("basket lifecycle");
                if cancel.load(Ordering::Relaxed) {
                    lifecycle.cancel_review();
                } else {
                    for id in ids {
                        lifecycle.finish_review(
                            &id,
                            result.as_ref().map(|_| ()).map_err(String::as_str),
                            validate_only,
                        );
                    }
                }
                result
            },
        ));
    }

    fn save_basket_lifecycle(&mut self, review: &std::sync::Mutex<BasketBatch>) {
        let Ok(batch) = review.try_lock() else { return };
        for item in batch.members() {
            let phase = &item.lifecycle;
            if phase.state.busy() || phase.state.completed() {
                continue;
            }
            if self
                .cleanup_review
                .basket
                .update_lifecycle(&item.path, &item.id, phase)
                && self.settings.retention.remember_cleanup_queue
            {
                self.cleanup_review
                    .states
                    .insert(item.id.clone(), phase.clone());
                self.cleanup_review.dirty = true;
            }
        }
    }

    pub fn basket_validation_only(&self) -> bool {
        self.cleanup_review.validating_only
    }

    pub fn basket_review_waiting_for_save(&self) -> bool {
        self.basket_changes_pending()
            && self
                .cleanup_review
                .batch_counts()
                .is_some_and(|count| count.ready != 0)
    }

    fn basket_changes_pending(&self) -> bool {
        self.settings.retention.remember_cleanup_queue
            && (!self.cleanup_review.edits.is_empty()
                || self
                    .cleanup_review
                    .saving
                    .as_ref()
                    .is_some_and(|save| !save.edits.is_empty()))
    }

    pub fn review_selected(&mut self, ctx: &Context, method: Method) {
        if matches!(self.view, View::Explore | View::Age)
            && (!self.rows_current() || !self.age_actions_ready())
        {
            self.status = "Wait for the current results before reviewing removal.".into();
            return;
        }
        let Some(anchor) = self
            .focus
            .filter(|id| self.selected.contains(id))
            .or_else(|| self.selected.ids().first().copied())
        else {
            self.status = "Select files or folders before reviewing removal.".into();
            return;
        };
        self.prepare_review(ctx, self.selected.clone(), anchor, method);
    }

    fn prepare_review(
        &mut self,
        ctx: &Context,
        items: selection::Selection,
        anchor: Id,
        method: Method,
    ) {
        if let Some(error) = &self.settings_error {
            self.status = error.clone();
            return;
        }
        if !self.finder_review_ready() {
            self.status =
                "Complete a current scan and finish any previous review before continuing.".into();
            return;
        }
        let Some(scan) = self.scan.clone() else {
            return;
        };
        self.close_finder_review();
        self.finder_approval_method = method;
        let settings = self.settings.clone();
        let retained = self.duplicate_scope.retained.clone();
        let duplicates = self.dup.clone();
        self.finder_review_job = Some(Job::spawn(
            ctx,
            "Checking the selected paths",
            move |cancel, _| {
                history::read_settings().map_err(message)?;
                let mut batch = FinderBatch::prepare(
                    &scan,
                    items.ids(),
                    anchor,
                    &settings,
                    &retained,
                    method,
                    cancel,
                )
                .map_err(message)?;
                if let Some(report) = duplicates {
                    batch.require_selected_duplicate_evidence(&report);
                }
                Ok(batch)
            },
        ));
    }

    #[cfg(target_os = "macos")]
    pub fn review_application(&mut self, ctx: &Context, app: Application) {
        if let Some(error) = &self.settings_error {
            self.status = error.clone();
            return;
        }
        let Some(scan) = self.scan.clone().filter(|_| self.finder_review_ready()) else {
            self.status = "Complete a current scan before reviewing this application.".into();
            return;
        };
        let settings = self.settings.clone();
        let retained = self.duplicate_scope.retained.clone();
        self.close_finder_review();
        self.finder_approval_method = Method::Trash;
        self.finder_review_job = Some(Job::spawn(
            ctx,
            "Checking application ownership and signature",
            move |cancel, _| {
                history::read_settings().map_err(message)?;
                FinderBatch::prepare_application(&scan, &app, &settings, &retained, cancel)
                    .map_err(message)
            },
        ));
    }

    pub fn change_removal_method(&mut self, method: Method) {
        if !self.finder_rescue
            && let Some(Ok(batch)) = &mut self.finder_review
            && batch.application_identifier().is_none()
            && batch.skipped.is_empty()
        {
            batch.method = method;
            self.finder_approval_method = method;
            self.finder_confirmation.clear();
        }
    }

    pub fn approve_finder_review(&mut self, ctx: &Context, _local: bool) {
        if !self.finder_review_ready()
            || (self.finder_rescue && self.finder_approval_method != Method::Trash)
            || (self.finder_approval_method == Method::Permanent
                && self.finder_confirmation != "DELETE")
        {
            return;
        }
        let (Some(Ok(mut batch)), Some(scan)) = (self.finder_review.take(), self.scan.clone())
        else {
            return;
        };
        if !_local && !batch.finder_compatible() {
            self.finder_review = Some(Ok(batch));
            return;
        }
        if self.finder_rescue || !batch.rescue_ids.is_empty() {
            if batch.rescue_ids.is_empty() {
                batch
                    .rescue_ids
                    .extend(batch.items.iter().map(|item| item.entries.start));
            }
            let mut ids: Vec<_> = batch.rescue_ids.iter().copied().collect();
            ids.sort_unstable();
            if !self.rescue.eligible(self, &ids) {
                self.finder_review = Some(Err(
                    "Refresh the free-space plan before reviewing these copies.".into(),
                ));
                return;
            }
        }
        if batch.method != self.finder_approval_method {
            self.finder_review = Some(Err("The approved removal method changed.".into()));
            return;
        }
        let review = self.cleanup_review.lifecycle.clone().filter(|review| {
            review
                .lock()
                .expect("basket lifecycle")
                .members()
                .any(|item| item.lifecycle.state == BasketState::AwaitingConfirmation)
        });
        if review.is_some() && self.basket_changes_pending() {
            self.finder_review = Some(Ok(batch));
            return;
        }
        self.cleanup_review.latest_batch = None;
        let authorization = if let Some(review) = &review {
            match review
                .lock()
                .expect("basket lifecycle")
                .authorize(&batch, &scan)
            {
                Ok(items) => items,
                Err(error) => {
                    self.finder_review = Some(Err(message(error)));
                    return;
                }
            }
        } else {
            Vec::new()
        };
        let basket = self.cleanup_review.basket.entries().to_vec();
        let repaint = ctx.clone();
        let settings = self.settings.clone();
        let retained = self.duplicate_scope.retained.clone();
        let duplicates = self.dup.clone();
        let _confirmation = std::mem::take(&mut self.finder_confirmation);
        let rescue = self.finder_rescue || !batch.rescue_ids.is_empty();
        self.finder_approval_job = Some(Job::spawn(
            ctx,
            "Processing the approved selection",
            move |cancel, _| {
                #[cfg(target_os = "macos")]
                if _local {
                    let result = batch
                        .remove_here_reporting(
                            &scan,
                            &settings,
                            &retained,
                            duplicates.as_deref(),
                            cancel,
                            &_confirmation,
                            &authorization,
                            |outcome| {
                                if let Some(review) = &review {
                                    review.lock().expect("basket lifecycle").observe(outcome);
                                    repaint.request_repaint();
                                }
                            },
                        )
                        .map_err(message);
                    match result {
                        Ok(result) => {
                            let reconciled = BasketReconciliation::run(
                                basket,
                                &authorization,
                                &result.outcomes,
                                true,
                            );
                            let counts = review.as_ref().map(|review| {
                                let mut batch = review.lock().expect("basket lifecycle");
                                batch.finish(&reconciled, &result.outcomes);
                                operations::BasketCounts::of(
                                    batch.members().map(|item| item.lifecycle.state),
                                )
                            });
                            return Ok(RemovalApproval::Local(result, reconciled, counts));
                        }
                        Err(error) => {
                            if let Some(review) = &review {
                                review
                                    .lock()
                                    .expect("basket lifecycle")
                                    .fail_before_execution(&error, cancel.load(Ordering::Relaxed));
                            }
                            return Err(error);
                        }
                    }
                }
                let removal_lock = history::lock_removal().map_err(message)?;
                history::validate_removal_journal().map_err(message)?;
                history::start_basket_operations(
                    &authorization,
                    settings.retention.remember_cleanup_queue,
                )
                .map_err(message)?;
                let mut logs = Vec::with_capacity(batch.items.len());
                for item in &batch.items {
                    if cancel.load(Ordering::Relaxed) {
                        return Err("Review cancelled".into());
                    }
                    let action = match batch.method {
                        Method::Trash if item.application_identifier().is_some() => {
                            "Application bundle · Move to Trash"
                        }
                        Method::Trash if batch.rescue_ids.contains(&item.entries.start) => {
                            "Storage Rescue · Finder Trash"
                        }
                        Method::Trash => "Finder · Move to Trash",
                        Method::Permanent => "Finder · Delete Immediately",
                    };
                    let key = batch.operation_key(item);
                    let outcome = Outcome {
                        at: open_gdu::model::now(),
                        path: item.path.clone(),
                        action: action.into(),
                        result: "Review approved. Verify the outcome at the original path.".into(),
                        verified: false,
                        finder_witness: Some(item.witness()),
                        recovery_reviewed_at: None,
                        journal_key: Some(key.clone()),
                        removal: Some(batch.removal_trace(item, true)),
                    };
                    history::record(&key, &outcome).map_err(message)?;
                    logs.push((key, outcome));
                }
                let checked = batch
                    .revalidate(&scan, &settings, &retained, cancel)
                    .and_then(|()| batch.confirm_duplicate_copies(duplicates.as_deref(), cancel));
                let checked = checked.and_then(|keepers| {
                    if rescue {
                        let report = duplicates
                            .as_deref()
                            .ok_or_else(|| anyhow::anyhow!("Duplicate evidence is unavailable"))?;
                        batch.revalidate_rescue(report)?;
                    }
                    batch.revalidate_finder_handoff(&settings, cancel)?;
                    FinderBatch::revalidate_duplicate_keepers(&keepers)?;
                    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "Review cancelled");
                    Ok(())
                });
                match checked {
                    Ok(()) => (),
                    Err(error) => {
                        for (key, outcome) in &mut logs {
                            let _ = outcome.transition(
                                BasketState::Cancelled,
                                "Finder handoff cancelled during revalidation.",
                            );
                            outcome.finder_witness = None;
                            let _ = history::record(key, outcome);
                        }
                        return Err(message(error));
                    }
                }
                Ok(RemovalApproval::Finder(FinderHandoff {
                    batch,
                    checked_at: Instant::now(),
                    logs,
                    basket,
                    authorization,
                    left_app: false,
                    removal_lock,
                }))
            },
        ));
    }

    pub fn finder_pending(&self) -> bool {
        self.finder_handoff.is_some() || self.finder_verify.is_some()
    }

    pub fn finder_verifying(&self) -> bool {
        self.finder_verify.is_some()
    }

    pub fn verify_finder(&mut self, ctx: &Context) {
        let Some(handoff) = self.finder_handoff.take() else {
            return;
        };
        self.finder_verify = Some(Job::spawn(
            ctx,
            "Checking the original paths",
            move |_, _| {
                let _removal_lock = handoff.removal_lock;
                let outcomes: Vec<_> = handoff.batch.items.iter().zip(handoff.logs).map(|(item, (key, mut outcome))| {
                    outcome.finder_witness = None;
                    let _ = outcome.transition(BasketState::Verifying, "Checking the original path");
                    let (state, detail) = match FinderBatch::original_path_absent(item) {
                        Ok(true) => (BasketState::Missing, "Original path is absent. Finder did not provide a verified removal outcome.".into()),
                        Ok(false) => (BasketState::Cancelled, "Item is still at its original path.".into()),
                        Err(error) => (BasketState::Reconciling, format!("Could not verify the original path. {error:#}")),
                    };
                    let _ = outcome.transition(state, detail);
                    if let Err(error) = history::record(&key, &outcome) {
                        outcome.result.push_str(&format!(" Journal write failed. {error:#}"));
                    }
                    outcome
                }).collect();
                let basket = BasketReconciliation::run(
                    handoff.basket,
                    &handoff.authorization,
                    &outcomes,
                    true,
                );
                Ok((outcomes, basket))
            },
        ));
    }

    pub fn stage_preview_copies(&mut self, ctx: &Context) {
        if self.dup_job.is_none()
            || self.privacy_job.is_some()
            || self.settings_error.is_some()
            || self.cleanup_review.staging.is_some()
            || !self.history_ready(ctx)
        {
            return;
        }
        let groups = self.duplicates_view.preview_groups().to_vec();
        let selected: HashSet<_> = self.duplicates_view.selected_ids().into_iter().collect();
        self.cleanup_review.staging = Some(Job::spawn(
            ctx,
            "Adding verified copies to cleanup",
            move |cancel, _| {
                let mut entries = Vec::new();
                for copy in groups.iter().flat_map(|group| group.files.iter().skip(1)) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err("Cleanup validation cancelled".into());
                    }
                    if entries.len() == selection::BASKET_LIMIT {
                        break;
                    }
                    if !copy.protected && selected.contains(&copy.id) {
                        entries.push(Target::verified_copy(copy));
                    }
                }
                Ok(StagedTargets {
                    skipped: selected.len() - entries.len(),
                    entries,
                    issue: None,
                })
            },
        ));
    }

    pub fn stage_ids(&mut self, ctx: &Context, ids: impl Into<Arc<Vec<Id>>>, reason: &str) {
        self.collect_targets(ctx, ids.into(), reason, false);
    }

    pub fn bookmark_ids(&mut self, ctx: &Context, ids: impl Into<Arc<Vec<Id>>>, reason: &str) {
        self.collect_targets(ctx, ids.into(), reason, true);
    }

    fn collect_targets(&mut self, ctx: &Context, ids: Arc<Vec<Id>>, reason: &str, manual: bool) {
        let age_selection = self.view == View::Age;
        if age_selection && (!self.age_actions_ready() || ids.len() > selection::BASKET_LIMIT) {
            self.status = format!(
                "Wait for the current results and choose up to {} items to add to Cleanup.",
                views::commas(selection::BASKET_LIMIT)
            );
            return;
        }
        if let Some(error) = &self.settings_error {
            self.status = error.clone();
            return;
        }
        if !self.history_ready(ctx) {
            self.status = "Opening your review basket. Try again when it is ready.".into();
            return;
        }
        if !self.results_current()
            || (!manual && self.dup_job.is_some())
            || self.cleanup_review.staging.is_some()
            || self.privacy_job.is_some()
        {
            return;
        }
        let Some(scan) = self.scan.clone() else {
            return;
        };
        let settings = self.settings.clone();
        let duplicates = self.dup.clone();
        let retained = self.duplicate_scope.retained.clone();
        let rescue_copy = self.view == View::Rescue;
        if rescue_copy && !self.rescue.approves(self, &ids) {
            return;
        }
        let reason = reason.to_owned();
        self.cleanup_review.staging = Some(Job::spawn(
            ctx,
            "Checking cleanup candidates",
            move |cancel, progress| {
                let saved = history::read_settings().map_err(message)?;
                let mut batch = StagedTargets {
                    entries: Vec::new(),
                    skipped: ids.len().saturating_sub(selection::BASKET_LIMIT),
                    issue: None,
                };
                for (i, &id) in ids.iter().take(selection::BASKET_LIMIT).enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        return Err("Cleanup validation cancelled".into());
                    }
                    if i.is_multiple_of(64) {
                        progress(format!(
                            "Checking cleanup candidates · {i} / {}",
                            ids.len().min(selection::BASKET_LIMIT)
                        ));
                    }
                    if manual {
                        let node = scan.index.get(id);
                        if !node.unsafe_name
                            && (!age_selection || age_candidate(&scan, &saved, &retained, id, true))
                        {
                            let mut entry = Target::bookmark(
                                scan.index.path(id),
                                node.a.allocated,
                                node.folder,
                                reason.clone(),
                            );
                            entry.verified_copy = duplicates
                                .as_ref()
                                .is_some_and(|r| r.membership.contains_key(&id));
                            batch.entries.push(entry);
                        } else {
                            batch.skipped += 1;
                            batch.issue = Some(if age_selection { "An item is now protected, a retained copy, or an ambiguous path." } else { "The index contains an ambiguous path." }.into());
                        }
                        continue;
                    }
                    match operations::restriction(&scan, id, &saved).and_then(|()| {
                        operations::target(
                            &scan,
                            id,
                            &settings,
                            duplicates.as_deref(),
                            reason.clone(),
                        )
                    }) {
                        Ok(mut target) => {
                            target.rescue_copy = rescue_copy;
                            batch.entries.push(target);
                        }
                        Err(error) => {
                            batch.skipped += 1;
                            batch.issue = Some(message(error));
                        }
                    }
                }
                if cancel.load(Ordering::Relaxed) {
                    return Err("Cleanup validation cancelled".into());
                }
                Ok(batch)
            },
        ));
    }

    pub fn cleanup_job_label(&self) -> Option<&str> {
        self.cleanup_review
            .staging
            .as_ref()
            .map(|job| job.label.as_str())
    }

    pub fn cancel_cleanup_validation(&mut self) {
        if let Some(job) = &self.cleanup_review.staging {
            job.cancel();
        }
    }

    pub fn bookmark_applications(&mut self, ctx: &Context, paths: Vec<(PathBuf, Option<u64>)>) {
        if self.privacy_job.is_some()
            || self.settings_error.is_some()
            || self.cleanup_review.staging.is_some()
            || !self.history_ready(ctx)
        {
            self.status = "Wait for the review basket to finish loading.".into();
            return;
        }
        self.cleanup_review.staging = Some(Job::spawn(
            ctx,
            "Checking selected applications",
            move |cancel, _| {
                let mut entries = Vec::new();
                let skipped = paths.len().saturating_sub(selection::BASKET_LIMIT);
                for (path, measured) in paths.into_iter().take(selection::BASKET_LIMIT) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err("Application review cancelled".into());
                    }
                    let mut target = Target::bookmark(
                        path,
                        measured.unwrap_or(0),
                        true,
                        "Selected in Applications".into(),
                    );
                    target.size_unknown = measured.is_none();
                    entries.push(target);
                }
                Ok(StagedTargets {
                    entries,
                    skipped,
                    issue: None,
                })
            },
        ));
    }

    pub fn remove_from_basket(&mut self, path: &std::path::Path) {
        let Some(item) = self.cleanup_review.basket.get(path) else {
            return;
        };
        if item.lifecycle.state.busy() {
            return;
        }
        let path = item.path.clone();
        let id = item.id.clone();
        self.cleanup_review.selection_summary = None;
        self.cleanup_review.checked.remove(&path);
        if self.cleanup_review.basket.remove(&path) {
            self.cleanup_review
                .edits
                .insert(path, history::BasketEdit::Dismiss(id));
            self.cleanup_review.dirty = true;
        }
    }

    pub fn empty_basket(&mut self) {
        self.cancel_cleanup_validation();
        let paths: Vec<_> = self
            .cleanup_review
            .basket
            .entries()
            .iter()
            .map(|item| item.path.clone())
            .collect();
        for path in paths {
            self.remove_from_basket(&path);
        }
    }

    pub fn retry_basket_save(&mut self) {
        self.cleanup_review.dirty = true;
    }

    pub fn stored_data_idle(&self) -> bool {
        self.privacy_job.is_none()
            && self.scan_job.is_none()
            && self.cleanup_review.saving.is_none()
            && self.history_job.is_none()
            && self.snapshot_job.is_none()
            && self.comparison_job.is_none()
            && self.dup_job.is_none()
            && self.finder_approval_job.is_none()
            && !self.finder_pending()
            && self.cleanup_review.staging.is_none()
    }

    pub fn acknowledge_local_recovery(&mut self, ctx: &Context, key: String) {
        if self.history_job.is_some() {
            self.status = "Local history is updating. Try again when it finishes.".into();
            return;
        }
        self.history_job = Some(Job::spawn(ctx, "Recording recovery review", move |_, _| {
            history::acknowledge_local_recovery(&key).map_err(message)?;
            Ok(LocalHistory {
                snapshots: None,
                outcomes: Some(history::operations().map_err(message)),
                basket: None,
                maintenance_error: None,
            })
        }));
    }

    pub fn clear_stored_data(&mut self, ctx: &Context, kind: history::StoredData) {
        if !self.stored_data_idle() {
            return;
        }
        self.privacy_job = Some(Job::spawn(
            ctx,
            "Clearing stored application data",
            move |_, _| {
                history::clear_stored_data(kind).map_err(message)?;
                Ok(kind)
            },
        ));
    }

    pub fn find_preset(&mut self, ctx: &Context, preset: usize, name: &'static str) {
        if self.cleanup_review.finding.is_some() || self.stale {
            return;
        }
        let Some(scan) = self.scan.clone() else {
            return;
        };
        let settings = self.settings.clone();
        self.cleanup_review.preview = None;
        self.cleanup_review.finding = Some(Job::spawn(
            ctx,
            "Finding review candidates",
            move |cancel, _| {
                let index = &scan.index;
                let observed_at = open_gdu::model::now();
                let mut picks = Vec::new();
                for id in index.ids() {
                    if id % 2048 == 0 && cancel.load(Ordering::Relaxed) {
                        return Err("Cancelled".into());
                    }
                    let n = index.get(id);
                    if n.folder || n.a.notreg || n.a.hlnkc || n.unsafe_name {
                        continue;
                    }
                    let bytes = n.a.allocated;
                    if picks.len() == 25 && picks.last().is_some_and(|&(_, n)| n >= bytes) {
                        continue;
                    }
                    if !open_gdu::analytics::opportunity_at(index, id, preset, observed_at)
                        || operations::restriction(&scan, id, &settings).is_err()
                    {
                        continue;
                    }
                    let pos = picks.partition_point(|&(_, n)| n >= bytes);
                    picks.insert(pos, (id, bytes));
                    picks.truncate(25);
                }
                Ok((picks.into_iter().map(|(id, _)| id).collect(), name.into()))
            },
        ));
    }

    pub fn save_settings(&mut self) {
        if let Some(error) = &self.settings_error {
            self.status = error.clone();
            return;
        }
        self.close_finder_review();
        self.cleanup_review.staging = None;
        self.cleanup_review.preview = None;
        match history::save_settings(&self.saved_settings, &self.settings) {
            Ok(()) => {
                if self.saved_settings.retention.remember_cleanup_queue
                    != self.settings.retention.remember_cleanup_queue
                {
                    if self.settings.retention.remember_cleanup_queue {
                        self.cleanup_review.edits.extend(
                            self.cleanup_review.basket.entries().iter().map(|item| {
                                (
                                    item.path.clone(),
                                    history::BasketEdit::Add(Box::new(item.clone())),
                                )
                            }),
                        );
                    }
                    self.cleanup_review.dirty = true;
                }
                self.saved_settings.clone_from(&self.settings);
                self.status = "Preferences saved".into();
            }
            Err(error) => {
                let message = format!(
                    "Preferences could not be saved. Restart Open-GDU to reload protection settings. {error:#}"
                );
                self.settings.clone_from(&self.saved_settings);
                self.status = message.clone();
                self.settings_error = Some(message);
            }
        }
    }

    pub fn history_ready(&mut self, ctx: &Context) -> bool {
        if !self.history_loaded && self.history_job.is_none() {
            self.history_job = Some(Job::spawn(ctx, "Loading local history", |_, _| {
                Ok(LocalHistory {
                    snapshots: Some(history::list().map_err(message)),
                    outcomes: Some(history::operations().map_err(message)),
                    basket: None,
                    maintenance_error: None,
                })
            }));
        }
        self.history_loaded
    }

    pub fn snapshot(&mut self, ctx: &Context) {
        if self.stale
            || self.snapshot_job.is_some()
            || self.scan_job.is_some()
            || self.privacy_job.is_some()
        {
            return;
        }
        let Some(scan) = self.scan.clone() else {
            return;
        };
        let applications = self.inventory.clone();
        self.snapshot_job = Some(Job::spawn(
            ctx,
            "Saving local GDU exports",
            move |cancel, _| {
                let apps = applications
                    .unwrap_or_else(|| inventory::applications(cancel).unwrap_or_default());
                history::save_with_apps(&scan, &apps, cancel).map_err(message)
            },
        ));
    }

    pub(crate) fn select_history_range(&mut self, earlier: usize, later: Option<usize>) {
        if self.snapshot_number != earlier || self.intelligence.history_to != later {
            self.snapshot_number = earlier;
            self.intelligence.history_to = later;
            self.comparison_job = None;
            self.comparison = None;
        }
    }

    fn snapshot_list_changed(&mut self) {
        if let Some(plot) = &mut self.age_plot {
            plot.invalidate_history();
        }
        self.intelligence.catalog.invalidate_history();
        self.intelligence.history_to = None;
        self.comparison_job = None;
        self.comparison = None;
        self.pick_history_baseline();
    }

    fn pick_history_baseline(&mut self) {
        let current = self.scan_measurement.as_deref();
        let earlier =
            current.and_then(|current| open_gdu::growth::latest_baseline(current, &self.snapshots));
        self.snapshot_number = earlier.unwrap_or(0);
        self.previous_measurement = earlier.and_then(|i| {
            let saved = &self.snapshots[i];
            (current?.same_scope(saved) == Some(true)).then_some(i)
        });
    }

    pub(crate) fn open_recent_growth(&mut self, ctx: &Context) {
        self.show_snapshot = true;
        let earlier = self.previous_measurement;
        self.select_history_range(earlier.unwrap_or(0), None);
        if earlier.is_none() {
            self.comparison_job = None;
            self.comparison = None;
            return;
        }
        if self.comparison.is_none() {
            self.compare(ctx);
        }
    }

    pub fn compare(&mut self, ctx: &Context) {
        if self.comparison_job.is_some() || self.scan_job.is_some() || self.privacy_job.is_some() {
            return;
        }
        let Some(snapshot) = self.snapshots.get(self.snapshot_number).cloned() else {
            return;
        };
        let saved = self
            .intelligence
            .history_to
            .and_then(|i| self.snapshots.get(i))
            .cloned();
        let scan = self
            .scan
            .clone()
            .filter(|_| !self.stale && self.scan_error.is_none());
        if saved.is_none() && scan.is_none() {
            self.status = "Choose a saved end date or complete a current scan.".into();
            return;
        }
        let apps = self.inventory.clone().unwrap_or_default();
        self.comparison = None;
        self.comparison_job = Some(Job::spawn(
            ctx,
            "Comparing GDU exports",
            move |cancel, _| {
                if let Some(saved) = saved {
                    history::compare_saved(&snapshot, &saved, cancel).map_err(message)
                } else {
                    history::compare_with_apps(
                        &scan.expect("current scan"),
                        &snapshot,
                        &apps,
                        cancel,
                    )
                    .map_err(message)
                }
            },
        ));
    }

    pub fn scope_folder(&self, index: &Index) -> Option<Id> {
        self.folder
            .or_else(|| (index.roots.len() == 1).then(|| index.roots[0]))
    }

    pub(crate) fn age_bands(&self) -> u8 {
        self.age_review.bands
    }
    pub(crate) fn has_age_matches(&self) -> bool {
        !self.age_review.matches.is_empty()
    }
    pub(crate) fn age_table(&self) -> AgeTable {
        self.age_review.mode
    }

    pub(crate) fn set_age_table(&mut self, mode: AgeTable) {
        if self.age_review.mode != mode {
            self.age_review.mode = mode;
            self.selection_anchor = None;
            self.reveal_row = None;
        }
    }

    fn age_table_source(&self) -> &selection::Selection {
        if self.age_review.mode == AgeTable::Matches {
            &self.age_review.matches
        } else {
            &self.selected
        }
    }

    fn visible_file_rows_handle(&self) -> Option<&Arc<Vec<Id>>> {
        if self.view != View::Age || self.age_review.mode == AgeTable::All {
            return Some(&self.files.rows.ids);
        }
        self.projected_age_rows().map(|rows| &rows.ids)
    }

    fn projected_age_rows(&self) -> Option<&AgeRows> {
        self.age_review
            .projected
            .as_ref()
            .filter(|(mode, revision, _)| {
                *mode == self.age_review.mode && *revision == self.age_table_source().revision
            })
            .map(|(_, _, rows)| rows)
    }

    fn file_rows_handle(&self) -> Option<Arc<Vec<Id>>> {
        self.visible_file_rows_handle().cloned()
    }

    pub(crate) fn visible_file_rows(&self) -> Option<&[Id]> {
        self.visible_file_rows_handle().map(|ids| ids.as_slice())
    }

    pub(crate) fn visible_file_groups(&self) -> (&[RowGroup], &[usize]) {
        if self.view != View::Age || self.age_review.mode == AgeTable::All {
            (&self.files.rows.groups, &self.files.rows.headers)
        } else {
            self.projected_age_rows()
                .map_or((&[], &[]), |rows| (&rows.groups, &rows.headers))
        }
    }

    pub(crate) fn prepare_age_table(&mut self, ctx: &Context) {
        if !self.rows_current() || self.age_review.mode == AgeTable::All {
            self.age_review.job = None;
            return;
        }
        let selection = self.age_table_source().clone();
        let mode = self.age_review.mode;
        let revision = selection.revision;
        if let Some((_, _, job)) = &mut self.age_review.job
            && let Some(result) = job.poll()
        {
            let (mode, revision, _) = self.age_review.job.take().expect("polled job");
            match result {
                Ok(rows) => self.age_review.projected = Some((mode, revision, rows)),
                Err(error) => self.status = error,
            }
        }
        if self.visible_file_rows().is_some()
            || self
                .age_review
                .job
                .as_ref()
                .is_some_and(|(m, r, _)| *m == mode && *r == revision)
        {
            return;
        }
        let rows = self.files.rows.ids.clone();
        let index = self.scan.as_ref().expect("current scan").index.clone();
        let groups = self.files.rows.groups.clone();
        if rows.len() <= 4096 || selection.is_empty() {
            let result = if selection.is_empty() {
                AgeRows {
                    ids: Arc::default(),
                    groups: Vec::new(),
                    headers: Vec::new(),
                }
            } else {
                AgeRows::project(&index, &rows, groups, &selection, &AtomicBool::new(false))
                    .expect("not cancelled")
            };
            self.age_review.projected = Some((mode, revision, result));
        } else {
            self.age_review.job = Some((
                mode,
                revision,
                Job::spawn(ctx, "Preparing chart results", move |cancel, _| {
                    AgeRows::project(&index, &rows, groups, &selection, cancel)
                }),
            ));
        }
    }

    pub(crate) fn open_age_folder(&mut self, index: &Index, id: Id) {
        if !self.rows_current() || !index.get(id).folder {
            return;
        }
        self.set_folder(Some(id));
        self.files.filter.within_folder = true;
        self.files.filter.global = false;
        self.search.clear();
    }

    fn row_filter(&self) -> Option<Filter> {
        let scan = self.scan.as_ref()?;
        if !matches!(self.view, View::Explore | View::Age) {
            return None;
        }
        if self.show_snapshot || self.show_preferences {
            return None;
        }
        let mut filter = self.files.filter.clone();
        filter.query = self.search.clone();
        filter.parent = self.scope_folder(&scan.index);
        filter.include_roots = filter.global;
        filter.chart = false;
        filter.age_at = platform::unix_seconds(Some(scan.started_at));
        filter.category = self.category.or(filter.category);
        Some(filter)
    }

    fn rows_current(&self) -> bool {
        self.results_current()
            && self.files.job.is_none()
            && self.files.error.is_none()
            && self
                .row_filter()
                .is_some_and(|filter| self.files.requested.as_ref() == Some(&filter))
    }

    pub(crate) fn update_rows(&mut self, ctx: &Context) {
        if !self.results_current() {
            return;
        }
        let Some(filter) = self.row_filter() else {
            return;
        };
        if self.files.requested.as_ref() == Some(&filter) {
            if self.view == View::Age {
                let index = self.scan.as_ref().expect("current scan").index.clone();
                self.files.prepare_chart(ctx, index);
            }
            return;
        }
        if let Some(job) = &self.files.job {
            job.cancel();
            return;
        }
        self.selection_merge = None;
        let previous = self
            .files
            .applied
            .as_ref()
            .or(self.files.requested.as_ref());
        let reordered_only = previous.is_some_and(|previous| {
            let mut reordered = previous.clone();
            reordered.sort = filter.sort;
            reordered.second = filter.second;
            reordered.group = filter.group;
            reordered == filter
        });
        let mut narrowed = None;
        if previous.is_some() && !reordered_only {
            if self.view == View::Age
                && previous.is_some_and(|previous| {
                    previous.age_at == filter.age_at && previous.date_field == filter.date_field
                })
            {
                self.close_finder_review();
                narrowed = Some((self.selected.clone(), self.age_review.matches.clone()));
            } else {
                self.clear_selection();
                self.focus = self.reveal_row;
            }
        }
        let index = self.scan.as_ref().expect("current scan").index.clone();
        let observed = self.observed_categories.clone();
        let spatial = if reordered_only
            && self.files.requested.is_some()
            && filter.date_field == open_gdu::analytics::DateField::Modified
        {
            self.files.rows.spatial.clone()
        } else {
            None
        };
        let verified = self.dup.clone().filter(|_| filter.duplicates_only);
        self.selection_anchor = None;
        self.files.chart_job = None;
        self.files.chart_error = None;
        self.age_review.projected = None;
        self.age_review.job = None;
        self.files.requested = Some(filter.clone());
        self.files.error = None;
        self.files.job = Some(Job::spawn(ctx, "Updating results", move |cancel, _| {
            let mut rows = open_gdu::analytics::query_with_membership(
                &index,
                &filter,
                (!observed.is_empty()).then_some(&*observed),
                |id| {
                    verified
                        .as_ref()
                        .is_some_and(|report| report.membership.contains_key(&id))
                },
                cancel,
            )?;
            rows.spatial = spatial;
            let narrowed = if let Some((selected, matches)) = narrowed {
                Some((
                    selected.restrict_to(&rows.ids, cancel)?,
                    matches.restrict_to(&rows.ids, cancel)?,
                ))
            } else {
                None
            };
            Ok(FileQuery { rows, narrowed })
        }));
    }

    fn collect(&mut self, ctx: &Context) {
        if self.history_loaded
            && self.history_job.is_none()
            && self.privacy_job.is_none()
            && self.cleanup_review.saving.is_none()
            && (!self.cleanup_review.dirty || self.settings_error.is_some())
        {
            #[cfg(target_os = "macos")]
            let [
                basket,
                journal,
                snapshots,
                preferences,
                inbox,
                security_settings,
            ] = self.profile_watch.as_mut().map_or([false; 6], |watch| {
                watch.changes(ctx.input(|i| i.viewport().focused == Some(true)))
            });
            #[cfg(not(target_os = "macos"))]
            let [basket, journal, snapshots, preferences] = [false; 4];
            #[cfg(target_os = "macos")]
            if security_settings {
                self.security.refresh_preferences();
            }
            #[cfg(target_os = "macos")]
            if inbox {
                self.security.refresh_shared_inbox(ctx);
            }
            let journal = journal | std::mem::take(&mut self.journal_changed);
            let mut reload_basket = basket;
            if preferences {
                match history::read_settings() {
                    Ok(settings)
                        if settings != self.saved_settings || self.settings_error.is_some() =>
                    {
                        reload_basket |= self.settings_error.is_some()
                            || !self.saved_settings.retention.remember_cleanup_queue;
                        self.close_finder_review();
                        self.cleanup_review.staging = None;
                        self.cleanup_review.preview = None;
                        self.cleanup_review.finding = None;
                        self.rescue = Default::default();
                        self.settings_error = None;
                        self.saved_settings = settings.clone();
                        self.settings = settings;
                    }
                    Ok(_) => (),
                    Err(error) => {
                        self.close_finder_review();
                        self.settings_error = Some(message(error));
                    }
                }
            }
            let basket = (reload_basket || journal)
                && self.settings.retention.remember_cleanup_queue
                && self.settings_error.is_none();
            if basket || journal || snapshots {
                let revision = self.cleanup_review.basket.revision;
                self.history_job = Some(Job::spawn(ctx, "Updating shared records", move |_, _| {
                    let outcomes = (journal || basket).then(|| {
                        let records = if journal {
                            history::reconcile_finder_handoffs()
                        } else {
                            Ok(())
                        };
                        records
                            .and_then(|()| history::operations())
                            .map_err(message)
                    });
                    Ok(LocalHistory {
                        snapshots: snapshots.then(|| history::list().map_err(message)),
                        basket: basket.then(|| {
                            let loaded = if outcomes.as_ref().is_some_and(Result::is_ok) {
                                history::reconcile_basket()
                            } else {
                                history::read_basket()
                            }
                            .map(selection::Basket::from_entries)
                            .map_err(message);
                            (revision, loaded)
                        }),
                        outcomes,
                        maintenance_error: None,
                    })
                }));
            }
        }
        if let Some(result) = self.history_job.as_mut().and_then(Job::poll) {
            self.history_job = None;
            let previously_loaded = self.history_loaded;
            self.history_loaded = true;
            match result {
                Ok(saved) => {
                    if let Some(error) = saved.maintenance_error {
                        self.status = error;
                    }
                    match saved.basket {
                        Some((revision, Ok(basket)))
                            if !self.cleanup_review.dirty
                                && self.cleanup_review.edits.is_empty()
                                && self.cleanup_review.saving.is_none() =>
                        {
                            if self.cleanup_review.replace_basket(basket, revision) {
                                self.cleanup_review.save_error = None;
                            } else {
                                self.journal_changed = true;
                            }
                        }
                        Some((_, Err(error))) => self.cleanup_review.save_error = Some(error),
                        _ => (),
                    }
                    match saved.snapshots {
                        Some(Ok(catalog)) => {
                            self.snapshot_warning = (catalog.unreadable > 0).then(|| {
                                format!(
                                    "Unreadable saved scans: {}. Their files are still on disk.",
                                    catalog.unreadable
                                )
                            });
                            let snapshots = catalog.scans;
                            if snapshots.len() != self.snapshots.len()
                                || snapshots
                                    .iter()
                                    .zip(&self.snapshots)
                                    .any(|(a, b)| a.exports != b.exports)
                            {
                                self.snapshots = snapshots;
                                self.snapshot_list_changed();
                            }
                        }
                        Some(Err(error)) => {
                            self.snapshot_warning =
                                Some(format!("Could not load saved scans. {error}"))
                        }
                        None => (),
                    }
                    match saved.outcomes {
                        Some(Ok(outcomes)) => {
                            if previously_loaded {
                                let known: HashSet<_> = self
                                    .cleanup_events
                                    .iter()
                                    .chain(&self.finder_outcomes)
                                    .filter(|o| o.verified)
                                    .map(|o| (o.at, &o.path, &o.action))
                                    .collect();
                                let removed = outcomes
                                    .iter()
                                    .filter(|o| {
                                        o.verified && !known.contains(&(o.at, &o.path, &o.action))
                                    })
                                    .map(|o| platform::volume_alias(&o.path))
                                    .collect();
                                self.invalidate_removed_paths(ctx, &removed);
                            }
                            self.cleanup_events = outcomes;
                            self.journal_error = None;
                        }
                        Some(Err(error)) => {
                            self.cleanup_events.clear();
                            self.status = error.clone();
                            self.journal_error = Some(error);
                        }
                        None => (),
                    }
                }
                Err(error) => self.status = error,
            }
        }
        if let Some(result) = self.directory_map_job.as_mut().and_then(Job::poll) {
            self.directory_map_job = None;
            self.directory_map = Some(result);
        }
        if let Some(result) = self.selection_merge.as_mut().and_then(Job::poll) {
            self.selection_merge = None;
            match result {
                Ok(change) if self.rows_current() => {
                    self.selected = change.selected;
                    if let Some((matches, bands)) = change.chart {
                        self.age_review.matches = matches;
                        self.age_review.bands = bands;
                        let mode = if self.has_age_matches() {
                            AgeTable::Matches
                        } else if self.selected.is_empty() {
                            AgeTable::All
                        } else {
                            AgeTable::Selected
                        };
                        self.set_age_table(mode);
                        self.focus = self
                            .selected
                            .ids()
                            .first()
                            .or_else(|| self.age_review.matches.ids().first())
                            .copied();
                        self.reveal_row = self.focus;
                    }
                    if self.view == View::Age
                        && self.focus.is_none_or(|id| !self.selected.contains(&id))
                    {
                        self.focus = self
                            .selected
                            .ids()
                            .first()
                            .or_else(|| self.age_review.matches.ids().first())
                            .copied();
                    }
                }
                Ok(_) => (),
                Err(error) => self.status = error,
            }
        }
        if self.selection_revision != self.selected.revision {
            self.selection_revision = self.selected.revision;
            self.selection_summary = None;
            if let Some(index) = self.scan.as_ref().map(|s| s.index.clone()) {
                if self.selected.len() <= 4096 {
                    self.selection_totals =
                        Some(self.selected.totals(&index, &AtomicBool::new(false)));
                } else {
                    self.selection_totals = None;
                    let selected = self.selected.clone();
                    self.selection_summary = Some(Job::spawn(
                        ctx,
                        "Summing the selection",
                        move |cancel, _| Ok(selected.totals(&index, cancel)),
                    ));
                }
            }
        }
        if let Some(result) = self.selection_summary.as_mut().and_then(Job::poll) {
            self.selection_summary = None;
            self.selection_totals = result.ok();
        }
        if let Some(result) = self.cleanup_review.reconciling.as_mut().and_then(Job::poll) {
            self.cleanup_review.reconciling = None;
            match result {
                Ok(result) => {
                    self.apply_basket_reconciliation(result);
                    self.journal_changed = true;
                    self.status = "Checked the original basket paths.".into();
                }
                Err(error) => self.status = error,
            }
        }
        if let Some(result) = self.finder_review_job.as_mut().and_then(Job::poll) {
            self.finder_review_job = None;
            if let Some(review) = self.cleanup_review.lifecycle.clone() {
                self.save_basket_lifecycle(&review);
            }
            if std::mem::take(&mut self.cleanup_review.validating_only) {
                let ready = self.cleanup_review.lifecycle.as_ref().map_or(0, |batch| {
                    batch
                        .lock()
                        .expect("basket lifecycle")
                        .members()
                        .filter(|item| item.lifecycle.state == BasketState::Ready)
                        .count()
                });
                self.status =
                    format!("{ready} basket items ready · Review each status before removing");
            } else {
                self.finder_review = Some(result);
            }
        }
        if let Some((result, cancelled)) = self
            .finder_approval_job
            .as_mut()
            .and_then(|job| Some((job.poll()?, job.cancel.load(Ordering::Relaxed))))
        {
            self.finder_approval_job = None;
            match result {
                Ok(RemovalApproval::Finder(handoff)) => {
                    let result = (|| {
                        anyhow::ensure!(!cancelled, "Review cancelled");
                        anyhow::ensure!(
                            handoff.checked_at.elapsed() <= Duration::from_secs(1),
                            "Review expired before Finder opened. Review the items again."
                        );
                        platform::select_batch_in_finder(
                            handoff
                                .batch
                                .items
                                .iter()
                                .map(|item| (item.path.as_path(), item.folder)),
                        )
                    })();
                    if let Err(error) = result {
                        for (key, mut outcome) in handoff.logs {
                            let _ = outcome.transition(
                                BasketState::Cancelled,
                                "Finder handoff did not complete.",
                            );
                            if let Some(review) = &self.cleanup_review.lifecycle {
                                review.lock().expect("basket lifecycle").observe(&outcome);
                            }
                            outcome.finder_witness = None;
                            let _ = history::record(&key, &outcome);
                        }
                        self.journal_changed = true;
                        if let Some(review) = self.cleanup_review.lifecycle.clone() {
                            self.save_basket_lifecycle(&review);
                        }
                        self.finder_review = Some(Err(message(error)));
                    } else {
                        self.stale = true;
                        self.status =
                            "Confirm the reviewed selection in Finder, then return to Open-GDU."
                                .into();
                        self.finder_handoff = Some(handoff);
                        self.show_finder_outcomes = true;
                    }
                }
                #[cfg(target_os = "macos")]
                Ok(RemovalApproval::Local(outcome, basket, counts)) => {
                    self.cleanup_review.latest_batch = counts;
                    self.apply_basket_reconciliation(basket);
                    self.apply_removal_outcomes(ctx, outcome.outcomes, outcome.changed);
                }
                Err(error) => {
                    if let Some(review) = self.cleanup_review.lifecycle.clone() {
                        review
                            .lock()
                            .expect("basket lifecycle")
                            .fail_before_execution(&error, cancelled);
                        self.save_basket_lifecycle(&review);
                        self.journal_changed = true;
                    }
                    self.finder_review = Some(Err(error));
                }
            }
        }
        if let Some(handoff) = &mut self.finder_handoff {
            let focused = ctx.input(|i| i.viewport().focused);
            handoff.left_app |= focused == Some(false);
            if handoff.left_app && focused == Some(true) {
                self.verify_finder(ctx);
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(300));
            }
        }
        if let Some(result) = self.finder_verify.as_mut().and_then(Job::poll) {
            self.finder_verify = None;
            match result {
                Ok((outcomes, basket)) => {
                    if let Some(review) = &self.cleanup_review.lifecycle {
                        let mut batch = review.lock().expect("basket lifecycle");
                        if outcomes.iter().any(|outcome| batch.includes(outcome)) {
                            batch.finish(&basket, &outcomes);
                            self.cleanup_review.latest_batch = Some(operations::BasketCounts::of(
                                batch.members().map(|item| item.lifecycle.state),
                            ));
                        }
                    }
                    self.apply_basket_reconciliation(basket);
                    let changed = outcomes.iter().any(|item| {
                        !item
                            .result
                            .starts_with("Item is still at its original path.")
                    });
                    self.apply_removal_outcomes(ctx, outcomes, changed);
                }
                Err(error) => self.status = error,
            }
        }
        if let Some(result) = self.drive_job.as_mut().and_then(Job::poll) {
            self.drive_job = None;
            match result {
                Ok(drives) => self.drives = drives,
                Err(e) => self.drive_error = Some(e),
            }
        }
        if let Some(result) = self.scan_job.as_mut().and_then(Job::poll) {
            self.scan_job = None;
            match result {
                Ok(scan) => {
                    self.first_scan = false;
                    self.intelligence.completed_scan(&scan);
                    self.drives.clone_from(&scan.drives);
                    self.roots.clone_from(&scan.roots);
                    self.system_scope = scan.entire_system;
                    self.status = if scan.restored {
                        "Last scan restored".into()
                    } else if let Some(error) = scan
                        .warnings
                        .last()
                        .filter(|w| w.starts_with("Could not keep this scan"))
                    {
                        error.clone()
                    } else {
                        format!("Scan finished in {:.2}s", scan.duration.as_secs_f64())
                    };
                    if let Some((before, verified_paths)) = self.pending_impact.take()
                        && let Some(impact) = Impact::measure(&before, &scan, verified_paths)
                    {
                        let _ = history::write("last-impact.json", &impact);
                        self.impact = Some(impact);
                    }
                    let mut place = self.place();
                    if let Some(previous) = self.scan.as_ref().filter(|old| old.roots == scan.roots)
                    {
                        place.remap(&previous.index, &scan.index);
                        for history in self
                            .navigation
                            .back
                            .iter_mut()
                            .chain(&mut self.navigation.forward)
                        {
                            history.remap(&previous.index, &scan.index);
                        }
                    } else {
                        self.navigation = Navigation::default();
                        place.view = View::Overview;
                        place.folder = None;
                        place.focus = None;
                        place.category = None;
                        place.search.clear();
                    }
                    self.clear_visible_selection();
                    self.view = self.initial_scan_view.take().unwrap_or(place.view);
                    self.folder = place.folder;
                    self.focus = place.focus;
                    self.reveal_row = place.focus;
                    self.category = place.category;
                    self.search = place.search;
                    self.scan_measurement = Some(Arc::new(Snapshot::measurement(&scan, &[])));
                    self.scan = Some(Arc::new(scan));
                    self.app_sizes = Default::default();
                    self.stale = false;
                    self.files.requested = None;
                    self.files.rows = Rows::default();
                    self.files.chart_job = None;
                    self.files.chart_error = None;
                    self.age_plot = None;
                    self.files.job = None;
                    self.files.error = None;
                    self.map_key = None;
                    self.directory_map = None;
                    self.directory_map_job = None;
                    self.app_footprints = None;
                    self.app_footprint_job = None;
                    self.app_rows_dirty = true;
                    self.selection_merge = None;
                    self.selection_summary = None;
                    self.selection_totals = Some(selection::Totals::default());
                    self.dup = None;
                    self.duplicate_scope = DuplicateScope::default();
                    self.files.parked = None;
                    self.files.filter.expanded = Default::default();
                    self.files.filter.duplicates_only = false;
                    self.observed_categories = Arc::default();
                    self.comparison = None;
                    self.pick_history_baseline();
                    if self.intelligence.monitoring()
                        && let Some(baseline) = self.previous_measurement
                    {
                        self.select_history_range(baseline, None);
                        self.compare(ctx);
                    }
                }
                Err(e) => {
                    self.initial_scan_view = None;
                    self.intelligence.interrupted_scan();
                    if e == "Cancelled" {
                        #[cfg(target_os = "macos")]
                        {
                            self.last_scan_cancelled = true;
                        }
                        self.status = "Scan cancelled".into();
                    } else {
                        self.stale |= self.scan.is_some();
                        self.scan_error = Some(e);
                        self.status.clear();
                    }
                }
            }
        }
        if let Some(result) = self.files.chart_job.as_mut().and_then(Job::poll) {
            self.files.chart_job = None;
            match result {
                Ok(data) => self.files.rows.spatial = Some(Arc::new(data)),
                Err(error) => self.files.chart_error = Some(error),
            }
        }
        if let Some(result) = self.files.job.as_mut().and_then(Job::poll) {
            self.files.job = None;
            match result {
                Ok(mut query) if self.row_filter().as_ref() == self.files.requested.as_ref() => {
                    self.files.applied.clone_from(&self.files.requested);
                    query.rows.observed_categories = self.observed_categories.clone();
                    self.files.rows = query.rows;
                    if let Some((selected, matches)) = query.narrowed {
                        self.selected = selected;
                        self.age_review.matches = matches;
                        self.focus = self
                            .selected
                            .ids()
                            .first()
                            .or_else(|| self.age_review.matches.ids().first())
                            .copied();
                    }
                }
                Ok(_) => self.files.requested = None,
                Err(e) if e == "Cancelled" => self.files.requested = None,
                Err(e) => {
                    self.files.rows = Rows::default();
                    self.files.error = Some(e.clone());
                    self.status = e;
                }
            }
        }
        if let Some(job) = &mut self.dup_job {
            self.duplicates_view.poll(&mut job.label);
        }
        if let Some(result) = self.dup_job.as_mut().and_then(Job::poll) {
            self.dup_job = None;
            match result {
                Ok((report, scope)) => {
                    self.duplicates_view.finish_verification(&report);
                    self.clear_selection();
                    self.dup = Some(Arc::new(report));
                    self.duplicate_scope = scope;
                    self.files.requested = None;
                }
                Err(e) => {
                    self.duplicates_view.reset();
                    self.status = e;
                }
            }
        }
        if let Some(result) = self.inventory_job.as_mut().and_then(Job::poll) {
            self.inventory_job = None;
            match result {
                Ok(apps) => {
                    #[cfg(target_os = "macos")]
                    {
                        self.running_apps = objc2_app_kit::NSWorkspace::sharedWorkspace()
                            .runningApplications()
                            .iter()
                            .filter_map(|app| app.bundleURL()?.path())
                            .map(|p| PathBuf::from(p.to_string()))
                            .collect();
                    }
                    self.app_footprints = None;
                    self.app_footprint_job = None;
                    let old_path =
                        |id: usize| self.inventory.as_ref()?.get(id)?.location.as_deref();
                    let selected = self.app_selected.and_then(old_path);
                    let checked: HashSet<_> = self
                        .app_checked
                        .iter()
                        .filter_map(|&id| old_path(id))
                        .collect();
                    self.app_selected = selected.and_then(|path| {
                        apps.iter()
                            .position(|a| a.location.as_deref() == Some(path))
                    });
                    self.app_checked = apps
                        .iter()
                        .enumerate()
                        .filter_map(|(id, app)| {
                            checked.contains(app.location.as_deref()?).then_some(id)
                        })
                        .collect();
                    self.inventory = Some(apps);
                    self.app_rows_dirty = true;
                }
                Err(e) => {
                    self.inventory_error = Some(e.clone());
                    self.status = e;
                }
            }
        }
        if let Some(result) = self.app_footprint_job.as_mut().and_then(Job::poll) {
            self.app_footprint_job = None;
            match result {
                Ok(rows) => self.app_footprints = Some(rows),
                Err(error) => {
                    self.app_footprints = Some(HashMap::new());
                    self.status = error;
                }
            }
            self.app_rows_dirty = true;
        }
        if let Some(result) = self.app_size_job.as_mut().and_then(Job::poll) {
            self.app_size_job = None;
            match result {
                Ok(measured) => {
                    self.status = format!(
                        "{} application bundle sizes measured with GDU",
                        measured.sizes.len()
                    );
                    self.app_sizes.merge(measured);
                    self.app_rows_dirty = true;
                }
                Err(error) if error == "Cancelled" => {
                    self.status = "Application size scan cancelled".into()
                }
                Err(error) => self.status = error,
            }
        }
        if let Some(result) = self.cleanup_review.finding.as_mut().and_then(Job::poll) {
            self.cleanup_review.finding = None;
            match result {
                Ok((ids, name)) if ids.is_empty() => {
                    self.status = format!("No eligible files for {name}")
                }
                Ok((ids, name)) => {
                    self.cleanup_review.preview = Some(PresetPreview {
                        name,
                        files: ids.into_iter().map(|id| (id, false)).collect(),
                    });
                }
                Err(e) => self.status = e,
            }
        }

        if let Some((result, cancelled)) = self
            .cleanup_review
            .staging
            .as_mut()
            .and_then(|job| Some((job.poll()?, job.cancel.load(Ordering::Relaxed))))
        {
            self.cleanup_review.staging = None;
            match result {
                Ok(mut staged) if !cancelled && (self.results_current() || self.scan.is_none()) => {
                    self.cleanup_review.selection_summary = None;
                    for target in staged.entries {
                        let path = target.path.clone();
                        self.cleanup_review.checked.remove(&path);
                        if !self.cleanup_review.basket.insert(target) {
                            staged.skipped += 1;
                        } else {
                            if let Some(item) = self.cleanup_review.basket.get(&path) {
                                self.cleanup_review.edits.insert(
                                    item.path.clone(),
                                    history::BasketEdit::Add(Box::new(item.clone())),
                                );
                            }
                            self.cleanup_review.dirty = true;
                        }
                    }
                    self.status = format!("{} queued", self.cleanup_review.basket.len());
                    if staged.skipped != 0 {
                        self.status.push_str(&format!(
                            " · {} skipped · basket limit {}",
                            staged.skipped,
                            selection::BASKET_LIMIT
                        ));
                        if let Some(issue) = staged.issue {
                            self.status.push_str(&format!(" · {issue}"));
                        }
                    }
                }
                Ok(_) => self.status = "Cleanup validation cancelled".into(),
                Err(error) => self.status = error,
            }
        }
        if let Some(result) = self
            .cleanup_review
            .saving
            .as_mut()
            .and_then(|save| save.job.poll())
        {
            let save = self
                .cleanup_review
                .saving
                .take()
                .expect("completed basket save");
            match result {
                Ok(entries) => {
                    self.cleanup_review.save_error = None;
                    if let Some(entries) = entries
                        && !self.cleanup_review.dirty
                        && self.settings.retention.remember_cleanup_queue
                        && !self
                            .cleanup_review
                            .replace_basket(selection::Basket::from_entries(entries), save.revision)
                    {
                        self.journal_changed = true;
                    }
                }
                Err(error) => {
                    self.cleanup_review
                        .restore_unsaved_edits(save.edits, save.states);
                    self.cleanup_review.save_error = Some(error);
                }
            }
        }
        if self.cleanup_review.dirty
            && self.cleanup_review.saving.is_none()
            && self.privacy_job.is_none()
            && self.settings_error.is_none()
            && self.history_loaded
            && self.history_job.is_none()
        {
            self.cleanup_review.dirty = false;
            let remember = self.settings.retention.remember_cleanup_queue;
            let edits = Arc::new(std::mem::take(&mut self.cleanup_review.edits));
            let states = Arc::new(std::mem::take(&mut self.cleanup_review.states));
            let (batch, updates) = (edits.clone(), states.clone());
            let job = Job::spawn(ctx, "Saving cleanup basket", move |_, _| {
                history::update_basket_states(&batch, &updates, remember).map_err(message)
            });
            self.cleanup_review.saving = Some(BasketSave {
                revision: self.cleanup_review.basket.revision,
                edits,
                states,
                job,
            });
        }
        if let Some(result) = self.privacy_job.as_mut().and_then(Job::poll) {
            self.privacy_job = None;
            match result {
                Ok(kind) => {
                    if kind == history::StoredData::Basket {
                        self.cleanup_review.basket.clear();
                        self.cleanup_review.selection_summary = None;
                        self.cleanup_review.checked.clear();
                        self.cleanup_review.dirty = false;
                        self.cleanup_review.edits.clear();
                        self.cleanup_review.states.clear();
                        self.cleanup_review.save_error = None;
                    } else if kind == history::StoredData::Journal {
                        self.impact = None;
                        self.finder_outcomes.clear();
                    }
                    self.history_loaded = false;
                    self.history_ready(ctx);
                    self.status = format!("{} cleared", kind.name());
                }
                Err(error) => self.status = error,
            }
        }
        if let Some(result) = self.snapshot_job.as_mut().and_then(Job::poll) {
            self.snapshot_job = None;
            match result {
                Ok(s) => {
                    self.snapshots
                        .retain(|existing| existing.exports != s.exports);
                    self.snapshots.push(s);
                    history::sort_snapshots(&mut self.snapshots);
                    self.snapshot_list_changed();
                    self.status = "GDU snapshot saved locally".into();
                }
                Err(e) => self.status = e,
            }
        }
        if let Some(result) = self.comparison_job.as_mut().and_then(Job::poll) {
            self.comparison_job = None;
            match result {
                Ok(c) => self.comparison = Some(c),
                Err(e) => self.status = e,
            }
        }
        if let Some(result) = self.preview_job.as_mut().and_then(Job::poll) {
            self.preview_job = None;
            if let Some(preview) = self.preview.as_mut() {
                preview.result = Some(result.map(|mut info| {
                    if let Some(scan) = &self.scan {
                        let item = scan.index.get(preview.id);
                        let observed = if info.verified_format {
                            info.kind.category()
                        } else if matches!(item.category, 21 | 22) {
                            info.registered_category
                        } else {
                            None
                        };
                        if let Some(category) = observed.filter(|&category| {
                            category != item.category
                                && self.observed_categories.len() < 8192
                                && (matches!(item.category, 21..=23)
                                    || (item.rule == open_gdu::model::CategoryRule::Extension
                                        && !matches!(
                                            info.kind.format,
                                            inspection::Format::Text | inspection::Format::Office
                                        )))
                        }) {
                            Arc::make_mut(&mut self.observed_categories)
                                .insert(preview.id, category);
                            self.files.requested = None;
                        }
                    }
                    if matches!(info.content, inspection::Content::Image(_))
                        && let inspection::Content::Image(img) =
                            std::mem::replace(&mut info.content, inspection::Content::Metadata)
                    {
                        preview.texture = Some(ctx.load_texture(
                            "file-preview",
                            egui::ColorImage::from_rgba_unmultiplied(
                                [img.width() as usize, img.height() as usize],
                                img.as_raw(),
                            ),
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                    info
                }));
            }
        }
        #[cfg(target_os = "macos")]
        {
            if self
                .preview_window
                .as_ref()
                .is_some_and(|window| !window.visible())
            {
                self.preview_window = None;
            }
            if let Some(result) = self.quick_look_job.as_mut().and_then(Job::poll) {
                self.quick_look_job = None;
                match result.and_then(|copy| {
                    crate::preview_window::PreviewWindow::show(copy).map_err(message)
                }) {
                    Ok(window) => self.preview_window = Some(window),
                    Err(error) => {
                        if let Some(Ok(info)) = self
                            .preview
                            .as_mut()
                            .and_then(|state| state.result.as_mut())
                        {
                            info.notice = Some(error);
                        }
                    }
                }
            }
        }
    }

    fn invalidate_removed_paths(&mut self, ctx: &Context, removed: &HashSet<&std::path::Path>) {
        if removed.is_empty() {
            return;
        }
        let affected = |path: &std::path::Path| {
            platform::volume_alias(path)
                .ancestors()
                .any(|a| removed.contains(a))
        };
        if self.preview.as_ref().is_some_and(|p| affected(&p.path)) {
            self.close_preview();
        }
        if self
            .inventory
            .iter()
            .flatten()
            .filter_map(|app| app.location.as_deref())
            .any(|p| {
                affected(p)
                    || removed
                        .iter()
                        .any(|r| r.starts_with(platform::volume_alias(p)))
            })
            || self.inventory_job.is_some()
        {
            self.app_sizes.sizes.retain(|p, _| {
                !affected(p)
                    && !removed
                        .iter()
                        .any(|r| r.starts_with(platform::volume_alias(p)))
            });
            self.app_size_job = None;
            self.inventory_job = None;
            self.load_inventory(ctx);
        }
        let Some(index) = self.scan.as_ref().map(|scan| &scan.index) else {
            return;
        };
        let mut ranges: Vec<_> = removed
            .iter()
            .filter_map(|p| {
                let id = index.find_alias(p)?;
                Some(id..index.get(id).end)
            })
            .collect();
        if ranges.is_empty() {
            return;
        }
        self.rescue.clear();
        self.cleanup_review.preview = None;
        self.cleanup_review.finding = None;
        ranges.sort_unstable_by_key(|r| r.start);
        let mut covered = 0;
        ranges.retain(|range| {
            if range.start < covered {
                return false;
            }
            covered = range.end;
            true
        });
        self.selection_merge = None;
        self.selected.remove_ranges(&ranges);
        self.age_review.matches.remove_ranges(&ranges);
        if let Some((_, selection)) = &mut self.files.parked {
            selection.remove_ranges(&ranges);
        }
        let removed_id = |id| ranges.iter().any(|r| r.contains(&id));
        self.selection_anchor = None;
        for item in [&mut self.focus, &mut self.reveal_row] {
            if item.is_some_and(removed_id) {
                *item = None;
            }
        }
        if self.removal_target.is_some_and(|(_, id)| removed_id(id)) {
            self.removal_target = None;
        }
        if self.dup_job.is_some()
            || self.dup.as_ref().is_some_and(|r| {
                r.groups
                    .iter()
                    .any(|g| g.files.iter().any(|copy| affected(&copy.path)))
            })
        {
            self.dup_job = None;
            self.dup = None;
            self.duplicate_scope = DuplicateScope::default();
            self.duplicates_view.reset();
            if self.files.filter.duplicates_only {
                self.files.requested = None;
                self.files.job = None;
                self.files.chart_job = None;
                self.files.rows = Rows::default();
            }
        }
    }

    fn apply_basket_reconciliation(&mut self, result: BasketReconciliation) {
        let review = &mut self.cleanup_review;
        if !result.removed.is_empty() {
            let removed: Vec<_> = review
                .basket
                .entries()
                .iter()
                .filter(|item| result.removed.contains(&item.id))
                .map(|item| item.path.clone())
                .collect();
            for path in removed {
                review.basket.remove(&path);
                review.checked.remove(&path);
            }
            review.edits.retain(|_, edit| match edit {
                history::BasketEdit::Add(item) => !result.removed.contains(&item.id),
                history::BasketEdit::Dismiss(_) => true,
            });
            review.states.retain(|id, _| !result.removed.contains(id));
            review.selection_summary = None;
            review.sorted_basket = None;
        }
        for item in result.entries {
            review
                .basket
                .update_lifecycle(&item.path, &item.id, &item.lifecycle);
        }
    }

    pub fn reconcile_cleanup_basket(&mut self, ctx: &Context) {
        if self.cleanup_review.reconciling.is_some()
            || self.finder_review_job.is_some()
            || self.finder_review.is_some()
            || self.finder_approval_job.is_some()
            || self.finder_pending()
        {
            return;
        }
        let entries = self.cleanup_review.basket.entries().to_vec();
        self.cleanup_review.reconciling =
            Some(Job::spawn(ctx, "Checking basket paths", move |_, _| {
                history::reconcile_finder_handoffs().map_err(message)?;
                let result = history::reconcile_unsaved_basket(entries).map_err(message)?;
                history::reconcile_basket().map_err(message)?;
                Ok(result)
            }));
    }

    fn apply_removal_outcomes(&mut self, ctx: &Context, outcomes: Vec<Outcome>, changed: bool) {
        let count = outcomes.iter().filter(|item| item.verified).count();
        let removed: HashSet<_> = outcomes
            .iter()
            .filter(|item| item.verified)
            .map(|item| open_gdu::platform::volume_alias(&item.path))
            .collect();
        #[cfg(target_os = "macos")]
        if (changed || count > 0)
            && let Some(capacity) = &self.capacity
        {
            capacity.refresh();
        }
        self.invalidate_removed_paths(ctx, &removed);
        self.finder_outcomes = outcomes;
        self.journal_changed = true;
        self.show_finder_outcomes = true;
        // Reviewed paths are checked live. Keep the dated index for the next
        // selection; refresh totals only when the user explicitly scans again.
        self.stale = false;
        if count == 0 {
            self.status = "No removals were verified. Review the operation results.".into();
        } else if let Some(scan) = &self.scan {
            let (_, verified) = self.pending_impact.get_or_insert_with(|| (scan.clone(), 0));
            *verified += count;
            self.status = format!("{count} removals verified · File sizes are from the last scan");
        }
    }

    fn shortcuts(&mut self, ctx: &Context) {
        if self.finder_review.is_some()
            || self.finder_review_job.is_some()
            || self.finder_approval_job.is_some()
            || self.privacy_confirmation.is_some()
            || egui::Popup::is_any_open(ctx)
        {
            return;
        }
        #[cfg(target_os = "macos")]
        if self.assistant.reviewing() {
            return;
        }
        let active = [
            ("Preferences", self.show_preferences),
            ("Scan history", self.show_snapshot),
            ("Choose scan locations", self.show_scope),
            ("Scan coverage", self.show_coverage),
            ("Selection", self.show_selection),
            ("Removal results", self.show_finder_outcomes),
            ("File inspector", self.preview.is_some()),
            #[cfg(target_os = "macos")]
            ("Scan access", self.scan_access.show),
            #[cfg(target_os = "macos")]
            ("Security access", self.security.show_access),
        ];
        let floating = ctx.memory(|m| {
            m.layer_ids()
                .filter(|id| id.order == egui::Order::Middle && m.areas().is_visible(id))
                .last()
                .map(|l| l.id)
        });
        #[cfg(target_os = "macos")]
        if floating == Some(egui::Id::unique("assistant-float")) && self.assistant.expanded() {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
                self.assistant.toggle(ctx);
            }
            return;
        }
        if active.iter().any(|(_, open)| *open) {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))
                && let Some((title, _)) = active
                    .iter()
                    .find(|(t, open)| *open && Some(egui::Id::unique(t)) == floating)
            {
                match *title {
                    "File inspector" => self.close_preview(),
                    "Preferences" => self.show_preferences = false,
                    "Scan history" => self.show_snapshot = false,
                    "Choose scan locations" => self.show_scope = false,
                    "Scan coverage" => self.show_coverage = false,
                    "Selection" => self.show_selection = false,
                    "Removal results" => self.show_finder_outcomes = false,
                    #[cfg(target_os = "macos")]
                    "Scan access" => self.scan_access.dismiss(),
                    #[cfg(target_os = "macos")]
                    "Security access" => self.security.show_access = false,
                    _ => {}
                }
            }
            return;
        }
        if self.setup_pending || self.first_scan {
            return;
        }
        for (i, key) in [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            #[cfg(target_os = "macos")]
            Key::Num8,
        ]
        .into_iter()
        .enumerate()
        {
            if ctx.input_mut(|input| input.consume_key(Modifiers::COMMAND, key)) {
                self.change_view(View::ALL[i], ctx);
            }
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::O)) {
            self.open_scope(ctx);
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::R)) {
            self.start_scan(ctx);
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F)) {
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique("global-search")));
            self.change_view(View::Explore, ctx);
        }
        if ctx.input_mut(|i| {
            i.consume_key(Modifiers::COMMAND, Key::OpenBracket)
                || i.consume_key(Modifiers::COMMAND | Modifiers::ALT, Key::ArrowLeft)
        }) {
            self.navigate(ctx, false);
            return;
        }
        if ctx.input_mut(|i| {
            i.consume_key(Modifiers::COMMAND, Key::CloseBracket)
                || i.consume_key(Modifiers::COMMAND | Modifiers::ALT, Key::ArrowRight)
        }) {
            self.navigate(ctx, true);
            return;
        }
        if ctx.egui_wants_keyboard_input() {
            return;
        }
        if cfg!(target_os = "macos") && self.current_removal_count() != 0 {
            let request = if ctx
                .input_mut(|i| i.consume_key(Modifiers::COMMAND | Modifiers::ALT, Key::Backspace))
            {
                Some(Method::Permanent)
            } else if ctx.input_mut(|i| {
                i.consume_key(Modifiers::COMMAND, Key::Backspace)
                    || i.consume_key(Modifiers::NONE, Key::Delete)
            }) {
                Some(Method::Trash)
            } else {
                None
            };
            if let Some(method) = request {
                self.review_current_page(ctx, method);
                return;
            }
        }
        if matches!(self.view, View::Explore | View::Age)
            && self.rows_current()
            && let Some(scan) = self.scan.clone()
        {
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::A)) {
                self.select_results(ctx);
                return;
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Backspace)) {
                self.set_folder(self.folder.and_then(|id| scan.index.get(id).parent));
                self.search.clear();
                return;
            }
            for (key, down) in [(Key::ArrowDown, true), (Key::ArrowUp, false)] {
                if ctx.input(|i| i.key_pressed(key))
                    && let Some(ids) = self.visible_file_rows()
                {
                    let position = self.focus.and_then(|id| ids.iter().position(|&i| i == id));
                    let next = position.map_or(0, |n| {
                        if down {
                            n.saturating_add(1)
                        } else {
                            n.saturating_sub(1)
                        }
                    });
                    let row = next.min(ids.len().saturating_sub(1));
                    if let Some(&id) = ids.get(row) {
                        let shift = ctx.input(|i| i.modifiers.shift);
                        if shift {
                            self.select_row(ctx, id, row, false, true);
                        } else {
                            self.focus = Some(id);
                            self.selection_anchor = Some(row);
                            self.reveal_row = Some(id);
                        }
                    }
                }
            }
            if let Some(id) = self.focus {
                if ctx.input(|i| i.key_pressed(Key::Enter)) {
                    if scan.index.get(id).folder {
                        if self.view == View::Age {
                            self.open_age_folder(&scan.index, id);
                        } else {
                            self.open_explorer(&scan.index, id);
                        }
                    } else {
                        self.action(ctx, Action::Preview(id));
                    }
                }
                if !cfg!(target_os = "macos") && ctx.input(|i| i.key_pressed(Key::Delete)) {
                    self.bookmark_ids(ctx, self.selected.shared_ids(), "Selected for review");
                }
                if ctx.input(|i| i.key_pressed(Key::Space)) {
                    self.action(ctx, Action::Preview(id));
                }
            }
        }
    }
}

pub fn message(e: anyhow::Error) -> String {
    format!("{e:#}")
}

pub fn label(text: impl Into<String>, color: Color32, size: f32) -> RichText {
    RichText::new(text.into())
        .size(size)
        .color(color)
        .monospace()
}

fn theme(ctx: &Context) {
    ctx.set_theme(egui::Theme::Dark);
    let mut style = (*ctx.global_style()).clone();
    style.override_font_id = None;
    style.text_styles = [
        (TextStyle::Small, FontId::new(11.0, FontFamily::Monospace)),
        (TextStyle::Body, FontId::new(13.0, FontFamily::Monospace)),
        (TextStyle::Button, FontId::new(12.0, FontFamily::Monospace)),
        (TextStyle::Heading, FontId::new(22.0, FontFamily::Monospace)),
        (
            TextStyle::Monospace,
            FontId::new(13.0, FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(9.0, 5.0);
    style.spacing.interact_size.y = 28.0;
    style.visuals = egui::Visuals::dark();
    let v = &mut style.visuals;
    v.override_text_color = Some(SILVER);
    v.panel_fill = BASE;
    v.window_fill = PANEL;
    v.window_stroke = Stroke::new(1.0, EDGE);
    v.extreme_bg_color = BLACK;
    v.faint_bg_color = PANEL;
    v.hyperlink_color = GREEN;
    v.weak_text_color = Some(MUTED);
    v.window_corner_radius = 8.into();
    v.popup_shadow = egui::epaint::Shadow::NONE;
    v.selection.bg_fill = GREEN.gamma_multiply(0.32);
    v.selection.stroke = Stroke::new(1.0, WHITE);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.bg_fill = FIELD;
        w.weak_bg_fill = FIELD;
        w.bg_stroke = Stroke::new(1.0, EDGE);
        w.fg_stroke = Stroke::new(1.0, SILVER);
        w.corner_radius = 5.into();
    }
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(17, 33, 27);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(62, 92, 78));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, WHITE);
    v.widgets.active.weak_bg_fill = GREEN.gamma_multiply(0.23);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, MUTED);
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;
    ctx.set_global_style(style);
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        #[cfg(all(target_os = "macos", feature = "sidebar-preview"))]
        crate::sidebar_preview::finish_close(self, ctx);
        #[cfg(target_os = "macos")]
        {
            let start_scan = self.scan_access.tick(ctx, self.scan_available());
            if self.setup_pending {
                return;
            }
            self.capacity
                .get_or_insert_with(|| crate::live_capacity::Monitor::new(ctx))
                .focus(ctx.input(|i| i.viewport().focused == Some(true)));
            if start_scan {
                self.start_scan_now(ctx, true);
            }
            let previous = self.security.last_report().map(|report| report.id);
            self.security
                .tick(ctx, self.scan_job.is_some() || self.dup_job.is_some());
            if let Some(id) = self.security.notification_target() {
                self.menu_bar.reveal(ctx);
                let place = self.place();
                self.change_view(View::Cybersecurity, ctx);
                self.security.open_inbox(Some(id));
                self.note_navigation(place);
            }
            if previous != self.security.last_report().map(|report| report.id)
                && self
                    .preview
                    .as_ref()
                    .is_some_and(|preview| self.security.flagged_file(&preview.path))
            {
                self.close_preview();
            }
        }
        self.collect(ctx);
        rescue_view::poll(self);
        self.intelligence
            .poll(ctx, self.scan_job.is_some() || self.dup_job.is_some());
        #[cfg(target_os = "macos")]
        {
            if self.menu_bar.popover_open()
                && self.settings.menu_bar.enabled
                && self.settings_error.is_none()
                && self.results_current()
                && self.dup_job.is_none()
                && let Some(scan) = self.scan.clone()
            {
                self.intelligence.catalog.ensure(
                    ctx,
                    &scan,
                    &self.settings.workspace_rules,
                    true,
                    &self.snapshots,
                );
            }
            if let Some(summary) = self.intelligence.catalog.menu_update() {
                self.menu_bar.summary(summary);
            }
            self.menu_bar.rescue(self.rescue.summary());
            self.menu_bar.security_unread(self.security.unread());
            let mut settings = self.settings.menu_bar;
            settings.enabled &= self.settings_error.is_none();
            use crate::menu_bar::Action as MenuAction;
            if let Some(action) = self
                .menu_bar
                .tick(
                    ctx,
                    settings,
                    self.capacity.as_ref(),
                    self.security.notifications(),
                )
                .or_else(|| {
                    self.security
                        .storage_alert_activated()
                        .then_some(MenuAction::Show)
                })
            {
                match action {
                    MenuAction::Quit => {
                        self.menu_bar.quitting = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    MenuAction::Hide => self.menu_bar.hide(ctx),
                    action => {
                        self.menu_bar.reveal(ctx);
                        let destination = match action {
                            MenuAction::Show => Some(View::Overview),
                            MenuAction::Workspace => Some(View::Workspace),
                            MenuAction::Rescue => Some(View::Rescue),
                            MenuAction::Cleanup => Some(View::Cleanup),
                            MenuAction::Security => Some(View::Cybersecurity),
                            MenuAction::History => {
                                self.show_snapshot = true;
                                None
                            }
                            MenuAction::Preferences => {
                                self.preferences_category = 0;
                                self.show_preferences = true;
                                None
                            }
                            _ => None,
                        };
                        if let Some(view) = destination {
                            let place = self.place();
                            self.change_view(view, ctx);
                            if view == View::Cybersecurity {
                                self.security.open_inbox(None);
                            }
                            self.note_navigation(place);
                        }
                    }
                }
            }
            if self.menu_bar.attached()
                && settings.keep_running
                && !self.menu_bar.quitting
                && ctx.input(|input| input.viewport().close_requested())
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.menu_bar.hide(ctx);
            }
        }
        let previous = self.place();
        self.shortcuts(ctx);
        self.note_navigation(previous);
        self.update_rows(ctx);
    }

    #[cfg(target_os = "macos")]
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let mut retry_save = self.cleanup_review.dirty
            || !self.cleanup_review.edits.is_empty()
            || self.cleanup_review.save_error.is_some();
        let mut prior_finished = true;
        if let Some(save) = self.cleanup_review.saving.take() {
            match save.job.wait_until(Instant::now() + Duration::from_secs(3)) {
                Some(Ok(_)) => (),
                Some(Err(error)) => {
                    eprintln!("Saving cleanup basket: {error}");
                    self.cleanup_review
                        .restore_unsaved_edits(save.edits, save.states);
                    retry_save = true;
                }
                None => prior_finished = false,
            }
        }
        if prior_finished
            && retry_save
            && self.history_loaded
            && self.privacy_job.is_none()
            && self.settings_error.is_none()
            && let Err(error) = history::update_basket_states(
                &self.cleanup_review.edits,
                &self.cleanup_review.states,
                self.settings.retention.remember_cleanup_queue,
            )
        {
            eprintln!("Saving cleanup basket: {error}");
        }
        if let Err(error) = self.security.finish_saves() {
            eprintln!("{error}");
        }
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let previous = self.place();
        views::render(self, ui);
        self.note_navigation(previous);
        self.update_rows(ui.ctx());
        if self.waiting_for_capture && ui.input(|input| input.key_pressed(egui::Key::F9)) {
            self.waiting_for_capture = false;
        }
        #[cfg(target_os = "macos")]
        let platform_ready = (self.view != View::Cybersecurity || !self.security.busy())
            && !self.scan_access.checking();
        #[cfg(not(target_os = "macos"))]
        let platform_ready = true;
        if !self.waiting_for_capture
            && platform_ready
            && let Some((_, frames)) = &mut self.capture
            && self.scan_job.is_none()
            && self.drive_job.is_none()
            && self.files.job.is_none()
            && self.inventory_job.is_none()
            && self.files.chart_job.is_none()
            && self.directory_map_job.is_none()
            && !self.intelligence.catalog.loading()
            && (!self.show_snapshot || self.history_loaded)
        {
            *frames += 1;
            if *frames == 3 {
                let (output, _) = self.capture.take().expect("capture requested");
                let ctx = ui.ctx().clone();
                let close = self.close_after_capture;
                #[cfg(target_os = "macos")]
                if close {
                    self.menu_bar.quitting = true;
                }
                ui.ctx().request_screenshot(move |pixels| {
                    let mut rgba = Vec::with_capacity(pixels.pixels.len() * 4);
                    for pixel in &pixels.pixels {
                        rgba.extend_from_slice(&pixel.to_array());
                    }
                    if let Err(error) = image::save_buffer(
                        output,
                        &rgba,
                        pixels.width() as u32,
                        pixels.height() as u32,
                        image::ColorType::Rgba8,
                    ) {
                        eprintln!("Screenshot: {error}");
                    }
                    if close {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            } else {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod navigation_tests {
    use super::*;

    fn frame(app: &mut App, ctx: &Context, width: f32, event: Option<egui::Event>) {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 760.0),
                )),
                events: event.into_iter().collect(),
                ..Default::default()
            },
            |ui| {
                app.collect(ctx);
                rescue_view::poll(app);
                let place = app.place();
                app.shortcuts(ctx);
                app.note_navigation(place);
                app.update_rows(ctx);
                let place = app.place();
                views::render(app, ui);
                app.note_navigation(place);
            },
        );
        output.textures_delta.clear();
    }

    fn press(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[track_caller]
    pub(crate) fn wait(app: &mut App, ctx: &Context, width: f32, ready: impl Fn(&App) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            frame(app, ctx, width, None);
            if ready(app) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "fixture UI did not reach the expected state: {}, scan error: {:?}",
            app.status, app.scan_error
        );
    }

    #[test]
    fn overview_shortcuts_keep_workspace_destinations_and_skip_legacy_growth() {
        use open_gdu::workspace::catalog::Module;
        let _fixture = std::env::var_os("OPEN_GDU_DATA").expect("Use the disposable test profile");
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        let overview = app.place();
        app.intelligence.catalog.open_module(Module::Models);
        app.change_view(View::Workspace, &ctx);
        app.note_navigation(overview);
        app.navigate(&ctx, false);
        assert!(app.view == View::Overview);
        app.intelligence.catalog.open_module(Module::Projects);
        app.navigate(&ctx, true);
        assert!(app.view == View::Workspace);
        assert_eq!(app.intelligence.catalog.module(), Module::Models);

        let previous = Snapshot {
            roots: vec![PathBuf::from("/example")],
            time: 1,
            complete: true,
            ..Default::default()
        };
        let mut current = previous.clone();
        current.time = 2;
        app.snapshots = vec![previous];
        app.scan_measurement = Some(Arc::new(current));
        app.pick_history_baseline();
        app.intelligence.history_to = Some(0);
        app.comparison = Some(Changes {
            historical_target: true,
            ..Default::default()
        });
        app.open_recent_growth(&ctx);
        assert!(app.show_snapshot);
        assert!(app.intelligence.history_to.is_none());
        assert!(app.comparison.is_none());
        assert!(app.comparison_job.is_none());
    }

    #[test]
    fn settings_repair_preserves_pending_basket_edits() {
        const CHILD: &str = "OPEN_GDU_TEST_BASKET_REPAIR";
        if std::env::var_os(CHILD).is_none() {
            let fixture = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "app::navigation_tests::settings_repair_preserves_pending_basket_edits",
                ])
                .env(CHILD, "1")
                .env("OPEN_GDU_DATA", fixture.path().canonicalize().unwrap())
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let dir = history::data_dir().unwrap();
        let settings_file = dir.join("settings.json");
        std::fs::write(dir.join("setup.json"), b"true").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![], View::Overview, None);
        let fixture = tempfile::tempdir().unwrap();
        let remove = fixture.path().join("Remove.app");
        let keep = fixture.path().join("Keep.app");
        let observe = |app: &mut App, ready: &dyn Fn(&App) -> bool| {
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                // Deliver a profile change independently of the OS coalescing interval.
                app.profile_watch.as_mut().unwrap().generation = u64::MAX;
                app.collect(&ctx);
                if ready(app) {
                    break;
                }
                assert!(Instant::now() < deadline, "{}", app.status);
                thread::sleep(Duration::from_millis(5));
            }
        };
        observe(&mut app, &|app| app.history_loaded);
        let original = serde_json::to_vec(&app.settings).unwrap();
        app.bookmark_applications(
            &ctx,
            vec![(remove.clone(), Some(32)), (keep.clone(), Some(64))],
        );
        observe(&mut app, &|app| {
            app.cleanup_review.basket.len() == 2
                && !app.cleanup_review.dirty
                && app.cleanup_review.saving.is_none()
        });
        std::fs::write(&settings_file, b"broken fixture").unwrap();
        observe(&mut app, &|app| app.settings_error.is_some());
        app.remove_from_basket(&remove);
        app.collect(&ctx);
        assert!(app.settings_error.is_some() && app.cleanup_review.dirty);
        assert_eq!(history::read_basket().unwrap().len(), 2);
        std::fs::write(&settings_file, &original).unwrap();
        observe(&mut app, &|app| {
            app.settings_error.is_none()
                && !app.cleanup_review.dirty
                && app.cleanup_review.saving.is_none()
        });
        let saved = history::read_basket().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].path, keep);
        drop(app);
        std::fs::write(&settings_file, b"broken at startup").unwrap();
        let mut reopened = App::new(&ctx, vec![], View::Overview, None);
        observe(&mut reopened, &|app| app.history_loaded);
        assert!(reopened.settings_error.is_some() && reopened.cleanup_review.basket.is_empty());
        std::fs::write(settings_file, original).unwrap();
        observe(&mut reopened, &|app| {
            app.settings_error.is_none() && app.cleanup_review.basket.get(&keep).is_some()
        });
    }

    #[test]
    fn stale_basket_snapshot_cannot_restore_an_entry_or_select_a_replacement() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().canonicalize().unwrap().join("item");
        std::fs::write(&path, b"original").unwrap();
        let bookmark = || Target::bookmark(path.clone(), 1, false, "fixture".into());
        let target = bookmark();
        let mut review = CleanupReview {
            basket: selection::Basket::from_entries(vec![target.clone()]),
            checked: HashSet::from([path.clone()]),
            ..CleanupReview::default()
        };
        let before = review.basket.revision;
        std::fs::write(&path, b"replacement").unwrap();
        let changed = bookmark();
        let replacement_id = changed.id.clone();
        assert!(review.replace_basket(selection::Basket::from_entries(vec![changed]), before));
        assert!(review.checked.is_empty());
        assert!(!review.replace_basket(selection::Basket::from_entries(vec![target]), before));
        assert_eq!(review.basket.get(&path).unwrap().id, replacement_id);
        assert_eq!(std::fs::read(path).unwrap(), b"replacement");
    }

    #[test]
    fn idle_window_observes_basket_edits_without_scanning() {
        let profile =
            std::env::var_os("OPEN_GDU_DATA").expect("Run with the isolated test harness");
        assert!(PathBuf::from(profile).is_dir());
        let ctx = Context::default();
        let mut reader = App::new(&ctx, vec![], View::Overview, None);
        let mut writer = App::new(&ctx, vec![], View::Overview, None);
        wait(&mut reader, &ctx, 900.0, |app| app.history_loaded);
        wait(&mut writer, &ctx, 900.0, |app| app.history_loaded);
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("Sample.app");
        let observe = |reader: &mut App, writer: &mut App, ready: &dyn Fn(&App) -> bool| {
            // FSEvents coalesces writes for up to two seconds before waking the UI.
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                writer.collect(&ctx);
                reader.collect(&ctx);
                if ready(reader) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "second window did not reflect the saved edit"
                );
                thread::sleep(Duration::from_millis(50));
            }
            assert!(reader.scan.is_none() && reader.scan_job.is_none());
        };
        writer.bookmark_applications(&ctx, vec![(path.clone(), Some(4096))]);
        for present in [true, false] {
            if !present {
                writer.remove_from_basket(&path);
            }
            observe(&mut reader, &mut writer, &|app| {
                app.cleanup_review.basket.get(&path).is_some() == present
            });
        }
        let previous = writer.settings.sequential;
        for value in [!previous, previous] {
            writer.settings.sequential = value;
            writer.save_settings();
            observe(&mut reader, &mut writer, &|app| {
                app.settings.sequential == value
            });
        }
    }

    #[test]
    fn repeated_scan_replacement_releases_indexes_and_scratch_exports() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        for n in 0..50 {
            std::fs::write(root.join(format!("item-{n}.txt")), b"fixture").unwrap();
        }
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Explore, None);
        wait(&mut app, &ctx, 900.0, App::results_current);
        for _ in 0..8 {
            let scan = app.scan.as_ref().unwrap();
            let index = Arc::downgrade(&scan.index);
            let export = scan.exports[0].clone();
            app.start_scan(&ctx);
            wait(&mut app, &ctx, 900.0, |app| {
                app.results_current() && index.upgrade().is_none()
            });
            assert!(!export.exists());
        }
    }

    #[test]
    fn removal_invalidates_only_affected_file_selections_without_replacing_scan() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let removed = root.join("removed");
        let kept = root.join("kept");
        std::fs::create_dir(&removed).unwrap();
        std::fs::write(removed.join("child"), b"sample").unwrap();
        std::fs::write(&kept, b"keep").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Explore, None);
        wait(&mut app, &ctx, 900.0, App::results_current);
        let scan = app.scan.clone().unwrap();
        let child = scan.index.find(&removed.join("child")).unwrap();
        let keep = scan.index.find(&kept).unwrap();
        app.selected = app.selected.merged(vec![child, keep]);
        app.files.parked = Some((Filter::default(), app.selected.clone()));
        app.focus = Some(child);
        std::fs::remove_dir_all(&removed).unwrap();
        app.invalidate_removed_paths(&ctx, &[removed.as_path()].into());
        assert_eq!(app.selected.ids(), &[keep]);
        assert_eq!(app.files.parked.as_ref().unwrap().1.ids(), &[keep]);
        assert!(app.focus.is_none() && app.scan_job.is_none());
        assert!(Arc::ptr_eq(&scan, app.scan.as_ref().unwrap()));
    }

    #[test]
    fn choosing_locations_recovers_after_failure_without_replacing_a_good_index() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        for dir in [&first, &second] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("sample.txt"), b"disposable").unwrap();
        }
        let ctx = Context::default();
        let mut app = App::new(&ctx, Vec::new(), View::Overview, None);
        if app.setup_pending {
            app.finish_setup(&ctx);
        }
        assert!(app.scan_locations(&ctx, vec![root.path().join("missing")]));
        wait(&mut app, &ctx, 840.0, |app| app.scan_error.is_some());
        assert!(app.scan.is_none());
        assert!(app.scan_locations(&ctx, vec![first.clone(), second.clone()]));
        wait(&mut app, &ctx, 840.0, App::results_current);
        let previous = app.scan.clone().unwrap();
        assert_eq!(previous.index.nodes.len(), 4);
        assert!(app.scan_locations(&ctx, vec![root.path().join("missing")]));
        wait(&mut app, &ctx, 840.0, |app| app.scan_error.is_some());
        assert!(Arc::ptr_eq(app.scan.as_ref().unwrap(), &previous) && !app.results_current());
        assert!(app.scan_locations(&ctx, vec![second]));
        wait(&mut app, &ctx, 840.0, App::results_current);
        assert_eq!(app.scan.unwrap().index.nodes.len(), 2);
    }

    #[test]
    fn all_overview_projections_fit_the_plot_and_show_ranked_files() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        for n in 0..18 {
            std::fs::write(root.join(format!("rank-{n:02}.txt")), vec![1; 4096 + n]).unwrap();
        }
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Overview, None);
        wait(&mut app, &ctx, 1120.0, App::results_current);
        for (width, height) in [(840.0, 620.0), (1120.0, 760.0), (1710.0, 984.0)] {
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, height));
            for projection in Projection::ALL {
                app.projection = projection;
                let mut found = false;
                for _ in 0..60 {
                    let mut output = ctx.run_ui(
                        egui::RawInput {
                            screen_rect: Some(screen),
                            ..Default::default()
                        },
                        |ui| {
                            app.collect(&ctx);
                            views::render(&mut app, ui);
                        },
                    );
                    output.textures_delta.clear();
                    let visible: Vec<_> = output
                        .shapes
                        .iter()
                        .filter_map(|item| {
                            if let egui::Shape::Text(text) = &item.shape
                                && item
                                    .clip_rect
                                    .contains(text.visual_bounding_rect().center())
                            {
                                Some((text.galley.job.text.as_str(), text.visual_bounding_rect()))
                            } else {
                                None
                            }
                        })
                        .collect();
                    let legend = visible.iter().find(|(t, _)| *t == "Chart values");
                    let footer = visible.iter().any(|(t, _)| {
                        [
                            "Allocated storage",
                            "Largest ",
                            "Current allocation",
                            "Up to three levels",
                        ]
                        .iter()
                        .any(|prefix| t.starts_with(prefix))
                    });
                    let empty = visible
                        .iter()
                        .any(|(t, _)| *t == "No allocated storage in this scope");
                    let rows = visible
                        .iter()
                        .filter(|(t, r)| t.starts_with("rank-") && r.left() > width * 0.74)
                        .count();
                    if (legend.is_some() || empty) && (width < 1000.0 || rows >= 8) {
                        assert!(
                            footer,
                            "clipped footer in {} at {width}: {:?}",
                            projection.label(),
                            visible
                                .iter()
                                .map(|(t, _)| *t)
                                .filter(|t| t.len() > 17)
                                .collect::<Vec<_>>()
                        );
                        found = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert!(found, "{} at {width}", projection.label());
            }
        }
    }

    #[test]
    fn rescue_navigation_and_rescan_keep_trash_review_explicit() {
        let fixture = tempfile::Builder::new()
            .prefix("rescue-ui-")
            .tempdir()
            .unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let downloads = root.join("Downloads");
        std::fs::create_dir(&downloads).unwrap();
        let copy = downloads.join("fixture.dmg");
        let bytes = vec![b'x'; 8192];
        std::fs::write(&copy, &bytes).unwrap();
        std::fs::write(root.join("retained.dmg"), &bytes).unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Overview, None);
        wait(&mut app, &ctx, 940.0, App::results_current);
        frame(
            &mut app,
            &ctx,
            940.0,
            Some(press(Key::Num8, Modifiers::COMMAND)),
        );
        assert!(app.view == View::Rescue);
        app.start_duplicates(&ctx);
        wait(&mut app, &ctx, 940.0, |app| app.dup.is_some());
        let scan = app.scan.clone().unwrap();
        let id = scan.index.find(&copy).unwrap();
        rescue_view::generate_plan(&mut app, &ctx, &scan, scan.index.roots[0]);
        wait(&mut app, &ctx, 940.0, |app| app.rescue.summary().is_some());
        app.review_rescue_selection(&ctx, vec![id]);
        frame(
            &mut app,
            &ctx,
            940.0,
            Some(press(Key::Backspace, Modifiers::COMMAND)),
        );
        assert!(app.finder_review_job.is_none() && app.finder_review.is_none());
        app.rescue.select_suggested_for_test();
        app.review_rescue_selection(&ctx, vec![id]);
        wait(&mut app, &ctx, 940.0, |app| app.finder_review.is_some());
        let batch = app.finder_review.as_ref().unwrap().as_ref().unwrap();
        assert!(batch.method == Method::Trash);
        assert!(app.finder_rescue);
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].path, copy);
        app.change_removal_method(Method::Permanent);
        assert!(app.finder_approval_method == Method::Trash);
        assert!(copy.is_file());
        app.close_finder_review();
        frame(
            &mut app,
            &ctx,
            940.0,
            Some(press(Key::OpenBracket, Modifiers::COMMAND)),
        );
        assert!(app.view == View::Overview);
        frame(
            &mut app,
            &ctx,
            940.0,
            Some(press(Key::CloseBracket, Modifiers::COMMAND)),
        );
        assert!(app.view == View::Rescue);
        app.start_scan(&ctx);
        wait(&mut app, &ctx, 940.0, App::results_current);
        assert!(app.rescue.summary().is_none() && copy.is_file());
        assert!(app.finder_review_job.is_none());
    }

    #[test]
    #[ignore = "requires a dedicated disposable APFS volume"]
    fn mixed_basket_trashes_reviewed_paths_across_folders_and_keeps_retained_copy() {
        use std::os::unix::fs::MetadataExt;

        let volume = PathBuf::from(std::env::var_os("OPEN_GDU_TRASH_TEST_VOLUME").unwrap());
        assert_eq!(volume.file_name().unwrap(), "native-trash-volume");
        assert_eq!(
            std::fs::read(volume.join(".open-gdu-test-volume")).unwrap(),
            b"disposable APFS fixture\n"
        );
        assert_ne!(
            std::fs::metadata(&volume).unwrap().dev(),
            std::fs::metadata("/").unwrap().dev()
        );
        let temp = tempfile::Builder::new()
            .prefix("rescue-ui-")
            .tempdir_in(&volume)
            .unwrap();
        let root = temp.path().canonicalize().unwrap();
        let downloads = root.join("Downloads");
        std::fs::create_dir(&downloads).unwrap();
        let copy = downloads.join("fixture.dmg");
        let keeper = root.join("retained.dmg");
        let manual = root.join("manual.txt");
        std::fs::write(&manual, b"manually selected fixture").unwrap();
        let bytes = vec![42u8; 8192];
        std::fs::write(&copy, &bytes).unwrap();
        std::fs::write(&keeper, &bytes).unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Rescue, None);
        wait(&mut app, &ctx, 1120.0, |app| {
            app.results_current() && app.history_loaded
        });
        app.start_duplicates(&ctx);
        wait(&mut app, &ctx, 1120.0, |app| app.dup.is_some());
        let scan = app.scan.clone().unwrap();
        let id = scan.index.find(&copy).unwrap();
        rescue_view::generate_plan(&mut app, &ctx, &scan, scan.index.roots[0]);
        wait(&mut app, &ctx, 1120.0, |app| app.rescue.summary().is_some());
        app.rescue.select_suggested_for_test();
        app.stage_ids(&ctx, vec![id], "Free-space target");
        wait(&mut app, &ctx, 1120.0, |app| {
            app.cleanup_review.basket.get(&copy).is_some()
        });
        let entry = app.cleanup_review.basket.get(&copy).unwrap();
        assert!(entry.verified_copy && entry.rescue_copy);
        app.change_view(View::Cleanup, &ctx);
        app.bookmark_ids(
            &ctx,
            vec![scan.index.find(&manual).unwrap()],
            "Selected in Explore",
        );
        wait(&mut app, &ctx, 1120.0, |app| {
            app.cleanup_review.basket.get(&manual).is_some()
        });
        app.cleanup_review
            .checked
            .extend([copy.clone(), manual.clone()]);
        app.review_basket_selection(&ctx, Method::Trash);
        wait(&mut app, &ctx, 1120.0, |app| app.finder_review.is_some());
        assert!(
            app.finder_review
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .can_remove_here()
        );
        app.change_removal_method(Method::Permanent);
        assert_eq!(app.finder_approval_method, Method::Permanent);
        app.approve_finder_review(&ctx, true);
        assert!(app.finder_approval_job.is_none() && copy.exists() && manual.exists());
        assert!(
            app.finder_review
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .rescue_ids
                .contains(&id)
        );
        app.change_removal_method(Method::Trash);
        app.approve_finder_review(&ctx, true);
        wait(&mut app, &ctx, 1120.0, |app| {
            !app.finder_outcomes.is_empty()
                || app.finder_review.as_ref().is_some_and(Result::is_err)
        });
        assert!(
            app.finder_outcomes
                .iter()
                .any(|o| o.path == copy && o.verified && o.action.starts_with("Free-space target")),
            "{}",
            app.status
        );
        assert!(
            app.finder_outcomes
                .iter()
                .any(|o| o.path == manual && o.verified && o.action == "Move to Trash")
        );
        assert!(!manual.exists());
        assert!(!copy.exists() && app.cleanup_review.basket.get(&copy).is_none());
        assert_eq!(std::fs::read(keeper).unwrap(), bytes);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn saved_basket_removes_only_checked_eligible_items_with_exact_confirmation() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let sub = root.join("Other");
        std::fs::create_dir(&sub).unwrap();
        let paths = [
            root.join("first.txt"),
            root.join("second.txt"),
            sub.join("third.txt"),
            sub.join("changed.txt"),
            sub.join("unchecked.txt"),
        ];
        for file in &paths {
            std::fs::write(file, b"disposable").unwrap();
        }
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Cleanup, None);
        wait(&mut app, &ctx, 1120.0, |app| {
            app.results_current() && app.history_loaded
        });
        let restored = Arc::new(gdu::last_scan::restore(&AtomicBool::new(false)).unwrap());
        app.scan = Some(restored.clone());
        let index = &restored.index;
        let ids: Vec<_> = paths.iter().map(|path| index.find(path).unwrap()).collect();
        app.stage_ids(&ctx, ids, "Selected in Explore");
        wait(&mut app, &ctx, 1120.0, |app| {
            app.cleanup_review.staging.is_none()
        });
        assert!(app.cleanup_review.checked.is_empty());
        std::fs::write(&paths[3], b"changed after staging").unwrap();
        app.cleanup_review
            .checked
            .extend(paths[..4].iter().cloned());
        app.review_basket_selection(&ctx, Method::Permanent);
        wait(&mut app, &ctx, 1120.0, |app| app.finder_review.is_some());
        let batch = app.finder_review.as_ref().unwrap().as_ref().unwrap();
        let reviewed: Vec<_> = batch.items.iter().map(|item| item.path.clone()).collect();
        assert_eq!(batch.remaining, 0);
        assert_eq!(reviewed.len(), 3);
        assert!(paths[..3].iter().all(|path| reviewed.contains(path)));
        assert_eq!(batch.skipped.len(), 1);
        assert_eq!(batch.skipped[0].0, paths[3]);
        assert!(!batch.finder_compatible());
        app.finder_confirmation = "DELETE".into();
        app.approve_finder_review(&ctx, false);
        assert!(app.finder_approval_job.is_none() && app.finder_review.is_some());
        for wrong in ["", "delete"] {
            app.finder_confirmation = wrong.to_owned();
            app.approve_finder_review(&ctx, true);
            assert!(app.finder_approval_job.is_none() && paths.iter().all(|p| p.is_file()));
        }
        if !cfg!(debug_assertions) {
            wait(&mut app, &ctx, 1120.0, |app| {
                !app.basket_review_waiting_for_save()
            });
            app.finder_confirmation = "DELETE".into();
            app.approve_finder_review(&ctx, true);
            wait(&mut app, &ctx, 1120.0, |app| {
                !app.finder_outcomes.is_empty()
                    || app.finder_review.as_ref().is_some_and(Result::is_err)
            });
            for path in &paths {
                if reviewed.contains(path) {
                    assert!(
                        app.finder_outcomes
                            .iter()
                            .any(|op| &op.path == path && op.verified),
                        "{}",
                        app.status
                    );
                    assert!(!path.exists() && !app.cleanup_review.checked.contains(path));
                } else {
                    assert!(path.is_file() && app.cleanup_review.basket.get(path).is_some());
                }
            }
            assert!(app.scan_job.is_none() && Arc::ptr_eq(app.scan.as_ref().unwrap(), &restored));
            let counts = app
                .cleanup_review
                .latest_batch
                .expect("approved basket results");
            assert_eq!(
                counts.batch_state(),
                open_gdu::operations::BatchState::PartiallyCompleted
            );
            assert_eq!((counts.completed, counts.unresolved), (3, 1));
            assert_eq!(
                app.cleanup_review
                    .basket
                    .get(&paths[3])
                    .unwrap()
                    .lifecycle
                    .state,
                BasketState::Stale
            );
            assert!(app.finder_review_ready());
        }
    }

    #[test]
    fn restored_item_does_not_start_a_cleanup_impact_comparison() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let item = root.join("restored.txt");
        std::fs::write(&item, b"preserved").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Cleanup, None);
        wait(&mut app, &ctx, 1120.0, App::results_current);
        app.apply_removal_outcomes(
            &ctx,
            vec![Outcome {
                at: 1,
                path: item.clone(),
                action: "Move to Trash".into(),
                result: "Removal stopped. The item was restored".into(),
                verified: false,
                finder_witness: None,
                recovery_reviewed_at: None,
                journal_key: None,
                removal: None,
            }],
            true,
        );
        assert!(app.pending_impact.is_none());
        assert!(app.status.contains("No removals were verified"));
        assert!(item.is_file());
    }

    #[test]
    fn basket_rejects_replaced_file_and_old_installer_preset_excludes_archives() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        for name in ["SDK.DMG", "archive.zip", "chat.jsonl.zst"] {
            let f = std::fs::File::create(root.join(name)).unwrap();
            f.set_len(4096).unwrap();
            f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_500_000_000))
                .unwrap();
        }
        let path = root.join("SDK.DMG");
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Cleanup, None);
        wait(&mut app, &ctx, 1120.0, |app| {
            app.results_current() && app.history_loaded
        });
        app.find_preset(&ctx, 3, "Old installers");
        wait(&mut app, &ctx, 1120.0, |app| {
            app.cleanup_review.preview.is_some()
        });
        let id = app.scan.as_ref().unwrap().index.find(&path).unwrap();
        assert_eq!(
            app.cleanup_review.preview.take().unwrap().files,
            [(id, false)]
        );
        app.stage_ids(&ctx, vec![id], "Old installers");
        wait(&mut app, &ctx, 1120.0, |app| {
            app.cleanup_review.staging.is_none()
        });
        if cfg!(target_os = "macos") {
            std::fs::write(&path, b"keep replacement").unwrap();
            app.cleanup_review.checked.insert(path.clone());
            app.review_basket_selection(&ctx, Method::Permanent);
            wait(&mut app, &ctx, 1120.0, |app| app.finder_review.is_some());
            assert!(app.finder_review.as_ref().unwrap().is_err());
            assert_eq!(std::fs::read(path).unwrap(), b"keep replacement");
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn saved_basket_skips_protected_scan_root_and_reviews_checked_folder() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("Reviewed folder");
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join("inspect.txt");
        std::fs::write(&file, b"disposable inspection fixture").unwrap();
        std::fs::create_dir(root.join("ProtectedDriver.kext")).unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root.clone()], View::Explore, None);
        wait(&mut app, &ctx, 1120., |app| {
            app.results_current() && app.history_loaded
        });
        assert!(app.files.filter.global);
        let index = &app.scan.as_ref().unwrap().index;
        let id = index.find(&folder).unwrap();
        let root_id = index.find(&root).unwrap();
        app.bookmark_ids(&ctx, vec![id, root_id], "Selected in Explore");
        wait(&mut app, &ctx, 1120., |app| {
            app.cleanup_review.staging.is_none()
        });
        assert!(app.cleanup_review.basket.get(&folder).is_some());
        assert!(app.cleanup_review.basket.get(&root).is_some());
        app.change_view(View::Cleanup, &ctx);
        app.action(&ctx, Action::Preview(id));
        wait(&mut app, &ctx, 1120., |app| {
            app.preview.as_ref().is_some_and(|p| p.result.is_some())
        });
        assert!(
            app.preview
                .as_ref()
                .unwrap()
                .result
                .as_ref()
                .unwrap()
                .is_ok()
        );
        app.cleanup_review.checked.insert(root.clone());
        app.review_basket_selection(&ctx, Method::Permanent);
        wait(&mut app, &ctx, 1120., |app| app.finder_review.is_some());
        assert!(app.finder_review.as_ref().unwrap().is_err());
        let saved = gdu::last_scan::restore(&AtomicBool::new(false)).unwrap();
        assert_eq!(saved.index.find(&folder), Some(id));
        assert_eq!(
            saved.index.nodes.len(),
            app.scan.as_ref().unwrap().index.nodes.len()
        );
        assert!(saved.restored && !saved.no_delete);
        app.scan = Some(Arc::new(saved));
        app.close_finder_review();
        assert!(app.finder_review_ready());
        app.cleanup_review.checked.insert(folder.clone());
        app.review_basket_selection(&ctx, Method::Trash);
        wait(&mut app, &ctx, 1120., |app| app.finder_review.is_some());
        let batch = app.finder_review.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].path, folder);
        assert_eq!(batch.skipped[0].0, root);
        app.close_finder_review();
        app.bookmark_ids(
            &ctx,
            vec![app.scan.as_ref().unwrap().index.find(&file).unwrap()],
            "Selected in Explore",
        );
        wait(&mut app, &ctx, 1120., |app| {
            app.cleanup_review.staging.is_none()
        });
        assert!(!app.cleanup_review.checked.contains(&file));
        app.review_basket_selection(&ctx, Method::Permanent);
        wait(&mut app, &ctx, 1120., |app| app.finder_review.is_some());
        assert!(app.finder_review.as_ref().unwrap().is_err());
        assert_eq!(
            std::fs::read(file).unwrap(),
            b"disposable inspection fixture"
        );
    }

    #[test]
    fn navigation_and_rescan_never_promote_focused_items_to_removal() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("Project");
        let file = folder.join("note.txt");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(&file, "fixture").unwrap();
        for (width, back, forward, modifiers) in [
            (
                840.0,
                Key::OpenBracket,
                Key::CloseBracket,
                Modifiers::COMMAND,
            ),
            (
                1260.0,
                Key::ArrowLeft,
                Key::ArrowRight,
                Modifiers::COMMAND | Modifiers::ALT,
            ),
        ] {
            let ctx = Context::default();
            let mut app = App::new(&ctx, vec![root.clone()], View::Overview, None);
            wait(&mut app, &ctx, width, App::results_current);
            let scan = app.scan.clone().unwrap();
            let id = scan.index.find(&file).unwrap();
            let overview = app.place();
            app.action(&ctx, Action::Explore(id));
            app.note_navigation(overview);
            wait(&mut app, &ctx, width, App::rows_current);
            assert_eq!(app.focus, Some(id));
            assert_eq!(app.current_removal_count(), 0);
            frame(
                &mut app,
                &ctx,
                width,
                Some(press(Key::Backspace, Modifiers::COMMAND)),
            );
            assert!(app.finder_review_job.is_none());
            let row = app
                .files
                .rows
                .ids
                .iter()
                .position(|&row| row == id)
                .unwrap();
            app.select_row(&ctx, id, row, false, false);
            assert_eq!(app.current_removal_count(), 1);
            let bookmark =
                operations::target(&scan, id, &scan.settings, None, "fixture".into()).unwrap();
            assert!(app.cleanup_review.basket.insert(bookmark));

            frame(&mut app, &ctx, width, Some(press(back, modifiers)));
            assert!(matches!(app.view, View::Overview));
            assert!(app.selected.is_empty());
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::unique("global-search")));
            frame(&mut app, &ctx, width, None);
            assert!(ctx.egui_wants_keyboard_input());
            frame(&mut app, &ctx, width, Some(press(forward, modifiers)));
            assert!(matches!(app.view, View::Explore));
            assert_eq!(app.current_removal_count(), 0);
            assert!(app.cleanup_review.basket.get(&file).is_some());
            app.start_scan(&ctx);
            app.select(id, false);
            assert!(!app.results_current() && app.selected.is_empty());
            wait(&mut app, &ctx, width, App::rows_current);
            let now = app.scan.as_ref().unwrap();
            assert!(matches!(app.view, View::Explore));
            assert_eq!(
                app.folder.map(|id| now.index.path(id)),
                Some(folder.clone())
            );
            assert!(app.selected.is_empty());
            assert!(app.cleanup_review.basket.get(&file).is_some() && file.is_file());
        }
    }

    #[test]
    fn file_views_reuse_the_rows_and_selection_until_the_query_changes() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        std::fs::write(root.join("notes.txt"), "disposable").unwrap();
        std::fs::write(root.join("other.txt"), "disposable").unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Explore, None);
        wait(&mut app, &ctx, 940.0, App::rows_current);
        let rows = app.files.rows.ids.clone();
        let scan = app.scan.as_ref().unwrap();
        let position = rows
            .iter()
            .position(|&id| scan.index.label(id) == "notes.txt")
            .unwrap();
        let id = rows[position];
        app.select_row(&ctx, id, position, false, false);
        app.change_view(View::Age, &ctx);
        wait(&mut app, &ctx, 940.0, |app| {
            app.files.rows.spatial.is_some()
        });
        assert!(Arc::ptr_eq(&rows, &app.files.rows.ids));
        assert_eq!(app.selected.ids(), &[id]);
        assert_eq!(
            app.files
                .rows
                .spatial
                .as_ref()
                .unwrap()
                .summary()
                .unwrap()
                .count as usize,
            rows.len()
        );
        app.change_view(View::Explore, &ctx);
        assert_eq!(app.current_removal_count(), 1);
        app.search = "missing name".into();
        wait(&mut app, &ctx, 940.0, |app| {
            app.rows_current() && app.files.rows.ids.is_empty()
        });
        assert!(app.selected.is_empty());
    }

    #[test]
    fn age_chart_matches_are_reviewable_and_only_eligible_rows_are_checked() {
        use open_gdu::{age_index::Bounds, analytics::Sort, model::DAY};
        use std::{fs, time::SystemTime};

        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("Nested");
        fs::create_dir(&folder).unwrap();
        let stamp = open_gdu::model::now();
        let old = stamp - 400 * DAY;
        let middle = stamp - 120 * DAY;
        for (path, timestamp) in [
            (root.join("ancient.txt"), old),
            (root.join(".env"), old),
            (root.join("linked.txt"), old),
            (root.join("middle.txt"), middle),
            (folder.join("recent.txt"), stamp - DAY),
        ] {
            let file = fs::File::create(path).unwrap();
            file.set_len(4096).unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(timestamp as u64))
                .unwrap();
        }
        fs::hard_link(root.join("linked.txt"), root.join("alias.txt")).unwrap();
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root.clone()], View::Age, None);
        wait(&mut app, &ctx, 840.0, |a| {
            a.rows_current() && a.files.rows.spatial.is_some()
        });
        let scan = app.scan.as_ref().unwrap().clone();
        let id = |name| scan.index.find(&root.join(name)).unwrap();
        let ancient = id("ancient.txt");
        let medium = id("middle.txt");
        let dated = app.files.rows.spatial.clone().unwrap();
        let all_time = |time| Bounds {
            time,
            bytes: [0, u64::MAX],
        };

        app.select_age_region(
            &ctx,
            dated.clone(),
            all_time([i64::MIN, stamp - 365 * DAY]),
            true,
            Some(0),
        );
        wait(&mut app, &ctx, 840.0, |a| {
            a.age_review.bands == 1 && a.visible_file_rows().is_some()
        });
        let rows = app.visible_file_rows().unwrap();
        assert!(
            rows.contains(&ancient)
                && rows.contains(&id(".env"))
                && rows.contains(&id("alias.txt"))
        );
        assert!(!rows.contains(&medium));
        assert_eq!(app.selected.ids(), &[ancient]);
        assert_eq!(app.current_removal_count(), 1);

        let middle_bounds = all_time([stamp - 365 * DAY + 1, stamp - 90 * DAY]);
        app.select_age_region(&ctx, dated.clone(), middle_bounds, true, Some(1));
        wait(&mut app, &ctx, 840.0, |a| {
            a.age_review.bands == 3 && a.visible_file_rows().is_some()
        });
        assert_eq!(app.selected.len(), 2);
        app.set_age_table(AgeTable::Selected);
        app.files.filter.sort = Sort::Name;
        wait(&mut app, &ctx, 840.0, |a| {
            a.rows_current() && a.visible_file_rows() == Some(&[ancient, medium])
        });
        app.select_age_region(&ctx, dated.clone(), middle_bounds, true, Some(1));
        wait(&mut app, &ctx, 840.0, |a| {
            a.age_review.bands == 1 && a.visible_file_rows().is_some()
        });
        assert_eq!(app.selected.ids(), &[ancient]);

        app.select_age_region(&ctx, dated, all_time([i64::MIN, i64::MAX]), false, None);
        wait(&mut app, &ctx, 840.0, |a| {
            a.selection_merge.is_none() && a.visible_file_rows().is_some()
        });
        assert!(app.visible_file_rows().unwrap().contains(&id("Nested")));
        assert!(!app.selected.contains(&id("Nested")));
        assert!(app.selected.contains(&id("Nested/recent.txt")));
        app.search = "ancient.txt".into();
        assert!(!app.age_actions_ready());
        wait(&mut app, &ctx, 840.0, |a| {
            a.rows_current() && a.visible_file_rows() == Some(&[ancient])
        });
        assert_eq!(app.selected.ids(), &[ancient]);
        app.review_selected(&ctx, Method::Trash);
        wait(&mut app, &ctx, 840.0, |a| a.finder_review.is_some());
        let review = app.finder_review.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(review.items.len(), 1);
        assert_eq!(review.items[0].path, root.join("ancient.txt"));
        app.close_finder_review();
        app.bookmark_ids(&ctx, app.selected.shared_ids(), "Size over time fixture");
        wait(&mut app, &ctx, 840.0, |a| {
            a.cleanup_review
                .basket
                .get(&root.join("ancient.txt"))
                .is_some()
        });
        assert!(root.join("ancient.txt").is_file());
        app.action(&ctx, Action::Preview(ancient));
        wait(&mut app, &ctx, 840.0, |a| {
            a.preview.as_ref().is_some_and(|p| p.result.is_some())
        });
        app.close_preview();
        for field in [
            open_gdu::analytics::DateField::Created,
            open_gdu::analytics::DateField::Accessed,
        ] {
            app.files.filter.date_field = field;
            wait(&mut app, &ctx, 840.0, |a| {
                a.rows_current() && a.files.rows.spatial.is_some()
            });
            assert!(app.selected.is_empty());
            let spatial = app.files.rows.spatial.clone().unwrap();
            let limits = spatial.summary().unwrap().bounds;
            app.select_age_region(&ctx, spatial, limits, false, None);
            wait(&mut app, &ctx, 840.0, |a| {
                a.age_table() == AgeTable::Matches && a.visible_file_rows().is_some()
            });
            assert_eq!(app.selected.ids(), &[ancient]);
        }
        app.clear_selection();
        assert!(
            app.selected.is_empty()
                && app.age_review.bands == 0
                && app.age_table() == AgeTable::All
        );
    }

    #[test]
    fn cleanup_preview_requires_a_choice_and_merges_reasons_for_the_same_file() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let dir = root.join("Downloads");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("old.txt");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(4096).unwrap();
        file.set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000))
            .unwrap();
        drop(file);
        let ctx = Context::default();
        let mut app = App::new(&ctx, vec![root], View::Cleanup, None);
        wait(&mut app, &ctx, 940.0, |app| {
            app.results_current() && app.history_loaded
        });
        app.find_preset(&ctx, 0, "Old downloads");
        wait(&mut app, &ctx, 940.0, |app| {
            app.cleanup_review.preview.is_some()
        });
        let preview = app.cleanup_review.preview.take().unwrap();
        let id = app.scan.as_ref().unwrap().index.find(&path).unwrap();
        assert_eq!(preview.files, vec![(id, false)]);
        assert!(app.cleanup_review.basket.get(&path).is_none());
        app.stage_ids(&ctx, vec![id], &preview.name);
        wait(&mut app, &ctx, 940.0, |app| {
            app.cleanup_review.staging.is_none()
        });
        let bytes = app.cleanup_review.basket.bytes();
        app.stage_ids(&ctx, vec![id], "Selected in Explore");
        wait(&mut app, &ctx, 940.0, |app| {
            app.cleanup_review.staging.is_none()
        });
        let entry = app.cleanup_review.basket.get(&path).unwrap();
        assert!(
            entry.reasons().contains("Old downloads")
                && entry.reasons().contains("Selected in Explore")
        );
        assert_eq!(bytes, app.cleanup_review.basket.bytes());
        assert!(path.exists());
    }

    #[test]
    fn history_and_preferences_render_without_querying_hidden_file_rows() {
        let fixture = tempfile::tempdir().unwrap();
        let ctx = Context::default();
        let mut app = App::new(
            &ctx,
            vec![fixture.path().canonicalize().unwrap()],
            View::Age,
            None,
        );
        wait(&mut app, &ctx, 840.0, App::rows_current);
        app.show_snapshot = true;
        assert!(app.row_filter().is_none());
        app.show_snapshot = false;
        app.show_preferences = true;
        app.preferences_category = 2;
        for _ in 0..2 {
            frame(&mut app, &ctx, 840.0, None);
        }
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(840.0, 620.0),
                )),
                ..Default::default()
            },
            |ui| views::render(&mut app, ui),
        );
        assert!(output.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text.contains("Sequential scan for rotating drives"))));
        assert!(app.files.job.is_none());
        frame(
            &mut app,
            &ctx,
            840.0,
            Some(press(Key::Escape, Modifiers::NONE)),
        );
        assert!(!app.show_preferences);
        assert!(app.row_filter().unwrap().include_roots);
    }

    #[test]
    fn page_shortcuts_render_at_compact_and_full_width() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        std::fs::write(root.join("fixture.txt"), "disposable fixture").unwrap();
        let keys = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
        ];
        for width in [840.0, 1460.0] {
            let ctx = Context::default();
            let mut app = App::new(&ctx, vec![root.clone()], View::Overview, None);
            wait(&mut app, &ctx, width, App::results_current);
            for (view, key) in View::ALL.into_iter().zip(keys) {
                frame(&mut app, &ctx, width, Some(press(key, Modifiers::COMMAND)));
                assert!(app.view == view, "{width}: {}", view.name());
                assert_eq!(app.current_removal_count(), 0);
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "live_capacity_tests.rs"]
mod live_capacity_tests;
