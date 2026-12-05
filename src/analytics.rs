use crate::model::{DAY, GIB, Id, Index, now};
use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet},
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
};

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Sort {
    Largest,
    Smallest,
    Oldest,
    Newest,
    LargeOld,
    OldLarge,
    Rank,
    Name,
    Category,
    Location,
    CreatedOldest,
    CreatedNewest,
}

impl Sort {
    pub const ALL: [Self; 12] = [
        Self::Largest,
        Self::Smallest,
        Self::Oldest,
        Self::Newest,
        Self::LargeOld,
        Self::OldLarge,
        Self::Rank,
        Self::Name,
        Self::Category,
        Self::Location,
        Self::CreatedOldest,
        Self::CreatedNewest,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Largest => "Largest first",
            Self::Smallest => "Smallest first",
            Self::Oldest => "Oldest first",
            Self::Newest => "Newest first",
            Self::LargeOld => "Largest among oldest",
            Self::OldLarge => "Oldest among largest",
            Self::Rank => "Opportunity ranking",
            Self::Name => "Name A–Z",
            Self::Category => "Category A–Z",
            Self::Location => "Location A–Z",
            Self::CreatedOldest => "Earliest creation",
            Self::CreatedNewest => "Latest creation",
        }
    }
}

#[derive(Copy, Clone, Default, PartialEq, Eq, Debug)]
pub enum GroupBy {
    #[default]
    None,
    Day,
    Month,
    Year,
    Category,
    Location,
    Size,
}

impl GroupBy {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "Ungrouped",
            Self::Day => "Day",
            Self::Month => "Month",
            Self::Year => "Year",
            Self::Category => "Category",
            Self::Location => "Parent folder",
            Self::Size => "Allocated size",
        }
    }
}

#[derive(Copy, Clone, Default, PartialEq, Eq, Debug)]
pub enum DateField {
    #[default]
    Modified,
    Created,
    Accessed,
}

impl DateField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Modified => "Modified UTC",
            Self::Created => "Created UTC",
            Self::Accessed => "Accessed UTC",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub parent: Option<Id>,
    pub expanded: Arc<std::collections::BTreeSet<Id>>,
    pub global: bool,
    pub include_roots: bool,
    pub query: String,
    pub category: Option<u16>,
    pub native_category: Option<&'static str>,
    pub extension: String,
    pub within_folder: bool,
    pub duplicates_only: bool,
    pub date_field: DateField,
    pub age_at: Option<i64>,
    pub chart: bool,
    pub min_mib: u64,
    pub max_mib: u64,
    pub min_days: u64,
    pub max_days: u64,
    pub from: String,
    pub to: String,
    pub kind: u8,
    pub cleanup: bool,
    pub downloads: bool,
    pub sort: Sort,
    pub second: Sort,
    pub size_weight: u16,
    pub age_weight: u16,
    pub group: GroupBy,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            parent: None,
            expanded: Arc::default(),
            global: false,
            include_roots: false,
            query: String::new(),
            category: None,
            native_category: None,
            extension: String::new(),
            within_folder: false,
            duplicates_only: false,
            date_field: DateField::Modified,
            age_at: None,
            chart: false,
            min_mib: 0,
            max_mib: 0,
            min_days: 0,
            max_days: 0,
            from: String::new(),
            to: String::new(),
            kind: 0,
            cleanup: false,
            downloads: false,
            sort: Sort::Largest,
            second: Sort::Name,
            size_weight: 60,
            age_weight: 40,
            group: GroupBy::None,
        }
    }
}

pub const PRESETS: &[&str] = &[
    "All indexed items",
    "Files larger than 1 GiB",
    "Large files older than six months",
    "Files older than one year",
    "Large downloads older than 90 days",
    "Old installers and archives",
    "Recently modified large files",
    "Large folders with old contents",
    "Largest cleanup opportunities",
    "All files",
];

impl Filter {
    pub fn hierarchical(&self) -> bool {
        !self.global
            && !self.within_folder
            && self.query.trim().is_empty()
            && self.category.is_none()
            && self.native_category.is_none()
            && self.extension.is_empty()
            && !self.duplicates_only
            && !self.cleanup
            && !self.downloads
            && self.kind == 0
            && self.min_mib == 0
            && self.max_mib == 0
            && self.min_days == 0
            && self.max_days == 0
            && self.from.is_empty()
            && self.to.is_empty()
            && self.group == GroupBy::None
    }

    pub fn preset(&mut self, i: usize) {
        let query = std::mem::take(&mut self.query);
        *self = Self {
            global: true,
            chart: true,
            kind: 1,
            query,
            ..Self::default()
        };
        match i {
            0 => self.kind = 0,
            1 => self.min_mib = 1024,
            2 => {
                self.min_mib = 100;
                self.min_days = 182;
                self.sort = Sort::LargeOld;
            }
            3 => {
                self.min_days = 365;
                self.sort = Sort::Oldest;
            }
            4 => {
                self.min_mib = 100;
                self.min_days = 90;
                self.downloads = true;
            }
            5 => {
                self.category = Some(7);
                self.min_days = 90;
            }
            6 => {
                self.min_mib = 100;
                self.max_days = 30;
                self.sort = Sort::Newest;
            }
            7 => {
                self.kind = 2;
                self.min_mib = 100;
                self.min_days = 182;
            }
            8 => {
                self.kind = 0;
                self.cleanup = true;
                self.sort = Sort::Largest;
            }
            _ => {}
        }
    }
}

#[derive(Default)]
pub struct Rows {
    pub ids: Arc<Vec<Id>>,
    pub spatial: Option<Arc<crate::age_index::Spatial>>,
    pub groups: Vec<RowGroup>,
    pub headers: Vec<usize>,
    created: Option<Arc<[i64]>>,
    accessed: Option<Arc<[i64]>>,
    pub observed_categories: Arc<HashMap<Id, u16>>,
}

impl Rows {
    pub fn creation(&self, id: Id) -> Option<i64> {
        metadata_date(self.created.as_deref(), id)
    }
    pub fn accessed(&self, id: Id) -> Option<i64> {
        metadata_date(self.accessed.as_deref(), id)
    }
    pub fn metadata_dates(&self, field: DateField) -> Option<Arc<[i64]>> {
        match field {
            DateField::Created => self.created.clone(),
            DateField::Accessed => self.accessed.clone(),
            DateField::Modified => None,
        }
    }
}

pub type RowGroup = (usize, GroupLabel, usize, Option<u64>);

#[derive(Clone)]
pub enum GroupLabel {
    Text(String),
    Parent(Option<Id>),
    Category(u16),
}

impl GroupLabel {
    pub fn display<'a>(&'a self, index: &'a Index) -> std::borrow::Cow<'a, str> {
        match self {
            Self::Text(text) => text.as_str().into(),
            Self::Parent(Some(id)) => index.path(*id).to_string_lossy().into_owned().into(),
            Self::Parent(None) => "Scanned locations".into(),
            Self::Category(category) => index.category(*category).into(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GroupKey {
    Unknown,
    Date(i32),
    Category(u16),
    Parent(Option<Id>),
    Size(u8),
}

fn date_group(timestamp: Option<i64>, grouping: GroupBy) -> i32 {
    let Some(date) = timestamp.and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
    else {
        return i32::MIN;
    };
    let start = match grouping {
        GroupBy::Year => i32::from(date.ordinal()) - 1,
        GroupBy::Month => i32::from(date.day()) - 1,
        _ => 0,
    };
    date.date().to_julian_day() - start
}

#[cfg(test)]
#[test]
fn calendar_group_boundaries_match_utc_dates() {
    use time::{Date, Month};
    let group = |year, month, day, grouping| {
        let timestamp = Date::from_calendar_date(year, month, day)
            .unwrap()
            .midnight()
            .assume_utc()
            .unix_timestamp();
        Date::from_julian_day(date_group(Some(timestamp), grouping)).unwrap()
    };
    for (year, month, day) in [
        (2024, Month::February, 29),
        (1969, Month::December, 31),
        (-44, Month::March, 15),
    ] {
        assert_eq!(
            group(year, month, day, GroupBy::Day),
            Date::from_calendar_date(year, month, day).unwrap()
        );
        assert_eq!(
            group(year, month, day, GroupBy::Month),
            Date::from_calendar_date(year, month, 1).unwrap()
        );
        assert_eq!(
            group(year, month, day, GroupBy::Year),
            Date::from_calendar_date(year, Month::January, 1).unwrap()
        );
    }
    assert_eq!(date_group(None, GroupBy::Day), i32::MIN);
    assert_eq!(date_group(Some(i64::MAX), GroupBy::Day), i32::MIN);
}

pub(crate) fn metadata_date(values: Option<&[i64]>, id: Id) -> Option<i64> {
    values
        .map(|values| values[id as usize])
        .filter(|&value| value != i64::MIN)
}

pub fn query(index: &Index, filter: &Filter, cancel: &AtomicBool) -> Result<Rows, String> {
    query_with_context(index, filter, None, None, cancel)
}

pub fn query_with_context(
    index: &Index,
    filter: &Filter,
    observed: Option<&HashMap<Id, u16>>,
    duplicates: Option<&HashSet<Id>>,
    cancel: &AtomicBool,
) -> Result<Rows, String> {
    query_with_membership(
        index,
        filter,
        observed,
        |id| duplicates.is_some_and(|set| set.contains(&id)),
        cancel,
    )
}

pub fn query_with_membership(
    index: &Index,
    filter: &Filter,
    observed: Option<&HashMap<Id, u16>>,
    is_duplicate: impl Fn(Id) -> bool,
    cancel: &AtomicBool,
) -> Result<Rows, String> {
    matching_rows(index, filter, observed, is_duplicate, cancel, None).map(|(rows, _)| rows)
}

/// Return an exact count and a small page of the largest matches without collecting
/// or sorting the full result set. The assistant only uses GDU modification dates.
#[cfg(target_os = "macos")]
pub fn largest_page(
    index: &Index,
    filter: &Filter,
    page: Range<usize>,
    cancel: &AtomicBool,
) -> Result<(Arc<Vec<Id>>, usize), String> {
    if page.start > page.end
        || page.end > 1024
        || filter.date_field != DateField::Modified
        || [filter.sort, filter.second]
            .iter()
            .any(|sort| matches!(sort, Sort::CreatedOldest | Sort::CreatedNewest))
    {
        return Err("Invalid page or unsupported date field.".into());
    }
    let (rows, total) = matching_rows(index, filter, None, |_| false, cancel, Some(page))?;
    Ok((rows.ids, total))
}

fn matching_rows(
    index: &Index,
    filter: &Filter,
    observed: Option<&HashMap<Id, u16>>,
    is_duplicate: impl Fn(Id) -> bool,
    cancel: &AtomicBool,
    page: Option<Range<usize>>,
) -> Result<(Rows, usize), String> {
    let mut rows = Rows::default();
    let mut ids = Vec::new();
    let mut largest = BinaryHeap::new();
    let mut total = 0;
    let needle = filter.query.trim().to_lowercase();
    let path_query = needle.contains(std::path::MAIN_SEPARATOR);
    let mut parent_matches =
        (!needle.is_empty() && !path_query).then(|| vec![None; index.nodes.len()]);
    let contains = |value: &str| {
        value.contains(&needle)
            || ((value.bytes().any(|b| b.is_ascii_uppercase()) || !value.is_ascii())
                && value.to_lowercase().contains(&needle))
    };
    let extension = filter
        .extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    let category = |id| {
        observed
            .and_then(|map| map.get(&id).copied())
            .unwrap_or_else(|| index.get(id).category)
    };
    let date = |s: &str| -> Result<Option<i64>, String> {
        if s.trim().is_empty() {
            return Ok(None);
        }
        crate::model::parse_date(s.trim())
            .map(|d| Some(d.midnight().assume_utc().unix_timestamp()))
            .ok_or_else(|| "Use YYYY-MM-DD for date filters.".into())
    };
    let from = date(&filter.from)?;
    let to = date(&filter.to)?.map(|t| t + DAY - 1);
    if from.zip(to).is_some_and(|(from, to)| from > to) {
        return Err("The date range ends before it starts.".into());
    }
    if filter.max_mib != 0 && filter.min_mib > filter.max_mib {
        return Err("Maximum size is smaller than minimum size.".into());
    }
    if filter.max_days != 0 && filter.min_days > filter.max_days {
        return Err("Maximum age is younger than minimum age.".into());
    }
    let mut created_dates = None;
    if filter.date_field == DateField::Created
        || [filter.sort, filter.second]
            .iter()
            .any(|sort| matches!(sort, Sort::CreatedOldest | Sort::CreatedNewest))
    {
        created_dates = Some(vec![i64::MIN; index.nodes.len()]);
    }
    let mut access_dates =
        (filter.date_field == DateField::Accessed).then(|| vec![i64::MIN; index.nodes.len()]);
    let now = filter.age_at.unwrap_or_else(now);
    let (min, max) = (
        filter.min_mib.saturating_mul(1 << 20),
        filter.max_mib.saturating_mul(1 << 20),
    );
    let candidates: Box<dyn Iterator<Item = Id>> = if filter.within_folder
        && let Some(folder) = filter.parent
    {
        Box::new((folder + 1)..index.get(folder).end)
    } else if filter.global
        || !needle.is_empty()
        || filter.category.is_some()
        || filter.native_category.is_some()
        || !extension.is_empty()
        || filter.duplicates_only
        || filter.within_folder
    {
        Box::new(
            index
                .ids()
                .filter(|&i| filter.include_roots || index.get(i).parent.is_some()),
        )
    } else if filter.hierarchical() && !filter.expanded.is_empty() {
        let children: Box<dyn Iterator<Item = Id>> = match filter.parent {
            Some(id) => Box::new(index.children(id)),
            None => Box::new(index.roots.iter().copied()),
        };
        let branches = filter.expanded.iter().copied().filter(|&id| {
            (id as usize) < index.nodes.len()
                && index.get(id).folder
                && Some(id) != filter.parent
                && filter
                    .parent
                    .is_none_or(|root| id > root && id < index.get(root).end)
                && index
                    .ancestors(id)
                    .skip(1)
                    .take_while(|&p| Some(p) != filter.parent)
                    .all(|p| filter.expanded.contains(&p))
        });
        Box::new(children.chain(branches.flat_map(|id| index.children(id))))
    } else if let Some(f) = filter.parent {
        Box::new(index.children(f))
    } else {
        Box::new(index.roots.iter().copied())
    };
    for (i, id) in candidates.enumerate() {
        if i % 2048 == 0 && cancel.load(AtomicOrdering::Relaxed) {
            return Err("Cancelled".into());
        }
        let n = index.get(id);
        if (filter.kind == 1 && n.folder)
            || (filter.kind == 2 && !n.folder)
            || filter.category.is_some_and(|c| category(id) != c)
            || (filter.duplicates_only && !is_duplicate(id))
            || (!extension.is_empty()
                && (n.folder
                    || !std::path::Path::new(index.label(id))
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case(&extension))))
            || filter.native_category.is_some_and(|category| {
                !n.cleanup
                    .is_some_and(|tag| index.matches[tag as usize].category == category)
            })
            || (filter.cleanup
                && !n.cleanup.is_some_and(|m| {
                    !index
                        .get(n.parent.unwrap_or(id))
                        .cleanup
                        .is_some_and(|p| p == m)
                }))
            || n.a.allocated < min
            || (max != 0 && n.a.allocated > max)
        {
            continue;
        }
        if filter.downloads
            && !index
                .ancestors(id)
                .any(|a| index.label(a).eq_ignore_ascii_case("downloads"))
        {
            continue;
        }
        if !needle.is_empty() && !contains(&n.a.name) {
            let matches_path = if let Some(known) = &mut parent_matches {
                n.parent.is_some_and(|parent| {
                    let matches = known[parent as usize].unwrap_or_else(|| {
                        index
                            .ancestors(parent)
                            .find_map(|id| {
                                known[id as usize]
                                    .or_else(|| contains(&index.get(id).a.name).then_some(true))
                            })
                            .unwrap_or(false)
                    });
                    known[parent as usize] = Some(matches);
                    matches
                })
            } else {
                contains(&index.path(id).to_string_lossy())
            };
            if !matches_path {
                continue;
            }
        }
        if (created_dates.is_some() || access_dates.is_some())
            && !n.unsafe_name
            && !n.a.notreg
            && !n.a.read_error
            && let Some((created, accessed)) =
                crate::platform::inspected_dates(&index.path(id), n.folder, n.a.apparent, n.a.mtime)
        {
            if let (Some(values), Some(t)) = (&mut created_dates, created) {
                values[id as usize] = t;
            }
            if let (Some(values), Some(t)) = (&mut access_dates, accessed) {
                values[id as usize] = t;
            }
        }
        let timestamp = match filter.date_field {
            DateField::Modified => n.a.mtime,
            DateField::Created => metadata_date(created_dates.as_deref(), id),
            DateField::Accessed => metadata_date(access_dates.as_deref(), id),
        };
        if from.is_some() || to.is_some() || filter.min_days != 0 || filter.max_days != 0 {
            let Some(timestamp) = crate::age_index::usable_date(timestamp) else {
                continue;
            };
            let age = (now.saturating_sub(timestamp).max(0) / DAY) as u64;
            if from.is_some_and(|d| timestamp < d)
                || to.is_some_and(|d| timestamp > d)
                || age < filter.min_days
                || (filter.max_days != 0 && age > filter.max_days)
            {
                continue;
            }
        }
        total += 1;
        if let Some(page) = &page {
            let entry = Reverse((n.a.allocated, Reverse(id)));
            if largest.len() < page.end {
                largest.push(entry);
            } else if largest.peek().is_some_and(|&worst| entry < worst) {
                *largest.peek_mut().expect("heap is nonempty") = entry;
            }
        } else {
            ids.push(id);
        }
    }
    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Cancelled".into());
    }
    if let Some(page) = page {
        rows.ids = Arc::new(
            largest
                .into_sorted_vec()
                .into_iter()
                .skip(page.start)
                .map(|Reverse((_, Reverse(id)))| id)
                .collect(),
        );
        return Ok((rows, total));
    }
    let created = created_dates.as_deref();
    let timestamp = |id| match filter.date_field {
        DateField::Modified => index.get(id).a.mtime,
        DateField::Created => metadata_date(created, id),
        DateField::Accessed => metadata_date(access_dates.as_deref(), id),
    };
    // Reuse calendar conversion across comparisons and group headers. A small
    // selection within a large index is cheaper to convert on demand.
    let date_keys = if matches!(filter.group, GroupBy::Day | GroupBy::Month | GroupBy::Year)
        && ids.len() >= 4096
        && ids.len() >= index.nodes.len() / 4
    {
        let mut keys = vec![i32::MIN; index.nodes.len()];
        for (i, &id) in ids.iter().enumerate() {
            if i.is_multiple_of(2048) && cancel.load(AtomicOrdering::Relaxed) {
                return Err("Cancelled".into());
            }
            keys[id as usize] = date_group(timestamp(id), filter.group);
        }
        Some(keys)
    } else {
        None
    };
    let group = |id| {
        let n = index.get(id);
        match filter.group {
            GroupBy::None => GroupKey::Unknown,
            GroupBy::Category => GroupKey::Category(category(id)),
            GroupBy::Location => GroupKey::Parent(n.parent),
            GroupBy::Size => GroupKey::Size(match n.a.allocated {
                0..=1_048_575 => 0,
                1_048_576..=1_073_741_823 => 1,
                _ => 2,
            }),
            kind => {
                let key = date_keys
                    .as_ref()
                    .map_or_else(|| date_group(timestamp(id), kind), |keys| keys[id as usize]);
                if key == i32::MIN {
                    GroupKey::Unknown
                } else {
                    GroupKey::Date(key)
                }
            }
        }
    };
    let location = if filter.group == GroupBy::Location
        || [filter.sort, filter.second].contains(&Sort::Location)
    {
        let parents: HashSet<_> = ids.iter().filter_map(|&id| index.get(id).parent).collect();
        let mut locations: Vec<_> = parents.into_iter().map(|id| (index.path(id), id)).collect();
        locations.sort_unstable();
        let mut rank = vec![0u32; index.nodes.len()];
        for (i, (_, id)) in locations.into_iter().enumerate() {
            rank[id as usize] = (i + 1) as u32;
        }
        rank
    } else {
        Vec::new()
    };
    let location_rank = |parent: Option<Id>| parent.map_or(0, |p| location[p as usize]);
    let rank = |bytes: u64, mtime: Option<i64>| {
        let size = (bytes as f64 / (1 << 20) as f64).ln_1p();
        let age = mtime.map_or(0.0, |t| {
            (now.saturating_sub(t).max(0) as f64 / DAY as f64).ln_1p()
        });
        size * f64::from(filter.size_weight) + age * f64::from(filter.age_weight)
    };
    let scores = if [filter.sort, filter.second].contains(&Sort::Rank) {
        let mut scores = vec![0.0; index.nodes.len()];
        for (i, &id) in ids.iter().enumerate() {
            if i.is_multiple_of(2048) && cancel.load(AtomicOrdering::Relaxed) {
                return Err("Cancelled".into());
            }
            let node = index.get(id);
            scores[id as usize] = rank(node.a.allocated, timestamp(id));
        }
        scores
    } else {
        Vec::new()
    };
    let compare = |sort, a_id, b_id| -> Ordering {
        let (a, b) = (index.get(a_id), index.get(b_id));
        let old = || {
            timestamp(a_id)
                .unwrap_or(i64::MAX)
                .cmp(&timestamp(b_id).unwrap_or(i64::MAX))
        };
        let big = || b.a.allocated.cmp(&a.a.allocated);
        match sort {
            Sort::Largest => big(),
            Sort::Smallest => big().reverse(),
            Sort::Oldest => old(),
            Sort::Newest => timestamp(b_id).cmp(&timestamp(a_id)),
            Sort::LargeOld => {
                let tier = |t: Option<i64>| {
                    t.map_or(i64::MAX, |d| -((now.saturating_sub(d).max(0)) / (30 * DAY)))
                };
                tier(timestamp(a_id))
                    .cmp(&tier(timestamp(b_id)))
                    .then_with(big)
                    .then_with(old)
            }
            Sort::OldLarge => {
                let tier = |s: u64| s.checked_ilog2().unwrap_or(0);
                tier(b.a.allocated)
                    .cmp(&tier(a.a.allocated))
                    .then_with(old)
                    .then_with(big)
            }
            Sort::Rank => scores[b_id as usize].total_cmp(&scores[a_id as usize]),
            Sort::Name => a.a.name.cmp(&b.a.name),
            Sort::Category => index
                .category(category(a_id))
                .cmp(index.category(category(b_id))),
            Sort::Location => location_rank(a.parent).cmp(&location_rank(b.parent)),
            Sort::CreatedOldest => metadata_date(created, a_id)
                .unwrap_or(i64::MAX)
                .cmp(&metadata_date(created, b_id).unwrap_or(i64::MAX)),
            Sort::CreatedNewest => metadata_date(created, b_id).cmp(&metadata_date(created, a_id)),
        }
    };
    ids.sort_unstable_by(|&a, &b| {
        (match filter.group {
            GroupBy::None => Ordering::Equal,
            GroupBy::Location => {
                location_rank(index.get(a).parent).cmp(&location_rank(index.get(b).parent))
            }
            GroupBy::Category => {
                compare(Sort::Category, a, b).then_with(|| category(a).cmp(&category(b)))
            }
            _ => group(b).cmp(&group(a)),
        })
        .then_with(|| compare(filter.sort, a, b))
        .then_with(|| compare(filter.second, a, b))
        .then(a.cmp(&b))
    });
    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Cancelled".into());
    }
    if filter.hierarchical() && !filter.expanded.is_empty() {
        // Siblings already follow the user's sort. Emit each branch directly below its parent.
        let mut children = HashMap::<Option<Id>, Vec<Id>>::new();
        for (i, id) in ids.drain(..).enumerate() {
            if i.is_multiple_of(2048) && cancel.load(AtomicOrdering::Relaxed) {
                return Err("Cancelled".into());
            }
            children.entry(index.get(id).parent).or_default().push(id);
        }
        let mut pending = children.remove(&filter.parent).unwrap_or_default();
        pending.reverse();
        while let Some(id) = pending.pop() {
            if ids.len().is_multiple_of(2048) && cancel.load(AtomicOrdering::Relaxed) {
                return Err("Cancelled".into());
            }
            ids.push(id);
            if let Some(branch) = children.remove(&Some(id)) {
                pending.extend(branch.into_iter().rev());
            }
        }
    }
    if filter.chart {
        if let Some(observed) = observed {
            rows.observed_categories = Arc::new(observed.clone());
        }
        rows.spatial = Some(Arc::new(crate::age_index::Spatial::from_index(
            index, &ids, timestamp, cancel,
        )?));
    }
    if filter.group != GroupBy::None {
        let mut start = 0;
        for entries in ids.chunk_by(|a, b| group(*a) == group(*b)) {
            let title = match group(entries[0]) {
                GroupKey::Unknown => GroupLabel::Text("Unknown date".into()),
                GroupKey::Date(key) => {
                    let (year, month, day) = time::Date::from_julian_day(key)
                        .expect("a group starts on a representable calendar day")
                        .to_calendar_date();
                    let month = month as u8;
                    GroupLabel::Text(match filter.group {
                        GroupBy::Day => format!("{year}-{month:02}-{day:02}"),
                        GroupBy::Month => format!("{year}-{month:02}"),
                        _ => year.to_string(),
                    })
                }
                GroupKey::Category(c) => GroupLabel::Category(c),
                GroupKey::Parent(p) => GroupLabel::Parent(p),
                GroupKey::Size(n) => GroupLabel::Text(
                    ["Under 1 MiB", "1 MiB to under 1 GiB", "1 GiB and larger"][n as usize].into(),
                ),
            };
            let bytes = Some(entries.iter().fold(0u64, |total, &id| {
                total.saturating_add(index.direct_allocation(id))
            }));
            rows.headers.push(start + rows.groups.len());
            rows.groups.push((start, title, entries.len(), bytes));
            start += entries.len();
        }
    }
    rows.accessed = access_dates.map(Arc::from);
    rows.created = created_dates.map(Arc::from);
    rows.ids = Arc::new(ids);
    Ok((rows, total))
}

pub fn installer_file(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ["dmg", "pkg", "msi"]
                .iter()
                .any(|kind| ext.eq_ignore_ascii_case(kind))
        })
}

pub fn opportunity(index: &Index, id: Id, preset: usize) -> bool {
    opportunity_at(index, id, preset, now())
}

/// Evaluate every candidate in one cleanup search against the same timestamp.
pub fn opportunity_at(index: &Index, id: Id, preset: usize, observed_at: i64) -> bool {
    let n = index.get(id);
    let old = || {
        n.a.mtime
            .is_some_and(|t| observed_at.saturating_sub(t) > 90 * DAY)
    };
    match preset {
        0 => {
            !n.folder
                && old()
                && index
                    .ancestors(id)
                    .any(|a| index.label(a).eq_ignore_ascii_case("downloads"))
        }
        1 => !n.folder && n.a.allocated >= GIB,
        2 => n.cleanup.is_some_and(|m| {
            matches!(
                index.matches[m as usize].category.as_str(),
                "build-artifact" | "app-cache" | "package-cache"
            )
        }),
        3 => !n.folder && old() && installer_file(std::path::Path::new(index.label(id))),
        _ => false,
    }
}
