//! Disjoint, evidence-labelled relationships over the current file results.
//! No file is assigned to more than one group in a dimension.
use crate::{
    age_index::{self, Bounds},
    analytics::{DateField, metadata_date},
    duplicates::Report,
    inventory::{self, Application},
    model::{Id, Index},
    workspace::catalog::{self, Module, Rule},
};
use std::{collections::HashMap, path::Path, sync::atomic::AtomicBool};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Dimension {
    #[default]
    Cohorts,
    Hybrid,
    Folders,
    Applications,
    Projects,
    Providers,
    Data,
    Infrastructure,
    Categories,
    Formats,
    Months,
    Duplicates,
}

impl Dimension {
    pub const ALL: [Self; 12] = [
        Self::Cohorts,
        Self::Hybrid,
        Self::Folders,
        Self::Applications,
        Self::Projects,
        Self::Providers,
        Self::Data,
        Self::Infrastructure,
        Self::Categories,
        Self::Formats,
        Self::Months,
        Self::Duplicates,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Cohorts => "Relationship · size & age",
            Self::Hybrid => "Relationship only",
            Self::Folders => "Parent folders",
            Self::Applications => "Application bundles",
            Self::Projects => "Development projects",
            Self::Providers => "AI providers",
            Self::Data => "Datasets & experiments",
            Self::Infrastructure => "Containers & virtual machines",
            Self::Categories => "Storage categories",
            Self::Formats => "File extensions",
            Self::Months => "Calendar months",
            Self::Duplicates => "Verified duplicates",
        }
    }

    fn workspace(self) -> bool {
        matches!(
            self,
            Self::Cohorts
                | Self::Hybrid
                | Self::Projects
                | Self::Providers
                | Self::Data
                | Self::Infrastructure
        )
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Key {
    Unknown,
    Folder(Id),
    App(Id),
    Installed(usize),
    Project(Id),
    Provider(u16),
    Category(u16),
    Extension(String),
    Month(i32, u8),
    Duplicate(usize),
}

pub struct Cluster {
    pub name: String,
    pub detail: String,
    pub evidence: &'static str,
    pub members: Box<[Id]>,
    pub allocated: u64,
    pub bounds: Option<Bounds>,
    pub undated: usize,
}

pub fn timestamp(
    index: &Index,
    id: Id,
    by: DateField,
    metadata_dates: Option<&[i64]>,
) -> Option<i64> {
    age_index::usable_date(match by {
        DateField::Modified => index.get(id).a.mtime,
        DateField::Created | DateField::Accessed => metadata_date(metadata_dates, id),
    })
}

pub struct Input<'a> {
    pub index: &'a Index,
    pub ids: &'a [Id],
    pub date_field: DateField,
    pub metadata_dates: Option<&'a [i64]>,
    pub dimension: Dimension,
    pub observed_categories: Option<&'a HashMap<Id, u16>>,
    pub rules: &'a [Rule],
    pub duplicates: Option<&'a Report>,
    pub applications: &'a [Application],
    pub home: Option<&'a Path>,
}

#[derive(Default)]
struct Members {
    ids: Vec<Id>,
    allocated: u64,
    bounds: Option<Bounds>,
    undated: usize,
}

pub fn build(input: Input<'_>, cancel: &AtomicBool) -> Result<Vec<Cluster>, String> {
    let Input {
        index,
        ids,
        date_field,
        metadata_dates,
        dimension,
        observed_categories,
        rules,
        duplicates,
        applications,
        home,
    } = input;
    let cohorts = dimension == Dimension::Cohorts;
    let dimension = if cohorts {
        Dimension::Hybrid
    } else {
        dimension
    };
    let today = crate::model::now();
    let mut workspace = HashMap::<u16, String>::new();
    // The visitor shares the workspace classifier's exact ownership boundaries.
    // Keep only compact group numbers for the nodes in this optional dimension.
    let mut evidence = Vec::new();
    let mut keys = Vec::new();
    let mut key_ids = HashMap::<Key, u32>::new();
    if dimension.workspace() {
        evidence.resize(index.nodes.len(), 0);
        catalog::visit_files(
            index,
            rules,
            cancel,
            |id, provider, name, module, _, project| {
                let provider_group = match module {
                    Module::Models | Module::Coding => {
                        matches!(dimension, Dimension::Hybrid | Dimension::Providers)
                    }
                    Module::Data => matches!(dimension, Dimension::Hybrid | Dimension::Data),
                    Module::Infrastructure => {
                        matches!(dimension, Dimension::Hybrid | Dimension::Infrastructure)
                    }
                    Module::Projects => false,
                };
                let key = if provider_group {
                    workspace.entry(provider).or_insert_with(|| name.to_owned());
                    Key::Provider(provider)
                } else if let Some(project) =
                    project.filter(|_| matches!(dimension, Dimension::Projects | Dimension::Hybrid))
                {
                    Key::Project(project)
                } else {
                    return;
                };
                let number = key_ids.entry(key.clone()).or_insert_with(|| {
                    keys.push(key);
                    keys.len() as u32
                });
                evidence[id as usize] = *number;
            },
        )
        .map_err(|error| error.to_string())?;
    }
    let mut apps = HashMap::<Id, Option<Key>>::new();
    let mut components = HashMap::<Id, Option<usize>>::new();
    if matches!(dimension, Dimension::Hybrid | Dimension::Applications) && !applications.is_empty()
    {
        let mut bundle_counts = HashMap::<&str, usize>::new();
        for app in applications {
            *bundle_counts.entry(&app.identifier).or_default() += 1;
        }
        for (position, app) in applications.iter().enumerate() {
            age_index::check(cancel)?;
            let unique = bundle_counts.get(app.identifier.as_str()) == Some(&1);
            for component in inventory::components(index, app, home, unique).0 {
                let owner = components.entry(component.id).or_insert(Some(position));
                if *owner != Some(position) {
                    *owner = None;
                }
            }
        }
    }
    let mut groups = HashMap::<(Key, Option<(usize, usize)>), Members>::new();
    for (position, &id) in ids.iter().enumerate() {
        if position.is_multiple_of(4096) {
            age_index::check(cancel)?;
        }
        let bytes = index.direct_allocation(id);
        let parent = index.get(id).parent;
        let time = timestamp(index, id, date_field, metadata_dates);
        let known_duplicate = || {
            duplicates
                .and_then(|report| report.membership.get(&id))
                .map(|&(group, _)| Key::Duplicate(group))
        };
        let mut bundle = || {
            let exact = components.get(&id).copied().flatten().map(Key::Installed);
            exact
                .or_else(|| {
                    (index.get(id).folder && is_app_bundle(index, id)).then_some(Key::App(id))
                })
                .or_else(|| {
                    parent.and_then(|parent| {
                        apps.entry(parent)
                            .or_insert_with(|| {
                                index.ancestors(parent).find_map(|dir| {
                                    if let Some(owner) = components.get(&dir) {
                                        return owner.map(Key::Installed);
                                    }
                                    is_app_bundle(index, dir).then_some(Key::App(dir))
                                })
                            })
                            .clone()
                    })
                })
        };
        let relationship = || {
            evidence
                .get(id as usize)
                .and_then(|&n| n.checked_sub(1))
                .map(|n| keys[n as usize].clone())
        };
        let key = match dimension {
            Dimension::Cohorts | Dimension::Hybrid => known_duplicate()
                .or_else(bundle)
                .or_else(relationship)
                .or_else(|| parent.map(Key::Folder)),
            Dimension::Folders => parent.map(Key::Folder),
            Dimension::Applications => bundle(),
            Dimension::Projects
            | Dimension::Providers
            | Dimension::Data
            | Dimension::Infrastructure => relationship(),
            Dimension::Categories => Some(Key::Category(
                observed_categories
                    .and_then(|categories| categories.get(&id).copied())
                    .unwrap_or(index.get(id).category),
            )),
            Dimension::Formats => Path::new(index.label(id))
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| Key::Extension(s.to_lowercase())),
            Dimension::Months => time
                .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
                .map(|d| Key::Month(d.year(), d.month() as u8)),
            Dimension::Duplicates => known_duplicate(),
        }
        .unwrap_or(Key::Unknown);
        let band = cohorts.then(|| {
            let size = match bytes {
                0..=1_048_575 => 0,
                1_048_576..=1_073_741_823 => 1,
                _ => 2,
            };
            let age = match time.map(|t| today.saturating_sub(t).div_euclid(crate::model::DAY)) {
                None => 0,
                Some(i64::MIN..=-1) => 1,
                Some(0..=30) => 2,
                Some(31..=365) => 3,
                _ => 4,
            };
            (size, age)
        });
        let group = groups.entry((key, band)).or_default();
        group.ids.push(id);
        group.allocated = group.allocated.saturating_add(bytes);
        if let Some(time) = time {
            let point = Bounds {
                time: [time; 2],
                bytes: [bytes; 2],
            };
            group.bounds = Some(group.bounds.map_or(point, |prior| prior.join(point)));
        } else {
            group.undated += 1;
        }
    }
    let mut clusters = Vec::with_capacity(groups.len());
    for (i, ((key, band), members)) in groups.into_iter().enumerate() {
        if i.is_multiple_of(1024) {
            age_index::check(cancel)?;
        }
        let (name, detail, evidence) = match key {
            Key::Unknown => (
                "Unclassified".into(),
                String::new(),
                "No evidence for this grouping",
            ),
            Key::Folder(id) => (
                index.label(id).into(),
                path(index, id),
                "Verified indexed parent",
            ),
            Key::App(id) => (
                index.label(id).into(),
                path(index, id),
                "Verified bundle path · ownership inferred",
            ),
            Key::Installed(app) => (
                applications[app].name.clone(),
                applications[app]
                    .location
                    .as_ref()
                    .map(|path| path.to_string_lossy().escape_debug().to_string())
                    .unwrap_or_default(),
                "Installed bundle and indexed bundle-ID paths · associated ownership inferred",
            ),
            Key::Project(id) => (
                index.label(id).into(),
                path(index, id),
                "Inferred from project markers",
            ),
            Key::Provider(provider) => (
                workspace[&provider].clone(),
                String::new(),
                "Inferred from workspace rules or format",
            ),
            Key::Category(category) => (
                index.category(category).into(),
                String::new(),
                "Inferred from indexed classification",
            ),
            Key::Extension(ext) => (
                format!(".{ext}"),
                String::new(),
                "Verified extension · format inferred",
            ),
            Key::Month(year, month) => (
                format!("{year}-{month:02}"),
                String::new(),
                "Verified UTC timestamp cohort",
            ),
            Key::Duplicate(group) => (
                format!("Duplicate group {}", group + 1),
                String::new(),
                "Byte-verified during the last duplicate check",
            ),
        };
        let name = if let Some((size, age)) = band {
            format!(
                "{} · {} · {}",
                name,
                ["<1 MiB", "1 MiB–<1 GiB", "≥1 GiB"][size],
                [
                    "Undated",
                    "Future date",
                    "0–30 days",
                    "31–365 days",
                    ">1 year"
                ][age]
            )
        } else {
            name
        };
        clusters.push(Cluster {
            name,
            detail,
            evidence,
            members: members.ids.into_boxed_slice(),
            allocated: members.allocated,
            bounds: members.bounds,
            undated: members.undated,
        });
    }
    clusters.sort_unstable_by(|a, b| {
        b.allocated
            .cmp(&a.allocated)
            .then(b.members.len().cmp(&a.members.len()))
            .then(a.name.cmp(&b.name))
            .then(a.detail.cmp(&b.detail))
    });
    age_index::check(cancel)?;
    Ok(clusters)
}

fn is_app_bundle(index: &Index, id: Id) -> bool {
    Path::new(index.label(id))
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
}

fn path(index: &Index, id: Id) -> String {
    index.path(id).to_string_lossy().escape_debug().to_string()
}
