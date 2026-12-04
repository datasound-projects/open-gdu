use crate::model::{Id, Index};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "macos")]
pub mod review;

#[derive(Clone, Debug, Default)]
pub struct Application {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub installed: String,
    pub created: Option<i64>,
    pub location: Option<PathBuf>,
    pub identifier: String,
}

impl Application {
    pub fn recorded_date(&self) -> Option<(time::Date, &'static str)> {
        let installed = crate::model::parse_date(&self.installed).or_else(|| {
            time::Date::parse(
                &self.installed,
                time::macros::format_description!("[year][month][day]"),
            )
            .ok()
        });
        if let Some(value) = installed {
            return Some((value, "Installed"));
        }
        Some((
            time::OffsetDateTime::from_unix_timestamp(self.created?)
                .ok()?
                .date(),
            "Created",
        ))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortBy {
    Name,
    #[default]
    Size,
    Date,
    Location,
}

pub fn sort_rows(
    rows: &mut [(usize, Option<u64>)],
    apps: &[Application],
    by: SortBy,
    descending: bool,
) {
    fn compare<T: Ord>(a: Option<T>, b: Option<T>, descending: bool) -> std::cmp::Ordering {
        match (a, b) {
            (Some(a), Some(b)) if descending => b.cmp(&a),
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
    }
    let dates: Vec<_> = if by == SortBy::Date {
        apps.iter()
            .map(|app| app.recorded_date().map(|(date, _)| date))
            .collect()
    } else {
        Vec::new()
    };
    rows.sort_unstable_by(|&(a, a_size), &(b, b_size)| {
        let order = match by {
            // The native inventory already provides a case-insensitive name order.
            SortBy::Name => compare(Some(a), Some(b), descending),
            SortBy::Size => compare(a_size, b_size, descending),
            SortBy::Date => compare(dates[a], dates[b], descending),
            SortBy::Location => compare(
                apps[a].location.as_ref(),
                apps[b].location.as_ref(),
                descending,
            ),
        };
        order.then_with(|| a.cmp(&b))
    });
}

#[derive(Default)]
pub struct BundleMeasurements {
    roots: Vec<PathBuf>,
    pub sizes: HashMap<PathBuf, u64>,
    pub unavailable: Vec<PathBuf>,
}

impl BundleMeasurements {
    pub fn resolved_size(
        &self,
        path: &Path,
        fallback: impl FnOnce() -> Option<u64>,
    ) -> Option<u64> {
        if let Some(size) = self.sizes.get(path) {
            return Some(*size);
        }
        if self.roots.iter().any(|root| {
            crate::platform::volume_alias(path).starts_with(crate::platform::volume_alias(root))
        }) {
            return None;
        }
        fallback()
    }

    pub fn size(&self, path: &Path, index: Option<&Index>) -> Option<u64> {
        self.resolved_size(path, || {
            index.and_then(|index| indexed_bundle_size(index, path))
        })
    }

    pub fn merge(&mut self, measured: Self) {
        let covered = |path: &Path| {
            measured.roots.iter().any(|root| {
                crate::platform::volume_alias(path).starts_with(crate::platform::volume_alias(root))
            })
        };
        self.sizes.retain(|path, _| !covered(path));
        self.unavailable.retain(|path| !covered(path));
        self.roots.retain(|root| !covered(root));
        self.roots.extend(measured.roots);
        self.sizes.extend(measured.sizes);
        self.unavailable.extend(measured.unavailable);
    }
}

pub fn bundle_sizes(
    roots: Vec<PathBuf>,
    bundles: Vec<PathBuf>,
    settings: crate::model::Settings,
    cancel: &AtomicBool,
    progress: impl Fn(String),
) -> Result<BundleMeasurements> {
    let mut measurements = BundleMeasurements {
        roots: roots.clone(),
        ..Default::default()
    };
    for root in roots {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let scan = match crate::gdu::scan(vec![root.clone()], settings.clone(), cancel, &progress) {
            Ok(scan) => scan,
            Err(_) => {
                measurements.unavailable.push(root);
                continue;
            }
        };
        for bundle in &bundles {
            if let Some(bytes) = indexed_bundle_size(&scan.index, bundle) {
                measurements.sizes.insert(bundle.clone(), bytes);
            }
        }
    }
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    Ok(measurements)
}

pub fn indexed_bundle_size(index: &Index, path: &Path) -> Option<u64> {
    let id = index.find_alias(path)?;
    let entry = index.get(id);
    // A directory error can be propagated by GDU from a descendant.
    let errors = &index.summary.errors;
    let uncertain = errors
        .get(errors.partition_point(|&error| error < id))
        .is_some_and(|&error| error < entry.end);
    (entry.folder && !entry.unsafe_name && !uncertain).then_some(entry.a.allocated)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ComponentKind {
    Bundle,
    Cache,
    Data,
    Container,
    Preference,
    Log,
    SavedState,
    Startup,
}

impl ComponentKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bundle => "Application bundle",
            Self::Cache => "Cache candidate",
            Self::Data => "Application support candidate",
            Self::Container => "Container · may hold user data",
            Self::Preference => "Preferences candidate",
            Self::Log => "Logs candidate",
            Self::SavedState => "Saved state candidate",
            Self::Startup => "Startup item candidate",
        }
    }
}

#[derive(Debug)]
pub struct Component {
    pub kind: ComponentKind,
    pub id: Id,
    pub allocated: u64,
    pub apparent: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Footprint {
    pub name: String,
    pub identifier: String,
    pub bundle: PathBuf,
    pub bundle_bytes: Option<u64>,
    pub related_bytes: u64,
    pub allocated: u64,
    pub component_count: usize,
    pub coverage: u64,
}

pub fn valid_bundle_id(value: &str) -> bool {
    value.len() <= 255
        && value.contains('.')
        && value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

pub fn component_paths(app: &Application, home: Option<&Path>) -> Vec<(ComponentKind, PathBuf)> {
    use ComponentKind::*;
    let mut paths = Vec::new();
    if let Some(path) = &app.location {
        paths.push((Bundle, path.clone()));
    }
    if let Some(home) = home.filter(|_| valid_bundle_id(&app.identifier)) {
        let library = home.join("Library");
        let id = &app.identifier;
        paths.extend([
            (Cache, library.join("Caches").join(id)),
            (Data, library.join("Application Support").join(id)),
            (Container, library.join("Containers").join(id)),
            (
                Preference,
                library.join("Preferences").join(format!("{id}.plist")),
            ),
            (Log, library.join("Logs").join(id)),
            (
                SavedState,
                library
                    .join("Saved Application State")
                    .join(format!("{id}.savedState")),
            ),
            (
                Startup,
                library.join("LaunchAgents").join(format!("{id}.plist")),
            ),
        ]);
    }
    paths
}

pub fn components(
    index: &Index,
    app: &Application,
    home: Option<&Path>,
    unique_id: bool,
) -> (Vec<Component>, u64) {
    let mut rows = Vec::new();
    let mut coverage = 0;
    for (number, (kind, path)) in component_paths(app, home).into_iter().enumerate() {
        if !unique_id && kind != ComponentKind::Bundle {
            continue;
        }
        let alias = crate::platform::volume_alias(&path);
        let covered = index.roots.iter().any(|&id| {
            let root = Path::new(&index.get(id).a.name);
            path.starts_with(root)
                || alias.starts_with(crate::platform::volume_alias(root))
                || (root == Path::new("/System/Volumes/Data")
                    && (alias.starts_with("/Users") || alias.starts_with("/Applications")))
        });
        let id = index.find_alias(&path);
        if covered || id.is_some() {
            coverage |= 1 << number;
        }
        let Some(id) = id else { continue };
        let node = index.get(id);
        if node.a.notreg || node.a.hlnkc || node.a.read_error || node.unsafe_name {
            continue;
        }
        if !rows.iter().any(|row: &Component| row.id == id) {
            rows.push(Component {
                kind,
                id,
                allocated: node.a.allocated,
                apparent: node.a.apparent,
            });
        }
    }
    (rows, coverage)
}

pub fn footprints(index: &Index, apps: &[Application]) -> Vec<Footprint> {
    footprints_checked(index, apps, &AtomicBool::new(false))
        .expect("uncancelled footprint measurement")
}

pub fn footprints_checked(
    index: &Index,
    apps: &[Application],
    cancel: &AtomicBool,
) -> std::result::Result<Vec<Footprint>, String> {
    let mut identifiers = HashMap::new();
    for app in apps {
        *identifiers.entry(app.identifier.as_str()).or_insert(0usize) += 1;
    }
    #[cfg(target_os = "macos")]
    let home = dirs::home_dir();
    #[cfg(not(target_os = "macos"))]
    let home: Option<PathBuf> = None;
    let rows = apps
        .iter()
        .take_while(|_| !cancel.load(Ordering::Relaxed))
        .filter_map(|app| {
            let bundle = app.location.clone()?;
            let (items, coverage) = components(
                index,
                app,
                home.as_deref(),
                identifiers[app.identifier.as_str()] == 1,
            );
            if items.is_empty() || !valid_bundle_id(&app.identifier) {
                return None;
            }
            let bundle_bytes = items
                .iter()
                .find(|row| row.kind == ComponentKind::Bundle)
                .map(|row| row.allocated);
            let related_bytes = items
                .iter()
                .filter(|row| row.kind != ComponentKind::Bundle)
                .fold(0u64, |sum, row| sum.saturating_add(row.allocated));
            Some(Footprint {
                name: app.name.clone(),
                identifier: app.identifier.clone(),
                bundle,
                bundle_bytes,
                related_bytes,
                allocated: bundle_bytes.unwrap_or(0).saturating_add(related_bytes),
                component_count: items.len(),
                coverage,
            })
        })
        .collect();
    if cancel.load(Ordering::Relaxed) {
        Err("Cancelled".into())
    } else {
        Ok(rows)
    }
}

#[cfg(target_os = "macos")]
pub fn applications(cancel: &AtomicBool) -> Result<Vec<Application>> {
    use plist::Value;
    let output = crate::security::macos::run(
        "/usr/bin/mdfind",
        &["-0", "kMDItemContentType == 'com.apple.application-bundle'"],
        cancel,
    )?;
    ensure!(
        output.status.success(),
        "Spotlight application inventory is unavailable"
    );
    let mut results = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let is_bundle = |path: &Path| {
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    };
    for raw in output.stdout.split(|b| *b == 0).filter(|v| !v.is_empty()) {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let Ok(raw) = std::str::from_utf8(raw) else {
            continue;
        };
        let location = Path::new(raw);
        if !location.is_absolute()
            || !is_bundle(location)
            || location.ancestors().skip(1).any(is_bundle)
            || seen.contains(crate::platform::volume_alias(location))
        {
            continue;
        }
        let Ok(plist) = read_manifest(location) else {
            continue;
        };
        let Some(plist) = plist.as_dictionary() else {
            continue;
        };
        let get = |key| {
            plist
                .get(key)
                .and_then(Value::as_string)
                .unwrap_or("")
                .to_owned()
        };
        let identifier = get("CFBundleIdentifier");
        let name = ["CFBundleDisplayName", "CFBundleName"]
            .into_iter()
            .map(get)
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| {
                location
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            });
        results.push(Application {
            name,
            version: get("CFBundleShortVersionString"),
            created: crate::platform::unix_seconds(
                std::fs::symlink_metadata(location)
                    .ok()
                    .filter(std::fs::Metadata::is_dir)
                    .and_then(|metadata| metadata.created().ok()),
            ),
            location: Some(location.to_owned()),
            identifier,
            ..Default::default()
        });
        seen.insert(crate::platform::volume_alias(location));
    }
    results.sort_by_cached_key(|a| a.name.to_lowercase());
    Ok(results)
}

#[cfg(target_os = "macos")]
fn read_manifest(bundle: &Path) -> Result<plist::Value> {
    use std::io::Read;
    let path = bundle.join("Contents/Info.plist");
    ensure!(
        !crate::platform::cloud_location(&path),
        "Cloud bundles are unavailable"
    );
    let (_, meta) = crate::platform::open_metadata(&path)?;
    ensure!(
        meta.is_file() && meta.len() <= 1 << 20,
        "Bundle manifest is unavailable or oversized"
    );
    let fingerprint = crate::platform::live_fingerprint(&meta);
    let file = crate::platform::open_checked(&path, &fingerprint)?;
    // Read a bounded plist with a shallow event stream before constructing its dictionary.
    let mut bytes = Vec::new();
    (&file).take((1 << 20) + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 1 << 20 && crate::platform::current(&file)? == fingerprint,
        "Bundle manifest changed or exceeds inspection limits"
    );
    let mut depth = 0usize;
    use plist::stream::Event;
    for event in plist::stream::Reader::new(std::io::Cursor::new(&bytes)) {
        match event? {
            Event::StartArray(_) | Event::StartDictionary(_) => {
                depth += 1;
                ensure!(depth <= 32, "Bundle manifest exceeds nesting limits");
            }
            Event::EndCollection => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| anyhow::anyhow!("Invalid plist nesting"))?
            }
            _ => {}
        }
    }
    Ok(plist::Value::from_reader(std::io::Cursor::new(bytes))?)
}

#[cfg(windows)]
pub fn applications(cancel: &AtomicBool) -> Result<Vec<Application>> {
    use winreg::{RegKey, enums::*};
    let mut results = Vec::new();
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let parent = RegKey::predef(hive);
            let Ok(list) = parent.open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | view,
            ) else {
                continue;
            };
            for id in list.enum_keys().flatten() {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
                let Ok(entry) = list.open_subkey_with_flags(&id, KEY_READ | view) else {
                    continue;
                };
                let get = |key| entry.get_value::<String, _>(key).unwrap_or_default();
                let name = get("DisplayName");
                if name.trim().is_empty()
                    || entry.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1
                {
                    continue;
                }
                let path = PathBuf::from(get("InstallLocation").trim_matches('"').trim());
                results.push(Application {
                    name,
                    version: get("DisplayVersion"),
                    publisher: get("Publisher"),
                    installed: get("InstallDate"),
                    location: path.is_absolute().then_some(path),
                    identifier: id,
                    ..Default::default()
                });
            }
        }
    }
    results.sort_by_cached_key(|a| {
        (
            a.name.to_lowercase(),
            a.version.clone(),
            a.identifier.clone(),
        )
    });
    results.dedup_by(|a, b| a.identifier == b.identifier && a.version == b.version);
    Ok(results)
}

#[cfg(target_os = "linux")]
pub fn applications(cancel: &AtomicBool) -> Result<Vec<Application>> {
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let mut applications = Vec::new();
    if let Ok(output) = Command::new("dpkg-query")
        .args([
            "-W",
            "-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Maintainer}\n",
        ])
        .output()
    {
        ensure!(
            output.status.success(),
            "dpkg-query could not read the package inventory"
        );
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            let p: Vec<_> = line.splitn(4, '\t').collect();
            if p.len() != 4 || !p[0].starts_with("ii") {
                continue;
            }
            applications.push(Application {
                name: p[1].into(),
                identifier: p[1].into(),
                version: p[2].into(),
                publisher: p[3].into(),
                ..Default::default()
            });
        }
    } else {
        let output = Command::new("rpm")
            .args([
                "-qa",
                "--qf",
                "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{INSTALLTIME}\n",
            ])
            .output()?;
        ensure!(
            output.status.success(),
            "rpm could not read the package inventory"
        );
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            let p: Vec<_> = line.splitn(4, '\t').collect();
            if p.len() != 4 {
                continue;
            }
            applications.push(Application {
                name: p[0].into(),
                identifier: p[0].into(),
                version: p[1].into(),
                publisher: p[2].into(),
                installed: crate::model::date(p[3].parse().ok()),
                ..Default::default()
            });
        }
    }
    applications.sort_by_cached_key(|a| a.name.to_lowercase());
    Ok(applications)
}

#[cfg(test)]
mod measurement_state_tests {
    use super::*;
    #[test]
    fn remeasurement_supersedes_stale_sizes_only_inside_its_scope() {
        let root = PathBuf::from("/Applications");
        let path = root.join("Example.app");
        let mut state = BundleMeasurements::default();
        state.merge(BundleMeasurements {
            roots: vec![root.clone()],
            sizes: [(path.clone(), 42)].into(),
            ..Default::default()
        });
        assert_eq!(state.resolved_size(&path, || Some(10)), Some(42));
        state.merge(BundleMeasurements {
            roots: vec![root.clone()],
            unavailable: vec![root],
            ..Default::default()
        });
        assert_eq!(state.resolved_size(&path, || Some(10)), None);
        assert_eq!(
            state.resolved_size(Path::new("/elsewhere/A.app"), || Some(10)),
            Some(10)
        );
    }
}
