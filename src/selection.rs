use open_gdu::{
    model::{Id, Index},
    operations::{Lifecycle, Target},
    platform::volume_alias,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub use open_gdu::history::BASKET_LIMIT;

#[derive(Default)]
pub struct Basket {
    entries: Vec<Target>,
    paths: HashMap<PathBuf, usize>,
    pub revision: u64,
}

#[derive(Default, Clone, Copy)]
pub struct BasketTotals {
    pub bytes: u64,
    pub covered: usize,
    pub unmeasured: usize,
}

fn next_revision() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Basket {
    pub fn from_entries(entries: Vec<Target>) -> Self {
        let mut basket = Self::default();
        for item in entries.into_iter().take(BASKET_LIMIT) {
            basket.insert(item);
        }
        basket.revision = next_revision();
        basket
    }
    pub fn entries(&self) -> &[Target] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn totals<'a>(&self, paths: impl IntoIterator<Item = &'a PathBuf>) -> BasketTotals {
        let mut items: Vec<_> = paths
            .into_iter()
            .filter_map(|path| self.get(path))
            .collect();
        items.sort_unstable_by_key(|item| {
            (
                open_gdu::platform::volume_alias(&item.path),
                item.size_unknown,
                std::cmp::Reverse(item.bytes),
            )
        });
        let mut selected_root: Option<&Path> = None;
        let mut measured_root: Option<&Path> = None;
        let mut result = BasketTotals::default();
        for item in items {
            let path = open_gdu::platform::volume_alias(&item.path);
            if selected_root.is_some_and(|parent| path.starts_with(parent)) {
                result.covered += 1;
            } else {
                selected_root = Some(path);
                result.unmeasured += usize::from(item.size_unknown);
            }
            if !item.size_unknown && !measured_root.is_some_and(|parent| path.starts_with(parent)) {
                result.bytes = result.bytes.saturating_add(item.bytes);
                measured_root = Some(path);
            }
        }
        result
    }
    #[cfg(all(test, target_os = "macos"))]
    pub fn bytes(&self) -> u64 {
        self.totals(self.paths.keys()).bytes
    }
    pub fn get(&self, path: &Path) -> Option<&Target> {
        self.paths
            .get(volume_alias(path))
            .map(|&index| &self.entries[index])
    }
    pub fn insert(&mut self, mut target: Target) -> bool {
        target.ensure_id();
        let key = volume_alias(&target.path);
        if let Some(&position) = self.paths.get(key) {
            if self.entries[position].lifecycle.state.busy() {
                return false;
            }
            target.merge_evidence(&self.entries[position]);
            self.entries[position] = target;
        } else {
            if self.len() == BASKET_LIMIT {
                return false;
            }
            self.paths.insert(key.to_owned(), self.entries.len());
            self.entries.push(target);
        }
        self.revision = next_revision();
        true
    }
    pub fn update_lifecycle(&mut self, path: &Path, id: &str, state: &Lifecycle) -> bool {
        let Some(&position) = self.paths.get(volume_alias(path)) else {
            return false;
        };
        let entry = &mut self.entries[position];
        if entry.id != id || entry.lifecycle.at >= state.at {
            return false;
        }
        entry.lifecycle = state.clone();
        self.revision = next_revision();
        true
    }

    pub fn remove(&mut self, path: &Path) -> bool {
        let Some(index) = self.paths.remove(volume_alias(path)) else {
            return false;
        };
        self.entries.swap_remove(index);
        self.revision = next_revision();
        if let Some(moved) = self.entries.get(index) {
            *self
                .paths
                .get_mut(volume_alias(&moved.path))
                .expect("queued path") = index;
        }
        true
    }
    pub fn clear(&mut self) {
        self.entries.clear();
        self.paths.clear();
        self.revision = next_revision();
    }
}

#[derive(Default, Clone)]
pub struct Selection {
    ids: Arc<Vec<Id>>,
    pub revision: u64,
}

impl Selection {
    // Parked views and workers can fork the same selection and edit it independently.
    pub fn ids(&self) -> &[Id] {
        &self.ids
    }

    pub fn shared_ids(&self) -> Arc<Vec<Id>> {
        self.ids.clone()
    }

    pub fn contains(&self, id: &Id) -> bool {
        self.ids.binary_search(id).is_ok()
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn clear(&mut self) {
        if !self.is_empty() {
            self.ids = Arc::default();
            self.revision = next_revision();
        }
    }

    pub fn remove_ranges(&mut self, ranges: &[std::ops::Range<Id>]) {
        // The caller supplies sorted, disjoint index subtrees.
        if !ranges.iter().any(|r| {
            self.ids
                .get(self.ids.partition_point(|id| *id < r.start))
                .is_some_and(|id| r.contains(id))
        }) {
            return;
        }
        let mut next = ranges.iter().peekable();
        Arc::make_mut(&mut self.ids).retain(|id| {
            while next.peek().is_some_and(|r| r.end <= *id) {
                next.next();
            }
            next.peek().is_none_or(|r| !r.contains(id))
        });
        self.revision = next_revision();
    }

    pub fn toggle(&mut self, id: Id) {
        self.revision = next_revision();
        let ids = Arc::make_mut(&mut self.ids);
        match ids.binary_search(&id) {
            Ok(i) => {
                ids.remove(i);
            }
            Err(i) => ids.insert(i, id),
        }
    }

    pub fn one(&mut self, id: Id) {
        if self.ids() != [id] {
            self.ids = Arc::new(vec![id]);
            self.revision = next_revision();
        }
    }

    pub fn merged(&self, mut added: Vec<Id>) -> Self {
        if added.is_empty() {
            return self.clone();
        }
        added.sort_unstable();
        added.dedup();
        if self.is_empty() {
            return Self {
                ids: Arc::new(added),
                revision: next_revision(),
            };
        }
        let mut old = self.ids().iter().copied().peekable();
        let mut new = added.into_iter().peekable();
        let mut ids = Vec::with_capacity(old.len().saturating_add(new.len()));
        while let (Some(&a), Some(&b)) = (old.peek(), new.peek()) {
            if a <= b {
                ids.push(a);
                old.next();
            }
            if b <= a {
                if b != a {
                    ids.push(b);
                }
                new.next();
            }
        }
        ids.extend(old);
        ids.extend(new);
        if ids.len() == self.len() {
            return self.clone();
        }
        Self {
            ids: Arc::new(ids),
            revision: next_revision(),
        }
    }

    pub fn without(&self, mut removed: Vec<Id>) -> Self {
        removed.sort_unstable();
        let mut removed = removed.into_iter().peekable();
        let ids = self
            .ids()
            .iter()
            .copied()
            .filter(|id| {
                while removed.peek().is_some_and(|other| other < id) {
                    removed.next();
                }
                removed.peek() != Some(id)
            })
            .collect();
        self.with_sorted_ids(ids)
    }

    pub fn restrict_to(&self, rows: &[Id], cancel: &AtomicBool) -> Result<Self, String> {
        let mut ids = self.in_table_order(rows, cancel)?;
        ids.sort_unstable();
        Ok(self.with_sorted_ids(ids))
    }

    fn with_sorted_ids(&self, ids: Vec<Id>) -> Self {
        if ids.len() == self.len() {
            self.clone()
        } else {
            Self {
                ids: Arc::new(ids),
                revision: next_revision(),
            }
        }
    }

    pub fn in_table_order(&self, rows: &[Id], cancel: &AtomicBool) -> Result<Vec<Id>, String> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::with_capacity(self.len().min(rows.len()));
        // A compact bitmap avoids a binary search per row for large selections on a dense index.
        let membership = self
            .ids()
            .last()
            .filter(|&&last| self.len() >= 16_384 && last as usize / 64 <= self.len())
            .map(|&last| {
                let mut bits = vec![0u64; last as usize / 64 + 1];
                for &id in self.ids() {
                    bits[id as usize / 64] |= 1 << (id % 64);
                }
                bits
            });
        for chunk in rows.chunks(8192) {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled".into());
            }
            ids.extend(chunk.iter().copied().filter(|id| {
                match &membership {
                    Some(bits) => bits
                        .get(*id as usize / 64)
                        .is_some_and(|word| word & (1 << (*id % 64)) != 0),
                    None => self.contains(id),
                }
            }));
        }
        Ok(ids)
    }

    pub fn totals(&self, index: &Index, cancel: &AtomicBool) -> Totals {
        let mut totals = Totals::default();
        let mut covered = 0;
        for (n, &id) in self.ids().iter().enumerate() {
            if n.is_multiple_of(2048) && cancel.load(Ordering::Relaxed) {
                return totals;
            }
            if id < covered {
                totals.overlapping += 1;
                continue;
            }
            let item = index.get(id);
            covered = item.end;
            if !item.a.hlnkc && !item.a.notreg {
                totals.upper_bound = totals.upper_bound.saturating_add(item.a.allocated);
            }
        }
        totals
    }
}

#[derive(Default)]
pub struct Totals {
    pub upper_bound: u64,
    pub overlapping: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forked_selections_have_distinct_cache_keys() {
        let mut a = Selection::default();
        let mut b = a.clone();
        a.one(4);
        b.one(8);
        assert_ne!(a.revision, b.revision);
        assert_eq!(a.merged(vec![4]).revision, a.revision);
    }

    #[test]
    fn basket_totals_count_only_selected_outer_paths_and_flag_missing_sizes() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        let mut basket = Basket::default();
        for (name, bytes, missing) in [
            ("model", 100, false),
            ("model/weights", 80, false),
            ("models", 30, false),
            ("unknown", 0, true),
            ("unknown/subfolder", 24, false),
            ("unknown/subfolder/file", 24, false),
        ] {
            let mut item = Target::bookmark(base.join(name), bytes, false, "Fixture".into());
            item.size_unknown = missing;
            basket.insert(item);
        }
        let all = basket.totals(basket.paths.keys());
        assert_eq!((all.bytes, all.covered, all.unmeasured), (154, 3, 1));
        let child = base.join("model/weights");
        assert_eq!(basket.totals([&child]).bytes, 80);
    }
    #[test]
    fn selection_is_sorted_and_deduplicates_merges_and_toggles() {
        let mut selected = Selection::default().merged(vec![9, 3, 9, 1]);
        selected = selected.merged(vec![7, 3, 8]);
        assert_eq!(selected.ids(), [1, 3, 7, 8, 9]);
        selected.toggle(3);
        selected.toggle(4);
        assert_eq!(selected.ids(), [1, 4, 7, 8, 9]);
        let previous = selected.clone();
        selected.one(4);
        assert_eq!(previous.ids(), [1, 4, 7, 8, 9]);
        assert_eq!(selected.ids(), [4]);
    }

    #[test]
    fn large_selection_projects_only_matching_rows_and_preserves_sort_order() {
        let count = 2_000_000;
        let selected = Selection::default().merged((0..count).step_by(4).collect());
        let rows: Vec<_> = (0..count).rev().filter(|id| id % 3 == 0).collect();
        let cancel = AtomicBool::new(false);
        let projected = selected.in_table_order(&rows, &cancel).unwrap();
        assert!(
            projected
                .iter()
                .copied()
                .eq((0..count).rev().filter(|id| id % 12 == 0))
        );
        let narrowed = selected
            .restrict_to(&rows, &cancel)
            .unwrap()
            .without(vec![0, 12, 12]);
        assert_eq!(narrowed.ids()[..2], [24, 36]);
        assert_eq!(narrowed.len(), projected.len() - 2);
        cancel.store(true, Ordering::Relaxed);
        assert!(selected.in_table_order(&rows, &cancel).is_err());
    }
}
