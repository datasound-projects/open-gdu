use open_gdu::{
    model::{Id, Index},
    operations::Target,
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

impl Basket {
    pub fn from_entries(entries: Vec<Target>) -> Self {
        let mut basket = Self::default();
        for item in entries.into_iter().take(BASKET_LIMIT) {
            basket.insert(item);
        }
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
        self.paths.get(path).map(|&index| &self.entries[index])
    }
    pub fn insert(&mut self, mut target: Target) -> bool {
        if let Some(&position) = self.paths.get(&target.path) {
            target.merge_evidence(&self.entries[position]);
            self.entries[position] = target;
        } else {
            if self.len() == BASKET_LIMIT {
                return false;
            }
            self.paths.insert(target.path.clone(), self.entries.len());
            self.entries.push(target);
        }
        self.revision = self.revision.wrapping_add(1);
        true
    }
    pub fn remove(&mut self, path: &Path) -> bool {
        let Some(index) = self.paths.remove(path) else {
            return false;
        };
        self.entries.swap_remove(index);
        self.revision = self.revision.wrapping_add(1);
        if let Some(moved) = self.entries.get(index) {
            *self.paths.get_mut(&moved.path).expect("queued path") = index;
        }
        true
    }
    pub fn clear(&mut self) {
        self.entries.clear();
        self.paths.clear();
        self.revision = self.revision.wrapping_add(1);
    }
}

#[derive(Default, Clone)]
pub struct Selection {
    ids: Arc<Vec<Id>>,
    pub revision: u64,
}

impl Selection {
    // Parked views and workers can fork the same selection and edit it independently.
    fn next_revision() -> u64 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }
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
            self.revision = Self::next_revision();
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
        self.revision = Self::next_revision();
    }

    pub fn toggle(&mut self, id: Id) {
        self.revision = Self::next_revision();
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
            self.revision = Self::next_revision();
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
                revision: Self::next_revision(),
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
            revision: Self::next_revision(),
        }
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
}
