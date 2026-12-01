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

pub const BASKET_LIMIT: usize = 10_000;

#[derive(Default)]
pub struct Basket {
    entries: Vec<Target>,
    paths: HashMap<PathBuf, usize>,
    bytes: u64,
}

impl Basket {
    pub fn entries(&self) -> &[Target] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn get(&self, path: &Path) -> Option<&Target> {
        self.paths.get(path).map(|&index| &self.entries[index])
    }
    pub fn insert(&mut self, mut target: Target) -> bool {
        if let Some(&position) = self.paths.get(&target.path) {
            target.merge_evidence(&self.entries[position]);
            self.bytes = self
                .bytes
                .saturating_sub(self.entries[position].bytes)
                .saturating_add(target.bytes);
            self.entries[position] = target;
        } else {
            if self.len() == BASKET_LIMIT {
                return false;
            }
            self.paths.insert(target.path.clone(), self.entries.len());
            self.bytes = self.bytes.saturating_add(target.bytes);
            self.entries.push(target);
        }
        true
    }
    pub fn remove(&mut self, path: &Path) -> bool {
        let Some(index) = self.paths.remove(path) else {
            return false;
        };
        let target = self.entries.swap_remove(index);
        self.bytes = self.bytes.saturating_sub(target.bytes);
        if let Some(moved) = self.entries.get(index) {
            *self.paths.get_mut(&moved.path).expect("queued path") = index;
        }
        true
    }
    pub fn clear(&mut self) {
        self.entries.clear();
        self.paths.clear();
        self.bytes = 0;
    }
}

#[derive(Default, Clone)]
pub struct Selection {
    ids: Arc<Vec<Id>>,
    pub revision: u64,
}

impl Selection {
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
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn toggle(&mut self, id: Id) {
        self.revision = self.revision.wrapping_add(1);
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
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn merged(&self, mut added: Vec<Id>) -> Self {
        added.sort_unstable();
        added.dedup();
        if self.is_empty() {
            return Self {
                ids: Arc::new(added),
                revision: self.revision.wrapping_add(1),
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
        Self {
            ids: Arc::new(ids),
            revision: self.revision.wrapping_add(1),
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
