//! An exact spatial index of the current GDU result set. Screen-space aggregation
//! never changes the set returned by a range selection.
use crate::model::{Id, Index};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub time: i64,
    pub bytes: u64,
    pub id: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub time: [i64; 2],
    pub bytes: [u64; 2],
}

impl Bounds {
    fn point(point: Point) -> Self {
        Self {
            time: [point.time; 2],
            bytes: [point.bytes; 2],
        }
    }

    pub fn join(self, other: Self) -> Self {
        Self {
            time: [
                self.time[0].min(other.time[0]),
                self.time[1].max(other.time[1]),
            ],
            bytes: [
                self.bytes[0].min(other.bytes[0]),
                self.bytes[1].max(other.bytes[1]),
            ],
        }
    }

    pub fn intersects(self, other: Self) -> bool {
        self.time[0] <= other.time[1]
            && self.time[1] >= other.time[0]
            && self.bytes[0] <= other.bytes[1]
            && self.bytes[1] >= other.bytes[0]
    }

    pub fn contains(self, other: Self) -> bool {
        self.time[0] <= other.time[0]
            && self.time[1] >= other.time[1]
            && self.bytes[0] <= other.bytes[0]
            && self.bytes[1] >= other.bytes[1]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub bounds: Bounds,
    pub count: u32,
    pub bytes: u64,
    pub single: Option<Id>,
}

impl Cell {
    fn point(point: Point) -> Self {
        Self {
            bounds: Bounds::point(point),
            count: 1,
            bytes: point.bytes,
            single: Some(point.id),
        }
    }

    fn merge(self, other: Self) -> Self {
        Self {
            bounds: self.bounds.join(other.bounds),
            count: self.count + other.count,
            bytes: self.bytes.saturating_add(other.bytes),
            single: None,
        }
    }
}

struct Node {
    cell: Cell,
    start: u32,
    right: u32,
}

#[derive(Default)]
pub struct Spatial {
    points: Vec<Point>,
    nodes: Vec<Node>,
    calendar: Option<[i64; 2]>,
    pub undated: usize,
    pub undated_bytes: u64,
}

pub fn usable_date(timestamp: Option<i64>) -> Option<i64> {
    timestamp.filter(|&value| time::OffsetDateTime::from_unix_timestamp(value).is_ok())
}

fn common_timestamp_default(time: i64) -> bool {
    // Fixed stamps observed in packaged files, including Cargo crates, ZIPs and npm tarballs.
    matches!(time, 0 | 1 | 123_456_789 | 315_532_800 | 499_162_500)
}

pub(crate) fn check(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        Err("Cancelled".into())
    } else {
        Ok(())
    }
}

impl Spatial {
    pub fn from_index(
        index: &Index,
        ids: &[Id],
        timestamp: impl Fn(Id) -> Option<i64>,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let mut spatial = Self {
            points: Vec::with_capacity(ids.len()),
            ..Default::default()
        };
        let today = crate::model::now().div_euclid(crate::model::DAY);
        let mut calendar_count = 0;
        for (i, &id) in ids.iter().enumerate() {
            if i.is_multiple_of(4096) {
                check(cancel)?;
            }
            let bytes = index.direct_allocation(id);
            if let Some(time) = usable_date(timestamp(id)) {
                spatial.points.push(Point { time, bytes, id });
                if !common_timestamp_default(time) && time.div_euclid(crate::model::DAY) <= today {
                    let last = spatial.points.len() - 1;
                    spatial.points.swap(last, calendar_count);
                    calendar_count += 1;
                    let dates = spatial.calendar.get_or_insert([time; 2]);
                    dates[0] = dates[0].min(time);
                    dates[1] = dates[1].max(time);
                }
            } else {
                spatial.undated += 1;
                spatial.undated_bytes = spatial.undated_bytes.saturating_add(bytes);
            }
        }
        // Sparse historical metadata can stretch a multi-million-entry scan across decades.
        // Fit from the first percentile only when it is separated by more than a year.
        if calendar_count >= 100
            && let Some(dates) = &mut spatial.calendar
        {
            let (_, first, _) = spatial.points[..calendar_count]
                .select_nth_unstable_by_key(calendar_count / 100, |point| point.time);
            if first.time - dates[0] > 365 * crate::model::DAY {
                dates[0] = first.time;
            }
        }
        if !spatial.points.is_empty() {
            Self::partition(&mut spatial.points, &mut spatial.nodes, 0, false, cancel)?;
        }
        check(cancel)?;
        Ok(spatial)
    }

    fn partition(
        points: &mut [Point],
        nodes: &mut Vec<Node>,
        start: u32,
        size_axis: bool,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        check(cancel)?;
        let mut cell = Cell::point(points[0]);
        for chunk in points[1..].chunks(32768) {
            check(cancel)?;
            for &point in chunk {
                cell = cell.merge(Cell::point(point));
            }
        }
        let here = nodes.len();
        nodes.push(Node {
            cell,
            start,
            right: 0,
        });
        let varying_time = cell.bounds.time[0] != cell.bounds.time[1];
        let varying_size = cell.bounds.bytes[0] != cell.bounds.bytes[1];
        if points.len() <= 96 || !(varying_time || varying_size) {
            return Ok(());
        }
        let middle = points.len() / 2;
        if varying_size && (size_axis || !varying_time) {
            points.select_nth_unstable_by_key(middle, |p| (p.bytes, p.time));
        } else {
            points.select_nth_unstable_by_key(middle, |p| (p.time, p.bytes));
        }
        let (left, right) = points.split_at_mut(middle);
        Self::partition(left, nodes, start, !size_axis, cancel)?;
        nodes[here].right = nodes.len() as u32;
        Self::partition(right, nodes, start + middle as u32, !size_axis, cancel)
    }

    pub fn summary(&self) -> Option<Cell> {
        self.nodes.first().map(|node| node.cell)
    }

    /// Initial calendar limits. All recorded dates remain in the exact index.
    pub fn calendar(&self) -> Option<[i64; 2]> {
        self.calendar
    }

    fn points(&self, node: &Node) -> &[Point] {
        let start = node.start as usize;
        &self.points[start..start + node.cell.count as usize]
    }

    /// Count every visible point in its screen cell. The projection must be
    /// monotone on each axis and return a valid index in the supplied grid.
    pub fn bins(&self, view: Bounds, slots: usize, bin: impl Fn(i64, u64) -> usize) -> Vec<Cell> {
        if self.nodes.is_empty() || slots == 0 {
            return Vec::new();
        }
        let mut grid = vec![None; slots];
        self.fill_bins(0, view, &bin, &mut grid);
        grid.into_iter().flatten().collect()
    }

    fn fill_bins(
        &self,
        at: usize,
        view: Bounds,
        bin: &impl Fn(i64, u64) -> usize,
        grid: &mut [Option<Cell>],
    ) {
        let node = &self.nodes[at];
        let bounds = node.cell.bounds;
        if !view.intersects(bounds) {
            return;
        }
        let inside = view.contains(bounds);
        if inside {
            let first = bin(bounds.time[0], bounds.bytes[0]);
            let last = bin(bounds.time[1], bounds.bytes[1]);
            if first == last {
                let slot = &mut grid[first];
                *slot = Some(slot.map_or(node.cell, |old| old.merge(node.cell)));
                return;
            }
        }
        if node.right == 0 {
            for &point in self.points(node) {
                let cell = Cell::point(point);
                if inside || view.contains(cell.bounds) {
                    let slot = &mut grid[bin(point.time, point.bytes)];
                    *slot = Some(slot.map_or(cell, |old| old.merge(cell)));
                }
            }
        } else {
            self.fill_bins(at + 1, view, bin, grid);
            self.fill_bins(node.right as usize, view, bin, grid);
        }
    }

    pub fn select(&self, view: Bounds, cancel: &AtomicBool) -> Result<Vec<Id>, String> {
        let mut ids = Vec::new();
        if !self.nodes.is_empty() {
            self.collect_ids(0, view, cancel, &mut ids)?;
        }
        Ok(ids)
    }

    fn collect_ids(
        &self,
        at: usize,
        view: Bounds,
        cancel: &AtomicBool,
        ids: &mut Vec<Id>,
    ) -> Result<(), String> {
        check(cancel)?;
        let node = &self.nodes[at];
        if view.contains(node.cell.bounds) {
            for chunk in self.points(node).chunks(16384) {
                check(cancel)?;
                ids.extend(chunk.iter().map(|p| p.id));
            }
        } else if view.intersects(node.cell.bounds) {
            if node.right == 0 {
                ids.extend(
                    self.points(node)
                        .iter()
                        .filter(|&&p| view.contains(Bounds::point(p)))
                        .map(|p| p.id),
                );
            } else {
                self.collect_ids(at + 1, view, cancel, ids)?;
                self.collect_ids(node.right as usize, view, cancel, ids)?;
            }
        }
        Ok(())
    }
}
