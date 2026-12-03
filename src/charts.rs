use crate::visual::paint_line;
use eframe::egui::{
    self, Align2, Color32, FontId, Mesh, Pos2, Rect, Response, ScrollArea, Sense, Stroke,
    StrokeKind, Ui, pos2, text::LayoutJob, vec2,
};
use open_gdu::model::{Id, Index, OVERHEAD, size};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    f32::consts::{FRAC_PI_2, TAU},
    sync::atomic::{AtomicBool, Ordering},
};

pub const BLACK: Color32 = Color32::from_gray(0);
pub const BASE: Color32 = Color32::from_gray(8);
pub const PANEL: Color32 = Color32::from_gray(14);
pub const FIELD: Color32 = Color32::from_gray(20);
pub const EDGE: Color32 = Color32::from_gray(38);
pub const SILVER: Color32 = Color32::from_rgb(184, 190, 197);
pub const MUTED: Color32 = Color32::from_rgb(135, 145, 151);
pub const WHITE: Color32 = Color32::from_gray(245);
pub const GREEN: Color32 = Color32::from_rgb(0, 208, 132);
pub const BRIGHT: Color32 = Color32::from_rgb(57, 255, 136);
pub const AMBER: Color32 = Color32::from_rgb(235, 184, 110);
pub const RED: Color32 = Color32::from_rgb(250, 139, 135);

const PALETTE: [Color32; 10] = [
    GREEN,
    Color32::from_rgb(19, 158, 109),
    Color32::from_rgb(70, 115, 98),
    SILVER,
    Color32::from_rgb(86, 102, 101),
    BRIGHT,
    Color32::from_rgb(39, 181, 137),
    Color32::from_rgb(118, 137, 135),
    Color32::from_rgb(66, 205, 145),
    Color32::from_gray(97),
];

pub fn tone(i: usize) -> Color32 {
    PALETTE[i % PALETTE.len()]
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

pub struct Tile<K> {
    pub key: Option<K>,
    pub label: String,
    pub bytes: u64,
    pub color: Color32,
}

pub enum MapHit<K> {
    Item(K),
    Aggregate,
}

pub struct DirectoryMap {
    pub ranked: [Vec<Id>; 2],
    pub tiles: Vec<Tile<Id>>,
    pub ring_segments: Vec<RingSegment>,
    pub children: usize,
    pub omitted: usize,
    pub unallocated: usize,
}

pub struct RingSegment {
    tile: Tile<Id>,
    start: f32,
    end: f32,
    level: usize,
}

fn worst(weights: &[f32], side: f32) -> f32 {
    let s = weights.iter().sum::<f32>();
    if s <= 0.0 {
        return f32::INFINITY;
    }
    let ss = side * side;
    let s2 = s * s;
    ((ss * weights[0]) / s2).max(s2 / (ss * weights[weights.len() - 1]))
}

fn squarify(values: &[u64], mut remaining: Rect) -> Vec<Rect> {
    let sum = values.iter().copied().map(|v| v as f64).sum::<f64>();
    if sum == 0.0 {
        return vec![];
    }
    let weights: Vec<_> = values
        .iter()
        .map(|&v| (v as f64 / sum * f64::from(remaining.area())) as f32)
        .collect();
    let mut boxes = Vec::new();
    let mut start = 0;
    while start < values.len() && remaining.area() > 0.01 {
        let side = remaining.width().min(remaining.height()).max(0.001);
        let mut end = start + 1;
        while end < weights.len()
            && worst(&weights[start..=end], side) <= worst(&weights[start..end], side)
        {
            end += 1;
        }
        let area = weights[start..end].iter().sum::<f32>();
        let short = (area / side).max(0.001);
        let horizontal = remaining.width() <= remaining.height();
        let mut pos = remaining.min;
        for &weight in &weights[start..end] {
            let long = weight / short;
            let dimensions = if horizontal {
                vec2(long, short)
            } else {
                vec2(short, long)
            };
            boxes.push(Rect::from_min_size(pos, dimensions).intersect(remaining));
            if horizontal {
                pos.x += long;
            } else {
                pos.y += long;
            }
        }
        if horizontal {
            remaining.min.y += short;
        } else {
            remaining.min.x += short;
        }
        start = end;
    }
    boxes
}

pub fn trim(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    if max <= 1 {
        return "…".into();
    }
    text.chars().take(max - 1).chain(Some('…')).collect()
}

fn tile_fill(painter: &egui::Painter, rect: Rect, color: Color32, hover: bool) {
    let factor = if hover { 0.43 } else { 0.29 };
    let top = color.gamma_multiply(factor);
    let bottom = color.gamma_multiply(factor * 0.48);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), top);
    mesh.colored_vertex(rect.right_top(), top);
    mesh.colored_vertex(rect.right_bottom(), bottom);
    mesh.colored_vertex(rect.left_bottom(), bottom);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(mesh);
}

/// Reserve both panes before painting so individual legends never push a chart out of its card.
pub fn chart_panes(ui: &mut Ui, height: f32) -> (Ui, Ui) {
    let (_, body) = ui.allocate_space(vec2(ui.available_width(), height));
    let (mut plot, mut key) = (body, body);
    if body.width() >= 575.0 {
        let legend_width = (body.width() * 0.24).clamp(178.0, 246.0);
        key.min.x = body.right() - legend_width;
        plot.max.x = key.left() - 10.0;
    } else {
        let legend_height = (height * 0.27).clamp(96.0, 155.0);
        key.min.y = body.bottom() - legend_height;
        plot.max.y = key.top() - 10.0;
    }
    let mut pane = |id, rect| {
        let mut child = ui.new_child(egui::UiBuilder::new().id_salt(id).max_rect(rect));
        child.shrink_clip_rect(rect);
        child
    };
    (pane("plot", plot), pane("key", key))
}

pub fn chart_values<R>(ui: &mut Ui, rows: impl FnOnce(&mut Ui) -> R) -> R {
    ui.label(
        egui::RichText::new("Chart values")
            .font(mono(12.0))
            .color(SILVER),
    );
    ui.scope(|ui| {
        ui.spacing_mut().scroll.floating = false;
        ui.spacing_mut().item_spacing.y = 1.0;
        ScrollArea::vertical()
            .id_salt("chart-values")
            .max_height(ui.available_height().max(1.0))
            .show(ui, rows)
            .inner
    })
    .inner
}

pub fn value_row(
    ui: &mut Ui,
    name: &str,
    bytes: u64,
    color: Color32,
    selected: Option<bool>,
    share: Option<&str>,
) -> Response {
    let width = ui.available_width();
    let size_text = size(bytes);
    let caption = match share {
        Some(share) => format!("{name} · {size_text} · {share}"),
        None => format!("{name} · {size_text}"),
    };
    let value = match share {
        Some(share) if width < 253.0 => format!("{size_text}\n{share}"),
        Some(share) => format!("{size_text}  ·  {share}"),
        None => size_text,
    };
    let mut value_job = LayoutJob::simple(value, mono(12.0), SILVER, f32::INFINITY);
    value_job.halign = egui::Align::Max;
    let value = ui.painter().layout_job(value_job);
    let name_width = width - value.size().x - 34.0;
    let stacked = name_width < 70.0;
    let job = LayoutJob::simple(
        name.to_owned(),
        mono(12.0),
        WHITE,
        if stacked { width - 25.0 } else { name_width }.max(10.0),
    );
    let name_text = ui.painter().layout_job(job);
    let height = if stacked {
        name_text.size().y + value.size().y + 5.0
    } else {
        name_text.size().y.max(value.size().y) + 5.0
    };
    let sense = if selected.is_some() {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), sense);
    if let Some(active) = selected {
        response
            .widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, active, &caption));
    } else {
        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &caption));
    }
    if !ui.is_rect_visible(rect) {
        return response;
    }
    if response.hovered() || response.has_focus() || selected == Some(true) {
        ui.painter().rect_filled(rect, 3, FIELD);
    }
    let top = rect.top() + 2.5;
    ui.painter()
        .circle_filled(pos2(rect.left() + 7.0, top + 6.0), 2.5, color);
    let value_y = if stacked {
        top + name_text.size().y
    } else {
        top
    };
    ui.painter()
        .galley(pos2(rect.left() + 15.0, top), name_text, WHITE);
    ui.painter()
        .galley(pos2(rect.right() - 8.0, value_y), value, SILVER);
    response
}

fn tile_values<'a, K: Copy + Eq + 'a>(
    ui: &mut Ui,
    tiles: impl IntoIterator<Item = &'a Tile<K>>,
    selected: Option<K>,
    mut context: impl FnMut(&Response, K),
) -> Option<MapHit<K>> {
    chart_values(ui, |ui| {
        let mut hit = None;
        for tile in tiles {
            let response = value_row(
                ui,
                &tile.label,
                tile.bytes,
                tile.color,
                Some(tile.key.is_some() && selected == tile.key),
                None,
            );
            if let Some(key) = tile.key {
                context(&response, key);
            }
            if response.clicked() {
                hit = Some(tile.key.map_or(MapHit::Aggregate, MapHit::Item));
            }
        }
        hit
    })
}

struct TileLabel {
    top: Pos2,
    name: std::sync::Arc<egui::Galley>,
    amount: std::sync::Arc<egui::Galley>,
}

fn tile_label(
    painter: &egui::Painter,
    rect: Rect,
    name: &str,
    bytes: u64,
    large: bool,
) -> Option<TileLabel> {
    let inset = if rect.width() >= 100.0 { 9.0 } else { 5.0 };
    let width = rect.width() - inset * 2.0;
    let height = rect.height() - 10.0;
    let amount = painter.layout_no_wrap(size(bytes), mono(10.5), SILVER);
    if amount.size().x > width {
        return None;
    }
    let font = mono(if large && height > 56.0 && width > 95.0 {
        15.0
    } else {
        11.0
    });
    let line_height = painter.fonts_mut(|fonts| fonts.row_height(&font));
    let rows = ((height - amount.size().y - 2.0) / line_height).floor() as usize;
    if rows == 0 {
        return None;
    }
    let mut job = LayoutJob::simple(name.to_owned(), font, WHITE, width);
    job.wrap.max_rows = rows;
    let name = painter.layout_job(job);
    (!name.elided && name.size().x <= width && name.size().y + amount.size().y + 2.0 <= height)
        .then_some(TileLabel {
            top: rect.min + vec2(inset, 5.0),
            name,
            amount,
        })
}

pub fn treemap<K: Copy + Eq>(
    ui: &mut Ui,
    legend: &mut Ui,
    tiles: &[Tile<K>],
    selected: Option<K>,
    mut context: impl FnMut(&Response, K),
) -> Option<MapHit<K>> {
    let (rect, _) = ui.allocate_exact_size(ui.available_size(), Sense::hover());
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, 4, BLACK);
    let mut tiles: Vec<_> = tiles.iter().filter(|t| t.bytes > 0).collect();
    tiles.sort_unstable_by_key(|t| Reverse(t.bytes));
    if tiles.is_empty() {
        paint_line(
            &painter,
            rect.center(),
            Align2::CENTER_CENTER,
            "No allocated storage in this scope",
            mono(12.0),
            MUTED,
            rect.width() - 24.0,
        );
        return None;
    }
    let weights: Vec<_> = tiles.iter().map(|t| t.bytes).collect();
    let layout = |bounds| {
        squarify(&weights, bounds)
            .into_iter()
            .zip(&tiles)
            .enumerate()
            .map(|(i, (r, tile))| {
                let r = r.shrink((r.width().min(r.height()) * 0.18).min(1.5));
                let label = tile_label(&painter, r, &tile.label, tile.bytes, i == 0);
                (r, label)
            })
            .collect::<Vec<_>>()
    };
    let mut map_rect = rect;
    let mut boxes = layout(map_rect);
    // Keep proportional areas, including subpixel allocations. Their labels share a scrollable strip.
    if boxes.len() < tiles.len() || boxes.iter().any(|(_, label)| label.is_none()) {
        map_rect.max.y -= 63.0;
        boxes = layout(map_rect);
    }
    let mut clicked = None;
    let mut small = Vec::new();
    let mut boxes = boxes.into_iter();
    for (i, tile) in tiles.iter().enumerate() {
        let Some((rect, label)) = boxes.next() else {
            small.push(*tile);
            continue;
        };
        if !rect.is_positive() {
            small.push(*tile);
            continue;
        }
        let response = ui.interact(rect, ui.scope_id().with(("tile", i)), Sense::click());
        let active = tile.key.is_some() && selected == tile.key;
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::Role::Button,
                true,
                active,
                format!("{} · {}", tile.label, size(tile.bytes)),
            )
        });
        tile_fill(&painter, rect, tile.color, response.hovered() || active);
        painter.rect_stroke(
            rect,
            3,
            Stroke::new(
                if active || response.has_focus() {
                    1.5
                } else {
                    0.8
                },
                if active || response.has_focus() {
                    BRIGHT
                } else {
                    tile.color.gamma_multiply(0.47)
                },
            ),
            StrokeKind::Inside,
        );
        if let Some(label) = label {
            let amount_pos = label.top + vec2(0.0, label.name.size().y + 2.0);
            painter.galley(label.top, label.name, WHITE);
            painter.galley(amount_pos, label.amount, SILVER);
        } else {
            small.push(*tile);
        }
        if response.clicked() {
            clicked = Some(tile.key.map_or(MapHit::Aggregate, MapHit::Item));
        }
        if let Some(id) = tile.key {
            context(&response, id);
        }
        response.on_hover_text(format!("{}  ·  {}", tile.label, size(tile.bytes)));
    }
    if !small.is_empty() {
        let strip = Rect::from_min_max(pos2(rect.left(), map_rect.bottom() + 3.0), rect.max);
        let mut labels = ui.new_child(
            egui::UiBuilder::new()
                .id_salt("small-blocks")
                .max_rect(strip),
        );
        labels.shrink_clip_rect(strip);
        labels.spacing_mut().item_spacing.y = 1.0;
        labels.label(
            egui::RichText::new("Small blocks")
                .font(mono(10.5))
                .color(MUTED),
        );
        ScrollArea::horizontal()
            .id_salt("small-block-labels")
            .show(&mut labels, |ui| {
                ui.horizontal(|ui| {
                    for tile in small {
                        let caption = format!("{} · {}", tile.label, size(tile.bytes));
                        let button = egui::Button::selectable(
                            tile.key.is_some() && selected == tile.key,
                            egui::RichText::new(&caption).font(mono(11.0)),
                        )
                        .stroke(Stroke::new(1.0, tile.color.gamma_multiply(0.65)));
                        let response = ui.add(button).on_hover_text(&caption);
                        if let Some(key) = tile.key {
                            context(&response, key);
                        }
                        if response.clicked() {
                            clicked = Some(tile.key.map_or(MapHit::Aggregate, MapHit::Item));
                        }
                    }
                });
            });
    }
    tile_values(legend, tiles, selected, context).or(clicked)
}

fn directory_tiles(
    index: &Index,
    folder: Option<Id>,
    limit: usize,
    cancelled: &AtomicBool,
) -> Result<DirectoryMap, String> {
    let children: Box<dyn Iterator<Item = Id> + '_> = match folder {
        Some(id) => Box::new(index.children(id)),
        None => Box::new(index.roots.iter().copied()),
    };
    let mut largest = BinaryHeap::with_capacity(limit);
    let mut total = 0u64;
    let mut entries = 0usize;
    let mut unallocated = 0usize;
    for id in children {
        if entries.is_multiple_of(2048) && cancelled.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        entries += 1;
        let bytes = index.get(id).a.counted_allocation();
        if bytes == 0 {
            unallocated += 1;
            continue;
        }
        total = total.saturating_add(bytes);
        let key = Reverse((bytes, Reverse(id)));
        if largest.len() < limit {
            largest.push(key);
        } else if let Some(mut last) = largest.peek_mut()
            && key < *last
        {
            *last = key;
        }
    }
    let omitted = entries - largest.len() - unallocated;
    let mut shown = 0u64;
    let mut tiles: Vec<_> = largest
        .into_sorted_vec()
        .into_iter()
        .enumerate()
        .map(|(i, Reverse((bytes, Reverse(id))))| {
            shown = shown.saturating_add(bytes);
            Tile {
                key: Some(id),
                label: index.label(id).into(),
                bytes,
                color: tone(i),
            }
        })
        .collect();
    if omitted != 0 {
        tiles.push(Tile {
            key: None,
            label: format!("Other paths ({omitted})"),
            bytes: total.saturating_sub(shown),
            color: MUTED,
        });
    }
    if let Some(id) = folder {
        let overhead = index.get(id).a.allocated.saturating_sub(total);
        if overhead != 0 {
            tiles.push(Tile {
                key: None,
                label: "Folder overhead".into(),
                bytes: overhead,
                color: MUTED,
            });
        }
    }
    Ok(DirectoryMap {
        ranked: Default::default(),
        tiles,
        ring_segments: Vec::new(),
        children: entries,
        omitted,
        unallocated,
    })
}

pub fn directory_map(
    index: &Index,
    folder: Option<Id>,
    hierarchy: bool,
    cancel: &AtomicBool,
) -> Result<DirectoryMap, String> {
    let mut map = directory_tiles(index, folder, if hierarchy { 16 } else { 36 }, cancel)?;
    if let Some(id) = folder.filter(|&id| index.get(id).parent.is_some() || index.roots.len() > 1) {
        map.ranked = index.ranked_descendants(id, cancel)?;
    }
    if !hierarchy {
        return Ok(map);
    }
    let mut layers = vec![(folder, 0.0, TAU, 0usize, GREEN)];
    while let Some((scope, from, to, level, inherited)) = layers.pop() {
        let smaller;
        let tiles = if level == 0 {
            &map.tiles
        } else {
            smaller = directory_tiles(index, scope, 10, cancel)?;
            &smaller.tiles
        };
        let total = tiles.iter().map(|t| t.bytes as f64).sum::<f64>();
        let mut start = from;
        for tile in tiles {
            let arc = (to - from) * (tile.bytes as f64 / total.max(1.0)) as f32;
            let end = start + arc;
            let color = if tile.key.is_none() {
                MUTED
            } else if level == 0 {
                tile.color
            } else {
                inherited
            };
            map.ring_segments.push(RingSegment {
                tile: Tile {
                    key: tile.key,
                    label: tile.label.clone(),
                    bytes: tile.bytes,
                    color,
                },
                start,
                end,
                level,
            });
            if level < 2
                && arc >= 0.10
                && let Some(id) = tile.key
                && index.get(id).folder
            {
                layers.push((Some(id), start, end, level + 1, color));
            }
            start = end;
        }
    }
    Ok(map)
}

pub fn category_color(id: u16) -> Color32 {
    tone(usize::from(id))
}

pub fn composition_total(index: &Index) -> u64 {
    index
        .summary
        .categories
        .iter()
        .fold(0u64, |sum, &(_, bytes)| sum.saturating_add(bytes))
        .max(index.summary.allocated)
        .max(1)
}

pub fn storage_share(bytes: u64, total: u64) -> String {
    let percent = bytes as f64 * 100.0 / total.max(1) as f64;
    if percent > 0.0 && percent < 0.05 {
        "<0.1%".into()
    } else {
        format!("{percent:.1}%")
    }
}

fn segment(center: Pos2, inner: f32, outer: f32, start: f32, end: f32, fill: Color32) -> Mesh {
    let mut mesh = Mesh::default();
    let steps = ((end - start).abs() * outer / 8.0).ceil().max(2.0) as u32;
    for i in 0..=steps {
        let angle = start + (end - start) * i as f32 / steps as f32 - FRAC_PI_2;
        let axis = vec2(angle.cos(), angle.sin());
        mesh.colored_vertex(center + axis * inner, fill);
        mesh.colored_vertex(center + axis * outer, fill);
        let j = i * 2;
        if j >= 2 {
            mesh.add_triangle(j - 2, j - 1, j);
            mesh.add_triangle(j - 1, j + 1, j);
        }
    }
    mesh
}

pub fn donut(ui: &mut Ui, index: &Index, selected: Option<u16>) -> Option<u16> {
    let (rect, response) = ui.allocate_exact_size(ui.available_size(), Sense::click());
    let center = rect.center();
    let outer = (rect.size().min_elem() * 0.46).min(246.0);
    let inner = outer * 0.75;
    let total = composition_total(index);
    let mut start = 0.0;
    let mut hovered = None;
    let target = response.hover_pos().and_then(|p| {
        let delta = p - center;
        (delta.length() >= inner && delta.length() <= outer)
            .then(|| (delta.angle() + FRAC_PI_2).rem_euclid(TAU))
    });
    let painter = ui.painter();
    painter.circle_filled(center, outer, FIELD);
    painter.circle_filled(center, inner, PANEL);
    for &(id, usage) in &index.summary.categories {
        let angle = TAU * (usage as f64 / total as f64) as f32;
        let end = start + angle;
        let over = target.is_some_and(|angle| angle >= start && angle < end);
        if over {
            hovered = Some((id, usage));
        }
        let color = category_color(id);
        let fill = if over {
            WHITE
        } else if selected.is_none_or(|c| c == id) {
            color
        } else {
            color.gamma_multiply(0.30)
        };
        let gap = (angle * 0.14).min(0.016);
        if angle > 0.001 {
            painter.add(segment(center, inner, outer, start + gap, end - gap, fill));
        }
        start = end;
    }
    let (shown, caption) = hovered.map_or((index.summary.allocated, "SCANNED"), |(id, bytes)| {
        (bytes, index.category(id))
    });
    paint_line(
        painter,
        center - vec2(0.0, 5.0),
        Align2::CENTER_CENTER,
        size(shown),
        mono((inner * 0.19).clamp(15.0, 32.0)),
        WHITE,
        inner * 1.92,
    );
    paint_line(
        painter,
        center + vec2(0.0, (inner * 0.12).clamp(14.0, 24.0)),
        Align2::CENTER_CENTER,
        caption,
        mono(9.5),
        SILVER,
        inner * 1.75,
    );
    let clicked = response
        .clicked()
        .then_some(hovered.map(|(id, _)| id))
        .flatten()
        .filter(|id| *id != OVERHEAD);
    if let Some((id, bytes)) = hovered {
        response.on_hover_text(format!(
            "{} · {} · {}",
            index.category(id),
            size(bytes),
            storage_share(bytes, total)
        ));
    }
    clicked
}

pub fn sunburst(
    ui: &mut Ui,
    legend: &mut Ui,
    map: &DirectoryMap,
    scope: &str,
    selected: Option<Id>,
    context: impl FnMut(&Response, Id),
) -> Option<MapHit<Id>> {
    let (rect, response) = ui.allocate_exact_size(ui.available_size(), Sense::click());
    let center = rect.center();
    let outer = (rect.size().min_elem() * 0.46).min(255.0);
    let base = outer * 0.34;
    let step = (outer - base) / 3.0;
    let target = response.hover_pos().map(|p| {
        let d = p - center;
        (d.length(), (d.angle() + FRAC_PI_2).rem_euclid(TAU))
    });
    let mut hovered = None;
    for part in &map.ring_segments {
        let inner = base + part.level as f32 * step;
        let arc = part.end - part.start;
        let gap = (arc * 0.12).min(0.009);
        let over = target.is_some_and(|(r, a)| {
            r >= inner && r < inner + step && a >= part.start && a < part.end
        });
        if over {
            hovered = Some(&part.tile);
        }
        let fill = if over {
            WHITE
        } else {
            part.tile
                .color
                .gamma_multiply(0.91 - part.level as f32 * 0.19)
        };
        if arc > 0.001 {
            ui.painter().add(segment(
                center,
                inner,
                inner + step - 2.0,
                part.start + gap,
                part.end - gap,
                fill,
            ));
        }
    }
    if map.ring_segments.is_empty() {
        ui.painter()
            .circle_stroke(center, outer * 0.67, Stroke::new(3.0, EDGE));
    }
    let caption = hovered.map_or(scope, |tile| tile.label.as_str());
    paint_line(
        ui.painter(),
        center - vec2(0.0, 5.0),
        Align2::CENTER_CENTER,
        caption,
        mono(10.0),
        WHITE,
        base * 1.85,
    );
    paint_line(
        ui.painter(),
        center + vec2(0.0, 10.0),
        Align2::CENTER_CENTER,
        hovered.map_or_else(
            || {
                size(
                    map.tiles
                        .iter()
                        .fold(0u64, |total, tile| total.saturating_add(tile.bytes)),
                )
            },
            |tile| size(tile.bytes),
        ),
        mono(9.0),
        SILVER,
        base * 1.85,
    );
    let result = response
        .clicked()
        .then(|| hovered.map(|tile| tile.key.map_or(MapHit::Aggregate, MapHit::Item)))
        .flatten();
    if let Some(tile) = hovered {
        response.on_hover_text(format!("{} · {}", tile.label, size(tile.bytes)));
    }
    if map.ring_segments.is_empty() {
        return result;
    }
    tile_values(
        legend,
        map.ring_segments.iter().map(|part| &part.tile),
        selected,
        context,
    )
    .or(result)
}

pub fn bars(ui: &mut Ui, legend: &mut Ui, values: &[(String, u64)]) -> Option<usize> {
    let (rect, _) = ui.allocate_exact_size(ui.available_size(), Sense::hover());
    let plot = Rect::from_min_max(rect.min + vec2(66.0, 11.0), rect.max - vec2(8.0, 25.0));
    if plot.width() < 60.0 {
        return None;
    }
    let painter = ui.painter();
    painter.rect_filled(plot, 4, BLACK);
    if values.is_empty() {
        paint_line(
            painter,
            plot.center(),
            Align2::CENTER_CENTER,
            "No dated allocation available",
            mono(11.0),
            MUTED,
            plot.width() - 18.0,
        );
        return None;
    }
    let max = values.iter().map(|p| p.1).max().unwrap_or(1);
    for fraction in [0, 1, 2] {
        let y = plot.bottom() - plot.height() * fraction as f32 / 2.0;
        painter.hline(plot.x_range(), y, Stroke::new(1.0, EDGE));
        paint_line(
            painter,
            pos2(plot.left() - 7.0, y),
            Align2::RIGHT_CENTER,
            size((u128::from(max) * fraction / 2) as u64),
            mono(10.0),
            SILVER,
            59.0,
        );
    }
    let width = plot.width() / values.len() as f32;
    let stride = (74.0 / width).ceil().max(1.0) as usize;
    let mut selection = None;
    for (i, (label, bytes)) in values.iter().enumerate() {
        let left = plot.left() + width * i as f32;
        let hit = Rect::from_min_size(pos2(left, plot.top()), vec2(width, plot.height()));
        let response = ui.interact(hit, ui.scope_id().with(("bar", i)), Sense::click());
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Button,
                true,
                format!("{label} · {}", size(*bytes)),
            )
        });
        let high = plot.height() * (*bytes as f64 / max.max(1) as f64) as f32;
        let bar_width = (width * 0.68).min(44.0);
        let bar = Rect::from_min_size(
            pos2(left + (width - bar_width) / 2.0, plot.bottom() - high),
            vec2(bar_width, high),
        );
        painter.rect_filled(
            bar,
            2,
            if response.hovered() || response.has_focus() {
                BRIGHT
            } else {
                GREEN.gamma_multiply(0.70)
            },
        );
        if i.is_multiple_of(stride) {
            let anchor = (left + width / 2.0).clamp(plot.left() + 28.0, plot.right() - 28.0);
            paint_line(
                painter,
                pos2(anchor, plot.bottom() + 6.0),
                Align2::CENTER_TOP,
                label,
                mono(9.5),
                SILVER,
                70.0,
            );
        }
        if response.clicked() {
            selection = Some(i);
        }
        response.on_hover_text(format!("{label} · {}", size(*bytes)));
    }
    let row_selection = chart_values(legend, |ui| {
        let mut chosen = None;
        for (i, (name, bytes)) in values.iter().enumerate() {
            if value_row(ui, name, *bytes, GREEN, Some(false), None).clicked() {
                chosen = Some(i);
            }
        }
        chosen
    });
    row_selection.or(selection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_gdu::model::{Attributes, Node};

    #[test]
    fn chart_and_legend_have_disjoint_readable_viewports() {
        for (w, h) in [
            (400.0, 400.0),
            (574.0, 460.0),
            (660.0, 360.0),
            (1180.0, 790.0),
        ] {
            let ctx = egui::Context::default();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(w + 16.0, h + 16.0))),
                    ..Default::default()
                },
                |ui| {
                    let (plot, legend) = chart_panes(ui, h);
                    let (a, b) = (plot.clip_rect(), legend.clip_rect());
                    assert!(!a.intersects(b) && a.width() >= 220.0 && a.height() >= 160.0);
                    assert!(b.width() >= 178.0 && b.height() >= 96.0);
                    assert!(a.right() < b.left() || a.bottom() < b.top());
                },
            );
            output.textures_delta.clear();
        }
    }

    #[test]
    fn treemap_labels_wrap_and_subpixel_items_keep_a_full_readout() {
        let ctx = egui::Context::default();
        let major = "Application data and preferences";
        let tiny = "Tiny allocated item with a very long name … that stays intact";
        let tiles = [
            Tile {
                key: Some(1),
                label: major.into(),
                bytes: 1 << 40,
                color: GREEN,
            },
            Tile {
                key: Some(2),
                label: tiny.into(),
                bytes: 1,
                color: SILVER,
            },
        ];
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(240.0, 400.0))),
                ..Default::default()
            },
            |ui| {
                let (mut plot, mut legend) = chart_panes(ui, 286.0);
                treemap(&mut plot, &mut legend, &tiles, None, |_, _| {});
                value_row(
                    ui,
                    "Development dependencies",
                    4 << 20,
                    GREEN,
                    Some(false),
                    Some("14.4%"),
                );
            },
        );
        output.textures_delta.clear();
        let shapes: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|item| match &item.shape {
                egui::Shape::Text(text) => Some(text),
                _ => None,
            })
            .collect();
        assert!(shapes.iter().any(|text| {
            text.galley.job.text == major && text.galley.rows.len() > 1 && !text.galley.elided
        }));
        assert!(shapes.iter().any(|text| {
            text.galley.job.text == tiny && text.galley.rows.len() > 1 && !text.galley.elided
        }));
        assert!(
            shapes
                .iter()
                .any(|text| text.galley.job.text == format!("{tiny} · 1 B"))
        );
        assert!(shapes.iter().any(|text| {
            text.galley.job.text == "4.0 MiB\n14.4%" && text.galley.rows.len() == 2
        }));
    }

    #[test]
    fn directory_map_groups_small_entries_without_changing_their_total() {
        let mut nodes = Vec::new();
        for id in 0..=51 {
            nodes.push(Node {
                a: Attributes {
                    name: format!("path-{id:02}"),
                    allocated: if id == 0 || id == 51 {
                        0
                    } else {
                        u64::from(id) * 4096
                    },
                    ..Default::default()
                },
                parent: (id != 0).then_some(0),
                end: if id == 0 { 52 } else { id + 1 },
                folder: id == 0,
                category: 0,
                rule: open_gdu::model::CategoryRule::Pending,
                cleanup: None,
                unsafe_name: false,
            });
        }
        let index = Index {
            nodes,
            roots: vec![0],
            ..Default::default()
        };
        let cancel = AtomicBool::new(false);
        let map = directory_map(&index, Some(0), false, &cancel).unwrap();
        assert_eq!((map.children, map.omitted, map.unallocated), (51, 14, 1));
        assert_eq!(map.tiles.first().unwrap().key, Some(50));
        assert!(map.tiles.last().unwrap().key.is_none());
        let observed: u64 = map.tiles.iter().map(|tile| tile.bytes).sum();
        let source: u64 = index.children(0).map(|id| index.get(id).a.allocated).sum();
        assert_eq!(observed, source);

        let rings = directory_map(&index, Some(0), true, &cancel).unwrap();
        assert_eq!(rings.ring_segments.len(), 17);
        assert!((rings.ring_segments.last().unwrap().end - TAU).abs() < 1e-5);
        assert!(directory_map(&index, Some(0), false, &AtomicBool::new(true)).is_err());
    }

    #[test]
    fn maps_use_gdu_allocation_without_counting_link_aliases_again() {
        let export = format!(
            r#"[1,2,{{"progname":"gdu","progver":"{}"}},
             [{{"name":"/fixture","dsize":12288,"items":3}},
              {{"name":"source.txt","dsize":8192,"ino":42,"hlnkc":true}},
              {{"name":"alias.txt","dsize":8192,"ino":42,"hlnkc":true}}]]"#,
            open_gdu::gdu::VERSION
        );
        let mut index = Index::default();
        index
            .ingest(export.as_bytes(), std::path::Path::new("/fixture"))
            .unwrap();
        let cancel = AtomicBool::new(false);
        let map = directory_map(&index, Some(0), true, &cancel).unwrap();
        assert_eq!(map.unallocated, 1);
        assert_eq!(map.tiles.iter().map(|tile| tile.bytes).sum::<u64>(), 12288);
        assert_eq!(map.tiles[0].key, Some(1));
        assert_eq!(map.tiles[1].label, "Folder overhead");
        assert_eq!(map.tiles[1].bytes, 4096);
        assert_eq!(storage_share(4096, 12288), "33.3%");
        assert_eq!(storage_share(1, 1 << 30), "<0.1%");
    }
}
