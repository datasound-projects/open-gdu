//! AppKit owns the status button and transient popover. All callbacks run on its main thread.
use super::{Action, Sample, ScanSummary, capacity_forecast, occupied_day_change, sparkline};
use block2::RcBlock;
use eframe::egui::Context;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Bool, NSObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSAccessibility, NSAppearance, NSAppearanceNameAccessibilityHighContrastDarkAqua,
    NSAppearanceNameDarkAqua, NSBezierPath, NSButton, NSCellImagePosition, NSColor, NSFont,
    NSImage, NSImageView, NSMenuItem, NSPopUpButton, NSPopover, NSPopoverBehavior,
    NSSegmentedControl, NSStatusBar, NSStatusBarButton, NSStatusItem, NSTextAlignment, NSTextField,
    NSVariableStatusItemLength, NSView, NSViewController, NSWorkspace,
};
use objc2_foundation::{NSPoint, NSRect, NSRectEdge, NSSize, NSString};
use open_gdu::model::{MenuBarSettings, MenuIndicator, disk_gb, size, utc_minute};
use open_gdu::workspace::catalog::Module;
use std::cell::{Cell, OnceCell};

const WIDTH: f64 = 366.;
const PAD: f64 = 16.;
const INNER: f64 = WIDTH - 2. * PAD;
const RANGES: [(i64, &str); 3] = [(1, "24h"), (7, "7d"), (30, "30d")];
const ROUTES: [(Action, &str); 9] = [
    (Action::Show, "Overview"),
    (Action::Rescue, "Storage Rescue"),
    (Action::Workspace, "Developer & AI"),
    (Action::Security, "Security Inbox"),
    (Action::Preferences, "Preferences"),
    (Action::Cleanup, "Cleanup"),
    (Action::History, "Scan history"),
    (Action::Hide, "Hide main window"),
    (Action::Quit, "Quit Open-GDU"),
];

fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

struct TargetState {
    ctx: Context,
    action: Cell<Option<Action>>,
    needs_update: Cell<bool>,
    panel: OnceCell<Panel>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = TargetState]
    struct StatusTarget;

    impl StatusTarget {
        #[unsafe(method(toggleStorageMonitor:))]
        fn toggle(&self, sender: &NSStatusBarButton) {
            let state = self.ivars();
            let panel = state.panel.get_or_init(|| Panel::new(self));
            if panel.popover.isShown() {
                panel.popover.close();
            } else {
                state.needs_update.set(true);
                // Re-read the user's contrast preference on each opening, with no background observer.
                let contrast = NSWorkspace::sharedWorkspace().accessibilityDisplayShouldIncreaseContrast();
                let name = unsafe { if contrast { NSAppearanceNameAccessibilityHighContrastDarkAqua } else { NSAppearanceNameDarkAqua } };
                panel.popover.setAppearance(NSAppearance::appearanceNamed(name).as_deref());
                panel.popover.showRelativeToRect_ofView_preferredEdge(sender.bounds(), sender, NSRectEdge::MinY);
                state.ctx.request_repaint();
            }
        }

        #[unsafe(method(changeStorageRange:))]
        fn range(&self, _: &NSSegmentedControl) {
            self.ivars().needs_update.set(true);
            self.ivars().ctx.request_repaint();
        }

        #[unsafe(method(openStorageDestination:))]
        fn route(&self, sender: &AnyObject) {
            // Only our NSButtons and NSMenuItems send this selector; both implement -tag.
            let tag: isize = unsafe { msg_send![sender, tag] };
            if let Some((action,_)) = ROUTES.get(tag as usize) {
                if let Some(panel) = self.ivars().panel.get() { panel.popover.close(); }
                self.ivars().action.set(Some(*action));
                self.ivars().ctx.request_repaint();
            }
        }
    }
);

pub(super) struct Native {
    indicator: Option<Indicator>,
    item: Retained<NSStatusItem>,
    target: Retained<StatusTarget>,
}

impl Native {
    pub(super) fn new(mtm: MainThreadMarker, ctx: &Context) -> Self {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        let object = StatusTarget::alloc(mtm).set_ivars(TargetState {
            ctx: ctx.clone(),
            action: Cell::new(None),
            needs_update: Cell::new(false),
            panel: OnceCell::new(),
        });
        let target: Retained<StatusTarget> = unsafe { msg_send![super(object), init] };
        if let Some(button) = item.button(mtm) {
            // NSControl targets are non-owning. Native retains the target through teardown.
            unsafe {
                button.setTarget(Some(&target));
                button.setAction(Some(sel!(toggleStorageMonitor:)));
            }
        }
        Self {
            item,
            target,
            indicator: None,
        }
    }

    pub(super) fn needs_update(&self) -> bool {
        self.target.ivars().needs_update.get()
    }
    pub(super) fn is_open(&self) -> bool {
        self.target
            .ivars()
            .panel
            .get()
            .is_some_and(|p| p.popover.isShown())
    }
    pub(super) fn take_action(&self) -> Option<Action> {
        self.target.ivars().action.take()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn update(
        &mut self,
        settings: MenuBarSettings,
        sample: Option<&Sample>,
        history: &[Sample],
        summary: Option<&ScanSummary>,
        rescue: Option<(u64, i64)>,
        unread: usize,
        history_write_failed: bool,
    ) {
        let mtm = self.target.mtm();
        let next = Indicator::new(settings, sample);
        if self.indicator.as_ref() != Some(&next)
            && let Some(button) = self.item.button(mtm)
        {
            next.apply(&button);
            self.indicator = Some(next);
        }
        self.target.ivars().needs_update.set(false);
        if let Some(panel) = self
            .target
            .ivars()
            .panel
            .get()
            .filter(|p| p.popover.isShown())
        {
            panel.render(
                settings,
                sample,
                history,
                summary,
                rescue,
                unread,
                history_write_failed,
            );
        }
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        if let Some(panel) = self.target.ivars().panel.get() {
            panel.popover.close();
        }
        if let Some(b) = self.item.button(self.target.mtm()) {
            unsafe {
                b.setTarget(None);
                b.setAction(None);
            }
        }
        NSStatusBar::systemStatusBar().removeStatusItem(&self.item);
    }
}

fn graphic(w: f64, h: f64, draw: impl Fn(NSRect) + 'static) -> Retained<NSImage> {
    let block = RcBlock::new(move |r: NSRect| {
        draw(r);
        Bool::YES
    });
    NSImage::imageWithSize_flipped_drawingHandler(NSSize::new(w, h), false, &block)
}

fn used(s: &Sample) -> Option<(u64, f64)> {
    let free = s.free.filter(|f| *f <= s.total && s.total > 0)?;
    let used = s.total - free;
    Some((used, used as f64 / s.total as f64))
}

fn accent() -> Retained<NSColor> {
    let c = crate::charts::GREEN;
    NSColor::colorWithSRGBRed_green_blue_alpha(
        f64::from(c.r()) / 255.,
        f64::from(c.g()) / 255.,
        f64::from(c.b()) / 255.,
        1.,
    )
}

fn terminal_mark() -> Retained<NSImage> {
    let image = graphic(18., 18., |r| {
        NSColor::blackColor().setStroke();
        let outline = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
            rect(r.origin.x + 1., r.origin.y + 1., 16., 16.),
            3.,
            3.,
        );
        outline.setLineWidth(1.25);
        outline.stroke();
        let path = NSBezierPath::new();
        path.setLineWidth(1.5);
        for (x, y, first) in [
            (4.5, 12., true),
            (8., 9., false),
            (4.5, 6., false),
            (9.5, 5.75, true),
            (13.5, 5.75, false),
        ] {
            let p = NSPoint::new(r.origin.x + x, r.origin.y + y);
            if first {
                path.moveToPoint(p)
            } else {
                path.lineToPoint(p)
            }
        }
        path.stroke();
    });
    image.setTemplate(true);
    image
}

fn bar(w: f64, h: f64, fraction: Option<f64>, template: bool, warning: bool) -> Retained<NSImage> {
    let image = graphic(w, h, move |r| {
        if template {
            NSColor::blackColor()
        } else {
            NSColor::secondaryLabelColor()
        }
        .setStroke();
        let outline = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
            rect(r.origin.x + 0.5, r.origin.y + 0.5, w - 1., h - 1.),
            2.,
            2.,
        );
        outline.setLineWidth(1.);
        outline.stroke();
        if let Some(fraction) = fraction.filter(|f| *f > 0.) {
            let color = if template {
                NSColor::blackColor()
            } else if warning {
                NSColor::systemOrangeColor()
            } else {
                accent()
            };
            color.setFill();
            NSBezierPath::bezierPathWithRect(rect(
                r.origin.x + 1.5,
                r.origin.y + 1.5,
                (w - 3.) * fraction.clamp(0., 1.),
                h - 3.,
            ))
            .fill();
        }
    });
    image.setTemplate(template);
    image
}

#[derive(Debug, PartialEq, Eq)]
struct Indicator {
    title: String,
    description: String,
    low: bool,
    bar_percent: Option<u8>,
}

impl Indicator {
    fn new(settings: MenuBarSettings, sample: Option<&Sample>) -> Self {
        let sample = sample.filter(|s| s.valid());
        let occupied = sample.and_then(used).map(|(_, f)| (100. * f).round() as u8);
        let low = sample.is_some_and(|s| settings.low_space(s.available));
        let title = match settings.indicator {
            MenuIndicator::Available => sample.map(|s| disk_gb(s.available)),
            MenuIndicator::Total => sample.map(|s| disk_gb(s.total)),
            MenuIndicator::UsedPercent => occupied.map(|n| format!("{n}%")),
            MenuIndicator::Bar if occupied.is_none() => None,
            MenuIndicator::Icon | MenuIndicator::Bar => Some(String::new()),
        }
        .unwrap_or_else(|| "—".into());
        let description = sample
            .map(|s| {
                let percent = occupied
                    .map(|n| format!(" · {n}% occupied"))
                    .unwrap_or_default();
                format!(
                    "Open-GDU · {} available of {}{percent}{}",
                    disk_gb(s.available),
                    disk_gb(s.total),
                    if low { " · Low space" } else { "" }
                )
            })
            .unwrap_or_else(|| "Open-GDU · Capacity unavailable".into());
        Self {
            title,
            description,
            low,
            bar_percent: occupied.filter(|_| settings.indicator == MenuIndicator::Bar),
        }
    }
    fn apply(&self, button: &NSStatusBarButton) {
        let image = if let Some(percent) = self.bar_percent {
            Some(bar(
                28.,
                10.,
                Some(f64::from(percent) / 100.),
                true,
                self.low,
            ))
        } else if self.low {
            NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str("exclamationmark.triangle"),
                None,
            )
        } else {
            Some(terminal_mark())
        };
        button.setImagePosition(if self.title.is_empty() {
            NSCellImagePosition::ImageOnly
        } else {
            NSCellImagePosition::ImageLeading
        });
        button.setImage(image.as_deref());
        button.setTitle(&NSString::from_str(&self.title));
        let help = NSString::from_str(&self.description);
        button.setToolTip(Some(&help));
        button.setAccessibilityLabel(Some(&help));
    }
}

// Controls stay attached and keep keyboard focus as readings arrive. Only the data
// views are rebuilt, and only while the popover is visible.
struct Panel {
    popover: Retained<NSPopover>,
    root: Retained<NSView>,
    body: Retained<NSView>,
    range: Retained<NSSegmentedControl>,
    inbox: Retained<NSButton>,
}

impl Panel {
    fn new(target: &StatusTarget) -> Self {
        let mtm = target.mtm();
        let root = NSView::initWithFrame(NSView::alloc(mtm), rect(0., 0., WIDTH, 330.));
        let body = NSView::initWithFrame(NSView::alloc(mtm), root.bounds());
        root.addSubview(&body);
        let range = NSSegmentedControl::new(mtm);
        range.setSegmentCount(3);
        for (i, (_, label)) in RANGES.iter().enumerate() {
            range.setLabel_forSegment(&NSString::from_str(label), i as isize);
            range.setWidth_forSegment(48., i as isize);
        }
        range.setSelectedSegment(0);
        range.setAccessibilityLabel(Some(&NSString::from_str(
            "Available capacity history range",
        )));
        unsafe {
            range.setTarget(Some(target));
            range.setAction(Some(sel!(changeStorageRange:)));
        }
        root.addSubview(&range);
        let slot = (INNER - 8.) / 3.;
        let mut inbox = None;
        for (i, (_, title)) in ROUTES[..5].iter().enumerate() {
            let button = unsafe {
                NSButton::buttonWithTitle_target_action(
                    &NSString::from_str(title),
                    Some(target),
                    Some(sel!(openStorageDestination:)),
                    mtm,
                )
            };
            button.setTag(i as isize);
            button.setFont(Some(&NSFont::systemFontOfSize(12.)));
            button.setFrame(rect(
                PAD + (i % 3) as f64 * (slot + 4.),
                if i < 3 { 40. } else { 12. },
                slot,
                26.,
            ));
            if i == 3 {
                inbox = Some(button.clone());
            }
            root.addSubview(&button);
        }
        let more = NSPopUpButton::initWithFrame_pullsDown(
            NSPopUpButton::alloc(mtm),
            rect(PAD + 2. * (slot + 4.), 12., slot, 26.),
            true,
        );
        more.addItemWithTitle(&NSString::from_str("More"));
        let menu = more.menu().expect("NSPopUpButton creates a menu");
        menu.setAutoenablesItems(false);
        for (i, (_, title)) in ROUTES.iter().enumerate().skip(5) {
            let item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    NSMenuItem::alloc(mtm),
                    &NSString::from_str(title),
                    Some(sel!(openStorageDestination:)),
                    &NSString::from_str(""),
                )
            };
            item.setTag(i as isize);
            unsafe {
                item.setTarget(Some(target));
            }
            menu.addItem(&item);
        }
        root.addSubview(&more);
        let controller = NSViewController::new(mtm);
        controller.setView(&root);
        let popover = NSPopover::new(mtm);
        popover.setBehavior(NSPopoverBehavior::Transient);
        popover.setContentViewController(Some(&controller));
        popover.setContentSize(root.frame().size);
        Self {
            popover,
            root,
            body,
            range,
            inbox: inbox.unwrap(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render(
        &self,
        settings: MenuBarSettings,
        sample: Option<&Sample>,
        history: &[Sample],
        summary: Option<&ScanSummary>,
        rescue: Option<(u64, i64)>,
        unread: usize,
        history_write_failed: bool,
    ) {
        let mtm = self.root.mtm();
        for child in self.body.subviews().to_vec() {
            child.removeFromSuperview();
        }
        let text = |content: &str, x: f64, y: f64, w: f64, font: f64, bold: bool, right: bool| {
            let f = NSTextField::labelWithString(&NSString::from_str(content), mtm);
            let typeface = if bold {
                NSFont::boldSystemFontOfSize(font)
            } else {
                NSFont::systemFontOfSize(font)
            };
            f.setFont(Some(&typeface));
            let color = if font < 12.5 {
                NSColor::secondaryLabelColor()
            } else {
                NSColor::labelColor()
            };
            f.setTextColor(Some(&color));
            if right {
                f.setAlignment(NSTextAlignment::Right);
            }
            f.setFrame(rect(x, y, w, font + 6.));
            f.setToolTip(Some(&NSString::from_str(content)));
            self.body.addSubview(&f);
            f
        };
        let caption = |content: &str, y: f64| text(content, PAD, y, INNER, 12., false, false);
        let detail = |content: &str, y: f64| text(content, PAD, y, INNER, 11., false, false);
        let image = |img: Retained<NSImage>, frame: NSRect, hint: &str| {
            let v = NSImageView::initWithFrame(NSImageView::alloc(mtm), frame);
            v.setImage(Some(&img));
            v.setToolTip(Some(&NSString::from_str(hint)));
            v.setAccessibilityLabel(Some(&NSString::from_str(hint)));
            self.body.addSubview(&v);
        };
        let inbox = if unread > 0 {
            format!("Inbox ({unread})")
        } else {
            "Security Inbox".into()
        };
        self.inbox.setTitle(&NSString::from_str(&inbox));
        self.inbox
            .setAccessibilityLabel(Some(&NSString::from_str(&format!(
                "Security Inbox, {unread} unread"
            ))));
        let mut y = 74.;
        if let Some((bytes, when)) = rescue {
            detail(
                &format!("Rescue plan up to {} · {}", size(bytes), utc_minute(when)),
                y,
            );
            y += 17.;
        }
        if let Some(scan) = summary {
            if let Some(since) = scan.growth_from
                && let Some((name, bytes)) = scan.growing.first()
            {
                let row = detail(&format!("Largest growth · {name}  +{}", size(*bytes)), y);
                let mut evidence = format!("Growth since {}", utc_minute(since));
                for (name, bytes) in &scan.growing {
                    evidence.push_str(&format!("\n{name}  +{}", size(*bytes)));
                }
                let help = NSString::from_str(&evidence);
                row.setToolTip(Some(&help));
                row.setAccessibilityHelp(Some(&help));
                y += 17.;
            }
            let mut rows = Module::ALL.map(|module| (module, scan.allocated[module as usize]));
            rows.sort_by_key(|row| std::cmp::Reverse(row.1));
            if rows[0].1 == 0 {
                caption("No developer storage identified in this scan", y);
                y += 22.;
            } else {
                for (module, bytes) in rows.iter().rev().filter(|(_, b)| *b > 0) {
                    let description = format!("{} · {}", module.label(), size(*bytes));
                    text(module.label(), PAD, y, 128., 12., false, false);
                    image(
                        bar(
                            109.,
                            6.,
                            Some(*bytes as f64 / rows[0].1 as f64),
                            false,
                            false,
                        ),
                        rect(PAD + 132., y + 6., 109., 6.),
                        &description,
                    );
                    text(&size(*bytes), PAD + 243., y, INNER - 243., 12., false, true);
                    y += 20.;
                }
            }
            detail(
                &format!(
                    "GDU scan · {}{}",
                    utc_minute(scan.measured_at),
                    if scan.complete { "" } else { " · partial" }
                ),
                y,
            );
            y += 17.;
        } else {
            caption("Run a GDU scan to see workspace sizes.", y);
            y += 21.;
        }
        text("Developer & AI", PAD, y, INNER, 14., true, false);
        y += 33.;
        let days = RANGES
            .get(self.range.selectedSegment() as usize)
            .unwrap_or(&RANGES[0])
            .0;
        if history_write_failed {
            caption("Capacity history could not be read or saved.", y);
            y += 17.;
        }
        if let Some(s) = sample {
            let forecast = capacity_forecast(history, s).map(|forecast| {
                format!(
                    "Available space may run out in {:.0}–{:.0} days",
                    forecast.earliest_days.floor(),
                    forecast.latest_days.ceil()
                )
            });
            if let Some(forecast) = forecast {
                caption(&forecast, y);
                y += 17.;
            }
            if let Some(change) = occupied_day_change(history, s) {
                caption(
                    &format!(
                        "Occupied change · {}{} in 24h",
                        if change < 0 { "−" } else { "+" },
                        size(change.unsigned_abs() as u64)
                    ),
                    y,
                );
                y += 17.;
            }
            let points = sparkline(history, s, days);
            if points.len() > 1 {
                let min = points.iter().map(|p| p.1).min().unwrap();
                let max = points.iter().map(|p| p.1).max().unwrap();
                let hint = format!(
                    "Available capacity over {days} days · {} to {}",
                    disk_gb(min),
                    disk_gb(max)
                );
                detail(&format!("{} – {} available", disk_gb(min), disk_gb(max)), y);
                y += 19.;
                image(
                    history_image(points, s.time, days, min, max),
                    rect(PAD, y, INNER, 44.),
                    &hint,
                );
                y += 50.;
            } else {
                caption("Waiting for more capacity readings.", y);
                y += 23.;
            }
        } else {
            caption("Capacity history is unavailable.", y);
            y += 23.;
        }
        self.range
            .setFrame(rect(WIDTH - PAD - 152., y - 2., 152., 24.));
        text("Available history", PAD, y, INNER - 160., 14., true, false);
        y += 38.;
        if let Some(s) = sample {
            let value = used(s);
            let low = settings.low_space(s.available);
            if low {
                text(
                    &format!(
                        "Low space · warning at {} GiB",
                        settings.warning_gib.clamp(1, 4096)
                    ),
                    PAD,
                    y,
                    INNER,
                    12.,
                    true,
                    false,
                );
                y += 19.;
            }
            detail(&format!("Measured {}", utc_minute(s.time)), y);
            y += 21.;
            let info = value
                .map(|(b, f)| format!("{} occupied ({:.1}%)", disk_gb(b), 100. * f))
                .unwrap_or_else(|| "Occupied unavailable".into());
            text(&info, PAD, y, INNER * 0.65, 12., false, false);
            text(
                &format!("{} total", disk_gb(s.total)),
                PAD + INNER * 0.65,
                y,
                INNER * 0.35,
                12.,
                false,
                true,
            );
            y += 20.;
            if let Some((_, f)) = value {
                image(
                    bar(INNER, 8., Some(f), false, low),
                    rect(PAD, y, INNER, 8.),
                    &info,
                );
                y += 14.;
            }
            text(
                &format!("{} available", disk_gb(s.available)),
                PAD,
                y,
                INNER,
                23.,
                true,
                false,
            );
            y += 30.;
        } else {
            text("Capacity unavailable", PAD, y, INNER, 18., true, false);
            y += 30.;
        }
        text("Open-GDU  ·  Startup disk", PAD, y, INNER, 13., true, false);
        let sz = NSSize::new(WIDTH, y + 35.);
        if self.popover.contentSize() != sz {
            self.body.setFrameSize(sz);
            self.root.setFrameSize(sz);
            self.popover.setContentSize(sz);
        }
    }
}

fn history_image(
    points: Vec<(i64, u64)>,
    end: i64,
    days: i64,
    min: u64,
    max: u64,
) -> Retained<NSImage> {
    let span = days * 86_400;
    let start = end.saturating_sub(span);
    graphic(INNER, 44., move |r| {
        accent().setStroke();
        accent().setFill();
        let path = NSBezierPath::new();
        let markers = NSBezierPath::new();
        path.setLineWidth(1.75);
        let mut previous: Option<i64> = None;
        for &(time, bytes) in &points {
            let x = (time - start) as f64 / span as f64;
            let y = if max == min {
                0.5
            } else {
                (bytes - min) as f64 / (max - min) as f64
            };
            let p = NSPoint::new(
                r.origin.x + 2. + x * (INNER - 4.),
                r.origin.y + 2. + y * 40.,
            );
            if previous.is_none_or(|t| time - t > if days == 1 { 6 * 3600 } else { 12 * 3600 }) {
                path.moveToPoint(p);
            } else {
                path.lineToPoint(p);
            }
            markers.appendBezierPathWithOvalInRect(rect(p.x - 1., p.y - 1., 2., 2.));
            previous = Some(time);
        }
        markers.fill();
        path.stroke();
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn indicators_distinguish_occupied_available_and_unknown() {
        let sample = Sample {
            time: 1,
            uuid: [1; 16],
            total: 100_000_000_000,
            available: 17_000_000_000,
            free: Some(20_000_000_000),
        };
        let project = |indicator, s| {
            Indicator::new(
                MenuBarSettings {
                    indicator,
                    ..Default::default()
                },
                s,
            )
        };
        assert_eq!(
            project(MenuIndicator::Available, Some(&sample)).title,
            disk_gb(sample.available)
        );
        assert_eq!(
            project(MenuIndicator::Total, Some(&sample)).title,
            disk_gb(sample.total)
        );
        assert_eq!(
            project(MenuIndicator::Bar, Some(&sample)).bar_percent,
            Some(80)
        );
        assert_eq!(
            project(MenuIndicator::UsedPercent, Some(&sample)).title,
            "80%"
        );
        assert!(project(MenuIndicator::Icon, Some(&sample)).title.is_empty());
        let unknown = Sample {
            free: None,
            ..sample
        };
        assert_eq!(project(MenuIndicator::Bar, Some(&unknown)).title, "—");
        assert_eq!(project(MenuIndicator::UsedPercent, None).title, "—");
        assert!(
            project(MenuIndicator::Available, Some(&unknown))
                .description
                .contains("available")
        );
    }
}
