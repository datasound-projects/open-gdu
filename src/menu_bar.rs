//! Native AppKit menu and low-frequency capacity sampling, independent of GDU.
use crate::app::Job;
use eframe::egui::{Context, ViewportCommand};
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyClass, AnyObject, Bool, NSObject, Sel},
    sel,
};
use objc2_app_kit::{
    NSApplication, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSError, NSString};
use open_gdu::{
    growth, history,
    model::{MenuBarSettings, disk_gb, now, size},
    workspace::catalog::Module,
};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    path::Path,
    time::{Duration, Instant},
};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
const HISTORY_INTERVAL: i64 = 15 * 60;
const HISTORY_LIMIT: usize = 193;
const HISTORY_FILE: &str = "menu-capacity.json";
const DAY: i64 = 24 * 60 * 60;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Sample {
    time: i64,
    uuid: [u8; 16],
    total: u64,
    available: u64,
    #[serde(default)]
    free: Option<u64>,
}

impl Sample {
    fn current() -> Option<Self> {
        let volume = growth::volume(Path::new(growth::STARTUP_DATA_MOUNT))?;
        Some(Self::from_volume(now(), &volume))
    }
    fn from_volume(time: i64, volume: &growth::Volume) -> Self {
        Self {
            time,
            uuid: volume.uuid,
            total: volume.total,
            available: volume.available,
            free: volume.free,
        }
    }

    fn same_volume(&self, other: &Self) -> bool {
        self.uuid == other.uuid && self.total == other.total
    }

    fn valid(&self) -> bool {
        self.time > 0 && self.total > 0 && self.available <= self.total && self.uuid != [0; 16]
    }
}

fn record(samples: &mut Vec<Sample>, current: &Sample) -> bool {
    samples.retain(|sample| {
        sample.valid()
            && (current.time.saturating_sub(2 * DAY)..=current.time).contains(&sample.time)
    });
    samples.sort_unstable_by_key(|s| s.time);
    // Old releases sampled both members of the startup volume group. Retain
    // earlier observations until expiry, but only compare the same volume.
    let append = samples
        .iter()
        .rev()
        .find(|sample| sample.same_volume(current))
        .is_none_or(|s| current.time - s.time >= HISTORY_INTERVAL);
    if append {
        samples.push(current.clone());
    }
    samples.drain(..samples.len().saturating_sub(HISTORY_LIMIT));
    append
}

fn day_change(samples: &[Sample], current: &Sample) -> Option<i128> {
    let target = current.time.checked_sub(DAY)?;
    let baseline = samples
        .iter()
        .filter(|sample| sample.same_volume(current) && sample.valid())
        .min_by_key(|sample| sample.time.abs_diff(target))?;
    (baseline.time.abs_diff(target) <= HISTORY_INTERVAL as u64 * 2)
        .then(|| i128::from(current.available) - i128::from(baseline.available))
}

#[derive(Default)]
struct CapacityUpdate {
    sample: Option<Sample>,
    history: Vec<Sample>,
    history_write_failed: Option<bool>,
}

fn update_capacity(
    sample: Option<Sample>,
    mut history: Vec<Sample>,
    retry_write: bool,
    save: impl FnOnce(&[Sample]) -> anyhow::Result<()>,
) -> CapacityUpdate {
    let history_write_failed = sample
        .as_ref()
        .filter(|sample| record(&mut history, sample) || retry_write)
        .map(|_| save(&history).is_err());
    CapacityUpdate {
        sample,
        history,
        history_write_failed,
    }
}

#[derive(Clone, Default)]
pub struct ScanSummary {
    pub measured_at: i64,
    pub complete: bool,
    pub allocated: [u64; 5],
    pub growing: Vec<(String, u64)>,
    pub growth_from: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Show,
    Hide,
    Preferences,
    Cleanup,
    History,
    Workspace,
    Rescue,
    Security,
    Quit,
}

struct TargetState {
    action: Cell<Option<Action>>,
    ctx: Context,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = TargetState]
    struct StatusTarget;

    impl StatusTarget {
        #[unsafe(method(showStorage:))]
        fn show(&self, _: &AnyObject) { self.send(Action::Show); }
        #[unsafe(method(hideStorage:))]
        fn hide(&self, _: &AnyObject) { self.send(Action::Hide); }
        #[unsafe(method(showStoragePreferences:))]
        fn preferences(&self, _: &AnyObject) { self.send(Action::Preferences); }
        #[unsafe(method(showCleanup:))]
        fn cleanup(&self, _: &AnyObject) { self.send(Action::Cleanup); }
        #[unsafe(method(showScanHistory:))]
        fn history(&self, _: &AnyObject) { self.send(Action::History); }
        #[unsafe(method(showDeveloperStorage:))]
        fn workspace(&self, _: &AnyObject) { self.send(Action::Workspace); }
        #[unsafe(method(showStorageRescue:))]
        fn rescue(&self, _: &AnyObject) { self.send(Action::Rescue); }
        #[unsafe(method(showSecurityInbox:))]
        fn security(&self, _: &AnyObject) { self.send(Action::Security); }
        #[unsafe(method(quitStorage:))]
        fn quit(&self, _: &AnyObject) { self.send(Action::Quit); }
    }
);

impl StatusTarget {
    fn new(mtm: MainThreadMarker, ctx: Context) -> Retained<Self> {
        let object = Self::alloc(mtm).set_ivars(TargetState {
            action: Cell::new(None),
            ctx,
        });
        unsafe { msg_send![super(object), init] }
    }

    fn send(&self, action: Action) {
        self.ivars().action.set(Some(action));
        self.ivars().ctx.request_repaint();
    }
}

struct Native {
    item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
    target: Retained<StatusTarget>,
    rows: Vec<Retained<NSMenuItem>>,
    inbox: Retained<NSMenuItem>,
}

impl Native {
    fn new(mtm: MainThreadMarker, ctx: &Context) -> Self {
        let system = NSStatusBar::systemStatusBar();
        let item = system.statusItemWithLength(NSVariableStatusItemLength);
        let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Open-GDU"));
        menu.setAutoenablesItems(false);
        let target = StatusTarget::new(mtm, ctx.clone());
        let mut inbox = None;
        for (title, selector) in [
            ("Storage overview", sel!(showStorage:)),
            ("Cleanup", sel!(showCleanup:)),
            ("Scan history", sel!(showScanHistory:)),
            ("Storage Rescue", sel!(showStorageRescue:)),
            ("Developer & AI storage", sel!(showDeveloperStorage:)),
            ("Security Inbox", sel!(showSecurityInbox:)),
            ("Monitor preferences…", sel!(showStoragePreferences:)),
            ("Hide main window", sel!(hideStorage:)),
            ("Quit Open-GDU", sel!(quitStorage:)),
        ] {
            let row = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    NSMenuItem::alloc(mtm),
                    &NSString::from_str(title),
                    Some(selector),
                    &NSString::from_str(""),
                )
            };
            // NSMenuItem uses a non-owning target. Native retains it alongside the menu.
            unsafe { row.setTarget(Some(&target)) };
            if selector == sel!(showSecurityInbox:) {
                inbox = Some(row.clone());
            }
            menu.addItem(&row);
        }
        menu.insertItem_atIndex(&NSMenuItem::separatorItem(mtm), 0);
        item.setMenu(Some(&menu));
        Self {
            item,
            menu,
            target,
            rows: Vec::new(),
            inbox: inbox.expect("inbox menu item"),
        }
    }

    fn update(&mut self, mtm: MainThreadMarker, title: &str, rows: &[String], unread: usize) {
        let inbox = if unread > 0 {
            format!("Security Inbox · {unread} unread")
        } else {
            "Security Inbox".into()
        };
        self.inbox.setTitle(&NSString::from_str(&inbox));
        if let Some(button) = self.item.button(mtm) {
            button.setTitle(&NSString::from_str(title));
            button.setToolTip(Some(&NSString::from_str("Open-GDU storage monitor")));
        }
        while self.rows.len() > rows.len() {
            self.menu.removeItem(&self.rows.pop().expect("row exists"));
        }
        for (i, title) in rows.iter().enumerate() {
            let title = NSString::from_str(title);
            if let Some(row) = self.rows.get(i) {
                row.setTitle(&title);
            } else {
                let row = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        NSMenuItem::alloc(mtm),
                        &title,
                        None::<Sel>,
                        &NSString::from_str(""),
                    )
                };
                row.setEnabled(false);
                self.menu.insertItem_atIndex(&row, i as isize);
                self.rows.push(row);
            }
        }
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        self.item.setMenu(None);
        NSStatusBar::systemStatusBar().removeStatusItem(&self.item);
    }
}

#[derive(Default)]
pub struct Monitor {
    native: Option<Native>,
    lease: Option<std::sync::Arc<std::fs::File>>,
    pub monitor_error: String,
    sample: Option<Sample>,
    history: Vec<Sample>,
    job: Option<Job<CapacityUpdate>>,
    history_write_failed: bool,
    next_sample: Option<Instant>,
    summary: Option<ScanSummary>,
    rescue: Option<(u64, i64)>,
    needs_refresh: bool,
    threshold: u16,
    unread: usize,
    pub hidden: bool,
    pub quitting: bool,
    pub login_error: String,
}

impl Monitor {
    pub fn summary(&mut self, summary: Option<ScanSummary>) {
        self.summary = summary;
        self.needs_refresh = true;
    }

    pub fn rescue(&mut self, summary: Option<(u64, i64)>) {
        if self.rescue != summary {
            self.rescue = summary;
            self.needs_refresh = true;
        }
    }

    pub fn security_unread(&mut self, count: usize) {
        if self.unread != count {
            self.unread = count;
            self.needs_refresh = true;
        }
    }

    pub fn attached(&self) -> bool {
        self.native.is_some()
    }

    pub fn tick(
        &mut self,
        ctx: &Context,
        settings: MenuBarSettings,
        monitor: Option<&crate::live_capacity::Monitor>,
    ) -> Option<Action> {
        let mtm = MainThreadMarker::new()?;
        if !settings.enabled {
            self.native = None;
            self.job = None;
            self.lease = None;
            self.next_sample = None;
            self.monitor_error.clear();
            self.history_write_failed = false;
            self.sample = None;
            self.history.clear();
            if self.hidden {
                self.hidden = false;
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            }
            return None;
        }
        if self.native.is_none() {
            if let Some(deadline) = self.next_sample
                && let Some(wait) = deadline.checked_duration_since(Instant::now())
            {
                ctx.request_repaint_after(wait);
                return None;
            }
            match history::try_menu_lock() {
                Ok(Some(lease)) => {
                    self.lease = Some(std::sync::Arc::new(lease));
                    self.native = Some(Native::new(mtm, ctx));
                    self.monitor_error.clear();
                    self.next_sample = None;
                    self.needs_refresh = true;
                }
                result => {
                    self.monitor_error = if result.is_ok() {
                        "Another Open-GDU window owns the menu bar monitor."
                    } else {
                        "Menu bar monitoring is unavailable. Check local app data access."
                    }
                    .into();
                    let retry = Duration::from_secs(15);
                    self.next_sample = Some(Instant::now() + retry);
                    ctx.request_repaint_after(retry);
                    return None;
                }
            }
        }
        if let Some(result) = self.job.as_mut().and_then(Job::poll) {
            self.job = None;
            let update = result.unwrap_or_default();
            self.sample = update.sample;
            self.history = update.history;
            if let Some(failed) = update.history_write_failed {
                self.history_write_failed = failed;
            }
            self.needs_refresh = true;
        }
        let live = monitor.and_then(|m| m.startup_sample());
        if let Some((at, volume)) = &live
            && self.sample.as_ref().is_none_or(|old| {
                old.time <= *at
                    && (old.uuid != volume.uuid
                        || old.available != volume.available
                        || old.total != volume.total
                        || old.free != volume.free)
            })
        {
            self.sample = Some(Sample::from_volume(*at, volume));
            self.needs_refresh = true;
        }
        let clock = Instant::now();
        if let Some(next) = self.next_sample
            && clock < next
        {
            ctx.request_repaint_after(next - clock);
        }
        if self.job.is_none() && self.next_sample.is_none_or(|next| clock >= next) {
            self.next_sample = Some(clock + SAMPLE_INTERVAL);
            ctx.request_repaint_after(SAMPLE_INTERVAL);
            let shared = live
                .filter(|(at, _)| now().abs_diff(*at) <= SAMPLE_INTERVAL.as_secs())
                .map(|(at, volume)| Sample::from_volume(at, &volume));
            let previous = std::mem::take(&mut self.history);
            let retry_write = self.history_write_failed;
            let lease = self.lease.clone().expect("attached monitor holds a lease");
            self.job = Some(Job::spawn(
                ctx,
                "Updating menu bar capacity",
                move |cancel, _| {
                    let _lease = lease;
                    let samples = if previous.is_empty() {
                        history::read_bounded(HISTORY_FILE, 64 * 1024)
                    } else {
                        previous
                    };
                    Ok(update_capacity(
                        shared.or_else(Sample::current),
                        samples,
                        retry_write,
                        |samples| {
                            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                                return Ok(());
                            }
                            history::write(HISTORY_FILE, &samples)
                        },
                    ))
                },
            ));
        }
        let native = self.native.as_mut().expect("menu established");
        let threshold = settings.warning_gib.clamp(1, 4096);
        if self.needs_refresh || self.threshold != threshold {
            self.threshold = threshold;
            self.needs_refresh = false;
            let mut rows = Vec::new();
            let title = if let Some(sample) = &self.sample {
                let low = settings.low_space(sample.available);
                rows.push(format!(
                    "Startup disk · {} available · {} total",
                    disk_gb(sample.available),
                    disk_gb(sample.total)
                ));
                if let Some(free) = sample.free
                    && sample.total > 0
                {
                    let occupied = sample.total.saturating_sub(free);
                    rows.push(format!(
                        "{} occupied · {:.1}% of capacity",
                        disk_gb(occupied),
                        100.0 * occupied as f64 / sample.total as f64
                    ));
                }
                if let Some(free) = sample.free
                    && free != sample.available
                {
                    rows.push(format!("{} physically free", disk_gb(free)));
                }
                if low {
                    rows.push(format!("Low space · threshold {threshold} GiB"));
                }
                if let Some(delta) = day_change(&self.history, sample) {
                    rows.push(format!(
                        "Available change over ~24 h · {}{}",
                        if delta < 0 { "−" } else { "+" },
                        size(delta.unsigned_abs() as u64)
                    ));
                } else {
                    rows.push("~24 h change · insufficient samples".into());
                }
                rows.push(format!(
                    "Capacity sampled {}",
                    open_gdu::model::utc_minute(sample.time)
                ));
                format!(
                    "{} {}",
                    if low { "⚠ GDU" } else { "GDU" },
                    disk_gb(sample.available)
                )
            } else {
                rows.push("Volume capacity unavailable".into());
                "GDU —".into()
            };
            if self.history_write_failed {
                rows.push("Capacity history could not be saved this session".into());
            }
            if let Some(summary) = &self.summary {
                rows.push(format!(
                    "GDU scan {}{}",
                    open_gdu::model::utc_minute(summary.measured_at),
                    if summary.complete { "" } else { " · partial" }
                ));
                for module in Module::ALL {
                    let bytes = summary.allocated[module as usize];
                    if bytes > 0 {
                        rows.push(format!("{} · {}", module.label(), size(bytes)));
                    }
                }
                if let Some(since) = summary.growth_from {
                    rows.push(format!(
                        "Largest verified growth since {}",
                        open_gdu::model::utc_minute(since)
                    ));
                    rows.extend(
                        summary
                            .growing
                            .iter()
                            .map(|(name, bytes)| format!("{name} · +{}", size(*bytes))),
                    );
                } else {
                    rows.push("Growth needs a comparable saved GDU scan".into());
                }
            } else {
                rows.push("Workspace breakdown needs a current GDU scan".into());
            }
            if let Some((bytes, when)) = self.rescue {
                rows.push(format!(
                    "Rescue plan · up to {} · {}",
                    size(bytes),
                    open_gdu::model::utc_minute(when)
                ));
            }
            native.update(mtm, &title, &rows, self.unread);
        }
        native.target.ivars().action.take()
    }

    pub fn reveal(&mut self, ctx: &Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        if let Some(mtm) = MainThreadMarker::new() {
            #[allow(deprecated)]
            NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
        }
    }

    pub fn hide(&mut self, ctx: &Context) {
        self.hidden = true;
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
    }
}

#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

fn login_service() -> Option<Retained<AnyObject>> {
    // Registration is an explicit user action for a real app bundle. Developers
    // and test profiles never register a Cargo executable or a test fixture.
    if std::env::var_os("OPEN_GDU_DATA").is_some() {
        return None;
    }
    let bundle = std::env::current_exe().ok()?;
    let bundle = bundle.parent()?.parent()?.parent()?;
    if bundle.extension().is_none_or(|e| e != "app") {
        return None;
    }
    let class = AnyClass::get(c"SMAppService")?;
    unsafe { msg_send![class, mainAppService] }
}

pub fn login_status() -> Option<isize> {
    let service = login_service()?;
    Some(unsafe { msg_send![&*service, status] })
}

pub fn set_login(enabled: bool) -> Result<(), String> {
    let service = login_service().ok_or("Login items require the installed macOS bundle.")?;
    let mut error: *mut NSError = std::ptr::null_mut();
    let success: Bool = unsafe {
        if enabled {
            msg_send![&*service, registerAndReturnError: &mut error]
        } else {
            msg_send![&*service, unregisterAndReturnError: &mut error]
        }
    };
    if success.as_bool() {
        Ok(())
    } else {
        Err(unsafe { error.as_ref() }.map_or_else(
            || "macOS rejected the login item.".into(),
            |e| e.localizedDescription().to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(time: i64, available: u64) -> Sample {
        Sample {
            time,
            available,
            free: Some(available),
            total: 100,
            uuid: [1; 16],
        }
    }

    #[test]
    fn history_write_failure_keeps_live_capacity_and_in_memory_history() {
        let noon = DAY * 3;
        let update = update_capacity(
            Some(sample(noon, 22)),
            vec![sample(noon - DAY, 42)],
            false,
            |_| anyhow::bail!("synthetic persistence failure"),
        );
        let current = update.sample.unwrap();
        assert_eq!(current.available, 22);
        assert_eq!(update.history_write_failed, Some(true));
        assert_eq!(day_change(&update.history, &current), Some(-20));
        let retry = update_capacity(Some(sample(noon + 60, 21)), update.history, true, |rows| {
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[1].available, 22);
            Ok(())
        });
        assert_eq!(retry.history_write_failed, Some(false));
    }

    #[test]
    fn history_is_bounded_and_cannot_compare_other_volumes() {
        let noon = DAY * 3;
        let mut samples = vec![sample(noon - 3 * DAY, 10), sample(noon - DAY, 42)];
        assert!(record(&mut samples, &sample(noon, 22)));
        assert!(!record(&mut samples, &sample(noon + 60, 21)));
        assert_eq!(samples.len(), 2);
        assert_eq!(day_change(&samples, &sample(noon, 22)), Some(-20));
        let other = Sample {
            uuid: [2; 16],
            ..sample(noon, 88)
        };
        assert_eq!(day_change(&samples, &other), None);
        assert!(record(&mut samples, &other));
        assert_eq!(samples.len(), 3);
        assert_eq!(day_change(&samples, &sample(noon, 22)), Some(-20));
        assert_eq!(day_change(&samples, &other), None);
        assert_eq!(day_change(&samples, &sample(noon + DAY / 2, 22)), None);
    }
}
