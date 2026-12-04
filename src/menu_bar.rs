//! Native AppKit menu and low-frequency capacity sampling, independent of GDU.
use crate::app::Job;
use eframe::egui::{Context, ViewportCommand};
use objc2::{
    MainThreadMarker, msg_send,
    rc::Retained,
    runtime::{AnyClass, AnyObject, Bool},
};
use objc2_app_kit::NSApplication;
use objc2_foundation::NSError;
use open_gdu::{history, model::MenuBarSettings};
use std::time::{Duration, Instant};

mod alerts;
mod capacity;
pub(crate) use capacity::HISTORY_INTERVAL;
use capacity::{
    HISTORY_FILE, HISTORY_MAX_BYTES, Sample, capacity_forecast, occupied_day_change, record,
    sparkline,
};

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

mod popover;
use popover::Native;

#[derive(Default)]
pub struct Monitor {
    native: Option<Native>,
    lease: Option<std::sync::Arc<std::fs::File>>,
    pub monitor_error: String,
    sample: Option<Sample>,
    history: Vec<Sample>,
    io: Option<Job<Option<Vec<Sample>>>>,
    loaded: bool,
    dirty: bool,
    alerts: alerts::AlertState,
    alerts_allowed: bool,
    history_write_failed: bool,
    retry_at: Option<Instant>,
    summary: Option<ScanSummary>,
    rescue: Option<(u64, i64)>,
    needs_refresh: bool,
    settings: Option<MenuBarSettings>,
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

    pub fn popover_open(&self) -> bool {
        self.native.as_ref().is_some_and(Native::is_open)
    }

    pub fn tick(
        &mut self,
        ctx: &Context,
        settings: MenuBarSettings,
        monitor: Option<&crate::live_capacity::Monitor>,
        notifications: Option<&crate::security_notifications::Notifications>,
    ) -> Option<Action> {
        let mtm = MainThreadMarker::new()?;
        if !settings.enabled {
            if self.attached() {
                if let Some(monitor) = monitor {
                    monitor.watch_startup(false);
                }
                self.alerts = Default::default();
                self.alerts_allowed = false;
                self.loaded = false;
                self.dirty = false;
                self.settings = None;
            }
            self.native = None;
            self.io = None;
            self.lease = None;
            self.retry_at = None;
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
            if let Some(deadline) = self.retry_at
                && let Some(wait) = deadline.checked_duration_since(Instant::now())
            {
                ctx.request_repaint_after(wait);
                return None;
            }
            match history::try_menu_lock() {
                Ok(Some(lease)) => {
                    self.lease = Some(std::sync::Arc::new(lease));
                    self.native = Some(Native::new(mtm, ctx));
                    if let Some(monitor) = monitor {
                        monitor.watch_startup(true);
                    }
                    self.monitor_error.clear();
                    self.retry_at = None;
                    self.needs_refresh = true;
                }
                result => {
                    self.monitor_error = if result.is_ok() {
                        "Another Open-GDU window owns the menu bar monitor."
                    } else {
                        "Menu bar monitoring is unavailable. Check local app data access."
                    }
                    .into();
                    let retry = Duration::from_secs(60);
                    self.retry_at = Some(Instant::now() + retry);
                    ctx.request_repaint_after(retry);
                    return None;
                }
            }
        }
        let history_changed = if let Some(result) = self.io.as_mut().and_then(Job::poll) {
            self.io = None;
            let changed = self.finish_history_io(result);
            if let Some(retry) = self.retry_at {
                ctx.request_repaint_after(retry.saturating_duration_since(Instant::now()));
            }
            changed
        } else {
            false
        };

        let sample = monitor
            .and_then(|m| m.startup_sample())
            .map(|(at, volume)| Sample::from_volume(at, &volume));
        let sample_changed = sample != self.sample;
        let settings_changed = self.settings != Some(settings);
        self.sample = sample;
        if let Some(sample) = &self.sample {
            if self.loaded && (sample_changed || history_changed) {
                self.dirty |= record(&mut self.history, sample);
            }
            let allowed = (settings.notify_growth || settings.notify_low_space)
                && notifications.is_some_and(|n| n.allowed());
            if settings_changed
                || allowed && (sample_changed || history_changed || !self.alerts_allowed)
            {
                self.alerts.observe(
                    settings,
                    sample,
                    settings
                        .notify_growth
                        .then(|| occupied_day_change(&self.history, sample))
                        .flatten(),
                    notifications,
                );
            }
            self.alerts_allowed = allowed;
        }

        if self.io.is_none()
            && (!self.loaded || self.dirty)
            && self.retry_at.is_none_or(|t| Instant::now() >= t)
        {
            self.retry_at = None;
            let lease = self.lease.clone().expect("attached monitor owns history");
            let save = self.loaded.then(|| self.history.clone());
            self.dirty = false;
            self.io = Some(Job::spawn(ctx, "Menu bar history", move |_, _| {
                let _lease = lease;
                match save {
                    Some(rows) => history::write(HISTORY_FILE, &rows).map(|_| None),
                    None => history::try_read_bounded(HISTORY_FILE, HISTORY_MAX_BYTES).map(Some),
                }
                .map_err(|error| error.to_string())
            }));
        }
        let native = self.native.as_mut().expect("menu established");
        let view_changed = native.needs_update();
        if view_changed
            && self
                .sample
                .as_ref()
                .is_none_or(|s| open_gdu::model::now().abs_diff(s.time) >= 30)
            && let Some(monitor) = monitor
        {
            monitor.refresh();
        }
        if self.needs_refresh || view_changed || sample_changed || settings_changed {
            self.settings = Some(settings);
            self.needs_refresh = false;
            native.update(
                settings,
                self.sample.as_ref(),
                &self.history,
                self.summary.as_ref(),
                self.rescue,
                self.unread,
                self.history_write_failed,
            );
        }
        native.take_action()
    }

    fn finish_history_io(&mut self, result: Result<Option<Vec<Sample>>, String>) -> bool {
        self.history_write_failed = result.is_err();
        self.needs_refresh = true;
        match result {
            Ok(Some(samples)) => {
                self.history = samples;
                self.loaded = true;
                true
            }
            Ok(None) => false,
            Err(_) => {
                self.dirty = self.loaded;
                self.retry_at = Some(Instant::now() + Duration::from_secs(60));
                false
            }
        }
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
mod persistence_tests {
    use super::*;

    #[test]
    fn unreadable_history_is_never_replaced_and_failed_saves_keep_observations() {
        let mut monitor = Monitor::default();
        assert!(!monitor.finish_history_io(Err("unreadable".into())));
        assert!(!monitor.loaded && !monitor.dirty && monitor.history_write_failed);
        let sample = Sample {
            time: 123,
            uuid: [1; 16],
            total: 100,
            available: 20,
            free: Some(25),
        };
        assert!(monitor.finish_history_io(Ok(Some(vec![sample.clone()]))));
        monitor.sample = Some(sample.clone());
        assert!(!monitor.finish_history_io(Err("disk full".into())));
        assert!(monitor.dirty && monitor.history_write_failed && monitor.retry_at.is_some());
        assert_eq!(monitor.history, std::slice::from_ref(&sample));
        assert_eq!(monitor.sample, Some(sample));
        assert!(!monitor.finish_history_io(Ok(None)));
        assert!(!monitor.history_write_failed);
    }
}
