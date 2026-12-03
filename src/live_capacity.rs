//! Live container capacity. FSEvents only invalidates a reading; file sizes never enter the calculation.
use block2::RcBlock;
use eframe::egui::Context;
use objc2::{
    rc::Retained,
    runtime::{NSObjectProtocol, ProtocolObject},
};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceDidMountNotification, NSWorkspaceDidUnmountNotification,
    NSWorkspaceDidWakeNotification,
};
use objc2_foundation::{NSNotification, NSNotificationCenter};
use open_gdu::growth::{Volume, live_volume, watch::Watch};
use std::{
    path::{Path, PathBuf},
    ptr::NonNull,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const COALESCE: Duration = Duration::from_secs(2);
const ACTIVE: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, PartialEq, Eq)]
struct Target {
    path: PathBuf,
    uuid: Option<[u8; 16]>,
}

struct State {
    target: Option<Target>,
    value: Option<Arc<Volume>>,
    immediate: bool,
    estimate_requested: bool,
    estimate_at: Option<Instant>,
    measured_at: Option<i64>,
}

#[derive(Clone)]
struct Signal {
    state: Arc<Mutex<State>>,
    tx: SyncSender<()>,
}

impl Signal {
    fn refresh(&self) {
        self.state.lock().unwrap().immediate = true;
        let _ = self.tx.try_send(());
    }
}

pub struct Monitor {
    signal: Signal,
    worker: Option<JoinHandle<()>>,
    center: Retained<NSNotificationCenter>,
    observers: [Retained<ProtocolObject<dyn NSObjectProtocol>>; 3],
    focused: bool,
}

impl Monitor {
    pub fn new(ctx: &Context) -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let signal = Signal {
            state: Arc::new(Mutex::new(State {
                target: Some(Target {
                    path: "/".into(),
                    uuid: None,
                }),
                value: None,
                immediate: true,
                estimate_requested: false,
                estimate_at: None,
                measured_at: None,
            })),
            tx,
        };
        let worker = {
            let signal = signal.clone();
            let ctx = ctx.clone();
            thread::Builder::new()
                .name("Volume capacity".into())
                .spawn(move || observe(&signal, rx, &ctx))
                .ok()
        };
        // AppKit delivers these on its workspace center, including wake while still focused.
        let (center, observers) = {
            let center = NSWorkspace::sharedWorkspace().notificationCenter();
            let signal = signal.clone();
            let callback = RcBlock::new(move |_: NonNull<NSNotification>| signal.refresh());
            let tokens = unsafe {
                [
                    NSWorkspaceDidMountNotification,
                    NSWorkspaceDidUnmountNotification,
                    NSWorkspaceDidWakeNotification,
                ]
                .map(|name| {
                    center.addObserverForName_object_queue_usingBlock(
                        Some(name),
                        None,
                        None,
                        &callback,
                    )
                })
            };
            (center, tokens)
        };
        Self {
            signal,
            worker,
            center,
            observers,
            focused: false,
        }
    }

    pub fn focus(&mut self, focused: bool) {
        if focused && !self.focused {
            self.refresh();
        }
        self.focused = focused;
    }

    pub fn refresh(&self) {
        self.signal.refresh();
    }

    pub fn startup_sample(&self) -> Option<(i64, Arc<Volume>)> {
        let state = self.signal.state.lock().unwrap();
        let value = state.value.as_ref()?;
        if value.mount != Path::new(open_gdu::growth::STARTUP_DATA_MOUNT) {
            return None;
        }
        Some((state.measured_at?, value.clone()))
    }

    pub fn measured_at(&self) -> Option<i64> {
        self.signal.state.lock().unwrap().measured_at
    }

    pub fn request_estimate(&self) {
        let mut s = self.signal.state.lock().unwrap();
        if s.estimate_at.is_none_or(|t| t.elapsed() >= ACTIVE) {
            s.estimate_at = Some(Instant::now());
            s.estimate_requested = true;
            s.immediate = true;
            let _ = self.signal.tx.try_send(());
        }
    }

    pub fn scan_volume(&self, scan: &open_gdu::gdu::Scan, position: usize) -> Option<Arc<Volume>> {
        let path = scan.roots.get(position)?;
        let saved = scan.capacity.get(position).and_then(Option::as_ref);
        // Only local volumes have a scan identity. Older startup scans can always use /.
        if saved.is_none() && path != Path::new("/") {
            return None;
        }
        let mount = saved
            .map(|v| &v.mount)
            .filter(|m| !m.as_os_str().is_empty());
        self.select(mount.unwrap_or(path), saved.map(|v| v.uuid))
    }

    pub fn select(&self, path: &Path, uuid: Option<[u8; 16]>) -> Option<Arc<Volume>> {
        let mut state = self.signal.state.lock().unwrap();
        if state
            .target
            .as_ref()
            .is_some_and(|t| t.path == path && t.uuid == uuid)
        {
            return state.value.clone();
        }
        state.target = Some(Target {
            path: path.into(),
            uuid,
        });
        state.value = None;
        state.measured_at = None;
        state.estimate_at = None;
        state.estimate_requested = false;
        state.immediate = true;
        let _ = self.signal.tx.try_send(());
        None
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        for observer in &self.observers {
            unsafe { self.center.removeObserver((**observer).as_ref()) };
        }
        self.signal.state.lock().unwrap().target = None;
        let _ = self.signal.tx.try_send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn observe(signal: &Signal, rx: Receiver<()>, ctx: &Context) {
    let mut watch = None;
    let mut due = Instant::now();
    let mut earliest = due;
    let mut fallback = ACTIVE;
    loop {
        let (target, estimate) = {
            let mut s = signal.state.lock().unwrap();
            let Some(target) = &s.target else { return };
            let now = Instant::now();
            if !s.immediate && now < due {
                drop(s);
                if rx.recv_timeout(due - now).is_ok() {
                    due = due.min(earliest);
                }
                continue;
            }
            let t = target.clone();
            s.immediate = false;
            (t, std::mem::take(&mut s.estimate_requested))
        };
        while rx.try_recv().is_ok() {}
        // A per-host stream rooted at / covers mounted volumes and their shared APFS pool.
        // Subscribe first so changes during the initial sample are delivered as well.
        if watch.is_none() {
            watch = Watch::listen(&[PathBuf::from("/")], &[], Some(signal.tx.clone())).ok();
        }
        let mut current = live_volume(&target.path, estimate)
            .filter(|v| target.uuid.is_none_or(|id| id == v.uuid));
        let mut s = signal.state.lock().unwrap();
        if s.target.as_ref() != Some(&target) {
            continue;
        }
        let before = s.value.as_deref();
        if !estimate
            && let (Some(new), Some(old)) = (&mut current, before)
            && new.uuid == old.uuid
        {
            new.important = old.important;
        }
        let changed = before.map(display_key) != current.as_ref().map(display_key);
        s.measured_at = current.as_ref().map(|_| open_gdu::model::now());
        s.value = current.map(Arc::new);
        drop(s);
        if changed {
            ctx.request_repaint();
        }
        fallback = if changed || watch.is_none() {
            ACTIVE
        } else {
            (fallback * 2).min(IDLE)
        };
        let now = Instant::now();
        earliest = now + COALESCE;
        due = now + fallback;
    }
}

// Compare at the precision of the cards. Keep full byte counts for calculations.
fn display_key(v: &Volume) -> ([u8; 16], u64, u64, u64, u64, Option<u64>) {
    use open_gdu::model::hundredths_gb as round;
    let free = v.free.unwrap_or(v.available);
    (
        v.uuid,
        round(v.total),
        round(v.available),
        round(free),
        round(v.total - free),
        v.important.map(round),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_history_reuses_only_writable_startup_volume_samples() {
        let monitor = Monitor::new(&Context::default());
        let data = Path::new(open_gdu::growth::STARTUP_DATA_MOUNT);
        let sample = |path: &Path| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(value) = monitor.select(path, None) {
                    break value;
                }
                assert!(Instant::now() < deadline, "No live volume sample");
                thread::sleep(Duration::from_millis(10));
            }
        };
        let system = sample(Path::new("/"));
        assert!(monitor.startup_sample().is_none());
        let writable = sample(data);
        assert_ne!(system.uuid, writable.uuid);
        assert_eq!(monitor.startup_sample().unwrap().1.uuid, writable.uuid);
    }

    #[test]
    fn closing_monitors_releases_workers_and_notification_observers() {
        let ctx = Context::default();
        for _ in 0..3 {
            let monitor = Monitor::new(&ctx);
            let state = Arc::downgrade(&monitor.signal.state);
            monitor.refresh();
            drop(monitor);
            assert!(state.upgrade().is_none());
        }
    }
}
