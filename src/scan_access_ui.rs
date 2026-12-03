use crate::app::Job;
use eframe::egui::Context;
use open_gdu::{
    history, platform,
    scan_access::{self, Access, Report},
};
use std::{
    fs::File,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LAST_ACCESS: &str = "scan-access.json";
const LIMITED_ACCESS: &str = "scan-access-limited.json";
const PENDING_SCAN: &str = "scan-access-resume.json";
const RESUME_WINDOW: Duration = Duration::from_secs(600);
const RECHECK_DELAY: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Intent {
    #[default]
    None,
    Checking,
    Review,
    Waiting(Instant),
}

impl Intent {
    fn checked(&mut self, access: Access, continue_limited: bool) -> bool {
        match (*self, access) {
            (Self::Checking, Access::Restricted) if !continue_limited => {
                *self = Self::Review;
                false
            }
            (Self::Checking, _) | (Self::Review | Self::Waiting(_), Access::Verified) => {
                *self = Self::None;
                true
            }
            _ => false,
        }
    }
}

pub(crate) struct State {
    pub show: bool,
    pub report: Report,
    pub last_known: Access,
    job: Option<Job<Report>>,
    intent: Intent,
    previous_focus: Option<bool>,
    last_check: Option<Instant>,
    continue_limited: bool,
    resume_lock: Option<File>,
    retry_when_ready: bool,
}

impl State {
    pub fn new(ctx: &Context, restore_scan: bool) -> Self {
        let mut state = Self {
            show: false,
            report: Report::default(),
            last_known: history::read_bounded(LAST_ACCESS, 128),
            job: None,
            intent: Intent::None,
            previous_focus: None,
            last_check: None,
            continue_limited: history::read_bounded(LIMITED_ACCESS, 16),
            resume_lock: None,
            retry_when_ready: false,
        };
        if restore_scan
            && pending_time().is_some()
            && let Ok(Some(lock)) = history::try_scan_access_lock()
            && let Some(remaining) = pending_time()
        {
            state.intent = Intent::Waiting(Instant::now() + remaining);
            state.resume_lock = Some(lock);
        }
        state.refresh(ctx);
        state
    }

    pub fn review(&mut self, ctx: &Context) {
        self.show = true;
        self.refresh(ctx);
    }

    pub fn checking(&self) -> bool {
        self.job.is_some()
    }

    pub fn checking_scan(&self) -> bool {
        self.intent == Intent::Checking
    }

    pub fn waiting(&self) -> bool {
        matches!(self.intent, Intent::Waiting(_))
    }

    pub fn requested(&self) -> bool {
        self.intent != Intent::None
    }

    pub fn refresh(&mut self, ctx: &Context) {
        if self.job.is_some() {
            return;
        }
        self.last_check = Some(Instant::now());
        self.job = Some(Job::spawn(ctx, "Checking scan access", move |cancel, _| {
            Ok(scan_access::check(cancel))
        }));
    }

    pub fn request(&mut self, ctx: &Context) {
        if self.requested() {
            self.show = !self.checking_scan();
            return;
        }
        self.intent = Intent::Checking;
        // Replace a startup or focus poll. A scan intent always gets a fresh probe.
        if let Some(job) = self.job.take() {
            job.cancel();
        }
        self.refresh(ctx);
    }

    pub fn open_settings(&mut self, ctx: &Context) -> std::io::Result<()> {
        platform::open_full_disk_access()?;
        if self.requested() {
            self.intent = Intent::Waiting(Instant::now() + RESUME_WINDOW);
            if self.resume_lock.is_none() {
                self.resume_lock = history::try_scan_access_lock().ok().flatten();
            }
            if self.resume_lock.is_some() {
                let until = unix_seconds().saturating_add(RESUME_WINDOW.as_secs());
                let _ = history::write(PENDING_SCAN, &Some(until));
            }
        }
        self.refresh(ctx);
        Ok(())
    }

    pub fn proceed_with_current_access(&mut self) {
        self.remember_limited(self.report.status() != Access::Verified);
        self.dismiss();
    }

    fn remember_limited(&mut self, limited: bool) {
        if self.continue_limited != limited {
            self.continue_limited = limited;
            let _ = history::write(LIMITED_ACCESS, &limited);
        }
    }

    pub fn dismiss(&mut self) {
        self.show = false;
        self.intent = Intent::None;
        self.retry_when_ready = false;
        if let Some(_lock) = self.resume_lock.take() {
            let _ = history::write(PENDING_SCAN, &None::<u64>);
        }
    }

    pub fn tick(&mut self, ctx: &Context, can_scan: bool) -> bool {
        let focused = ctx.input(|input| input.viewport().focused);
        if focused == Some(true) && self.previous_focus == Some(false) {
            if let Some(job) = self.job.take() {
                job.cancel();
            }
            self.refresh(ctx);
        }
        self.previous_focus = focused.or(self.previous_focus);
        if can_scan && std::mem::take(&mut self.retry_when_ready) {
            self.refresh(ctx);
        }

        if let Intent::Waiting(until) = self.intent {
            if Instant::now() >= until {
                let was_open = self.show;
                self.dismiss();
                self.show = was_open;
            } else if focused != Some(false) {
                if self
                    .last_check
                    .is_none_or(|check| check.elapsed() >= RECHECK_DELAY)
                {
                    self.refresh(ctx);
                }
                ctx.request_repaint_after(RECHECK_DELAY);
            }
        }
        let Some(report) = self.job.as_mut().and_then(Job::poll) else {
            return false;
        };
        self.job = None;
        self.report = report.unwrap_or_default();
        let status = self.report.status();
        if status != Access::Unknown && status != self.last_known {
            // A cancelled or superseded worker cannot overwrite the saved observation.
            let _ = history::write(LAST_ACCESS, &status);
            self.last_known = status;
        }
        if status == Access::Verified {
            self.remember_limited(false);
        }
        let previous = self.intent;
        if self.intent.checked(status, self.continue_limited) {
            if !can_scan {
                self.intent = previous;
                self.retry_when_ready = true;
                return false;
            }
            self.dismiss();
            return true;
        }
        self.show |= self.intent == Intent::Review;
        false
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn pending_time() -> Option<Duration> {
    let until = history::read_bounded::<Option<u64>>(PENDING_SCAN, 128)?;
    let seconds = until.checked_sub(unix_seconds())?;
    (seconds > 0 && seconds <= RESUME_WINDOW.as_secs()).then(|| Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_denied_access_interrupts_a_new_system_scan() {
        for status in [Access::Verified, Access::Unknown] {
            let mut intent = Intent::Checking;
            assert!(intent.checked(status, false));
            assert_eq!(intent, Intent::None);
        }
        let mut intent = Intent::Checking;
        assert!(!intent.checked(Access::Restricted, false));
        assert_eq!(intent, Intent::Review);
        assert!(Intent::Checking.checked(Access::Restricted, true));
    }

    #[test]
    fn waiting_or_restored_requests_only_resume_on_live_verification() {
        let mut intent = Intent::Waiting(Instant::now() + RESUME_WINDOW);
        assert!(!intent.checked(Access::Restricted, false));
        assert!(!intent.checked(Access::Unknown, false));
        assert!(intent.checked(Access::Verified, false));
        assert!(!intent.checked(Access::Verified, false));
    }

    #[test]
    fn restored_scan_child() {
        let Ok(phase) = std::env::var("OPEN_GDU_ACCESS_TEST_PHASE") else {
            return;
        };
        let ctx = Context::default();
        let mut state = State::new(&ctx, true);
        assert_eq!(state.report.status(), Access::Unknown);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut resume = false;
        while state.checking() && Instant::now() < deadline {
            resume |= state.tick(&ctx, true);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!state.checking());
        assert_eq!(resume, phase == "grant");
        assert_eq!(
            state.report.status(),
            if phase == "deny" {
                Access::Restricted
            } else {
                Access::Verified
            }
        );
        assert_eq!(state.waiting(), phase == "deny");
    }

    #[test]
    fn limited_access_acknowledgement_child() {
        let Ok(phase) = std::env::var("OPEN_GDU_LIMITED_TEST_PHASE") else {
            return;
        };
        let ctx = Context::default();
        let mut state = State::new(&ctx, false);
        state.request(&ctx);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut started = false;
        while state.checking() && Instant::now() < deadline {
            started |= state.tick(&ctx, true);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!state.checking());
        if phase == "grant" {
            assert_eq!(state.report.status(), Access::Verified);
            assert!(started);
            assert!(!state.continue_limited);
            let focus = |state: &mut State, focused| {
                let mut input = eframe::egui::RawInput::default();
                input
                    .viewports
                    .get_mut(&eframe::egui::ViewportId::ROOT)
                    .unwrap()
                    .focused = Some(focused);
                let _ = ctx.run_ui(input, |_| {
                    assert!(!state.tick(&ctx, true));
                });
            };
            focus(&mut state, true);
            focus(&mut state, false);
            use std::os::unix::fs::PermissionsExt;
            let fixture = std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
                .join("Library/Safari/History.db");
            assert!(
                fixture.starts_with(std::env::temp_dir().canonicalize().unwrap())
                    || fixture.starts_with("/private/tmp")
            );
            std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o000)).unwrap();
            focus(&mut state, true);
            let deadline = Instant::now() + Duration::from_secs(5);
            while state.checking() && Instant::now() < deadline {
                focus(&mut state, true);
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(state.report.status(), Access::Restricted);
            assert!(!state.show && !state.requested());
            std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o600)).unwrap();
        } else {
            assert_eq!(state.report.status(), Access::Restricted);
            assert_eq!(started, phase == "remembered");
            assert_eq!(state.show, !started);
            if phase == "accept" {
                state.proceed_with_current_access();
            }
        }
    }

    #[test]
    fn restored_scan_requires_live_access_and_is_consumed_once() {
        use std::{fs, os::unix::fs::PermissionsExt, process::Command};
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let home = root.join("home");
        let profile = root.join("data");
        fs::create_dir_all(home.join("Library/Safari")).unwrap();
        fs::create_dir(home.join("Library/Mail")).unwrap();
        fs::create_dir(&profile).unwrap();
        let sentinel = home.join("Library/Safari/History.db");
        fs::write(&sentinel, b"disposable fixture").unwrap();
        fs::write(profile.join(LAST_ACCESS), "\"verified\"").unwrap();
        fs::write(
            profile.join(PENDING_SCAN),
            (unix_seconds() + 60).to_string(),
        )
        .unwrap();
        let check = |phase| {
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "access::tests::restored_scan_child"])
                .env("HOME", &home)
                .env("OPEN_GDU_DATA", &profile)
                .env("OPEN_GDU_ACCESS_TEST_PHASE", phase)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
        };
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o000)).unwrap();
        check("deny");
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o600)).unwrap();
        check("grant");
        check("consumed");
        let limited = |phase| {
            let result = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "access::tests::limited_access_acknowledgement_child",
                ])
                .env("HOME", &home)
                .env("OPEN_GDU_DATA", &profile)
                .env("OPEN_GDU_LIMITED_TEST_PHASE", phase)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{} {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
        };
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o000)).unwrap();
        limited("accept");
        limited("remembered");
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o600)).unwrap();
        limited("grant");
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o000)).unwrap();
        limited("revoked");
    }
}
