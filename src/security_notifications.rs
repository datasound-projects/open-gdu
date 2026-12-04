use block2::{DynBlock, RcBlock};
use eframe::egui::Context;
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send,
    rc::Retained,
    runtime::{Bool, ProtocolObject},
};
use objc2_foundation::{NSArray, NSBundle, NSError, NSObject, NSObjectProtocol, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNNotificationSettings,
    UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use open_gdu::model::{disk_gb, size};
use std::{
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};

const PREFIX: &str = "open-gdu.security.";
const LOW_SPACE_ID: &str = "open-gdu.storage.low";
const GROWTH_ID: &str = "open-gdu.storage.growth";
const UNKNOWN: u8 = 0;
const REQUESTABLE: u8 = 1;
const BLOCKED: u8 = 2;
const ALLOWED: u8 = 3;
const FAILED: u8 = 4;
const REQUESTING: u8 = 5;

struct Listener {
    selected: AtomicU64,
    storage_selected: AtomicBool,
    ctx: Context,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageAlert {
    LowSpace { available: u64, warning_gib: u16 },
    Growth { bytes: u64 },
}

#[derive(Debug, PartialEq, Eq)]
enum Target {
    Security(u64),
    Storage,
}

fn activated_target(is_default_action: bool, id: &str) -> Option<Target> {
    if !is_default_action {
        return None;
    }
    match id {
        LOW_SPACE_ID | GROWTH_ID => Some(Target::Storage),
        _ => parse_id(id).map(Target::Security),
    }
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "OpenGDUSecurityNotificationDelegate"]
    #[ivars = Listener]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn present(
            &self,
            _: &UNUserNotificationCenter,
            _: &UNNotification,
            done: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            done.call((
                UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List,
            ));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn opened(
            &self,
            _: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            done: &DynBlock<dyn Fn()>,
        ) {
            let id = response.notification().request().identifier().to_string();
            let opened =
                &*response.actionIdentifier() == unsafe { UNNotificationDefaultActionIdentifier };
            if let Some(target) = activated_target(opened, &id) {
                match target {
                    Target::Storage => self.ivars().storage_selected.store(true, Ordering::Release),
                    Target::Security(id) => self.ivars().selected.store(id, Ordering::Release),
                }
                self.ivars().ctx.request_repaint();
            }
            done.call(());
        }
    }
);

pub struct Notifications {
    center: Retained<UNUserNotificationCenter>,
    delegate: Retained<Delegate>,
    status: Arc<AtomicU8>,
    ctx: Context,
}

impl Notifications {
    pub fn new(ctx: &Context) -> Option<Self> {
        if NSBundle::mainBundle().bundleIdentifier().as_deref()
            != Some(&*NSString::from_str("app.open-gdu.desktop"))
        {
            return None;
        }
        let object = Delegate::alloc().set_ivars(Listener {
            selected: AtomicU64::new(0),
            storage_selected: AtomicBool::new(false),
            ctx: ctx.clone(),
        });
        let delegate: Retained<Delegate> = unsafe { msg_send![super(object), init] };
        let center = UNUserNotificationCenter::currentNotificationCenter();
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        let notify = Self {
            center,
            delegate,
            status: Arc::new(AtomicU8::new(UNKNOWN)),
            ctx: ctx.clone(),
        };
        notify.refresh();
        Some(notify)
    }

    pub fn refresh(&self) {
        if self.status.load(Ordering::Acquire) == REQUESTING {
            return;
        }
        let state = self.status.clone();
        let ctx = self.ctx.clone();
        let block = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
            let result = match unsafe { settings.as_ref() }.authorizationStatus() {
                UNAuthorizationStatus::Authorized | UNAuthorizationStatus::Provisional => ALLOWED,
                UNAuthorizationStatus::NotDetermined => REQUESTABLE,
                _ => BLOCKED,
            };
            let _ = state.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                (old != REQUESTING).then_some(result)
            });
            ctx.request_repaint();
        });
        self.center
            .getNotificationSettingsWithCompletionHandler(&block);
    }

    pub fn authorize(&self) {
        let old = self.status.load(Ordering::Acquire);
        if old != REQUESTABLE && old != FAILED {
            return;
        }
        self.status.store(REQUESTING, Ordering::Release);
        let state = self.status.clone();
        let ctx = self.ctx.clone();
        let block = RcBlock::new(move |granted: Bool, err: *mut NSError| {
            state.store(
                if !err.is_null() {
                    FAILED
                } else if granted.as_bool() {
                    ALLOWED
                } else {
                    BLOCKED
                },
                Ordering::Release,
            );
            ctx.request_repaint();
        });
        self.center
            .requestAuthorizationWithOptions_completionHandler(
                UNAuthorizationOptions::Alert,
                &block,
            );
    }

    pub fn caption(&self) -> &'static str {
        match self.status.load(Ordering::Acquire) {
            REQUESTABLE => "macOS notification access is available to request.",
            ALLOWED => "macOS notifications are enabled.",
            BLOCKED => "Enable Open-GDU alerts in System Settings → Notifications.",
            FAILED => "macOS could not deliver or authorize the latest notification.",
            REQUESTING => "Waiting for macOS notification access…",
            _ => "Checking macOS notification settings…",
        }
    }

    pub fn requestable(&self) -> bool {
        matches!(self.status.load(Ordering::Acquire), REQUESTABLE | FAILED)
    }

    pub(crate) fn allowed(&self) -> bool {
        self.status.load(Ordering::Acquire) == ALLOWED
    }

    pub fn send(&self, id: u64) {
        if !self.allowed() {
            return;
        }
        self.post(
            &format!("{PREFIX}{id}"),
            "Open-GDU Security Inbox",
            "A local observation is ready to review.",
            None,
        );
    }

    pub(crate) fn send_storage(&self, alert: StorageAlert) -> Option<Arc<AtomicBool>> {
        if !self.allowed() {
            return None;
        }
        let (id, title, message) = match alert {
            StorageAlert::LowSpace {
                available,
                warning_gib,
            } => (
                LOW_SPACE_ID,
                "Startup disk is low on space",
                format!(
                    "{} available. Your warning threshold is {warning_gib} GiB.",
                    disk_gb(available)
                ),
            ),
            StorageAlert::Growth { bytes } => (
                GROWTH_ID,
                "Startup disk usage increased",
                format!(
                    "{} more space is occupied than about 24 hours ago.",
                    size(bytes)
                ),
            ),
        };
        let submitted = Arc::new(AtomicBool::new(true));
        self.post(id, title, &message, Some(submitted.clone()));
        Some(submitted)
    }

    fn post(&self, id: &str, title: &str, body: &str, submitted: Option<Arc<AtomicBool>>) {
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(title));
        content.setBody(&NSString::from_str(body));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(id),
            &content,
            None,
        );
        let state = self.status.clone();
        let ctx = self.ctx.clone();
        let block = RcBlock::new(move |err: *mut NSError| {
            if !err.is_null() {
                if let Some(submitted) = &submitted {
                    submitted.store(false, Ordering::Release);
                }
                state.store(FAILED, Ordering::Release);
                ctx.request_repaint();
            }
        });
        self.center
            .addNotificationRequest_withCompletionHandler(&request, Some(&block));
    }

    pub fn clear(&self) {
        let center = self.center.clone();
        let pending = RcBlock::new(move |requests: NonNull<NSArray<UNNotificationRequest>>| {
            let ids = security_ids(unsafe { requests.as_ref() }.iter().map(|r| r.identifier()));
            center.removePendingNotificationRequestsWithIdentifiers(&ids);
        });
        self.center
            .getPendingNotificationRequestsWithCompletionHandler(&pending);
        let center = self.center.clone();
        let delivered = RcBlock::new(move |items: NonNull<NSArray<UNNotification>>| {
            let ids = security_ids(
                unsafe { items.as_ref() }
                    .iter()
                    .map(|n| n.request().identifier()),
            );
            center.removeDeliveredNotificationsWithIdentifiers(&ids);
        });
        self.center
            .getDeliveredNotificationsWithCompletionHandler(&delivered);
    }

    pub(crate) fn storage_activated(&self) -> bool {
        self.delegate
            .ivars()
            .storage_selected
            .swap(false, Ordering::AcqRel)
    }

    pub fn activated(&self) -> Option<u64> {
        let id = self.delegate.ivars().selected.swap(0, Ordering::AcqRel);
        (id != 0).then_some(id)
    }
}

impl Drop for Notifications {
    fn drop(&mut self) {
        self.center.setDelegate(None);
    }
}

fn security_ids(ids: impl Iterator<Item = Retained<NSString>>) -> Retained<NSArray<NSString>> {
    NSArray::from_retained_slice(
        &ids.filter(|id| parse_id(&id.to_string()).is_some())
            .collect::<Vec<_>>(),
    )
}

fn parse_id(value: &str) -> Option<u64> {
    let digits = value.strip_prefix(PREFIX)?;
    if digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&id| id != 0)
}

#[cfg(test)]
#[test]
fn notification_activations_require_the_native_incident_identifier() {
    assert_eq!(parse_id("open-gdu.security.114"), Some(114));
    for invalid in [
        "114",
        "open-gdu.security.0",
        "open-gdu.security.+4",
        "open-gdu.security.1/2",
        "open-gdu.security.18446744073709551616",
    ] {
        assert_eq!(parse_id(invalid), None);
    }
}

#[cfg(test)]
#[test]
fn storage_and_security_notifications_are_scoped_and_ignore_dismissal() {
    let incident = "open-gdu.security.17";
    assert_eq!(activated_target(true, incident), Some(Target::Security(17)));
    for id in [LOW_SPACE_ID, GROWTH_ID] {
        assert_eq!(activated_target(true, id), Some(Target::Storage));
        assert_eq!(activated_target(false, id), None);
    }
    assert_eq!(activated_target(false, incident), None);
    assert_eq!(activated_target(true, "open-gdu.storage.unknown"), None);
    let ids = [LOW_SPACE_ID, incident, GROWTH_ID]
        .into_iter()
        .map(NSString::from_str);
    let kept: Vec<_> = security_ids(ids).iter().map(|id| id.to_string()).collect();
    assert_eq!(kept, [incident]);
}
