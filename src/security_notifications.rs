use block2::{DynBlock, RcBlock};
use eframe::egui::Context;
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send,
    rc::Retained,
    runtime::{Bool, ProtocolObject},
};
use objc2_foundation::{NSBundle, NSError, NSObject, NSObjectProtocol, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNNotificationSettings,
    UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use std::{
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};

const PREFIX: &str = "open-gdu.security.";
const UNKNOWN: u8 = 0;
const REQUESTABLE: u8 = 1;
const BLOCKED: u8 = 2;
const ALLOWED: u8 = 3;
const FAILED: u8 = 4;
const REQUESTING: u8 = 5;

struct Listener {
    selected: AtomicU64,
    ctx: Context,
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
            if &*response.actionIdentifier() == unsafe { UNNotificationDefaultActionIdentifier }
                && let Some(id) =
                    parse_id(&response.notification().request().identifier().to_string())
            {
                self.ivars().selected.store(id, Ordering::Release);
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
            ALLOWED => "macOS notifications available. Alert text contains no local evidence.",
            BLOCKED => "Enable Open-GDU alerts in System Settings → Notifications.",
            FAILED => "macOS could not deliver or authorize the latest notification.",
            REQUESTING => "Waiting for macOS notification access…",
            _ => "Checking macOS notification settings…",
        }
    }

    pub fn requestable(&self) -> bool {
        matches!(self.status.load(Ordering::Acquire), REQUESTABLE | FAILED)
    }

    pub fn send(&self, id: u64) {
        if self.status.load(Ordering::Acquire) != ALLOWED {
            return;
        }
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str("Open-GDU Security Inbox"));
        content.setBody(&NSString::from_str(
            "A local observation is ready to review.",
        ));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(&format!("{PREFIX}{id}")),
            &content,
            None,
        );
        let state = self.status.clone();
        let ctx = self.ctx.clone();
        let block = RcBlock::new(move |err: *mut NSError| {
            if !err.is_null() {
                state.store(FAILED, Ordering::Release);
                ctx.request_repaint();
            }
        });
        self.center
            .addNotificationRequest_withCompletionHandler(&request, Some(&block));
    }

    pub fn clear(&self) {
        self.center.removeAllPendingNotificationRequests();
        self.center.removeAllDeliveredNotifications();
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
