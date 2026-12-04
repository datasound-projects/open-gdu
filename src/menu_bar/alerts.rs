use super::Sample;
use crate::security_notifications::{Notifications, StorageAlert};
use open_gdu::model::{GIB, MenuBarSettings};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// A submitted request suppresses repeats until recovery. The notification
/// completion handler clears its own flag on failure so a later sample can retry.
#[derive(Default)]
struct Episode(Option<Arc<AtomicBool>>);

impl Episode {
    fn update(
        &mut self,
        enabled: bool,
        triggered: bool,
        recovered: bool,
        send: impl FnOnce() -> Option<Arc<AtomicBool>>,
    ) {
        if !enabled || recovered {
            self.0 = None;
        } else if triggered
            && !self
                .0
                .as_ref()
                .is_some_and(|sent| sent.load(Ordering::Acquire))
        {
            self.0 = send();
        }
    }
}

#[derive(Default)]
pub(super) struct AlertState {
    volume: Option<([u8; 16], u64)>,
    low_space: Episode,
    growth: Episode,
}

impl AlertState {
    pub(super) fn observe(
        &mut self,
        settings: MenuBarSettings,
        sample: &Sample,
        occupied_change: Option<i128>,
        notifications: Option<&Notifications>,
    ) {
        self.evaluate(settings, sample, occupied_change, |alert| {
            notifications.and_then(|n| n.send_storage(alert))
        });
    }

    fn evaluate(
        &mut self,
        settings: MenuBarSettings,
        sample: &Sample,
        occupied_change: Option<i128>,
        mut send: impl FnMut(StorageAlert) -> Option<Arc<AtomicBool>>,
    ) {
        if !sample.valid() {
            return;
        }
        let volume = (sample.uuid, sample.total);
        if self.volume != Some(volume) {
            *self = Self {
                volume: Some(volume),
                ..Self::default()
            };
        }
        let warning_gib = settings.warning_gib.clamp(1, 4096);
        let low_limit = u64::from(warning_gib) * GIB;
        // A 5% recovery band, capped at 1 GiB, avoids alerts flapping near the threshold.
        let margin = |threshold: u64| (threshold / 20).min(GIB);
        self.low_space.update(
            settings.enabled && settings.notify_low_space,
            settings.low_space(sample.available),
            sample.available > low_limit + margin(low_limit),
            || {
                send(StorageAlert::LowSpace {
                    available: sample.available,
                    warning_gib,
                })
            },
        );
        let growth_limit = u64::from(settings.growth_gib.clamp(1, 4096)) * GIB;
        // Lack of a comparable baseline supplies no evidence that growth has stopped.
        let increase = occupied_change.map(|bytes| u64::try_from(bytes.max(0)).unwrap_or(u64::MAX));
        self.growth.update(
            settings.enabled && settings.notify_growth,
            increase.is_some_and(|bytes| bytes >= growth_limit),
            increase.is_some_and(|bytes| bytes < growth_limit - margin(growth_limit)),
            || {
                send(StorageAlert::Growth {
                    bytes: increase.unwrap_or_default(),
                })
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_gdu::model::MenuIndicator;

    #[test]
    fn old_preferences_keep_the_existing_indicator_and_alerts_off() {
        let old: MenuBarSettings =
            serde_json::from_str(r#"{"enabled":true,"keep_running":true,"warning_gib":7}"#)
                .unwrap();
        assert_eq!(old.indicator, MenuIndicator::Available);
        assert!(old.enabled && old.keep_running);
        assert_eq!(old.warning_gib, 7);
        assert!(!old.notify_growth && !old.notify_low_space);
        for indicator in MenuIndicator::ALL {
            let settings = MenuBarSettings {
                indicator,
                notify_growth: true,
                growth_gib: 8,
                ..old
            };
            let saved = serde_json::to_string(&settings).unwrap();
            assert!(serde_json::from_str::<MenuBarSettings>(&saved).unwrap() == settings);
        }
    }

    #[test]
    fn volume_alerts_require_opt_in_and_rearm_only_after_measured_recovery() {
        let mut state = AlertState::default();
        let mut settings = MenuBarSettings {
            enabled: true,
            ..Default::default()
        };
        let mut sample = Sample {
            time: 1000,
            uuid: [1; 16],
            total: 128 * GIB,
            available: 20 * GIB,
            free: Some(24 * GIB),
        };
        let growth = i128::from(10 * GIB);
        let mut sent = Vec::new();
        let mut submit = |alert| {
            sent.push(alert);
            Some(Arc::new(AtomicBool::new(true)))
        };
        state.evaluate(settings, &sample, Some(growth), &mut submit);
        settings.notify_growth = true;
        settings.notify_low_space = true;
        state.evaluate(settings, &sample, None, &mut submit);
        state.evaluate(settings, &sample, Some(growth), &mut submit);
        sample.available += 1;
        state.evaluate(settings, &sample, Some(growth - 1), &mut submit);
        sample.available -= 1;
        state.evaluate(settings, &sample, None, &mut submit);
        state.evaluate(settings, &sample, Some(growth), &mut submit);
        sample.available = 22 * GIB;
        state.evaluate(settings, &sample, Some(-1), &mut submit);
        sample.available = 19 * GIB;
        state.evaluate(settings, &sample, Some(growth), &mut submit);
        sample.uuid = [2; 16];
        state.evaluate(settings, &sample, None, &mut submit);
        let low = |available| StorageAlert::LowSpace {
            available,
            warning_gib: 20,
        };
        let grown = StorageAlert::Growth { bytes: 10 * GIB };
        assert_eq!(
            sent,
            [low(20 * GIB), grown, low(19 * GIB), grown, low(19 * GIB)]
        );
    }

    #[test]
    fn denied_or_failed_deliveries_do_not_consume_the_alert() {
        let settings = MenuBarSettings {
            enabled: true,
            notify_low_space: true,
            ..Default::default()
        };
        let sample = Sample {
            time: 100,
            uuid: [1; 16],
            total: 100 * GIB,
            available: GIB,
            free: Some(GIB),
        };
        let mut state = AlertState::default();
        state.evaluate(settings, &sample, None, |_| None);
        let queued = Arc::new(AtomicBool::new(true));
        state.evaluate(settings, &sample, None, |_| Some(queued.clone()));
        state.evaluate(settings, &sample, None, |_| panic!("duplicate request"));
        queued.store(false, Ordering::Release);
        let mut retried = false;
        state.evaluate(settings, &sample, None, |_| {
            retried = true;
            Some(Arc::new(AtomicBool::new(true)))
        });
        assert!(retried);
        state.evaluate(settings, &sample, None, |_| panic!("duplicate retry"));
    }
}
