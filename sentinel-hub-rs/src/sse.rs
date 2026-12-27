use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

pub const EVT_REPORT_CREATED: &str = "REPORT_CREATED";
pub const EVT_REVIEW_VOTED: &str = "REVIEW_VOTED";
pub const EVT_APPEAL_UPDATED: &str = "APPEAL_UPDATED";
pub const EVT_PUNISHMENT_SYNCED: &str = "PUNISHMENT_SYNCED";
pub const EVT_ANOMALY_ALERT: &str = "ANOMALY_ALERT";
pub const EVT_SERVER_REGISTERED: &str = "SERVER_REGISTERED";

pub const MAX_CLIENTS: usize = 256;

#[derive(Debug, Clone)]
pub struct SseMessage {
    pub event_type: String,
    pub data_json: String,
}

/// RAII guard that atomically releases an SSE subscriber slot when dropped.
pub struct SseSlotGuard {
    active_slots: Arc<AtomicUsize>,
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        self.active_slots.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bounded concurrent SSE subscriber subscription.
pub struct SseSubscription {
    pub rx: broadcast::Receiver<SseMessage>,
    guard: SseSlotGuard,
}

impl SseSubscription {
    pub fn into_parts(self) -> (broadcast::Receiver<SseMessage>, SseSlotGuard) {
        (self.rx, self.guard)
    }
}

pub struct SseEventBroker {
    max_clients: usize,
    active_slots: Arc<AtomicUsize>,
    tx: broadcast::Sender<SseMessage>,
}

impl Default for SseEventBroker {
    fn default() -> Self {
        Self::new(MAX_CLIENTS)
    }
}

impl SseEventBroker {
    pub fn new(max_clients: usize) -> Self {
        let (tx, _) = broadcast::channel(128);
        Self {
            max_clients: max_clients.max(1),
            active_slots: Arc::new(AtomicUsize::new(0)),
            tx,
        }
    }

    pub fn max_clients(&self) -> usize {
        self.max_clients
    }

    pub fn active_clients(&self) -> usize {
        self.active_slots.load(Ordering::Acquire)
    }

    pub fn try_subscribe(&self) -> Option<SseSubscription> {
        loop {
            let current = self.active_slots.load(Ordering::Acquire);
            if current >= self.max_clients {
                return None;
            }
            if self
                .active_slots
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(SseSubscription {
                    rx: self.tx.subscribe(),
                    guard: SseSlotGuard {
                        active_slots: Arc::clone(&self.active_slots),
                    },
                });
            }
        }
    }

    pub fn broadcast<T: Serialize>(&self, event_type: &str, payload: &T) {
        if self.active_slots.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Ok(data_json) = serde_json::to_string(payload) {
            let _ = self.tx.send(SseMessage {
                event_type: event_type.to_string(),
                data_json,
            });
        }
    }
}
