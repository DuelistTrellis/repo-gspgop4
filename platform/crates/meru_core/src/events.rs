//! Event bus — a single fan-out stream of live events to subscribers
//! (GUI timeline/progress/findings, plan §3 EventBus).

use meru_abi::Event;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

type Callback = Arc<dyn Fn(&Event) + Send + Sync>;

struct Sub {
    id: i32,
    cb: Callback,
}

/// Thread-safe, cloneable handle to the bus. Cloning shares the same subscriber
/// set (backed by an `Arc<Mutex<..>>`), so the host can hand copies to engines.
#[derive(Clone, Default)]
pub struct EventBus {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    subs: Mutex<Vec<Sub>>,
    next: AtomicI32,
}

impl EventBus {
    pub fn new() -> Self {
        EventBus::default()
    }

    /// Register a callback; returns a subscription id for later `unsubscribe`.
    pub fn subscribe<F>(&self, cb: F) -> i32
    where
        F: Fn(&Event) + Send + Sync + 'static,
    {
        let id = self.inner.next.fetch_add(1, Ordering::SeqCst) + 1;
        self.inner.subs.lock().unwrap().push(Sub { id, cb: Arc::new(cb) });
        id
    }

    pub fn unsubscribe(&self, id: i32) {
        self.inner.subs.lock().unwrap().retain(|s| s.id != id);
    }

    /// Deliver an event to every current subscriber.
    pub fn publish(&self, ev: &Event) {
        // Clone the callback list out of the lock so a subscriber can (un)subscribe
        // re-entrantly without deadlocking.
        let cbs: Vec<Callback> = {
            let g = self.inner.subs.lock().unwrap();
            g.iter().map(|s| s.cb.clone()).collect()
        };
        for cb in cbs {
            cb(ev);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_abi::Ring;
    use std::sync::atomic::AtomicUsize;

    fn ev(kind: &str) -> Event {
        Event { ts_tsc: 1, cpu: 0, kind: kind.into(), ring: Ring::User, data: serde_json::Value::Null }
    }

    #[test]
    fn fanout_and_unsubscribe() {
        let bus = EventBus::new();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let id = bus.subscribe(move |_| {
            n2.fetch_add(1, Ordering::SeqCst);
        });
        bus.publish(&ev("a"));
        bus.publish(&ev("b"));
        assert_eq!(n.load(Ordering::SeqCst), 2);
        bus.unsubscribe(id);
        bus.publish(&ev("c"));
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }
}
