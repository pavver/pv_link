use super::state::ConnectionEvent;
use crate::connection::unclaimed;
use parking_lot::Mutex;
use tokio::sync::mpsc;

/// Fan-out of server events to every `EventReceiver` (bounded, with backpressure).
pub(crate) struct EventHub {
    subscribers: Mutex<Vec<mpsc::Sender<Vec<u8>>>>,
    capacity: usize,
}

impl EventHub {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            capacity: capacity.max(1),
        }
    }

    pub(crate) fn subscribe(&self) -> EventReceiver {
        let (tx, rx) = mpsc::channel(self.capacity);
        self.subscribers.lock().push(tx);
        EventReceiver { rx }
    }

    /// Deliver to all live subscribers; events are dropped when nobody listens.
    pub(crate) async fn publish(&self, payload: Vec<u8>) {
        let subscribers: Vec<_> = {
            let mut subs = self.subscribers.lock();
            subs.retain(|s| !s.is_closed());
            subs.clone()
        };
        let Some((last, rest)) = subscribers.split_last() else {
            return;
        };
        for sub in rest {
            unclaimed(sub.send(payload.clone()).await, "event");
        }
        unclaimed(last.send(payload).await, "event");
    }
}

/// Server events (`kind = Event`) in arrival order.
pub struct EventReceiver {
    rx: mpsc::Receiver<Vec<u8>>,
}

impl EventReceiver {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

/// Fan-out of connection lifecycle events (unbounded: rare and must not be lost).
#[derive(Default)]
pub(crate) struct ConnectionHub {
    subscribers: Mutex<Vec<mpsc::UnboundedSender<ConnectionEvent>>>,
}

impl ConnectionHub {
    pub(crate) fn subscribe(&self) -> ConnectionEventReceiver {
        let (tx, rx) = mpsc::unbounded_channel();
        self.subscribers.lock().push(tx);
        ConnectionEventReceiver { rx }
    }

    pub(crate) fn publish(&self, event: ConnectionEvent) {
        self.subscribers
            .lock()
            .retain(|s| s.send(event.clone()).is_ok());
    }
}

/// Connection lifecycle events.
pub struct ConnectionEventReceiver {
    rx: mpsc::UnboundedReceiver<ConnectionEvent>,
}

impl ConnectionEventReceiver {
    pub async fn recv(&mut self) -> Option<ConnectionEvent> {
        self.rx.recv().await
    }
}
