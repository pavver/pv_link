//! Async runtime abstractions shared by native (tokio) and wasm32 (browser) builds.
//!
//! Client code must only use these helpers instead of `tokio::spawn` / `tokio::time`.

use std::future::Future;
use std::pin::Pin;

#[cfg(not(target_arch = "wasm32"))]
pub use std::time::Duration;
#[cfg(all(feature = "ws", not(target_arch = "wasm32")))]
pub use tokio::time::{Instant, sleep, sleep_until, timeout};

/// Spawn a background task on the current runtime.
#[cfg(all(feature = "ws", not(target_arch = "wasm32")))]
pub fn spawn<F>(f: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(f)
}

#[cfg(target_arch = "wasm32")]
pub use web_time::{Duration, Instant};

/// Spawn a background task on the browser event loop.
#[cfg(target_arch = "wasm32")]
pub fn spawn<F>(f: F)
where
    F: Future<Output = ()> + 'static,
{
    wasm_bindgen_futures::spawn_local(f)
}

#[cfg(target_arch = "wasm32")]
pub async fn sleep(duration: Duration) {
    gloo_timers::future::sleep(duration).await;
}

#[cfg(target_arch = "wasm32")]
pub async fn sleep_until(deadline: Instant) {
    let now = Instant::now();
    if deadline > now {
        gloo_timers::future::sleep(deadline - now).await;
    }
}

/// Error returned by [`timeout`] when the deadline elapses.
#[cfg(target_arch = "wasm32")]
#[derive(Debug)]
pub struct Elapsed;

#[cfg(target_arch = "wasm32")]
pub async fn timeout<T, F: Future<Output = T>>(duration: Duration, f: F) -> Result<T, Elapsed> {
    let sleep_fut = gloo_timers::future::sleep(duration);
    tokio::select! {
        res = f => Ok(res),
        _ = sleep_fut => Err(Elapsed),
    }
}

/// `Send` on native targets, no bound on wasm32 (browser futures are `!Send`).
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// `Send` on native targets, no bound on wasm32 (browser futures are `!Send`).
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// `Send + Sync` on native targets, no bound on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}

/// `Send + Sync` on native targets, no bound on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// Pointer shared between tasks: `Arc` on native targets, `Rc` on wasm32, where nothing is `Send`.
#[cfg(all(feature = "ws", not(target_arch = "wasm32")))]
pub(crate) type MaybeArc<T> = std::sync::Arc<T>;

/// Pointer shared between tasks: `Arc` on native targets, `Rc` on wasm32, where nothing is `Send`.
#[cfg(all(feature = "ws", target_arch = "wasm32"))]
pub(crate) type MaybeArc<T> = std::rc::Rc<T>;

/// Boxed future that is `Send` on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Boxed future that is `Send` on native targets.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Spawn a fire-and-forget task, discarding the native join handle.
#[cfg(feature = "ws")]
pub(crate) fn spawn_detached<F>(f: F)
where
    F: Future<Output = ()> + MaybeSend + 'static,
{
    #[cfg(not(target_arch = "wasm32"))]
    drop(spawn(f));
    #[cfg(target_arch = "wasm32")]
    spawn(f);
}

/// The clock of one connection: the runtime's `Instant` as the core's `Timestamp`,
/// counted from the moment the connection started.
#[cfg(feature = "ws")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock {
    origin: Instant,
}

#[cfg(feature = "ws")]
impl Clock {
    pub(crate) fn start() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// Now, saturating at the largest timestamp.
    pub(crate) fn now(&self) -> pv_link_core::Timestamp {
        pv_link_core::Timestamp::from_duration(self.origin.elapsed())
    }

    /// The runtime instant of a timestamp of this clock.
    pub(crate) fn instant(&self, at: pv_link_core::Timestamp) -> Instant {
        self.origin + Duration::from_micros(at.as_micros())
    }
}
