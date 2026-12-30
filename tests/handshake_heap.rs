//! Regression test measuring the transient heap peak of a full in-memory
//! `ClientSetup` + `ServerSetup` handshake (version exchange + Noise XX + auth + settings).

use pv_link_core::Keypair;
use pv_link_core::frame::Limits;
use pv_link_core::link::LinkMessage;
use pv_link_core::setup::{AuthDecision, ClientNext, ClientSetup, ServerNext, ServerSetup};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static MAX_SINGLE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && TRACKING.load(Ordering::Relaxed) {
            let size = layout.size();
            MAX_SINGLE.fetch_max(size, Ordering::Relaxed);
            let now = LIVE.fetch_add(size as isize, Ordering::Relaxed) + size as isize;
            if now > 0 {
                PEAK.fetch_max(now as usize, Ordering::Relaxed);
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACKING.load(Ordering::Relaxed) {
            LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && TRACKING.load(Ordering::Relaxed) {
            MAX_SINGLE.fetch_max(new_size, Ordering::Relaxed);
            let diff = new_size as isize - layout.size() as isize;
            let now = LIVE.fetch_add(diff, Ordering::Relaxed) + diff;
            if now > 0 {
                PEAK.fetch_max(now as usize, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn run_handshake(client_key: &Keypair, server_key: &Keypair) -> (usize, usize, usize) {
    LIVE.store(0, Ordering::SeqCst);
    PEAK.store(0, Ordering::SeqCst);
    MAX_SINGLE.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);

    let limits = Limits {
        max_chunk: 2048,
        max_message: 16 * 1024,
        max_partial: 4,
    };
    let mut client = ClientSetup::new("APP", "1", client_key, Some(server_key.public), limits);
    let mut server = ServerSetup::new("APP", "1", server_key, limits);

    let mut to_server: Option<LinkMessage> = None;
    let mut to_client: Option<LinkMessage> = None;
    let mut client_done = None;
    let mut server_done = None;

    while client_done.is_none() || server_done.is_none() {
        if client_done.is_none() {
            match client.next_step().expect("client step") {
                ClientNext::Send(msg) => {
                    assert!(to_server.is_none());
                    to_server = Some(msg);
                }
                ClientNext::Receive => {
                    if let Some(msg) = to_client.take() {
                        client.on_message(msg).expect("client on_message");
                    }
                }
                ClientNext::Hello => client.hello(b"dev-1").expect("client hello"),
                ClientNext::Credentials => {
                    client.credentials(Some(b"pin")).expect("client creds");
                }
                ClientNext::Done(est) => client_done = Some(est),
            }
        }
        if server_done.is_none() {
            match server.next_step().expect("server step") {
                ServerNext::Send(msg) => {
                    assert!(to_client.is_none());
                    to_client = Some(msg);
                }
                ServerNext::Receive => {
                    if let Some(msg) = to_server.take() {
                        server.on_message(msg).expect("server on_message");
                    }
                }
                ServerNext::Hello { .. } | ServerNext::Credentials { .. } => {
                    server
                        .decide(AuthDecision::Accepted {
                            payload: Vec::new(),
                        })
                        .expect("server decide");
                }
                ServerNext::Done(est) => server_done = Some(est),
            }
        }
    }

    let peak = PEAK.load(Ordering::SeqCst);
    let live_after = LIVE.load(Ordering::SeqCst).max(0) as usize;
    let max_single = MAX_SINGLE.load(Ordering::SeqCst);
    TRACKING.store(false, Ordering::SeqCst);

    assert_eq!(
        client_done.expect("client done").peer_key,
        server_key.public
    );
    assert_eq!(
        server_done.expect("server done").peer_key,
        client_key.public
    );
    (peak, live_after, max_single)
}

/// Measured host peak for `ClientSetup` + `ServerSetup` is ~3,759 B (dominated by `snow`'s
/// `HandshakeState`, ~888 B per side). Bound with ~25 % margin to catch regressions.
const MAX_HANDSHAKE_PEAK_BYTES: usize = 4_750;

#[test]
fn handshake_transient_heap_peak_stays_bounded() {
    let client_key = Keypair::generate().expect("client key");
    let server_key = Keypair::generate().expect("server key");

    let (peak, live_after, max_single) = run_handshake(&client_key, &server_key);
    assert!(peak > 0, "allocator must observe handshake allocations");
    assert!(
        peak <= MAX_HANDSHAKE_PEAK_BYTES,
        "handshake heap peak {peak} B exceeded bound {MAX_HANDSHAKE_PEAK_BYTES} B \
         (live_after={live_after} B, max_single={max_single} B)"
    );
}
