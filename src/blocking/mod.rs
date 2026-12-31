//! Blocking (`std::net` + pushed-frame) adapter for targets without tokio (such as ESP-IDF).

mod accept;
mod conn;
mod dial;
mod hub;
mod hub_loop;
mod io;
mod pushed;
mod setup;
mod url;
mod ws;

pub use accept::{AuthStep, BlockingAcceptAuth, HubConfig};
pub use conn::{BlockingConnection, BlockingResponder};
pub use dial::{DialedLink, LinkCloser};
pub use hub::{Hub, HubCtx, HubHandle, HubHandler};
pub use pushed::{FrameFeeder, FrameSink};
pub use setup::{BlockingAuth, BlockingConfig};
