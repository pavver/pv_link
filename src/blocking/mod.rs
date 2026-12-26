//! Blocking (`std::net` + pushed-frame) adapter for targets without tokio (such as ESP-IDF).

mod accept;
mod conn;
mod io;
mod link;
mod pushed;
mod setup;
mod url;
mod ws;

pub use accept::{AuthStep, BlockingAcceptAuth, BlockingServerConfig};
pub use conn::{BlockingConnection, BlockingResponder};
pub use pushed::{FrameFeeder, FrameSink};
pub use setup::{BlockingAuth, BlockingConfig};
