//! Blocking (`std::net`) client adapter for targets without tokio (such as ESP-IDF).

mod conn;
mod io;
mod setup;
mod url;
mod ws;

pub use conn::{BlockingClient, BlockingResponder};
pub use setup::{BlockingAuth, BlockingConfig};
