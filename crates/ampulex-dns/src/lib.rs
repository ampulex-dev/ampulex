//! The DNS engine: listeners, cache, upstream pools and transports.

mod cache;
pub mod encrypted;
mod health;
#[cfg(feature = "https")]
mod https;
mod limiter;
mod mdns;
pub mod resolver;
pub mod server;
pub mod transport;
pub mod upstream;
pub mod wire;

pub use resolver::{Event, Filter, Observer, Resolver};
pub use transport::Resources;
