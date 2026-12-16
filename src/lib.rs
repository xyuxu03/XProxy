pub mod control;
pub mod core;
pub mod ctl;
pub mod edge;
pub mod hub;
pub mod platform;
pub mod transport;
pub mod wire;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const AUTHOR: &str = "Xyuxu";
pub const TAGLINE: &str = "Tree-shaped multi-hop proxy";
pub const CLI_LONG_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " · by Xyuxu");
