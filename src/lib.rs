pub mod archive;
pub mod config;
pub mod engine;
pub mod error;
pub mod manifest;
pub mod mcp;
pub mod plan;
pub mod probe;
pub mod target;
pub mod transport;

pub const PRODUCT: &str = "JOONS 3.0";
pub const MODULE: &str = "JOONS Deploy 261218";
pub const REVISION: &str = "261218";
pub const SCHEMA_VERSION: u32 = 1;
pub const BUILD_COMMIT: &str = env!("JOONS_BUILD_COMMIT");
