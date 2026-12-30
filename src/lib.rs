//! shell-risk-lint — offline linter for risky patterns in shell scripts and
//! AI-agent command strings, pure Rust.

pub mod cli;
pub mod engine;
pub mod helptext;
pub mod json;
pub mod parser;
pub mod report;
pub mod rules;
pub mod secrets;

/// Crate version (kept in sync with `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// CLI tool name used in help, reports and error messages.
pub const TOOL_NAME: &str = "shell-risk-lint";
