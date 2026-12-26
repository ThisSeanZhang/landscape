//! Command-line surface shared by the daemon and CLI subcommands.

pub mod auth;
pub mod config;
pub mod geo;
pub mod web;

pub use auth::{AuthAction, AuthArgs};
pub use config::{ConfigCliArgs, ConfigCliError, ConfigOutput};
pub use geo::*;
pub use web::*;
