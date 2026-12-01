pub mod controller;
pub mod error;
pub mod repository;
pub mod store;
pub mod validation_error;
pub mod validator;

pub use validation_error::ServiceConfigError;

use uuid::Uuid;

pub type FlowId = u32;
pub type ConfigId = Uuid;
