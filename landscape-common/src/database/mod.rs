pub mod controller;
pub mod error;
pub mod repository;
pub mod store;
pub mod validator;

use uuid::Uuid;

pub type FlowId = u32;
pub type ConfigId = Uuid;
