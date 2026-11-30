//! Low-level network address and protocol primitives shared across domains.

pub mod ip;
pub mod mac;
pub mod proto_code;

pub use ip::*;
pub use mac::*;
pub use proto_code::*;
