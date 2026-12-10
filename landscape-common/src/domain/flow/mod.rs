use crate::database::FlowId;

pub mod api;
pub mod config;
pub mod dataplane;
pub mod dns_result_sink;
pub mod error;
pub mod flow_socket_registrar;
pub mod ip_mark;
pub mod mark;
pub mod qos;
pub mod runtime;
pub mod service;
pub mod trace;

pub use config::*;
pub use dns_result_sink::{DnsResultSink, NoopDnsResultSink};
pub use error::{
    DnsSocketRegisterError, DstIpRuleConfigError, DstIpRuleError, FlowRuleConfigError,
    FlowRuleError,
};
pub use flow_socket_registrar::{DnsListenerRole, FlowSocketRegistrar, NoopFlowSocketRegistrar};
pub use qos::{QOS_UNSET, QosClass};
pub use runtime::*;

/// Implicit "default flow" for unmatched traffic. It owns seeded rules
/// (e.g. the default DNS rule) and is editable from the UI, but has no
/// `FlowConfig` row — flow-existence checks must exempt it.
pub const DEFAULT_FLOW_ID: FlowId = 0;
