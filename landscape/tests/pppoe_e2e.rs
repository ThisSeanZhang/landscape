//! End-to-end smoke tests for the native PPPoE client
//! (`landscape::wan_service::pppoe_client::run`).
//!
//! Each test connects two network namespaces with a veth pair. The native
//! client uses eBPF and netlink in one namespace. The other namespace runs
//! a scripted peer or a PPPoE access concentrator.
//!
//! Data path tests also require kernel PPPoE support, /dev/ppp, rp-pppoe
//! with kernel support, pppd with pppoe.so, unshare, mount and ping.
//! Run as root. The first command runs only the scripted scenarios.
//!
//! ```text
//! cargo test -p landscape --test pppoe_e2e scenarios:: -- --ignored
//! cargo test -p landscape --test pppoe_e2e -- --ignored --test-threads=1
//! ```

#[path = "pppoe_e2e/mod.rs"]
mod pppoe_e2e;
