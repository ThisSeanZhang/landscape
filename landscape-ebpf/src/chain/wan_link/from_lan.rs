//! Publish a WAN's egress binding to its TC egress and XDP LAN roots.

use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd};

use libbpf_rs::{MapCore, MapFlags};

use super::{Inner, WanLinkDataplane};
use crate::bpf_error::LdEbpfResult;
use crate::chain::stage::{FromWanStageType, StageFamily};
use crate::maps::route::cache::PinBinding;
use crate::route_backbone::pinned_map;

/// The WAN interface and its bound IPv4/IPv6 addresses, prefixes, source MAC
/// and upstream gateways.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct WanEgressBinding {
    pub ifindex: u32,
    pub has_l2: bool,
    pub has_ipv4: bool,
    pub is_pppoe: bool,
    pub is_p2p: bool,
    pub wan_ip4: u32,
    pub wan_mask4: u32,
    pub gateway_ip4: u32,
    pub source_mac: [u8; 6],
    pub has_ipv6: bool,
    pub wan_ip6: [u8; 16],
    pub wan_mask6: [u8; 16],
    pub gateway_ip6: [u8; 16],
}

impl WanEgressBinding {
    fn pin_binding(self, family: StageFamily) -> Option<PinBinding> {
        let (address, prefix_len) = match family {
            StageFamily::V4 if self.has_ipv4 => (IpAddr::from(self.wan_ip4.to_ne_bytes()), 32),
            StageFamily::V6 if self.has_ipv6 => {
                (IpAddr::from(self.wan_ip6), u128::from_be_bytes(self.wan_mask6).count_ones() as u8)
            }
            _ => return None,
        };
        Some(PinBinding {
            ifindex: self.ifindex,
            address,
            prefix_len,
            has_mac: self.has_l2,
        })
    }

    fn from_link(inner: &Inner) -> Self {
        let mut binding = Self {
            ifindex: inner.ifindex.unwrap_or_default(),
            has_l2: inner.has_eth_header,
            is_p2p: inner.is_ppp,
            is_pppoe: inner.native_on_current_iface(),
            ..Self::default()
        };
        // A hotplug observation can precede the new interface's address bind.
        if let Some(bind) = inner.v4
            && Some(bind.ifindex) == inner.ifindex
            && let IpAddr::V4(ip) = bind.addr
        {
            binding.has_ipv4 = true;
            binding.is_pppoe |= bind.is_pppoe;
            binding.wan_ip4 = ip.to_bits().to_be();
            let prefix = bind.mask.min(32);
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            binding.wan_mask4 = mask.to_be();
            if let Some(IpAddr::V4(gateway)) = bind.gateway {
                binding.gateway_ip4 = gateway.to_bits().to_be();
            }
            binding.source_mac = bind.mac.map(|mac| mac.octets()).unwrap_or_default();
        }
        if let Some(bind) = inner.v6
            && Some(bind.ifindex) == inner.ifindex
            && let IpAddr::V6(ip) = bind.addr
        {
            binding.has_ipv6 = true;
            if !binding.has_ipv4 {
                binding.source_mac = bind.mac.map(|mac| mac.octets()).unwrap_or_default();
            }
            binding.is_pppoe |= bind.is_pppoe;
            binding.wan_ip6 = ip.octets();
            let prefix = bind.mask.min(128);
            for (i, byte) in binding.wan_mask6.iter_mut().enumerate() {
                let bits = prefix.saturating_sub((i as u8) * 8);
                *byte = match bits {
                    0 => 0,
                    1..=8 => u8::MAX << (8 - bits),
                    _ => u8::MAX,
                };
            }
            if let Some(IpAddr::V6(gateway)) = bind.gateway {
                binding.gateway_ip6 = gateway.octets();
            }
        }
        binding
    }
}

impl WanLinkDataplane {
    pub(super) fn refresh_from_lan_roots(&self, inner: &mut Inner) -> LdEbpfResult<()> {
        let binding = WanEgressBinding::from_link(inner);
        if inner.published_egress_binding == Some(binding) {
            return Ok(());
        }

        // Each replacement reuses its predecessor's next-stage map. This keeps
        // both family chains wired even for packets already running in an old root.
        let old_xdp = inner.xdp.lan_root.as_ref();
        let old_tc = inner.tc.egress_root.as_ref();
        let mut xdp = Self::build_lan_root(
            &self.backbone,
            self.id,
            &binding,
            old_xdp,
            self.xdp_lan_exit_map.as_fd(),
        )?;
        let mut tc = Self::build_egress_root(
            &self.backbone,
            &binding,
            old_tc,
            self.tc_wan_egress_exit_map.as_fd(),
        )?;
        xdp.sync_gateway_mac(&inner.gateway_arp);
        tc.sync_gateway_mac(&inner.gateway_arp);

        let tc_slots = pinned_map(&self.backbone.paths().tc_wan_egress_roots_path())?;
        let slot = u32::from(self.id).to_ne_bytes();
        let tc_fd = tc.prog_fd().to_ne_bytes();
        self.backbone
            .register_xdp_lan_root(self.id, xdp.skel.progs.xdp_lan_root.as_fd().as_raw_fd())?;
        if let Err(err) = tc_slots.update(&slot, &tc_fd, MapFlags::ANY) {
            // The two dispatch arrays are updated separately. Keep both old roots
            // alive until success. On first load, new()'s error path cleans the slots.
            if let Some(old) = old_xdp {
                let old_fd = old.skel.progs.xdp_lan_root.as_fd().as_raw_fd();
                if let Err(rollback_err) = self.backbone.register_xdp_lan_root(self.id, old_fd) {
                    inner.published_egress_binding = None;
                    tracing::error!(chain = self.id, %err, %rollback_err, "restoring XDP root failed");
                    return Err(rollback_err);
                }
            }
            return Err(err.into());
        }
        inner.xdp.lan_root = Some(xdp);
        inner.tc.egress_root = Some(tc);
        // Only a successful TC + XDP publication can become a migration target.
        let previous = inner.published_egress_binding.replace(binding).unwrap_or_default();
        for family in StageFamily::ALL {
            self.backbone.route_cache().wan_binding_changed(
                self.backbone.paths(),
                family,
                self.id,
                previous.pin_binding(family),
                binding.pin_binding(family),
                inner.tc.ingress_stages.contains_key(&(FromWanStageType::Nat, family)),
            );
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "test-chain"))]
mod tests;

#[cfg(test)]
mod binding_tests {
    use super::super::AddrBind;
    use super::*;
    use landscape_common::net::MacAddr;

    #[test]
    fn native_encapsulation_and_mac_survive_family_churn() {
        let mac = MacAddr::new(2, 0, 0, 0, 0, 1);
        let v4 = AddrBind {
            ifindex: 7,
            addr: "192.0.2.1".parse().unwrap(),
            gateway: None,
            mask: 32,
            mac: Some(mac),
            is_pppoe: true,
        };
        let v6 = AddrBind {
            addr: "2001:db8::1".parse().unwrap(),
            mask: 128,
            is_pppoe: false,
            ..v4
        };
        let mut inner = Inner {
            ifindex: Some(7),
            has_eth_header: true,
            v4: Some(v4),
            v6: Some(v6),
            ..Default::default()
        };
        assert!(WanEgressBinding::from_link(&inner).is_pppoe);
        inner.native_session = Some((crate::chain::wan_ctrl::VlanKey::untagged(7), 41));
        inner.v4 = None;
        let only_v6 = WanEgressBinding::from_link(&inner);
        assert!(only_v6.is_pppoe && only_v6.has_ipv6 && !only_v6.has_ipv4);
        assert_eq!(only_v6.source_mac, mac.octets());
        inner.ifindex = Some(8);
        assert!(!WanEgressBinding::from_link(&inner).is_pppoe);
    }
}
