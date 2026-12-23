//! RTM_GETLINK needs two separate dumps. AF_UNSPEC gives us link identity
//! and admin state, AF_BRIDGE gives us the bridge and port VLAN tables.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use futures::TryStreamExt;
use landscape_common::net::MacAddr;
use netlink_packet_route::{
    AddressFamily,
    link::{
        AfSpecBridge, BridgeVlanInfoFlags as Flags, InfoBridge, InfoData, InfoKind, InfoVlan,
        LinkAttribute, LinkExtentMask, LinkFlags, LinkInfo, LinkLayerType, LinkMessage,
        VlanProtocol,
    },
};
use rtnetlink::Handle;

use super::{BRIDGE_NAME, OWNER_GROUP, svi_name};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchLink {
    pub index: u32,
    pub up: bool,
    pub mac: MacAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchPort {
    pub is_vlan_device: bool,
    pub managed_bridge: bool,
    pub link: SwitchLink,
    /// Only PVID and egress-untagged flags. Keep both bits so drift is visible.
    pub vlans: BTreeMap<u16, Flags>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanSwitchState {
    pub bridge: SwitchLink,
    pub vlan_filtering: bool,
    pub default_pvid: u16,
    pub self_vlans: BTreeMap<u16, Flags>,
    pub interfaces: BTreeMap<u16, SwitchLink>,
    pub ports: BTreeMap<String, SwitchPort>,
    /// Present gateways that cannot currently carry Ethernet LAN traffic.
    pub unsupported_ifaces: BTreeSet<String>,
}

#[derive(Default)]
pub(super) struct Link {
    pub index: u32,
    pub controller: Option<u32>,
    pub(super) parent: Option<u32>,
    pub up: bool,
    pub mac: Option<MacAddr>,
    pub link_type: LinkLayerType,
    pub owned: bool,
    pub managed_bridge: bool,
    pub kind: Option<InfoKind>,
    protocol: Option<VlanProtocol>,
    vid: Option<u16>,
    filtering: Option<bool>,
    default_pvid: Option<u16>,
}

impl Link {
    fn parse(msg: LinkMessage) -> Result<(String, Self)> {
        let mut name = None;
        let mut remote_link = false;
        let mut link = Self {
            index: msg.header.index,
            link_type: msg.header.link_layer_type,
            up: msg.header.flags.contains(LinkFlags::Up),
            ..Default::default()
        };
        for attr in msg.attributes {
            match attr {
                LinkAttribute::IfName(value) => name = Some(value),
                LinkAttribute::Group(value) => {
                    link.owned = value == OWNER_GROUP;
                    link.managed_bridge = value == super::interface::BRIDGE_GROUP;
                }
                LinkAttribute::Controller(index) => link.controller = Some(index),
                LinkAttribute::Link(index) => link.parent = Some(index),
                LinkAttribute::LinkNetNsId(_) => remote_link = true,
                LinkAttribute::Address(bytes) => {
                    if let Ok(addr) = <[u8; 6]>::try_from(bytes) {
                        link.mac = Some(addr.into());
                    }
                }
                LinkAttribute::LinkInfo(infos) => link.parse_info(infos),
                _ => {}
            }
        }
        // IFLA_LINK on veth denotes its peer. An index in another netns
        // can also coincide with a local bridge index. Neither is a local parent.
        if remote_link || link.kind == Some(InfoKind::Veth) {
            link.parent = None;
        }
        Ok((name.context("RTM_GETLINK missing interface name")?, link))
    }

    fn parse_info(&mut self, infos: Vec<LinkInfo>) {
        for info in infos {
            match info {
                LinkInfo::Kind(kind) => self.kind = Some(kind),
                LinkInfo::Data(InfoData::Bridge(data)) => {
                    for item in data {
                        match item {
                            InfoBridge::VlanFiltering(v) => self.filtering = Some(v),
                            InfoBridge::VlanDefaultPvid(v) => self.default_pvid = Some(v),
                            InfoBridge::VlanProtocol(v) => self.protocol = Some(v),
                            _ => {}
                        }
                    }
                }
                LinkInfo::Data(InfoData::Vlan(data)) => {
                    for item in data {
                        match item {
                            InfoVlan::Id(v) => self.vid = Some(v),
                            InfoVlan::Protocol(v) => self.protocol = Some(v),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) fn gateway_mac(&self) -> Option<MacAddr> {
        let dev_type = crate::netlink::convert::convert_link_type(self.link_type);
        super::lan_gateway_mac(&dev_type, self.mac)
    }

    pub(super) fn state(&self) -> Result<SwitchLink> {
        Ok(SwitchLink {
            index: self.index,
            up: self.up,
            mac: self.mac.context("expected a six-byte LAN MAC address")?,
        })
    }
}

pub(super) type Links = BTreeMap<String, Link>;

pub(super) async fn links(handle: &Handle) -> Result<Links> {
    let mut stream = handle
        .link()
        .get()
        .set_filter_mask(AddressFamily::Unspec, vec![LinkExtentMask::SkipStats])
        .execute();
    let mut links = Links::new();
    while let Some(msg) = stream.try_next().await.context("dump LAN links")? {
        let (name, link) = Link::parse(msg)?;
        links.insert(name, link);
    }
    Ok(links)
}

pub(super) fn decode_vlans(specs: &[AfSpecBridge]) -> Result<BTreeMap<u16, Flags>> {
    let mut result = BTreeMap::new();
    let mut begin = None;
    for spec in specs {
        let AfSpecBridge::VlanInfo(info) = spec else { continue };
        let flags = info.flags & (Flags::Pvid | Flags::Untagged);
        if info.flags.contains(Flags::RangeBegin) {
            ensure!(begin.is_none(), "nested bridge VLAN range");
            begin = Some((info.vid, flags));
        } else if info.flags.contains(Flags::RangeEnd) {
            let (start, first) = begin.take().context("missing bridge VLAN range start")?;
            ensure!(start <= info.vid && first == flags, "invalid bridge VLAN range");
            result.extend((start..=info.vid).map(|vid| (vid, flags)));
        } else {
            ensure!(begin.is_none(), "interrupted bridge VLAN range");
            result.insert(info.vid, flags);
        }
    }
    ensure!(begin.is_none(), "missing bridge VLAN range end");
    Ok(result)
}

pub(super) async fn read(handle: &Handle, links: &Links) -> Result<Option<LanSwitchState>> {
    let Some(bridge) = links.get(BRIDGE_NAME) else { return Ok(None) };
    ensure!(
        bridge.owned && bridge.kind == Some(InfoKind::Bridge) && bridge.controller.is_none(),
        "{BRIDGE_NAME} is not a Landscape LAN bridge"
    );
    ensure!(bridge.protocol == Some(VlanProtocol::Ieee8021Q), "expected 802.1Q on {BRIDGE_NAME}");
    let mut state = LanSwitchState {
        bridge: bridge.state()?,
        vlan_filtering: bridge.filtering.context("missing bridge VLAN filtering state")?,
        default_pvid: bridge.default_pvid.context("missing bridge default PVID")?,
        self_vlans: BTreeMap::new(),
        interfaces: BTreeMap::new(),
        ports: BTreeMap::new(),
        unsupported_ifaces: BTreeSet::new(),
    };
    // Ignore unrelated bridges before expanding potentially large trunk ranges.
    let mut tables: BTreeMap<_, _> = links
        .values()
        .filter(|l| l.index == bridge.index || l.controller == Some(bridge.index))
        .map(|l| (l.index, BTreeMap::new()))
        .collect();
    let mut stream = handle
        .link()
        .get()
        .set_filter_mask(AddressFamily::Bridge, vec![LinkExtentMask::BrvlanCompressed])
        .execute();
    while let Some(msg) = stream.try_next().await.context("dump bridge VLANs")? {
        let Some(table) = tables.get_mut(&msg.header.index) else { continue };
        for attr in msg.attributes {
            if let LinkAttribute::AfSpecBridge(specs) = attr {
                table.extend(decode_vlans(&specs)?);
            }
        }
    }
    state.self_vlans = tables.remove(&bridge.index).unwrap_or_default();
    for (name, link) in links {
        if link.controller == Some(bridge.index) {
            state.ports.insert(
                name.clone(),
                SwitchPort {
                    is_vlan_device: link.kind == Some(InfoKind::Vlan),
                    managed_bridge: false,
                    link: link.state()?,
                    vlans: tables.remove(&link.index).unwrap_or_default(),
                },
            );
        }
        if link.parent == Some(bridge.index) && link.kind == Some(InfoKind::Vlan) {
            let vid = link.vid.context("missing LAN VLAN ID")?;
            ensure!(
                link.owned
                    && *name == svi_name(vid)
                    && link.controller.is_none()
                    && link.protocol == Some(VlanProtocol::Ieee8021Q),
                "unexpected VLAN interface {name} on {BRIDGE_NAME}"
            );
            state.interfaces.insert(vid, link.state()?);
        }
    }
    Ok(Some(state))
}
