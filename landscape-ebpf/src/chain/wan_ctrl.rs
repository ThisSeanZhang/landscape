//! Global WAN control-plane ringbuf demultiplexer (`WanCtrlHub`).
//!
//! Control-plane frames emitted by `xdp_wan_intro` (or `tc_wan_ingress_intro`
//! on TC-only interfaces) arrive in one shared `wan_ctrl_ringbuf` with a fixed
//! 16-byte [`WanCtrlEventHdr`] carrying `(ifindex, vlan_layers, vid1, vid2)`
//! followed by the raw Ethernet frame bytes.
//!
//! `WanCtrlHub` runs a single lazily-started Tokio consumer task over that
//! ringbuf and fans each frame out (zero-copy via `Arc<[u8]>`) to all
//! subscribers matching `(VlanKey, CtrlKind)`. Individual protocol clients
//! (PPPoE, DHCPv4, gateway ARP, ...) perform their own protocol-level filtering
//! (`Host-Uniq`, `session_id`, `xid`, MAC, etc.), mirroring the kernel's
//! `AF_PACKET` fan-out semantics without `ETH_P_ALL` or kernel VLAN stripping.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock, Weak};

use libbpf_rs::{MapCore, MapHandle, RingBufferBuilder};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zerocopy::FromBytes;

use crate::metric::{dup_epoll_async_fd, run_ringbuf_loop};

/// Must match `WAN_CTRL_MAX_PKT_LEN` in `src/bpf/map/wan_ctrl.h`.
pub const WAN_CTRL_MAX_PKT_LEN: usize = 1536;

/// Coarse control-plane classification tag. Mirrors `WAN_CTRL_KIND_*` in
/// `src/bpf/map/wan_ctrl.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CtrlKind {
    Other = 0,
    PppoeDisc = 1,
    PppoeCtrl = 2,
    Arp = 3,
    Ipv4Ctrl = 4,
    Ipv6Ctrl = 5,
}

impl CtrlKind {
    pub fn from_raw(v: u8) -> Self {
        match v {
            1 => Self::PppoeDisc,
            2 => Self::PppoeCtrl,
            3 => Self::Arp,
            4 => Self::Ipv4Ctrl,
            5 => Self::Ipv6Ctrl,
            _ => Self::Other,
        }
    }
}

/// Wire header matching `struct wan_ctrl_event_hdr` in `src/bpf/map/wan_ctrl.h`.
#[derive(Debug, Clone, Copy, FromBytes)]
#[repr(C)]
pub struct WanCtrlEventHdr {
    pub ifindex: u32,
    pub vid1: u16,
    pub vid2: u16,
    pub vlan_layers: u8,
    pub kind: u8,
    pub l3_offset: u16,
    pub pkt_len: u32,
}

const _: () = {
    assert!(std::mem::size_of::<WanCtrlEventHdr>() == 16);
};

/// Link + VLAN identity for routing control-plane frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VlanKey {
    pub ifindex: u32,
    pub vlan_layers: u8,
    pub vid1: u16,
    pub vid2: u16,
}

impl VlanKey {
    pub const fn untagged(ifindex: u32) -> Self {
        Self { ifindex, vlan_layers: 0, vid1: 0, vid2: 0 }
    }

    pub const fn single(ifindex: u32, vid: u16) -> Self {
        Self {
            ifindex,
            vlan_layers: 1,
            vid1: vid & 0x0fff,
            vid2: 0,
        }
    }

    pub const fn qinq(ifindex: u32, s_vid: u16, c_vid: u16) -> Self {
        Self {
            ifindex,
            vlan_layers: 2,
            vid1: s_vid & 0x0fff,
            vid2: c_vid & 0x0fff,
        }
    }
}

/// Per-link native VLAN encapsulation configuration (used by both the egress
/// exit programs and userspace control-plane frame builders).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum VlanEncap {
    #[default]
    None,
    Single {
        vid: u16,
        pcp: u8,
    },
    QinQ {
        outer_tpid: u16,
        s_vid: u16,
        s_pcp: u8,
        c_vid: u16,
        c_pcp: u8,
    },
}

impl VlanEncap {
    pub const fn layers(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Single { .. } => 1,
            Self::QinQ { .. } => 2,
        }
    }

    pub const fn to_vlan_key(&self, ifindex: u32) -> VlanKey {
        match *self {
            Self::None => VlanKey::untagged(ifindex),
            Self::Single { vid, .. } => VlanKey::single(ifindex, vid),
            Self::QinQ { s_vid, c_vid, .. } => VlanKey::qinq(ifindex, s_vid, c_vid),
        }
    }

    pub const fn outer_tpid_be(&self) -> u16 {
        match *self {
            Self::None => 0,
            Self::Single { .. } => 0x8100u16.to_be(),
            Self::QinQ { outer_tpid, .. } => outer_tpid.to_be(),
        }
    }

    pub const fn outer_tci_be(&self) -> u16 {
        match *self {
            Self::None => 0,
            Self::Single { vid, pcp } => ((((pcp & 0x07) as u16) << 13) | (vid & 0x0fff)).to_be(),
            Self::QinQ { s_vid, s_pcp, .. } => {
                ((((s_pcp & 0x07) as u16) << 13) | (s_vid & 0x0fff)).to_be()
            }
        }
    }

    pub const fn inner_tci_be(&self) -> u16 {
        match *self {
            Self::QinQ { c_vid, c_pcp, .. } => {
                ((((c_pcp & 0x07) as u16) << 13) | (c_vid & 0x0fff)).to_be()
            }
            _ => 0,
        }
    }

    /// Insert 1 or 2 VLAN tags right after the 12-byte MAC pair of an untagged
    /// Ethernet frame. Returns the original frame unchanged when `None`.
    pub fn wrap_eth_frame(&self, frame: &[u8]) -> Vec<u8> {
        if matches!(self, Self::None) || frame.len() < 14 {
            return frame.to_vec();
        }
        let extra = (self.layers() as usize) * 4;
        let mut out = Vec::with_capacity(frame.len() + extra);
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&self.outer_tpid_be().to_ne_bytes());
        out.extend_from_slice(&self.outer_tci_be().to_ne_bytes());
        if self.layers() == 2 {
            out.extend_from_slice(&0x8100u16.to_be_bytes());
            out.extend_from_slice(&self.inner_tci_be().to_ne_bytes());
        }
        out.extend_from_slice(&frame[12..]);
        out
    }

    /// Strip up to 2 inline VLAN tags (0x8100 / 0x88a8) from a received frame
    /// so upper-layer parsers always see a plain 14-byte Ethernet header.
    pub fn strip_inline_vlans(frame: &[u8]) -> Vec<u8> {
        if frame.len() < 14 {
            return frame.to_vec();
        }
        let mut offset = 12usize;
        let mut stripped = 0usize;
        while stripped < 2 && offset + 4 <= frame.len() {
            let tpid = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
            if tpid == 0x8100 || tpid == 0x88a8 {
                offset += 4;
                stripped += 1;
            } else {
                break;
            }
        }
        if stripped == 0 {
            return frame.to_vec();
        }
        let mut out = Vec::with_capacity(frame.len() - stripped * 4);
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&frame[offset..]);
        out
    }
}

/// One received control-plane frame delivered to subscribers.
#[derive(Debug, Clone)]
pub struct CtrlFrame {
    pub vlan: VlanKey,
    pub kind: CtrlKind,
    pub l3_offset: u16,
    pub data: Arc<[u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SubKey {
    vlan: VlanKey,
    kind: CtrlKind,
}

struct Subscriber {
    id: u64,
    tx: mpsc::Sender<CtrlFrame>,
}

#[derive(Default)]
struct SubTable {
    next_id: u64,
    by_key: HashMap<SubKey, Vec<Subscriber>>,
}

impl SubTable {
    fn insert(&mut self, key: SubKey, tx: mpsc::Sender<CtrlFrame>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.by_key.entry(key).or_default().push(Subscriber { id, tx });
        id
    }

    fn remove(&mut self, key: SubKey, id: u64) {
        if let Some(list) = self.by_key.get_mut(&key) {
            list.retain(|s| s.id != id);
            if list.is_empty() {
                self.by_key.remove(&key);
            }
        }
    }

    fn dispatch(&self, frame: CtrlFrame) {
        let key = SubKey { vlan: frame.vlan, kind: frame.kind };
        let Some(list) = self.by_key.get(&key) else {
            return;
        };
        for sub in list {
            let _ = sub.tx.try_send(frame.clone());
        }
    }
}

/// Process-wide WAN control-plane ringbuf demultiplexer.
pub struct WanCtrlHub {
    ringbuf_map: Option<MapHandle>,
    subs: Arc<RwLock<SubTable>>,
    started: Mutex<bool>,
    cancel: CancellationToken,
}

impl WanCtrlHub {
    /// Wrap a ringbuf map handle (typically cloned from the seed `xdp_wan_intro`
    /// skeleton's `wan_ctrl_ringbuf`). The async consumer loop is started lazily
    /// on the first [`Self::subscribe`] call so synchronous tests without a
    /// Tokio runtime can still construct `RouteBackbone`.
    pub(crate) fn new(ringbuf_map: MapHandle) -> Self {
        Self {
            ringbuf_map: Some(ringbuf_map),
            subs: Arc::new(RwLock::new(SubTable::default())),
            started: Mutex::new(false),
            cancel: CancellationToken::new(),
        }
    }

    /// Test-only constructor without a backing BPF ringbuf.
    #[cfg(test)]
    pub(crate) fn new_in_memory() -> Self {
        Self {
            ringbuf_map: None,
            subs: Arc::new(RwLock::new(SubTable::default())),
            started: Mutex::new(true),
            cancel: CancellationToken::new(),
        }
    }

    /// Ensure the Tokio ringbuf consumer task is running. Safe to call multiple
    /// times; returns an error if called outside a Tokio runtime or if ringbuf
    /// initialization fails.
    pub fn ensure_started(&self) -> Result<(), String> {
        let mut started = self.started.lock().unwrap();
        if *started {
            return Ok(());
        }
        let Some(map) = &self.ringbuf_map else {
            *started = true;
            return Ok(());
        };
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|e| format!("wan_ctrl_hub requires a Tokio runtime: {e}"))?;

        let subs = self.subs.clone();
        let callback = move |raw: &[u8]| -> i32 {
            dispatch_wire_event(&subs, raw);
            0
        };

        let mut builder = RingBufferBuilder::new();
        builder.add(map, callback).map_err(|e| format!("failed to add wan_ctrl_ringbuf: {e}"))?;
        let ringbuf =
            builder.build().map_err(|e| format!("failed to build wan_ctrl_ringbuf: {e}"))?;
        let async_fd = dup_epoll_async_fd(ringbuf.epoll_fd())?;
        let cancel = self.cancel.clone();

        handle.spawn(async move {
            run_ringbuf_loop(ringbuf, async_fd, cancel).await;
        });

        *started = true;
        Ok(())
    }

    /// Subscribe to control-plane frames matching `(vlan, kind)`.
    ///
    /// Dropping the returned [`CtrlSubGuard`] automatically unregisters the
    /// subscription.
    pub fn subscribe(
        self: &Arc<Self>,
        vlan: VlanKey,
        kind: CtrlKind,
        capacity: usize,
    ) -> Result<(mpsc::Receiver<CtrlFrame>, CtrlSubGuard), String> {
        self.ensure_started()?;
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let key = SubKey { vlan, kind };
        let id = self.subs.write().unwrap().insert(key, tx);
        Ok((rx, CtrlSubGuard { hub: Arc::downgrade(self), key, id }))
    }

    fn unsubscribe(&self, key: SubKey, id: u64) {
        self.subs.write().unwrap().remove(key, id);
    }

    /// Parse a raw wire event and dispatch it to matching subscribers (used by
    /// unit tests and by the ringbuf callback).
    #[cfg(test)]
    pub(crate) fn inject_wire(&self, raw: &[u8]) {
        dispatch_wire_event(&self.subs, raw);
    }
}

impl Drop for WanCtrlHub {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// RAII subscription guard; detaches from [`WanCtrlHub`] on drop.
pub struct CtrlSubGuard {
    hub: Weak<WanCtrlHub>,
    key: SubKey,
    id: u64,
}

impl Drop for CtrlSubGuard {
    fn drop(&mut self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.unsubscribe(self.key, self.id);
        }
    }
}

fn dispatch_wire_event(subs: &RwLock<SubTable>, raw: &[u8]) {
    let hdr_len = std::mem::size_of::<WanCtrlEventHdr>();
    if raw.len() < hdr_len {
        return;
    }
    let Ok(hdr) = WanCtrlEventHdr::read_from_bytes(&raw[..hdr_len]) else {
        return;
    };
    let pkt_len = (hdr.pkt_len as usize).min(raw.len() - hdr_len);
    if pkt_len == 0 {
        return;
    }
    let vlan = VlanKey {
        ifindex: hdr.ifindex,
        vlan_layers: hdr.vlan_layers,
        vid1: hdr.vid1,
        vid2: hdr.vid2,
    };
    let kind = CtrlKind::from_raw(hdr.kind);
    let data: Arc<[u8]> = Arc::from(&raw[hdr_len..hdr_len + pkt_len]);
    let frame = CtrlFrame { vlan, kind, l3_offset: hdr.l3_offset, data };
    subs.read().unwrap().dispatch(frame);
}

/// Clone a `MapHandle` from any `MapCore` (e.g. a skeleton map) by its kernel
/// map id so the hub owns an independent fd.
pub(crate) fn clone_map_handle(map: &dyn MapCore) -> Result<MapHandle, libbpf_rs::Error> {
    let info = map.info()?;
    MapHandle::from_map_id(info.info.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire_event(vlan: VlanKey, kind: CtrlKind, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + payload.len());
        buf.extend_from_slice(&vlan.ifindex.to_ne_bytes());
        buf.extend_from_slice(&vlan.vid1.to_ne_bytes());
        buf.extend_from_slice(&vlan.vid2.to_ne_bytes());
        buf.push(vlan.vlan_layers);
        buf.push(kind as u8);
        buf.extend_from_slice(&14u16.to_ne_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn fanout_to_multiple_subscribers_and_guard_drop() {
        let hub = Arc::new(WanCtrlHub::new_in_memory());
        let vlan = VlanKey::untagged(7);
        let (mut rx1, g1) = hub.subscribe(vlan, CtrlKind::PppoeDisc, 8).unwrap();
        let (mut rx2, _g2) = hub.subscribe(vlan, CtrlKind::PppoeDisc, 8).unwrap();
        let (mut rx_other, _g3) =
            hub.subscribe(VlanKey::single(7, 41), CtrlKind::PppoeDisc, 8).unwrap();

        let raw = wire_event(vlan, CtrlKind::PppoeDisc, &[0xaa, 0xbb, 0xcc]);
        hub.inject_wire(&raw);

        let f1 = rx1.try_recv().expect("sub1 should receive");
        let f2 = rx2.try_recv().expect("sub2 should receive");
        assert_eq!(&*f1.data, &[0xaa, 0xbb, 0xcc]);
        assert!(Arc::ptr_eq(&f1.data, &f2.data), "fan-out must be zero-copy");
        assert!(rx_other.try_recv().is_err(), "different VLAN must be isolated");

        drop(g1);
        hub.inject_wire(&raw);
        assert!(rx1.try_recv().is_err(), "dropped guard must unsubscribe");
        assert!(rx2.try_recv().is_ok(), "remaining subscriber still receives");
    }

    #[test]
    fn vlan_keys_isolate_untagged_single_and_qinq() {
        let hub = Arc::new(WanCtrlHub::new_in_memory());
        let k0 = VlanKey::untagged(3);
        let k1 = VlanKey::single(3, 41);
        let k2 = VlanKey::qinq(3, 100, 41);

        let (mut r0, _g0) = hub.subscribe(k0, CtrlKind::PppoeCtrl, 4).unwrap();
        let (mut r1, _g1) = hub.subscribe(k1, CtrlKind::PppoeCtrl, 4).unwrap();
        let (mut r2, _g2) = hub.subscribe(k2, CtrlKind::PppoeCtrl, 4).unwrap();

        hub.inject_wire(&wire_event(k1, CtrlKind::PppoeCtrl, &[1]));
        hub.inject_wire(&wire_event(k2, CtrlKind::PppoeCtrl, &[2]));

        assert!(r0.try_recv().is_err());
        assert_eq!(&*r1.try_recv().unwrap().data, &[1]);
        assert_eq!(&*r2.try_recv().unwrap().data, &[2]);
    }

    #[test]
    fn vlan_encap_wrap_and_strip_roundtrip() {
        let mut plain = vec![0xaa; 6];
        plain.extend_from_slice(&[0xbb; 6]);
        plain.extend_from_slice(&0x8863u16.to_be_bytes());
        plain.extend_from_slice(&[0x11, 0x09, 0x00, 0x00]);

        let single = VlanEncap::Single { vid: 41, pcp: 3 };
        let wrapped1 = single.wrap_eth_frame(&plain);
        assert_eq!(wrapped1.len(), plain.len() + 4);
        assert_eq!(&wrapped1[12..14], &0x8100u16.to_be_bytes());
        assert_eq!(&wrapped1[14..16], &((3u16 << 13) | 41).to_be_bytes());
        assert_eq!(VlanEncap::strip_inline_vlans(&wrapped1), plain);

        let qinq = VlanEncap::QinQ {
            outer_tpid: 0x88a8,
            s_vid: 100,
            s_pcp: 2,
            c_vid: 41,
            c_pcp: 1,
        };
        let wrapped2 = qinq.wrap_eth_frame(&plain);
        assert_eq!(wrapped2.len(), plain.len() + 8);
        assert_eq!(&wrapped2[12..14], &0x88a8u16.to_be_bytes());
        assert_eq!(&wrapped2[16..18], &0x8100u16.to_be_bytes());
        assert_eq!(VlanEncap::strip_inline_vlans(&wrapped2), plain);
    }
}
