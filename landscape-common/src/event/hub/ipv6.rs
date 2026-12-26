use std::net::Ipv6Addr;

use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::net::MacAddr;

/// How an IPv6 address was assigned/learned by the LAN IPv6 server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6AssignSource {
    /// Learned from ND/RA observation (SLAAC).
    Slaac,
    /// Assigned through a DHCPv6 IA_NA exchange (incl. static bindings).
    Dhcpv6,
}

/// A single assigned address together with how it was obtained. Flush events
/// carry a device's full address set, which may mix sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6AssignAddress {
    pub ip: Ipv6Addr,
    pub source: Ipv6AssignSource,
}

impl Ipv6AssignAddress {
    pub fn slaac(ip: Ipv6Addr) -> Self {
        Self { ip, source: Ipv6AssignSource::Slaac }
    }

    pub fn dhcpv6(ip: Ipv6Addr) -> Self {
        Self { ip, source: Ipv6AssignSource::Dhcpv6 }
    }
}

#[derive(Debug, Clone)]
pub struct Ipv6AssignInfo {
    pub iface_name: String,
    pub mac: MacAddr,
    pub ips: Vec<Ipv6AssignAddress>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub enum Ipv6AssignEvent {
    Allocated(Ipv6AssignInfo),
    Expired(Ipv6AssignInfo),
    Flush(Ipv6AssignInfo),
}

// ── Sender ────────────────────────────────────────────────────

#[derive(Clone)]
pub struct Ipv6AssignEventSender {
    tx: mpsc::Sender<Ipv6AssignEvent>,
}

impl Ipv6AssignEventSender {
    pub fn new(tx: mpsc::Sender<Ipv6AssignEvent>) -> Self {
        Self { tx }
    }

    pub async fn send(
        &self,
        event: Ipv6AssignEvent,
    ) -> Result<(), mpsc::error::SendError<Ipv6AssignEvent>> {
        self.tx.send(event).await
    }

    pub fn try_send(
        &self,
        event: Ipv6AssignEvent,
    ) -> Result<(), mpsc::error::TrySendError<Ipv6AssignEvent>> {
        self.tx.try_send(event)
    }
}

// ── Reader ────────────────────────────────────────────────────

pub struct Ipv6AssignEventReader {
    rx: broadcast::Receiver<Ipv6AssignEvent>,
}

impl Ipv6AssignEventReader {
    pub fn new(rx: broadcast::Receiver<Ipv6AssignEvent>) -> Self {
        Self { rx }
    }

    pub async fn recv(&mut self) -> Result<Ipv6AssignEvent, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}

// ── IAPrefix Event ─────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum IAPrefixEvent {
    Updated { link_id: Uuid },
    Expired { link_id: Uuid },
}

#[derive(Clone)]
pub struct IAPrefixEventSender {
    tx: mpsc::Sender<IAPrefixEvent>,
}

impl IAPrefixEventSender {
    pub fn new(tx: mpsc::Sender<IAPrefixEvent>) -> Self {
        Self { tx }
    }

    pub async fn send(
        &self,
        event: IAPrefixEvent,
    ) -> Result<(), mpsc::error::SendError<IAPrefixEvent>> {
        self.tx.send(event).await
    }

    pub fn try_send(
        &self,
        event: IAPrefixEvent,
    ) -> Result<(), mpsc::error::TrySendError<IAPrefixEvent>> {
        self.tx.try_send(event)
    }
}

pub struct IAPrefixEventReader {
    rx: broadcast::Receiver<IAPrefixEvent>,
}

impl IAPrefixEventReader {
    pub fn new(rx: broadcast::Receiver<IAPrefixEvent>) -> Self {
        Self { rx }
    }

    pub async fn recv(&mut self) -> Result<IAPrefixEvent, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}
