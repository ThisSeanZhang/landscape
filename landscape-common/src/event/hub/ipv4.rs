use std::net::Ipv4Addr;

use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::net::MacAddr;

#[derive(Debug, Clone)]
pub struct Ipv4AssignInfo {
    pub iface_name: String,
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub device_id: Option<Uuid>,
    /// DHCPv4 lease duration (option 51) in seconds, carried by `Allocated`
    /// events so consumers can track lease expiry. `None` on `Expired`.
    pub lease_time_secs: Option<u32>,
}

#[derive(Debug, Clone)]
pub enum Ipv4AssignEvent {
    Allocated(Ipv4AssignInfo),
    Expired(Ipv4AssignInfo),
}

#[derive(Clone)]
pub struct Ipv4AssignEventSender {
    tx: mpsc::Sender<Ipv4AssignEvent>,
}

impl Ipv4AssignEventSender {
    pub fn new(tx: mpsc::Sender<Ipv4AssignEvent>) -> Self {
        Self { tx }
    }

    pub fn try_send(
        &self,
        event: Ipv4AssignEvent,
    ) -> Result<(), mpsc::error::TrySendError<Ipv4AssignEvent>> {
        self.tx.try_send(event)
    }
}

pub struct Ipv4AssignEventReader {
    rx: broadcast::Receiver<Ipv4AssignEvent>,
}

impl Ipv4AssignEventReader {
    pub fn new(rx: broadcast::Receiver<Ipv4AssignEvent>) -> Self {
        Self { rx }
    }

    pub async fn recv(&mut self) -> Result<Ipv4AssignEvent, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}
