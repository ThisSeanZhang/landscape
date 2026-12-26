use std::io;
use std::net::Ipv4Addr;
use std::process::ExitStatus;
use std::process::Stdio;
use std::time::Duration;

use landscape_common::domain::wan::link::{WanLinkStateHandle, WanSessionAccess, WanSessionIface};

const PPPD_RETRY_BASE_SECS: u64 = 4;
const PPPD_RETRY_MAX_SECS: u64 = 10 * 60;
const PPPD_STARTUP_TIMEOUT_SECS: u64 = 90;
const PPPD_STOP_GRACE_SECS: u64 = 5;
const PPPD_STOP_KILL_WAIT_SECS: u64 = 2;
const PPPD_POLL_INTERVAL_MS: u64 = 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PppIpv4State {
    Missing,
    Partial { ifindex: u32, local: Option<Ipv4Addr>, peer: Option<Ipv4Addr> },
    Ready { ifindex: u32, local: Ipv4Addr, peer: Ipv4Addr },
}

impl PppIpv4State {
    pub(crate) fn from_snapshot(
        ip4addr: Option<(u32, Option<Ipv4Addr>, Option<Ipv4Addr>)>,
    ) -> Self {
        match ip4addr {
            Some((ifindex, Some(local), Some(peer))) => Self::Ready { ifindex, local, peer },
            Some((ifindex, local, peer)) => Self::Partial { ifindex, local, peer },
            None => Self::Missing,
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PppdTimings {
    pub retry_base: Duration,
    pub retry_max: Duration,
    pub startup_timeout: Duration,
    pub stop_grace: Duration,
    pub stop_kill_wait: Duration,
    pub poll_interval: Duration,
}

impl Default for PppdTimings {
    fn default() -> Self {
        Self {
            retry_base: Duration::from_secs(PPPD_RETRY_BASE_SECS),
            retry_max: Duration::from_secs(PPPD_RETRY_MAX_SECS),
            startup_timeout: Duration::from_secs(PPPD_STARTUP_TIMEOUT_SECS),
            stop_grace: Duration::from_secs(PPPD_STOP_GRACE_SECS),
            stop_kill_wait: Duration::from_secs(PPPD_STOP_KILL_WAIT_SECS),
            poll_interval: Duration::from_millis(PPPD_POLL_INTERVAL_MS),
        }
    }
}

impl PppdTimings {
    pub(crate) fn backoff(&self, failure_count: u32) -> Duration {
        let exp = failure_count.saturating_sub(1).min(31);
        let multiplier = 1u32 << exp;
        self.retry_base.saturating_mul(multiplier).min(self.retry_max)
    }
}

#[async_trait::async_trait]
pub(crate) trait PppdChild: Send {
    async fn wait(&mut self) -> io::Result<ExitStatus>;
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    async fn signal_group(&self, signal: i32) -> io::Result<()>;
}

#[async_trait::async_trait]
pub(crate) trait PppdEnv: Send + Sync {
    async fn spawn(&self, iface: &str) -> io::Result<Box<dyn PppdChild>>;
    async fn poll_addr(&self, iface: &str) -> PppIpv4State;
    async fn address_changed(&self, state: &PppIpv4State, iface: &str);
    async fn cleanup(&self);
}

pub(crate) struct SystemPppdEnv {
    pub session: WanLinkStateHandle,
}

struct TokioPppChild {
    child: tokio::process::Child,
    pgid: Option<i32>,
}

#[async_trait::async_trait]
impl PppdChild for TokioPppChild {
    async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait().await
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    async fn signal_group(&self, signal: i32) -> io::Result<()> {
        let Some(pgid) = self.pgid else {
            return Ok(());
        };

        let result = unsafe { libc::killpg(pgid, signal) };
        if result == 0 {
            return Ok(());
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(err) }
    }
}

#[async_trait::async_trait]
impl PppdEnv for SystemPppdEnv {
    async fn spawn(&self, iface: &str) -> io::Result<Box<dyn PppdChild>> {
        let mut command = tokio::process::Command::new("pppd");
        command
            .arg("nodetach")
            .arg("call")
            .arg(iface)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .process_group(0)
            .kill_on_drop(true);

        let child = command.spawn()?;
        let pgid = child.id().and_then(|id| i32::try_from(id).ok());
        Ok(Box::new(TokioPppChild { child, pgid }))
    }

    async fn poll_addr(&self, iface: &str) -> PppIpv4State {
        PppIpv4State::from_snapshot(crate::get_ppp_address(iface).await)
    }

    async fn address_changed(&self, state: &PppIpv4State, name: &str) {
        match *state {
            PppIpv4State::Ready { ifindex, local, peer } => {
                self.session.session_up(
                    WanSessionIface::new(ifindex, name, None).with_ppp(
                        WanSessionAccess::Pppd,
                        local,
                        peer,
                    ),
                    None,
                );
            }
            PppIpv4State::Partial { ifindex, .. } => {
                // IPCP can reset in place while the same device still carries IPv6.
                let snapshot = self.session.snapshot();
                if let Some(iface) =
                    snapshot.session.iface().filter(|iface| iface.ifindex == ifindex)
                {
                    let mut iface = iface.clone();
                    iface.ipcp = None;
                    self.session.session_up(iface, None);
                } else {
                    self.cleanup().await;
                }
            }
            PppIpv4State::Missing => self.cleanup().await,
        }
    }

    async fn cleanup(&self) {
        self.session.drain_session().await;
    }
}
