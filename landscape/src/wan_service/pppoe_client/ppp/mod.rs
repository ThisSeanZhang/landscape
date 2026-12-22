//! One PPPoE session starts at PADS (RFC 2516 §5.4). LCP opens first,
//! then authentication must succeed before IPCP and IPv6CP can start
//! (RFC 1661 §§3.4–3.6). The driver drains actions before the next event.
mod auth;
mod control;
mod echo;
pub(super) mod lcp;
mod ncp;

use super::{LCP_ECHO_INTERVAL, PPPoEClientConfig, PppoeError, PppoeResult};
use auth::{Auth, AuthResult};
use control::{ControlFsm, RETRY};
use echo::Echo;
use landscape_common::net_proto::ppp::PointToPoint;
pub(super) use lcp::NegotiatedLcp;
use lcp::{Lcp, Local};
use ncp::Network;
pub(super) use ncp::NetworkConfig;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub(super) const MAX_AUTH_RETRIES: u8 = 3;
// Across whole LCP rounds, independent of the per-request retry budget.
const MAX_RESTARTS: u8 = 5;

#[derive(Debug)]
pub(super) struct NegotiatedSession {
    pub lcp: NegotiatedLcp,
    pub network: NetworkConfig,
}

pub(super) enum Action {
    Send(Vec<u8>),
    LcpUp(NegotiatedLcp),
    Down,
    Online(NegotiatedSession),
    PeerTerminated,
}

enum Upper {
    Authenticate { auth: Auth, deadline: Instant, retries: u8 },
    Network(Network),
    Online,
}

enum Phase {
    Establish(ControlFsm<Lcp>),
    Open { lcp: NegotiatedLcp, echo: Echo, upper: Upper },
}

pub(super) struct PppSession<'a> {
    config: &'a PPPoEClientConfig,
    phase: Phase,
    actions: VecDeque<Action>,
    restarts: u8,
    lcp_id: u8,
    ncp_id: u8,
}

impl<'a> PppSession<'a> {
    pub fn start(config: &'a PPPoEClientConfig, magic: u32, now: Instant) -> Self {
        let (fsm, request) = ControlFsm::start(
            Lcp { previous: None },
            Local { mru: config.requested_mru, magic },
            1,
            now,
        );
        Self {
            config,
            phase: Phase::Establish(fsm),
            actions: VecDeque::from([Action::Send(request)]),
            restarts: 0,
            lcp_id: 1,
            ncp_id: 1,
        }
    }

    pub fn action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }
    pub fn is_open(&self) -> bool {
        matches!(self.phase, Phase::Open { .. })
    }
    pub fn deadline(&self) -> Instant {
        match &self.phase {
            Phase::Establish(fsm) => {
                fsm.deadline().expect("opened LCP immediately enters authentication")
            }
            Phase::Open { echo, upper, .. } => {
                let deadline = match upper {
                    Upper::Authenticate { deadline, .. } => Some(*deadline),
                    Upper::Network(ncp) => ncp.deadline(),
                    Upper::Online => None,
                };
                deadline.map_or(echo.deadline, |d| d.min(echo.deadline))
            }
        }
    }

    fn opened(&mut self, lcp: NegotiatedLcp, now: Instant) -> PppoeResult<()> {
        self.actions.push_back(Action::LcpUp(lcp));
        let auth = Auth::new(lcp.peer.auth, self.ncp_id);
        self.actions.extend(
            auth.outgoing_packet(&self.config.peer_id, &self.config.password).map(Action::Send),
        );
        let interval = self.config.lcp_echo_interval.unwrap_or(LCP_ECHO_INTERVAL).max(1);
        let mut echo = Echo::new(lcp.local.magic, Duration::from_secs(interval), now);
        self.actions.push_back(Action::Send(echo.probe(now)?));
        self.phase = Phase::Open {
            lcp,
            echo,
            upper: Upper::Authenticate { auth, deadline: now + RETRY, retries: 0 },
        };
        Ok(())
    }

    // A Configure-Request in Opened takes the upper layer down and starts
    // a fresh LCP exchange (RFC 1661 §4.1, RCR+ and RCR- in state 9).
    fn restart(&mut self, previous: NegotiatedLcp, now: Instant) -> PppoeResult<()> {
        if self.restarts >= MAX_RESTARTS {
            return Err(PppoeError::RenegotiationLimit);
        }
        self.restarts += 1;
        // Reserve distinct NCP IDs for this round including all possible Naks.
        self.ncp_id = self.ncp_id.wrapping_add(ncp::IDS_PER_ROUND);
        let local = Local {
            mru: self.config.requested_mru,
            magic: previous.local.magic,
        };
        let (fsm, request) = ControlFsm::start(
            Lcp { previous: Some(previous.peer.auth) },
            local,
            self.lcp_id.wrapping_add(1),
            now,
        );
        self.phase = Phase::Establish(fsm);
        self.actions.push_back(Action::Down);
        self.actions.push_back(Action::Send(request));
        Ok(())
    }

    fn check_network(&mut self, now: Instant) -> PppoeResult<()> {
        if let Phase::Open { lcp, echo, upper } = &mut self.phase
            && let Upper::Network(ncp) = upper
            && let Some(network) = ncp.result()
        {
            if network.client_ip.is_unspecified() {
                return Err(PppoeError::IpRequiredButRejected);
            }
            self.actions.push_back(Action::Online(NegotiatedSession { lcp: *lcp, network }));
            *upper = Upper::Online;
            self.restarts = 0;
            // Give the newly installed data path an immediate probe.
            self.actions.push_back(Action::Send(echo.probe(now)?));
        }
        Ok(())
    }

    pub fn input(&mut self, pkt: &PointToPoint, now: Instant) -> PppoeResult<()> {
        if pkt.is_lcp_config() {
            if pkt.is_termination() || pkt.is_termination_ack() {
                if pkt.is_termination() {
                    // Acknowledge the peer's Terminate-Request before teardown (RFC 1661 §5.5).
                    self.actions.push_back(Action::Send(pkt.get_termination_ack()));
                }
                self.actions.push_back(Action::PeerTerminated);
                return Ok(());
            }
            if pkt.is_request()
                && let Phase::Open { lcp, .. } = self.phase
            {
                // An incomplete option cannot initiate a new negotiation.
                if control::options(&pkt.payload).is_none() {
                    return Ok(());
                }
                self.restart(lcp, now)?;
            }
        }
        match &mut self.phase {
            Phase::Establish(fsm) => {
                self.actions.extend(fsm.input(pkt, now)?.map(Action::Send));
                if let Some((local, peer)) = fsm.opened() {
                    self.lcp_id = fsm.last_id();
                    self.opened(NegotiatedLcp { local, peer }, now)?;
                }
            }
            Phase::Open { upper, echo, lcp } if pkt.is_lcp_config() => {
                self.actions.extend(echo.input(pkt).map(Action::Send));
                if pkt.is_proto_reject()
                    && let [a, b, ..] = pkt.payload[..]
                {
                    // Protocol-Reject identifies the rejected protocol (RFC 1661 §5.7).
                    // This client requires IPv4 and authentication, but IPv6 is optional.
                    let protocol = u16::from_be_bytes([a, b]);
                    match upper {
                        Upper::Network(_) if protocol == 0x8021 => {
                            return Err(PppoeError::IpRequiredButRejected);
                        }
                        Upper::Network(ncp) if protocol == 0x8057 => ncp.reject_v6(),
                        Upper::Authenticate { .. } | Upper::Network(_)
                            if lcp.peer.auth.number() == protocol =>
                        {
                            return Err(PppoeError::AuthFailed(
                                "peer rejected authentication protocol".into(),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Phase::Open { upper, .. } => match upper {
                Upper::Authenticate { auth, deadline, .. } => {
                    match auth.handle_incoming(&self.config.peer_id, &self.config.password, pkt) {
                        AuthResult::Ignore => {}
                        AuthResult::Rejected => {
                            return Err(PppoeError::AuthFailed("authentication rejected".into()));
                        }
                        AuthResult::Respond(packet) => {
                            *deadline = now + RETRY;
                            self.actions.push_back(Action::Send(packet));
                        }
                        AuthResult::Accepted => {
                            let (network, requests) =
                                Network::start(self.config.iface_mac, self.ncp_id, now);
                            self.actions.extend(requests.map(Action::Send));
                            *upper = Upper::Network(network);
                        }
                    }
                }
                Upper::Network(ncp) => self.actions.extend(ncp.input(pkt, now)?.map(Action::Send)),
                Upper::Online => {}
            },
        }
        self.check_network(now)
    }

    pub fn timeout(&mut self, now: Instant) -> PppoeResult<()> {
        match &mut self.phase {
            Phase::Establish(fsm) => self.actions.extend(fsm.timeout(now)?.map(Action::Send)),
            Phase::Open { echo, upper, .. } => {
                if now >= echo.deadline {
                    self.actions.push_back(Action::Send(echo.probe(now)?));
                }
                match upper {
                    Upper::Authenticate { auth, deadline, retries } if now >= *deadline => {
                        if *retries >= MAX_AUTH_RETRIES {
                            return Err(PppoeError::AuthFailed("auth timeout".into()));
                        }
                        *retries += 1;
                        *deadline = now + RETRY;
                        self.actions.extend(
                            auth.outgoing_packet(&self.config.peer_id, &self.config.password)
                                .map(Action::Send),
                        );
                    }
                    Upper::Network(ncp) => {
                        self.actions.extend(ncp.timeout(now)?.into_iter().map(Action::Send))
                    }
                    _ => {}
                }
            }
        }
        self.check_network(now)
    }
}

#[cfg(test)]
impl<'a> PppSession<'a> {
    pub(super) fn resume(config: &'a PPPoEClientConfig, lcp: NegotiatedLcp, online: bool) -> Self {
        let now = tokio::time::Instant::now().into_std();
        let mut ppp = Self::start(config, lcp.local.magic, now);
        ppp.actions.clear();
        ppp.opened(lcp, now).unwrap();
        if online && let Phase::Open { upper, .. } = &mut ppp.phase {
            *upper = Upper::Online;
            // Keep only the initial Echo.
            ppp.actions.drain(..ppp.actions.len() - 1);
        }
        ppp
    }
}

#[cfg(test)]
mod tests;
