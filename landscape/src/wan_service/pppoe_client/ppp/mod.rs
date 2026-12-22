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
use control::ControlFsm;
pub(super) use control::RETRY;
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
    Authenticate {
        deadline: Instant,
        retries: u8,
    },
    Network(Network),
    #[cfg(test)]
    EchoOnly,
}

enum Phase {
    Establish(ControlFsm<Lcp>),
    Open { lcp: NegotiatedLcp, echo: Echo, auth: Auth, upper: Upper },
}

pub(super) struct PppSession<'a> {
    config: &'a PPPoEClientConfig,
    phase: Phase,
    actions: VecDeque<Action>,
    restarts: u8,
    lcp_id: u8,
    ncp_id: u8,
    reject_id: u8,
    published: Option<NetworkConfig>,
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
            reject_id: 0,
            published: None,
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
                    #[cfg(test)]
                    Upper::EchoOnly => None,
                };
                deadline.map_or(echo.deadline, |d| d.min(echo.deadline))
            }
        }
    }

    fn opened(&mut self, lcp: NegotiatedLcp, now: Instant) -> PppoeResult<()> {
        let auth = Auth::new(lcp.peer.auth, self.ncp_id);
        let request = auth.outgoing_packet(&self.config.peer_id, &self.config.password);
        if matches!(auth, Auth::Pap { .. }) && request.is_none() {
            return Err(PppoeError::AuthFailed("PAP fields must fit in 255 bytes each".into()));
        }
        self.actions.push_back(Action::LcpUp(lcp));
        self.actions.extend(request.map(Action::Send));
        let interval = self.config.lcp_echo_interval.unwrap_or(LCP_ECHO_INTERVAL).max(1);
        let mut echo =
            Echo::new(lcp.local.magic, lcp.peer.magic, Duration::from_secs(interval), now);
        self.actions.extend(echo.probe(now)?.map(Action::Send));
        self.phase = Phase::Open {
            lcp,
            echo,
            auth,
            upper: Upper::Authenticate { deadline: now + RETRY, retries: 0 },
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
        self.published = None;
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
        let Phase::Open { lcp, echo, upper: Upper::Network(ncp), .. } = &mut self.phase else {
            return Ok(());
        };
        let next = ncp.result(self.published.is_some());
        if next == self.published {
            return Ok(());
        }
        if self.published.take().is_some() {
            self.actions.push_front(Action::Down);
        }
        if let Some(network) = next {
            if network.client_ip.is_unspecified() || network.server_ip.is_unspecified() {
                return Err(PppoeError::IpRequiredButRejected);
            }
            self.published = Some(network);
            self.actions.push_back(Action::Online(NegotiatedSession { lcp: *lcp, network }));
            self.restarts = 0;
            self.actions.extend(echo.probe(now)?.map(Action::Send));
        }
        Ok(())
    }

    // RFC 1661 §§5.6–5.7. Only Protocol-Reject includes the Protocol field.
    fn reject(&mut self, protocol: u16, code: u8, data: &[u8]) {
        let mru = match &self.phase {
            Phase::Establish(_) => super::DEFAULT_CLIENT_MRU,
            Phase::Open { lcp, .. } => lcp.peer.mru,
        };
        let size = data.len().min(usize::from(mru.saturating_sub(4)));
        self.reject_id = self.reject_id.wrapping_add(1);
        let reply = PointToPoint {
            protocol,
            code,
            id: self.reject_id,
            length: size as u16 + 4,
            payload: data[..size].to_vec(),
        };
        self.actions.push_back(Action::Send(reply.convert_to_payload()));
    }

    pub fn unsupported(&mut self, data: &[u8]) {
        if matches!(self.phase, Phase::Open { upper: Upper::Network(_), .. }) {
            self.reject(0xc021, 8, data);
        }
    }

    pub fn input(&mut self, pkt: &PointToPoint, now: Instant) -> PppoeResult<()> {
        if pkt.is_lcp_config() {
            if !(1..=11).contains(&pkt.code) {
                self.reject(pkt.protocol, 7, &pkt.convert_to_payload()[2..]);
                return Ok(());
            }
            if pkt.is_termination() {
                self.actions.push_back(Action::Send(pkt.get_termination_ack()));
                self.actions.push_back(Action::PeerTerminated);
                return Ok(());
            }
            if pkt.is_termination_ack() {
                match &mut self.phase {
                    Phase::Open { lcp, .. } => {
                        let previous = *lcp;
                        self.restart(previous, now)?;
                    }
                    Phase::Establish(fsm) => {
                        fsm.terminate_ack(now);
                    }
                }
                return Ok(());
            }
            if pkt.is_request()
                && let Phase::Open { lcp, .. } = self.phase
            {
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
            Phase::Open { upper, echo, lcp, .. } if pkt.is_lcp_config() => {
                if pkt.code == 7 && matches!(pkt.payload.first(), Some(1..=7)) {
                    return Err(PppoeError::LcpConfigRejected);
                }
                self.actions.extend(echo.input(pkt).map(Action::Send));
                if pkt.is_proto_reject()
                    && let [a, b, ..] = pkt.payload[..]
                {
                    match u16::from_be_bytes([a, b]) {
                        0xc021 => return Err(PppoeError::LcpConfigRejected),
                        0x8021 | 0x0021 if matches!(upper, Upper::Network(_)) => {
                            return Err(PppoeError::IpRequiredButRejected);
                        }
                        0x8057 | 0x0057 => {
                            if let Upper::Network(ncp) = upper {
                                ncp.reject_v6();
                            }
                        }
                        protocol if lcp.peer.auth.number() == protocol => {
                            return Err(PppoeError::AuthFailed(
                                "peer rejected authentication protocol".into(),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            // A CHAP authenticator may challenge again during the network phase (RFC 1994 §4.1).
            Phase::Open { auth, upper, lcp, .. } if pkt.is_pap_auth() || pkt.is_chap() => {
                match auth.handle_incoming(&self.config.peer_id, &self.config.password, pkt) {
                    AuthResult::Ignore => {}
                    AuthResult::Rejected => {
                        return Err(PppoeError::AuthFailed("authentication rejected".into()));
                    }
                    AuthResult::Respond(packet) => {
                        if let Upper::Authenticate { deadline, .. } = upper {
                            *deadline = now + RETRY;
                        }
                        self.actions.push_back(Action::Send(packet));
                    }
                    AuthResult::Accepted => {
                        if matches!(upper, Upper::Authenticate { .. }) {
                            let (network, requests) = Network::start(lcp.mtu(), self.ncp_id, now);
                            self.actions.extend(requests.into_iter().map(Action::Send));
                            *upper = Upper::Network(network);
                        }
                    }
                }
            }
            Phase::Open { upper: Upper::Network(ncp), lcp, .. } => {
                if pkt.is_ipcp() || (pkt.is_ipv6cp() && lcp.mtu() >= 1280) {
                    if !(1..=7).contains(&pkt.code) {
                        self.reject(pkt.protocol, 7, &pkt.convert_to_payload()[2..]);
                    } else {
                        self.actions.extend(ncp.input(pkt, now)?.into_iter().map(Action::Send));
                    }
                } else if !matches!(pkt.protocol, 0x0021 | 0x0057) {
                    self.unsupported(&pkt.convert_to_payload());
                }
            }
            Phase::Open { .. } => {}
        }
        self.check_network(now)
    }

    pub fn timeout(&mut self, now: Instant) -> PppoeResult<()> {
        match &mut self.phase {
            Phase::Establish(fsm) => self.actions.extend(fsm.timeout(now)?.map(Action::Send)),
            Phase::Open { echo, auth, upper, .. } => {
                if now >= echo.deadline {
                    self.actions.extend(echo.probe(now)?.map(Action::Send));
                }
                match upper {
                    Upper::Authenticate { deadline, retries } if now >= *deadline => {
                        if *retries >= MAX_AUTH_RETRIES {
                            return Err(PppoeError::AuthFailed("auth timeout".into()));
                        }
                        *retries += 1;
                        *deadline = now + RETRY;
                        self.actions.extend(
                            auth.retry(&self.config.peer_id, &self.config.password)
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
            *upper = Upper::EchoOnly;
            // Keep only the initial Echo.
            ppp.actions.drain(..ppp.actions.len() - 1);
        }
        ppp
    }
}

#[cfg(test)]
mod tests;
