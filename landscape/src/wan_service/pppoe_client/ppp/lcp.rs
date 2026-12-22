use super::super::{MAX_LCP_RETRIES, OPT_AUTH, OPT_MAGIC, OPT_MRU, PppoeError, PppoeResult};
use super::control::{Decision, Protocol, options as parse_options};
use bytes::BufMut;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthProtocol {
    Pap,
    ChapMd5,
}

impl AuthProtocol {
    pub(super) fn number(self) -> u16 {
        match self {
            Self::Pap => 0xc023,
            Self::ChapMd5 => 0xc223,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Local {
    pub mru: u16,
    pub magic: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Peer {
    pub mru: u16,
    pub magic: u32,
    pub auth: AuthProtocol,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct NegotiatedLcp {
    pub local: Local,
    pub peer: Peer,
}

impl NegotiatedLcp {
    /// MRU limits what each endpoint can receive (RFC 1661 §6.1).
    /// We use the smaller value as a single MTU for both directions.
    pub fn mtu(self) -> u16 {
        self.local.mru.min(self.peer.mru)
    }
}

pub(super) struct Lcp {
    pub previous: Option<AuthProtocol>,
}

impl Protocol for Lcp {
    type Local = Local;
    type Peer = Peer;
    const NUMBER: u16 = 0xc021;
    const RETRIES: u8 = MAX_LCP_RETRIES;

    fn options(local: Local) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(10);
        bytes.put_slice(&[OPT_MRU, 4]);
        bytes.put_u16(local.mru);
        if local.magic != 0 {
            bytes.put_slice(&[OPT_MAGIC, 6]);
            bytes.put_u32(local.magic);
        }
        bytes
    }

    fn request(
        &self,
        local: Local,
        options: &[&[u8]],
        escalate: bool,
    ) -> PppoeResult<Decision<Peer>> {
        let mut mru = None;
        let mut magic = None;
        let mut auth = None;
        let mut reject = Vec::new();
        let mut nak = Vec::new();
        for &opt in options {
            match *opt {
                [OPT_MRU, 4, a, b] if mru.is_none() => {
                    let value = u16::from_be_bytes([a, b]);
                    if !(128..=super::super::DEFAULT_CLIENT_MRU).contains(&value) {
                        if escalate {
                            reject.extend(opt);
                        } else {
                            nak.extend([OPT_MRU, 4]);
                            nak.put_u16(local.mru);
                        }
                    }
                    mru = Some(value);
                }
                [OPT_MRU, ..] if !escalate && mru.is_none() => {
                    nak.put_slice(&[OPT_MRU, 4]);
                    nak.put_u16(local.mru);
                }
                [OPT_MAGIC, 6, a, b, c, d] if magic.is_none() => {
                    let value = u32::from_be_bytes([a, b, c, d]);
                    // A collision can indicate a loop. Suggest a different value
                    // even after Max-Failure (RFC 1661 §§4.6, 6.4).
                    if value == 0 || value == local.magic {
                        nak.extend([OPT_MAGIC, 6]);
                        nak.put_u32(!local.magic | 1);
                    }
                    magic = Some(value);
                }
                [OPT_MAGIC, ..] if magic.is_none() => {
                    nak.put_slice(&[OPT_MAGIC, 6]);
                    nak.put_u32(!local.magic | 1);
                }
                // PAP uses just the protocol number (RFC 1334 §2.1).
                // CHAP adds an algorithm byte, with 5 denoting MD5 (RFC 1994 §3).
                [OPT_AUTH, 4, 0xc0, 0x23]
                    if auth.is_none() && self.previous != Some(AuthProtocol::ChapMd5) =>
                {
                    auth = Some(AuthProtocol::Pap);
                }
                [OPT_AUTH, 5, 0xc2, 0x23, 5] if auth.is_none() => {
                    auth = Some(AuthProtocol::ChapMd5)
                }
                [OPT_AUTH, ..] if auth.is_none() => {
                    // Keep the established CHAP policy on a restart. Never
                    // silently switch a CHAP link to cleartext PAP.
                    if escalate {
                        return Err(PppoeError::LcpConfigRejected);
                    }
                    nak.extend([OPT_AUTH, 5, 0xc2, 0x23, 5]);
                }
                _ => reject.extend(opt),
            }
        }
        if !reject.is_empty() {
            return Ok(Decision::Reject(reject));
        }
        if !nak.is_empty() {
            return Ok(Decision::Nak(nak));
        }
        Ok(Decision::Ack(Peer {
            mru: mru.unwrap_or(super::super::DEFAULT_CLIENT_MRU),
            magic: magic.unwrap_or(0),
            auth: auth.ok_or(PppoeError::LcpConfigRejected)?,
        }))
    }

    fn nak(
        mut local: Local,
        peer: Option<Peer>,
        options: &[&[u8]],
        last_nak: &[u8],
    ) -> Option<Local> {
        let mut last = 0;
        for &opt in options {
            if opt[0] <= last {
                return None;
            }
            last = opt[0];
            match *opt {
                [OPT_MRU, 4, a, b] => {
                    let mru = u16::from_be_bytes([a, b]);
                    if mru < 128 {
                        return None;
                    }
                    local.mru = local.mru.min(mru);
                }
                [OPT_MAGIC, 6, a, b, c, d] if local.magic != 0 => {
                    // RFC 1661 §6.4. Never adopt the suggestion we just sent.
                    let proposed = u32::from_be_bytes([a, b, c, d]);
                    if proposed == 0
                        || peer.is_some_and(|p| p.magic == proposed)
                        || parse_options(last_nak)?.contains(&opt)
                    {
                        local.magic = loop {
                            let candidate = rand::random::<u32>();
                            if candidate != 0
                                && candidate != proposed
                                && candidate != local.magic
                                && peer.is_none_or(|p| p.magic != candidate)
                            {
                                break candidate;
                            }
                        };
                    } else {
                        local.magic = proposed;
                    }
                }
                _ => return None,
            }
        }
        Some(local)
    }

    fn reject(mut local: Local, options: &[&[u8]]) -> PppoeResult<Local> {
        if options.iter().any(|o| o[0] == OPT_MRU) {
            return Err(PppoeError::LcpConfigRejected);
        }
        local.magic = 0;
        Ok(local)
    }

    fn timeout() -> PppoeError {
        PppoeError::LcpTimeout
    }

    fn exhausted() -> PppoeError {
        PppoeError::LcpConfigRejected
    }
}
