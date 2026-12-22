use bytes::{Buf, BufMut};

macro_rules! pppoe_tags {
    ( $( { $num:expr, $name:ident, $comment:expr, $type:ty } ),* $(,)? ) => {
        #[derive(Debug, Clone)]
        #[derive(serde::Serialize, serde::Deserialize)]
        #[repr(u16)]
        pub enum PPPoETag {
            $(
                #[doc = $comment]
                $name($type) = $num,
            )*
            #[doc = "other"]
            Other(u16, Vec<u8>) = 65535,
        }

        impl PPPoETag {
            pub fn from_bytes(data: &[u8]) -> Vec<PPPoETag> {
                Self::parse(data).unwrap_or_default()
            }

            pub fn parse(mut data: &[u8]) -> Option<Vec<PPPoETag>> {
                let mut tags = vec![];
                while !data.is_empty() {
                    let tag_type = data.try_get_u16().ok()?;
                    let len = usize::from(data.try_get_u16().ok()?);
                    // RFC 2516 §5 and Appendix A. Unknown tags do not end the list.
                    if tag_type == 0 {
                        if len != 0 { return None; }
                        tags.push(Self::EndOfList(EmptyTag));
                        break;
                    }
                    let (value, rest) = data.split_at_checked(len)?;
                    data = rest;
                    let tag = match tag_type {
                        $(
                            $num => <$type as TagDefined>::decode(value)
                                .map(Self::$name)
                                .unwrap_or_else(|| Self::Other(tag_type, value.to_vec())),
                        )*
                        _ => Self::Other(tag_type, value.to_vec()),
                    };
                    tags.push(tag);
                }
                Some(tags)
            }

            pub fn write_to(self, out: &mut impl BufMut) {
                let (code, data) = match self {
                    $(Self::$name(value) => ($num, <$type as TagDefined>::encode(value)),)*
                    Self::Other(code, data) => (code, data),
                };
                out.put_u16(code);
                out.put_u16(data.len() as u16);
                out.put_slice(&data);
            }

            pub fn decode_options(self) -> Vec<u8> {
                let mut out = Vec::new();
                self.write_to(&mut out);
                out
            }
        }
    }
}

pub trait TagDefined {
    fn decode(data: &[u8]) -> Option<Self>
    where
        Self: Sized;

    fn encode(self) -> Vec<u8>;
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone)]
pub struct EmptyTag;

impl TagDefined for EmptyTag {
    fn decode(_: &[u8]) -> Option<Self>
    where
        Self: Sized,
    {
        Some(EmptyTag)
    }

    fn encode(self) -> Vec<u8> {
        vec![]
    }
}

impl TagDefined for Vec<u8> {
    fn decode(data: &[u8]) -> Option<Self>
    where
        Self: Sized,
    {
        Some(data.to_vec())
    }

    fn encode(self) -> Vec<u8> {
        self
    }
}

impl TagDefined for u16 {
    fn decode(data: &[u8]) -> Option<Self> {
        Some(u16::from_be_bytes(data.try_into().ok()?))
    }

    fn encode(self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }
}

impl TagDefined for u32 {
    fn decode(data: &[u8]) -> Option<Self>
    where
        Self: Sized,
    {
        Some(u32::from_be_bytes(data.try_into().ok()?))
    }

    fn encode(self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }
}

pppoe_tags! {
    {0x0000, EndOfList, "0x0000: End-Of-List", EmptyTag},
    {0x0101, ServiceName, "0x0101: Service-Name", Vec<u8>},
    {0x0102, AcName, "0x0102: AC-Name", Vec<u8>},
    {0x0103, HostUniq, "0x0103: Host-Uniq", u32},
    {0x0104, AcCookie, "0x0104: AC-Cookie", Vec<u8>},
    {0x0105, VendorSpecific, "0x0105: Vendor-Specific", Vec<u8>},
    {0x0106, Credits, "0x0106: Credits", u32},
    {0x0107, Metrics, "0x0107: Metrics", Vec<u8>},
    {0x0108, SequenceNumber, "0x0108: Sequence Number", u32},
    {0x0109, CreditScaleFactor, "0x0109: Credit Scale Factor", u32},
    {0x0110, RelaySessionId, "0x0110: Relay-Session-Id", Vec<u8>},
    {0x0111, HURL, "0x0111: HURL", Vec<u8>},
    {0x0112, MOTM, "0x0112: MOTM", Vec<u8>},
    {0x0120, PPPMaxPayload, "0x0120: PPP-Max-Payload", u16},
    {0x0121, IPRouteAdd, "0x0121: IP_Route_Add", Vec<u8>},
    {0x0201, ServiceNameError, "0x0201: Service-Name-Error", Vec<u8>},
    {0x0202, ACSystemError, "0x0202: AC-System-Error", Vec<u8>},
    {0x0203, GenericError, "0x0203: Generic-Error", Vec<u8>},
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tags_do_not_hide_host_uniq_and_end_of_list_stops_parsing() {
        let raw = [0x40, 4, 0, 1, 7, 1, 3, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 0, 4, 0, 0, 0, 2];
        assert!(matches!(
            PPPoETag::parse(&raw).unwrap().as_slice(),
            [PPPoETag::Other(0x4004, _), PPPoETag::HostUniq(1), PPPoETag::EndOfList(_)]
        ));
        assert!(PPPoETag::parse(&raw[..12]).is_none());
        assert!(PPPoETag::parse(&[0, 0, 0, 1, 7]).is_none());
    }

    #[test]
    fn max_payload_uses_two_octets() {
        let wire = [1, 0x20, 0, 2, 5, 0xdc];
        assert_eq!(PPPoETag::PPPMaxPayload(1500).decode_options(), wire);
        assert!(matches!(PPPoETag::from_bytes(&wire).as_slice(), [PPPoETag::PPPMaxPayload(1500)]));
    }
}
