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
            pub fn from_bytes(mut data: &[u8]) -> Vec<PPPoETag> {
                let mut tags = vec![];
                while data.remaining() >= 4 {
                    let tag_type = data.get_u16();
                    let len = usize::from(data.get_u16());
                    let Some((value, rest)) = data.split_at_checked(len) else { break };
                    data = rest;
                    let tag = match tag_type {
                        $(
                            $num => <$type as TagDefined>::decode(value)
                                .map(Self::$name)
                                .unwrap_or_else(|| Self::Other(tag_type, value.to_vec())),
                        )*
                        _ => {
                            tags.push(Self::Other(tag_type, value.to_vec()));
                            break;
                        }
                    };
                    tags.push(tag);
                }
                tags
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
    {0x0120, PPPMaxPayload, "0x0120: PPP-Max-Payload", u32},
    {0x0121, IPRouteAdd, "0x0121: IP_Route_Add", Vec<u8>},
    {0x0201, ServiceNameError, "0x0201: Service-Name-Error", Vec<u8>},
    {0x0202, ACSystemError, "0x0202: AC-System-Error", Vec<u8>},
    {0x0203, GenericError, "0x0203: Generic-Error", Vec<u8>},
}
