use bytes::{Buf, BufMut};
use serde::{Deserialize, Serialize};

use super::tags::PPPoETag;
use crate::net_proto::ppp::PointToPoint;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PPPoEFrame<P = Vec<u8>> {
    pub ver: u8,
    pub t: u8,
    pub code: u8,
    pub sid: u16,
    pub length: u16,
    pub payload: P,
}

impl<P> PPPoEFrame<P> {
    // RFC 2516 §4 excludes the header and Ethernet padding from LENGTH.
    fn decode<'a>(mut data: &'a [u8]) -> Option<Self>
    where
        P: From<&'a [u8]>,
    {
        let ver_type = data.try_get_u8().ok()?;
        if ver_type != 0x11 {
            return None;
        }
        let code = data.try_get_u8().ok()?;
        let sid = data.try_get_u16().ok()?;
        let length = data.try_get_u16().ok()?;
        let payload = data.get(..usize::from(length))?.into();
        Some(Self {
            ver: ver_type >> 4,
            t: ver_type & 0x0f,
            code,
            sid,
            length,
            payload,
        })
    }

    pub fn is_offer(&self) -> bool {
        self.code == 0x07
    }

    pub fn is_terminate(&self) -> bool {
        self.code == 0xa7
    }

    pub fn is_confirm(&self) -> bool {
        self.code == 0x65
    }
}

impl PPPoEFrame {
    pub const HEADER_LEN: usize = 6;

    pub fn new(data: &[u8]) -> Option<Self> {
        Self::decode(data)
    }

    /// Borrow the payload while processing a received Ethernet frame.
    pub fn parse(data: &[u8]) -> Option<PPPoEFrame<&[u8]>> {
        PPPoEFrame::decode(data)
    }

    pub fn write_to(&self, out: &mut impl BufMut) {
        out.put_u8((self.ver << 4) | (self.t & 0x0f));
        out.put_u8(self.code);
        out.put_u16(self.sid);
        out.put_u16(self.payload.len() as u16);
        out.put_slice(&self.payload);
    }

    pub fn convert_to_payload(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        self.write_to(&mut out);
        out
    }

    fn discovery(code: u8, payload: Vec<u8>) -> Self {
        Self {
            ver: 1,
            t: 1,
            code,
            sid: 0,
            length: payload.len() as u16,
            payload,
        }
    }

    pub fn get_discover_with_host_uniq(host_uniq: u32) -> PPPoEFrame {
        let mut payload = PPPoETag::ServiceName(Vec::new()).decode_options();
        PPPoETag::HostUniq(host_uniq).write_to(&mut payload);
        Self::discovery(0x09, payload)
    }

    pub fn get_offer_with_host_uniq(host_uniq: u32) -> PPPoEFrame {
        Self::discovery(0x07, PPPoETag::HostUniq(host_uniq).decode_options())
    }

    pub fn get_request(host_uniq_id: u32, ac_cookie: Option<Vec<u8>>) -> PPPoEFrame {
        let mut payload = PPPoETag::ServiceName(Vec::new()).decode_options();
        if host_uniq_id != 0 {
            PPPoETag::HostUniq(host_uniq_id).write_to(&mut payload);
            if let Some(cookie) = ac_cookie {
                PPPoETag::AcCookie(cookie).write_to(&mut payload);
            }
        }
        Self::discovery(0x19, payload)
    }

    /// PPPoE Active Discovery Terminate (RFC 2516 §5.5, code 0xa7). Sent on
    /// the discovery ethertype (0x8863) to close a session immediately.
    pub fn get_padt(sid: u16) -> PPPoEFrame {
        PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0xa7,
            sid,
            length: 0,
            payload: vec![],
        }
    }

    pub fn get_ppp_mru_config_request(
        sid: u16,
        request_id: u8,
        mru: u16,
        magic_number: u32,
    ) -> PPPoEFrame {
        let data = PointToPoint::request_mru(request_id, mru, magic_number);
        PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0,
            sid,
            length: data.len() as u16,
            payload: data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PPPoEFrame;

    #[test]
    fn borrowed_payload_excludes_ethernet_padding() {
        let raw = [0x11, 0, 0x12, 0x34, 0, 2, 0xc0, 0x21, 0xff, 0xff];
        let frame = PPPoEFrame::parse(&raw).unwrap();
        assert_eq!(frame.sid, 0x1234);
        assert!(std::ptr::eq(frame.payload, &raw[6..8]));
        assert_eq!(PPPoEFrame::new(&raw).unwrap().convert_to_payload(), raw[..8]);
        for end in 0..8 {
            assert!(PPPoEFrame::parse(&raw[..end]).is_none());
            assert!(PPPoEFrame::new(&raw[..end]).is_none());
        }
    }

    #[test]
    fn discovery_requests_encode_tags_in_wire_order() {
        let id = 0x1234_5678;
        let discover = PPPoEFrame::get_discover_with_host_uniq(id);
        assert_eq!(discover.length, 12);
        assert_eq!(
            discover.convert_to_payload(),
            [0x11, 9, 0, 0, 0, 12, 1, 1, 0, 0, 1, 3, 0, 4, 0x12, 0x34, 0x56, 0x78]
        );
        let request = PPPoEFrame::get_request(id, Some(vec![0xaa, 0xbb]));
        let mut packet = vec![0x88, 0x63];
        request.write_to(&mut packet);
        assert_eq!(
            packet,
            [
                0x88, 0x63, 0x11, 0x19, 0, 0, 0, 18, 1, 1, 0, 0, 1, 3, 0, 4, 0x12, 0x34, 0x56,
                0x78, 1, 4, 0, 2, 0xaa, 0xbb
            ]
        );
    }

    #[test]
    fn discover() {
        let data = [17, 9, 0, 0, 0, 4, 1, 1, 0, 0];
        let p1 = PPPoEFrame::new(&data).unwrap();
        assert_eq!(p1.clone().convert_to_payload(), data);

        let data2 = [17, 9, 0, 0, 0, 12, 1, 1, 0, 0, 1, 3, 0, 4, 34, 30, 2, 0];
        let p2 = PPPoEFrame::new(&data2).unwrap();
        assert_eq!(p2.convert_to_payload(), data2);
    }

    #[test]
    fn offer_includes_host_uniq_tag() {
        let f = PPPoEFrame::get_offer_with_host_uniq(0x1234_5678);
        assert_eq!(f.ver, 1);
        assert_eq!(f.t, 1);
        assert_eq!(f.code, 0x07, "PADO");
        assert_eq!(f.sid, 0);

        use super::super::tags::PPPoETag;
        let tags = PPPoETag::from_bytes(&f.payload);
        assert_eq!(tags.len(), 1);
        if let PPPoETag::HostUniq(id) = &tags[0] {
            assert_eq!(*id, 0x1234_5678);
        } else {
            panic!("expected HostUniq tag");
        }
    }
}
