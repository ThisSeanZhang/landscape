use std::{mem::MaybeUninit, net::Ipv6Addr};

use etherparse::{
    Ethernet2Header, IpHeaders, IpSlice, Ipv4Header, Ipv6Extensions, Ipv6Header, Ipv6RawExtHeader,
    PacketBuilder, ip_number,
};
use libbpf_rs::{
    ProgramInput, ProgramMut,
    skel::{OpenSkel, SkelBuilder as _},
};

use crate::skel::{
    tc_mss::{TcMssSkel, TcMssSkelBuilder},
    xdp_mss::{XdpMssSkel, XdpMssSkelBuilder},
};
use crate::tests::pkt::{ipv4_tcp_syn_with_raw_options, ipv6_tcp_syn_with_mss};

const MTU: u16 = 1492;
const L3: usize = Ethernet2Header::LEN;
const V6_SRC: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const V6_DST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
const TC_ACT_OK: i32 = 0;
const TC_ACT_UNSPEC: i32 = -1;
const XDP_PASS: i32 = 2;

// Use the declared IP payload to exclude extension headers and Ethernet padding.
// Recompute the exact checksum with the checksum word zeroed, including odd payloads.
fn tcp_checksum(ip: &IpSlice<'_>) -> u16 {
    fn sum_words(bytes: &[u8]) -> u32 {
        bytes
            .chunks(2)
            .map(|word| u16::from_be_bytes([word[0], word.get(1).copied().unwrap_or(0)]) as u32)
            .sum()
    }

    assert_eq!(ip.payload_ip_number(), ip_number::TCP);
    let addresses = match ip {
        IpSlice::Ipv4(ip) => {
            sum_words(&ip.header().source()) + sum_words(&ip.header().destination())
        }
        IpSlice::Ipv6(ip) => {
            sum_words(&ip.header().source()) + sum_words(&ip.header().destination())
        }
    };
    let tcp = ip.payload().payload;
    let pseudo = addresses + ip_number::TCP.0 as u32 + tcp.len() as u32;
    let mut sum = pseudo + sum_words(&tcp[..16]) + sum_words(&tcp[18..]);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn assert_tcp_checksum(packet: &[u8], case: &str) {
    let ip = IpSlice::from_slice(&packet[L3..]).unwrap();
    let tcp = ip.payload().payload;
    let actual = u16::from_be_bytes([tcp[16], tcp[17]]);
    assert_eq!(actual, tcp_checksum(&ip), "{case} TCP checksum, TCP bytes {tcp:02x?}");
}

fn update_tcp_checksum(packet: &mut [u8], tcp: usize) {
    let checksum = tcp_checksum(&IpSlice::from_slice(&packet[L3..]).unwrap());
    packet[tcp + 16..tcp + 18].copy_from_slice(&checksum.to_be_bytes());
}

struct Programs<'a> {
    tc: TcMssSkel<'a>,
    xdp: XdpMssSkel<'a>,
}

fn with_mss(test: impl FnOnce(&Programs<'_>)) {
    let mut tc_obj = MaybeUninit::uninit();
    let mut tc = TcMssSkelBuilder::default().open(&mut tc_obj).unwrap();
    let rodata = tc.maps.rodata_data.as_deref_mut().unwrap();
    rodata.mtu_size = MTU;
    rodata.current_l3_offset = L3 as u32;

    let mut xdp_obj = MaybeUninit::uninit();
    let mut xdp = XdpMssSkelBuilder::default().open(&mut xdp_obj).unwrap();
    let rodata = xdp.maps.rodata_data.as_deref_mut().unwrap();
    rodata.mtu_size = MTU;
    rodata.current_l3_offset = L3 as u32;

    test(&Programs { tc: tc.load().unwrap(), xdp: xdp.load().unwrap() });
}

fn run(prog: &ProgramMut<'_>, input: &[u8], verdict: i32) -> Vec<u8> {
    let mut out = vec![0; input.len()];
    let result = prog
        .test_run(ProgramInput {
            data_in: Some(input),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .expect("BPF_PROG_TEST_RUN");
    assert_eq!(result.return_value as i32, verdict, "{:?}", prog.name());
    assert_eq!(result.data.unwrap().len(), input.len());
    out
}

impl Programs<'_> {
    fn check(&self, input: &[u8], expected: &[u8]) {
        assert_tcp_checksum(input, "fixture");
        let tc = &self.tc.progs;
        let xdp = &self.xdp.progs;
        let programs = match input[L3] >> 4 {
            4 => [
                (&tc.tc_mss_wan_ingress_v4, TC_ACT_OK),
                (&tc.tc_mss_wan_egress_v4, TC_ACT_UNSPEC),
                (&xdp.xdp_mss_lan_v4, XDP_PASS),
                (&xdp.xdp_mss_wan_v4, XDP_PASS),
            ],
            6 => [
                (&tc.tc_mss_wan_ingress_v6, TC_ACT_OK),
                (&tc.tc_mss_wan_egress_v6, TC_ACT_UNSPEC),
                (&xdp.xdp_mss_lan_v6, XDP_PASS),
                (&xdp.xdp_mss_wan_v6, XDP_PASS),
            ],
            _ => panic!("expected IPv4 or IPv6"),
        };
        for (prog, verdict) in programs {
            let out = run(prog, input, verdict);
            assert_tcp_checksum(&out, &prog.name().to_string_lossy());
            assert_eq!(out, expected, "{:?}", prog.name());
        }
    }
}

struct Syn<'a> {
    ip: &'a IpHeaders,
    ack: bool,
    target: u16,
}

impl Syn<'_> {
    fn packet(&self, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ip(self.ip.clone())
            .tcp(12345, 443, 0x1020_3040, 4096)
            .syn()
            .options_raw(options)
            .unwrap();
        let builder = if self.ack { builder.ack(1) } else { builder };
        let mut packet = Vec::new();
        builder.write(&mut packet, payload).unwrap();
        packet
    }

    fn with_mss(&self, prefix: &[u8], mss: u16) -> Vec<u8> {
        let mut options = prefix.to_vec();
        options.extend_from_slice(&[2, 4]);
        options.extend_from_slice(&mss.to_be_bytes());
        self.packet(&options, &[0x11, 0x22, 0x33])
    }
}

fn for_each_syn(test: impl Fn(&Programs<'_>, &Syn<'_>)) {
    let mut v4 =
        Ipv4Header::new(0, 64, ip_number::TCP, [192, 0, 2, 10], [198, 51, 100, 20]).unwrap();
    let plain_v4 = IpHeaders::Ipv4(v4.clone(), Default::default());
    v4.options = [1, 1, 1, 0].into();
    let v6 = Ipv6Header {
        source: V6_SRC.octets(),
        destination: V6_DST.octets(),
        hop_limit: 64,
        ..Default::default()
    };
    let extensions = Ipv6Extensions {
        destination_options: Some(Ipv6RawExtHeader::new_raw(ip_number::TCP, &[0; 6]).unwrap()),
        ..Default::default()
    };

    // RFC 6691 §2 excludes IPv4 options and IPv6 extension headers from the MSS calculation.
    with_mss(|programs| {
        for (ip, target) in [
            (plain_v4, MTU - 20 - 20),
            (IpHeaders::Ipv4(v4, Default::default()), MTU - 20 - 20),
            (IpHeaders::Ipv6(v6.clone(), Default::default()), MTU - 40 - 20),
            (IpHeaders::Ipv6(v6, extensions), MTU - 40 - 20),
        ] {
            for ack in [false, true] {
                test(programs, &Syn { ip: &ip, ack, target });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mss_clamp_even_and_odd_offsets() {
        for_each_syn(|programs, syn| {
            for prefix in [&[][..], &[1], &[1, 1], &[3, 3, 7], &[4, 2]] {
                programs.check(&syn.with_mss(prefix, 1460), &syn.with_mss(prefix, syn.target));
            }
        });
    }

    #[test]
    fn mss_clamp_can_produce_zero_checksum() {
        for_each_syn(|programs, syn| {
            let [hi, lo] = syn.target.to_be_bytes();
            let options = [1, 2, 4, hi, lo];
            // Cancel the post-clamp sum with one payload word (RFC 1624 §4).
            let template = syn.packet(&options, &[0, 0]);
            let payload =
                tcp_checksum(&IpSlice::from_slice(&template[L3..]).unwrap()).to_be_bytes();
            let expected = syn.packet(&options, &payload);
            let tcp = L3 + syn.ip.header_len();
            assert_eq!(&expected[tcp + 16..tcp + 18], &[0, 0]);
            programs.check(&syn.packet(&[1, 2, 4, 0x05, 0xb4], &payload), &expected);
        });
    }

    #[test]
    fn mss_clamp_after_long_options_and_at_header_limit() {
        for_each_syn(|programs, syn| {
            for prefix in [&[8, 10, 1, 2, 3, 4, 0, 0, 0, 0][..], &[1; 10], &[1; 35], &[1; 36]] {
                programs.check(&syn.with_mss(prefix, 8960), &syn.with_mss(prefix, syn.target));
            }
        });
    }

    #[test]
    fn mss_clamp_ignores_eol_and_malformed_options() {
        for_each_syn(|programs, syn| {
            for prefix in [&[0][..], &[3, 0], &[3, 1], &[3, 9], &[2, 3, 0]] {
                let input = syn.with_mss(prefix, 1460);
                programs.check(&input, &input);
            }
            // The last two bytes of this MSS are payload, outside the declared TCP header.
            let input = syn.packet(&[1, 1, 2, 4], &[0x05, 0xb4]);
            programs.check(&input, &input);
        });
    }

    #[test]
    fn mss_clamp_preserves_small_mss_and_non_syn() {
        for_each_syn(|programs, syn| {
            for mss in [1400, syn.target] {
                let input = syn.with_mss(&[1], mss);
                programs.check(&input, &input);
            }
            let mut input = syn.with_mss(&[], 1460);
            let tcp = L3 + syn.ip.header_len();
            input[tcp + 13] &= !0x02;
            update_tcp_checksum(&mut input, tcp);
            programs.check(&input, &input);
        });
    }

    #[test]
    fn mss_clamp_respects_tcp_and_ip_lengths_with_ethernet_padding() {
        for_each_syn(|programs, syn| {
            let tcp = L3 + syn.ip.header_len();
            let padding = [2, 4, 0x05, 0xb4, 0xff, 0xff];
            for doff in [4, 6] {
                let mut input = syn.packet(&[], &[]);
                input[tcp + 12] = doff << 4;
                input.extend_from_slice(&padding);
                update_tcp_checksum(&mut input, tcp);
                programs.check(&input, &input);
            }
            let mut input = syn.with_mss(&[1], 1460);
            let mut expected = syn.with_mss(&[1], syn.target);
            input.extend_from_slice(&padding);
            expected.extend_from_slice(&padding);
            programs.check(&input, &expected);
        });
    }

    #[test]
    fn mss_clamp_ipv6_fragment_and_ah_are_ignored() {
        with_mss(|programs| {
            for (kind, ext) in [
                (ip_number::IPV6_FRAGMENTATION_HEADER, &[6, 0, 0, 0, 1, 2, 3, 4][..]),
                (ip_number::AUTHENTICATION_HEADER, &[6, 1, 0, 0, 1, 2, 3, 4, 0, 0, 0, 1]),
            ] {
                let mut input = ipv6_tcp_syn_with_mss(V6_SRC, V6_DST, 1460);
                let tcp = L3 + Ipv6Header::LEN;
                let payload_len = (input.len() - tcp + ext.len()) as u16;
                input[L3 + 4..L3 + 6].copy_from_slice(&payload_len.to_be_bytes());
                input[L3 + 6] = kind.0;
                input.splice(tcp..tcp, ext.iter().copied());
                programs.check(&input, &input);
            }
        });
    }

    #[test]
    fn tc_mss_checksum_failure_leaves_packet_intact() {
        // The L4 checksum helper rejects an odd absolute checksum offset.
        let mut obj = MaybeUninit::uninit();
        let mut tc = TcMssSkelBuilder::default().open(&mut obj).unwrap();
        tc.maps.rodata_data.as_deref_mut().unwrap().current_l3_offset = (L3 + 1) as u32;
        let tc = tc.load().unwrap();
        let mut input = ipv4_tcp_syn_with_raw_options(&[2, 4, 0x05, 0xb4]);
        input.insert(L3, 0);
        assert_eq!(run(&tc.progs.tc_mss_wan_ingress_v4, &input, TC_ACT_OK), input);
    }
}
