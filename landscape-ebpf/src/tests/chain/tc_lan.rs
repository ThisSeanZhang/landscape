#[cfg(test)]
mod tests {
    use std::{
        mem::MaybeUninit,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        str::FromStr,
    };

    use landscape_common::{
        domain::flow::ip_mark::{IpConfig, IpMarkInfo},
        domain::flow::mark::FlowMark,
        route::{RouteTargetInfo, WanRouteTarget},
    };
    use libbpf_rs::{
        MapCore, MapFlags, ProgramInput,
        skel::{OpenSkel, SkelBuilder as _},
    };
    use zerocopy::IntoBytes;

    use crate::skel::neigh_update::types::mac_key_v6;
    use crate::{
        maps::{
            flow_wanip::create_inner_flow_match_map_v4, flow_wanip::create_inner_flow_match_map_v6,
            route::seed_flow_targets_v4, route::seed_flow_targets_v6,
        },
        tests::{
            TestSkb,
            helper::map::{
                LAN_CACHE, as_bytes, create_route4_cache_inner_map, create_route6_cache_inner_map,
                lookup_rt4_cache_value, lookup_rt6_cache_value,
            },
            isolated_pin_root,
            pkt::{simple_ipv4_tcp, simple_ipv6_ns_dad, simple_ipv6_tcp_syn},
        },
    };

    use crate::skel::tc_lan_ingress_route::TcLanIngressRouteSkelBuilder;

    fn local_addr() -> Ipv6Addr {
        Ipv6Addr::from_str("fd00::10").unwrap()
    }

    fn remote_addr() -> Ipv6Addr {
        Ipv6Addr::from_str("2001:db8:2::20").unwrap()
    }

    /// Verify that tc_route6_lan_ingress (the LAN ingress route worker in the
    /// tc_chain architecture) populates the LAN cache after a successful WAN
    /// redirect — the same behavior as the old route_lan_ingress.
    #[test]
    fn tc_route6_lan_ingress_populates_lan_cache_on_redirect() {
        let mut builder = TcLanIngressRouteSkelBuilder::default();
        let pin_root = isolated_pin_root("tc-lan-ingress-route-v6-cache");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

        let mut open_object = MaybeUninit::uninit();
        let open = builder.open(&mut open_object).unwrap();
        let skel = open.load().unwrap();

        // Create LAN cache inner map so route6_set_cache_in_lan can write to it
        create_route6_cache_inner_map(&skel.maps, LAN_CACHE);

        // Flow match: destination IP match in flow_id=0's inner IP trie →
        // mark=0x0305 (action=FLOW_REDIRECT, flow_id=5)
        let rules = vec![IpMarkInfo {
            mark: FlowMark::from(0x0305),
            cidr: IpConfig { ip: IpAddr::V6(remote_addr()), prefix: 128 },
            priority: 100,
        }];
        create_inner_flow_match_map_v6(&skel.maps.flow6_ip_map, 0, &rules).unwrap();

        // Route target: flow_id=5 → ifindex=11
        let targets = [(
            WanRouteTarget::link(
                0,
                RouteTargetInfo::dummy(11, "test-wan", IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            ),
            1,
        )];
        seed_flow_targets_v6(&skel.maps.rt6_flow_target_map, 5, &targets);

        let packet = simple_ipv6_tcp_syn(local_addr(), remote_addr());
        let mut ctx = TestSkb { ifindex: 6, ..Default::default() };

        let result = skel
            .progs
            .tc_route6_lan_ingress
            .test_run(ProgramInput {
                data_in: Some(&packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .expect("run tc_route6_lan_ingress");

        // bpf_redirect returns TC_ACT_REDIRECT (7) on success
        assert_eq!(result.return_value as i32, 7);

        // Verify LAN cache was populated with the correct mark
        let cache_value =
            lookup_rt6_cache_value(&skel.maps, LAN_CACHE, local_addr(), remote_addr())
                .expect("LAN cache entry missing after redirect");

        assert_eq!(cache_value.mark_value, 0x0305);
    }

    fn local_v4_addr() -> Ipv4Addr {
        Ipv4Addr::from_str("192.168.1.10").unwrap()
    }

    fn remote_v4_addr() -> Ipv4Addr {
        Ipv4Addr::from_str("10.0.0.20").unwrap()
    }

    /// Verify that tc_route4_lan_ingress (IPv4 route worker in the tc_chain
    /// architecture) populates the LAN cache after a successful WAN redirect.
    #[test]
    fn tc_route4_lan_ingress_populates_lan_cache_on_redirect() {
        let mut builder = TcLanIngressRouteSkelBuilder::default();
        let pin_root = isolated_pin_root("tc-lan-ingress-route-v4-cache");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

        let mut open_object = MaybeUninit::uninit();
        let open = builder.open(&mut open_object).unwrap();
        let skel = open.load().unwrap();

        create_route4_cache_inner_map(&skel.maps, LAN_CACHE);

        let rules = vec![IpMarkInfo {
            mark: FlowMark::from(0x0305),
            cidr: IpConfig { ip: IpAddr::V4(remote_v4_addr()), prefix: 32 },
            priority: 100,
        }];
        create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &rules).unwrap();

        let targets = [(
            WanRouteTarget::link(
                0,
                RouteTargetInfo::dummy(11, "test-wan", IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ),
            1,
        )];
        seed_flow_targets_v4(&skel.maps.rt4_flow_target_map, 5, &targets);

        let packet = simple_ipv4_tcp(local_v4_addr(), remote_v4_addr());
        let mut ctx = TestSkb { ifindex: 6, ..Default::default() };

        let result = skel
            .progs
            .tc_route4_lan_ingress
            .test_run(ProgramInput {
                data_in: Some(&packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .expect("run tc_route4_lan_ingress");

        assert_eq!(result.return_value as i32, 7);

        let cache_value =
            lookup_rt4_cache_value(&skel.maps, LAN_CACHE, local_v4_addr(), remote_v4_addr())
                .expect("LAN cache entry missing after v4 redirect");

        assert_eq!(cache_value.mark_value, 0x0305);
    }

    use crate::skel::tc_lan_dao::TcLanDaoSkelBuilder;

    const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const TEST_IFINDEX: u32 = 6;
    const ROUTER_ADDR: &str = "fd00::1";

    /// Inserts a ROUTE_TYPE_LAN entry into rt6_lan_map, mirroring the userspace
    /// add_lan_route_inner_v6 layout: 20-byte key {prefixlen(4), addr(16)} and
    /// 28-byte value {has_mac(1), mac_addr(6), route_type(1), ifindex(4),
    /// addr(16)}. As in production, the key addr is the router's own address
    /// (sub_router) inside the subnet, so the LPM lookup matches any address
    /// sharing the first `prefix_len` bits.
    fn insert_route6_lan<T: MapCore>(map: &T, ifindex: u32, router_addr: Ipv6Addr, prefix_len: u8) {
        let mut key = [0u8; 20];
        key[0..4].copy_from_slice(&u32::from(prefix_len).to_ne_bytes());
        key[4..20].copy_from_slice(&router_addr.to_bits().to_be_bytes());

        let mut value = [0u8; 28];
        value[0] = 1; // has_mac = true
        value[7] = 0; // ROUTE_TYPE_LAN
        value[8..12].copy_from_slice(&ifindex.to_ne_bytes());
        value[12..28].copy_from_slice(&router_addr.to_bits().to_be_bytes());

        map.update(&key, &value, MapFlags::ANY).expect("insert rt6_lan_map entry");
    }

    fn lookup_mac_v6<T: MapCore>(map: &T, addr: Ipv6Addr) -> Option<([u8; 6], u32)> {
        let mut key = mac_key_v6::default();
        key.addr.in6_u.u6_addr8 = addr.to_bits().to_be_bytes();
        map.lookup(as_bytes(&key), MapFlags::ANY).expect("lookup ip_mac_v6").map(|bytes| {
            assert_eq!(bytes.len(), 20, "mac_value_v6 size");
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&bytes[4..10]);
            let ifindex = u32::from_ne_bytes(bytes[0..4].try_into().unwrap());
            (mac, ifindex)
        })
    }

    fn load_tc_lan_dao_skel()
    -> (crate::skel::tc_lan_dao::TcLanDaoSkel<'static>, TestSkb, crate::landscape::OwnedOpenObject)
    {
        let mut builder = TcLanDaoSkelBuilder::default();
        let pin_root = isolated_pin_root("tc-lan-dao-direct");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

        let (backing, obj) = crate::landscape::OwnedOpenObject::new();
        let open = builder.open(obj).unwrap();
        let skel = open.load().unwrap();
        // Default served subnet (fd00::/64 on the test interface, router's own
        // address at fd00::1) so DAD learning tests exercise the real
        // rt6_lan_map guard instead of silently passing on map miss.
        insert_route6_lan(
            &skel.maps.rt6_lan_map,
            TEST_IFINDEX,
            Ipv6Addr::from_str(ROUTER_ADDR).unwrap(),
            64,
        );
        let ctx = TestSkb {
            ingress_ifindex: TEST_IFINDEX,
            ifindex: TEST_IFINDEX,
            ..Default::default()
        };
        (skel, ctx, backing)
    }

    fn run_on_skel(
        skel: &crate::skel::tc_lan_dao::TcLanDaoSkel<'static>,
        ctx: &mut TestSkb,
        packet: &[u8],
    ) -> i32 {
        skel.progs
            .tc_lan_dao
            .test_run(ProgramInput {
                data_in: Some(packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .expect("run tc_lan_dao")
            .return_value as i32
    }

    /// Loads the DAO skel, lets `setup` mutate the skel (e.g. pre-insert map
    /// entries) before the program runs, runs the program on `packet`, lets
    /// `check` inspect the skel, then tears everything down in the explicit
    /// order required by the skel's ownership model.
    fn run_dao_case_with_setup(
        packet: &[u8],
        setup: impl FnOnce(&mut crate::skel::tc_lan_dao::TcLanDaoSkel<'static>),
        check: impl FnOnce(&crate::skel::tc_lan_dao::TcLanDaoSkel<'static>),
    ) -> i32 {
        let (mut skel, mut ctx, backing) = load_tc_lan_dao_skel();
        setup(&mut skel);
        let ret = run_on_skel(&skel, &mut ctx, packet);
        check(&skel);
        drop(skel);
        // `let _ =` instead of `drop`: TestSkb is Copy (drop would be a no-op
        // flagged by clippy::drop_copy), but keeping the explicit teardown in
        // order is harmless and stays correct if TestSkb stops being Copy.
        let _ = ctx;
        drop(backing);
        ret
    }

    /// Convenience wrapper without a pre-run setup.
    fn run_dao_case(
        packet: &[u8],
        check: impl FnOnce(&crate::skel::tc_lan_dao::TcLanDaoSkel<'static>),
    ) -> i32 {
        run_dao_case_with_setup(packet, |_| {}, check)
    }

    /// A DAD NS (src `::`, dst solicited-node multicast, target /128) must be
    /// learned into ip_mac_v6 and passed through (TC_ACT_UNSPEC).
    #[test]
    fn tc_lan_dao_learns_dad_ns() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let ret = run_dao_case(&simple_ipv6_ns_dad(CLIENT_MAC, target), |skel| {
            let (mac, ifindex) =
                lookup_mac_v6(&skel.maps.ip_mac_v6, target).expect("DAD NS must be learned");
            assert_eq!(mac, CLIENT_MAC, "learned MAC must come from the Ethernet source");
            assert_eq!(ifindex, TEST_IFINDEX);
        });
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");
    }

    /// A learned DAD NS must also emit one ip6_dao_event carrying the
    /// ifindex / target IP / source MAC (ringbuf wire layout).
    #[test]
    fn tc_lan_dao_emits_dad_event_on_learn() {
        use crate::chain::ip6_dao_event::Ip6DaoEvent;
        use landscape_common::net::MacAddr;
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use zerocopy::FromBytes;

        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        let events: Arc<Mutex<Vec<Ip6DaoEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |data: &[u8]| {
                let event = Ip6DaoEvent::read_from_bytes(data).expect("decode ip6_dao_event");
                events_cb.lock().unwrap().push(event);
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");

        let got = events.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "exactly one DAD event expected");
        assert_eq!(got[0].ifindex, TEST_IFINDEX);
        assert_eq!(got[0].ipv6(), target);
        assert_eq!(got[0].mac_addr(), MacAddr::from(CLIENT_MAC));

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// An already-learned *authoritative* binding (sourced != DAD) held by a
    /// *different* host must still emit a re-claim event: BPF_NOEXIST prevents
    /// overwrite, but any different-host claim is reported so userspace can
    /// re-verify liveness (the original owner may be gone).
    #[test]
    fn tc_lan_dao_authoritative_binding_reclaim_by_other_host_emits_event() {
        use crate::chain::ip6_dao_event::Ip6DaoEvent;
        use landscape_common::net::MacAddr;
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use zerocopy::FromBytes;

        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let other_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        // Pre-insert an authoritative (sourced = LD_MAC_SOURCE_NEIGH) binding
        // owned by a different host, so the program takes the BPF_NOEXIST
        // failure path.
        let mut key = mac_key_v6::default();
        key.addr.in6_u.u6_addr8 = target.to_bits().to_be_bytes();
        let mut existing = vec![0u8; 20];
        existing[0..4].copy_from_slice(&TEST_IFINDEX.to_le_bytes());
        existing[4..10].copy_from_slice(&other_mac);
        existing[18] = 0; // LD_MAC_SOURCE_NEIGH
        skel.maps
            .ip_mac_v6
            .update(as_bytes(&key), &existing, MapFlags::ANY)
            .expect("pre-insert authoritative binding");

        let events: Arc<Mutex<Vec<Ip6DaoEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |data: &[u8]| {
                let event = Ip6DaoEvent::read_from_bytes(data).expect("decode ip6_dao_event");
                events_cb.lock().unwrap().push(event);
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");

        let got = events.lock().unwrap().clone();
        assert_eq!(
            got.len(),
            1,
            "re-claim of an authoritative binding by a different host must emit"
        );
        assert_eq!(got[0].ifindex, TEST_IFINDEX);
        assert_eq!(got[0].ipv6(), target);
        assert_eq!(got[0].mac_addr(), MacAddr::from(CLIENT_MAC));

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// A re-claim of a DAD-learned address by a *different* host must emit an
    /// event (potential conflict or vanished owner) carrying the new claimant's
    /// MAC, so userspace re-verifies liveness.
    #[test]
    fn tc_lan_dao_reclaim_by_other_host_emits_event() {
        use crate::chain::ip6_dao_event::Ip6DaoEvent;
        use landscape_common::net::MacAddr;
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use zerocopy::FromBytes;

        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let other_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        // Pre-insert a DAD-learned binding owned by a different host.
        let mut key = mac_key_v6::default();
        key.addr.in6_u.u6_addr8 = target.to_bits().to_be_bytes();
        let mut existing = vec![0u8; 20];
        existing[0..4].copy_from_slice(&TEST_IFINDEX.to_le_bytes());
        existing[4..10].copy_from_slice(&other_mac);
        existing[18] = 1; // LD_MAC_SOURCE_DAD
        skel.maps
            .ip_mac_v6
            .update(as_bytes(&key), &existing, MapFlags::ANY)
            .expect("pre-insert DAD-sourced binding");

        let events: Arc<Mutex<Vec<Ip6DaoEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |data: &[u8]| {
                let event = Ip6DaoEvent::read_from_bytes(data).expect("decode ip6_dao_event");
                events_cb.lock().unwrap().push(event);
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");

        let got = events.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "exactly one re-claim event expected");
        assert_eq!(got[0].ifindex, TEST_IFINDEX);
        assert_eq!(got[0].ipv6(), target);
        assert_eq!(got[0].mac_addr(), MacAddr::from(CLIENT_MAC));

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// The same host re-testing its own DAD-learned address must not emit a
    /// second event.
    #[test]
    fn tc_lan_dao_reclaim_by_same_host_no_event() {
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        // Pre-insert a DAD-learned binding owned by the same host as the frame.
        let mut key = mac_key_v6::default();
        key.addr.in6_u.u6_addr8 = target.to_bits().to_be_bytes();
        let mut existing = vec![0u8; 20];
        existing[0..4].copy_from_slice(&TEST_IFINDEX.to_le_bytes());
        existing[4..10].copy_from_slice(&CLIENT_MAC);
        existing[18] = 1; // LD_MAC_SOURCE_DAD
        skel.maps
            .ip_mac_v6
            .update(as_bytes(&key), &existing, MapFlags::ANY)
            .expect("pre-insert DAD-sourced binding");

        let events: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |_: &[u8]| {
                *events_cb.lock().unwrap() += 1;
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");
        assert_eq!(*events.lock().unwrap(), 0, "no event for same-host re-claim");

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// Non-solicited-node destination must not be learned.
    #[test]
    fn tc_lan_dao_skips_unicast_dst() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let mut packet = simple_ipv6_ns_dad(CLIENT_MAC, target);
        // overwrite the IPv6 daddr (offset 14 + 24) with a unicast address
        let unicast_dst = Ipv6Addr::from_str("fd00::2").unwrap();
        packet[38..54].copy_from_slice(&unicast_dst.octets());

        let ret = run_dao_case(&packet, |skel| {
            assert!(lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none());
        });
        assert_eq!(ret, -1);
    }

    /// A solicited-node multicast that is not derived from the target must not
    /// be learned (RFC 4861: ff02::1:ffXX:XXXX uses the target's last 24 bits).
    #[test]
    fn tc_lan_dao_skips_wrong_solicited_node() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let mut packet = simple_ipv6_ns_dad(CLIENT_MAC, target);
        // overwrite the IPv6 daddr (offset 14 + 24) with the solicited-node
        // multicast of a different address (fd00::2)
        let other_snma = Ipv6Addr::from_str("ff02::1:ff00:2").unwrap();
        packet[38..54].copy_from_slice(&other_snma.octets());

        let ret = run_dao_case(&packet, |skel| {
            assert!(lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none());
        });
        assert_eq!(ret, -1);
    }

    /// The Ethernet destination must be the solicited-node multicast MAC of
    /// the target itself.
    #[test]
    fn tc_lan_dao_skips_wrong_dst_mac() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let mut packet = simple_ipv6_ns_dad(CLIENT_MAC, target);
        // overwrite the Ethernet dst MAC (offset 0..6) with the solicited-node
        // multicast MAC of a different address (fd00::2)
        packet[0..6].copy_from_slice(&[0x33, 0x33, 0xff, 0x00, 0x00, 0x02]);

        let ret = run_dao_case(&packet, |skel| {
            assert!(lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none());
        });
        assert_eq!(ret, -1);
    }

    /// Non-unspecified IPv6 source must not be learned (not DAD).
    #[test]
    fn tc_lan_dao_skips_non_unspecified_src() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let mut packet = simple_ipv6_ns_dad(CLIENT_MAC, target);
        // overwrite the IPv6 saddr (offset 14 + 8) with a real source address
        let src = Ipv6Addr::from_str("fd00::10").unwrap();
        packet[22..38].copy_from_slice(&src.octets());

        let ret = run_dao_case(&packet, |skel| {
            assert!(lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none());
        });
        assert_eq!(ret, -1);
    }

    /// Non-NS ICMPv6 (e.g. echo request) must not be learned.
    #[test]
    fn tc_lan_dao_skips_non_ns_icmp() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let mut packet = simple_ipv6_ns_dad(CLIENT_MAC, target);
        packet[54] = 128; // ICMPv6 type = echo request

        let ret = run_dao_case(&packet, |skel| {
            assert!(lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none());
        });
        assert_eq!(ret, -1);
    }

    /// Link-local targets must not be learned.
    #[test]
    fn tc_lan_dao_skips_link_local_target() {
        let target = Ipv6Addr::from_str("fe80::1").unwrap();
        let ret = run_dao_case(&simple_ipv6_ns_dad(CLIENT_MAC, target), |skel| {
            assert!(lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none());
        });
        assert_eq!(ret, -1);
    }

    /// A DAD NS whose target is not covered by any rt6_lan_map entry must not
    /// be learned or reported: addresses outside the served LAN subnets must
    /// never bind to a claimant's MAC.
    #[test]
    fn tc_lan_dao_skips_target_outside_lan_subnets() {
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let target = Ipv6Addr::from_str("2001:db8::1").unwrap();
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        let events: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |_: &[u8]| {
                *events_cb.lock().unwrap() += 1;
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");
        assert!(
            lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none(),
            "out-of-subnet target must not be learned"
        );
        assert_eq!(*events.lock().unwrap(), 0, "no event for out-of-subnet target");

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// A DAD NS for the router's own address in the served subnet (the
    /// ROUTE_TYPE_LAN value's addr) must not be learned: it would redirect
    /// traffic destined to the router toward the claimant's MAC.
    #[test]
    fn tc_lan_dao_skips_router_own_address() {
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let target = Ipv6Addr::from_str(ROUTER_ADDR).unwrap();
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        let events: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |_: &[u8]| {
                *events_cb.lock().unwrap() += 1;
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");
        assert!(
            lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none(),
            "router's own address must not be learned"
        );
        assert_eq!(*events.lock().unwrap(), 0, "no event for router's own address");

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// The subnet-router anycast address (IID all zero) is the subnet network
    /// address, not a host address: a DAD NS for it must not be learned or
    /// reported.
    #[test]
    fn tc_lan_dao_skips_subnet_router_anycast() {
        use libbpf_rs::RingBufferBuilder;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let target = Ipv6Addr::from_str("fd00::").unwrap();
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        let events: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let events_cb = events.clone();
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, move |_: &[u8]| {
                *events_cb.lock().unwrap() += 1;
                0
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");

        ringbuf.poll(Duration::from_millis(100)).expect("poll ringbuf");
        assert!(
            lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none(),
            "subnet-router anycast must not be learned"
        );
        assert_eq!(*events.lock().unwrap(), 0, "no event for subnet-router anycast");

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// A subnet served by a *different* interface (rt6_lan_map ifindex does
    /// not match the ingress) must not be learned from this interface.
    #[test]
    fn tc_lan_dao_skips_other_iface_subnet() {
        let target = Ipv6Addr::from_str("fd00::2").unwrap();
        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();
        // Replace the default entry with one bound to a different interface.
        insert_route6_lan(
            &skel.maps.rt6_lan_map,
            TEST_IFINDEX + 1,
            Ipv6Addr::from_str(ROUTER_ADDR).unwrap(),
            64,
        );

        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");
        assert!(
            lookup_mac_v6(&skel.maps.ip_mac_v6, target).is_none(),
            "other-interface subnet must not be learned"
        );

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    /// An existing binding must not be overwritten by a DAD frame: the
    /// program inserts with BPF_NOEXIST, so the pre-existing entry must
    /// survive the DAD NS run untouched.
    #[test]
    fn tc_lan_dao_does_not_overwrite_existing() {
        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let existing_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let ret = run_dao_case_with_setup(
            &simple_ipv6_ns_dad(CLIENT_MAC, target),
            |skel| {
                let mut key = mac_key_v6::default();
                key.addr.in6_u.u6_addr8 = target.to_bits().to_be_bytes();
                let mut existing = vec![0u8; 20];
                existing[4..10].copy_from_slice(&existing_mac);
                existing[10..16].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
                existing[16..18].copy_from_slice(&0x86dd_u16.to_be_bytes());
                skel.maps
                    .ip_mac_v6
                    .update(as_bytes(&key), &existing, MapFlags::ANY)
                    .expect("pre-insert binding");
            },
            |skel| {
                let (mac, ifindex) =
                    lookup_mac_v6(&skel.maps.ip_mac_v6, target).expect("binding must still exist");
                assert_eq!(
                    mac, existing_mac,
                    "existing binding must not be overwritten by a DAD frame"
                );
                assert_eq!(ifindex, 0, "existing binding must not be overwritten");
            },
        );
        assert_eq!(ret, -1);
    }

    /// attach_channel redirects the ringbuf consumer: events after the switch
    /// arrive only on the new channel (the supervisor's dispatcher-restart
    /// path).
    #[tokio::test(flavor = "multi_thread")]
    async fn ip6_dao_source_attach_channel_redirects_events() {
        use crate::chain::ip6_dao_event::{Ip6DaoEvent, Ip6DaoEventSource};
        use arc_swap::ArcSwapOption;
        use landscape_common::concurrency::{spawn_task, task_label};
        use libbpf_rs::RingBufferBuilder;
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::time::timeout;
        use tokio_util::sync::CancellationToken;
        use zerocopy::FromBytes;

        let (skel, mut ctx, backing) = load_tc_lan_dao_skel();

        let (tx1, mut rx1) = tokio::sync::mpsc::channel::<Ip6DaoEvent>(16);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Ip6DaoEvent>(16);
        let tx_slot = Arc::new(ArcSwapOption::new(Some(Arc::new(tx1))));

        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.ip6_dao_events, {
                let tx_slot = tx_slot.clone();
                move |data: &[u8]| {
                    let event = Ip6DaoEvent::read_from_bytes(data).expect("decode ip6_dao_event");
                    if let Some(tx) = tx_slot.load().as_ref() {
                        let _ = tx.try_send(event);
                    }
                    0
                }
            })
            .expect("add ip6_dao_events ringbuf");
        let ringbuf = rb_builder.build().expect("build ringbuf");
        let cancel = CancellationToken::new();
        let async_fd = crate::metric::dup_epoll_async_fd(ringbuf.epoll_fd()).expect("dup epoll fd");
        spawn_task(
            task_label::task::EBPF_IP6_DAO_EVENT_SOURCE,
            crate::metric::run_ringbuf_loop(ringbuf, async_fd, cancel.clone()),
        );
        let pin_root = isolated_pin_root("ip6-dao-source");
        let source = Ip6DaoEventSource::test_new(
            Arc::new(crate::LandscapeMapPath::from_root(&pin_root)),
            cancel,
            tx_slot,
        );

        let target = Ipv6Addr::from_str("fd00::100").unwrap();
        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");
        let first = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("timed out waiting for first event")
            .expect("first channel closed");
        assert_eq!(first.ipv6(), target);

        source.attach_channel(tx2);
        let target2 = Ipv6Addr::from_str("fd00::101").unwrap();
        let ret = run_on_skel(&skel, &mut ctx, &simple_ipv6_ns_dad(CLIENT_MAC, target2));
        assert_eq!(ret, -1, "expected TC_ACT_UNSPEC");
        let second = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("timed out waiting for redirected event")
            .expect("second channel closed");
        assert_eq!(second.ipv6(), target2);

        match timeout(Duration::from_millis(200), rx1.recv()).await {
            Ok(None) => {}
            Ok(Some(_)) => panic!("old channel received an event after attach_channel"),
            Err(_) => {}
        }

        drop(skel);
        let _ = ctx;
        drop(backing);
    }

    mod container_ingress_tests {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::str::FromStr;

        use landscape_common::net::MacAddr;
        use libbpf_rs::{
            ProgramInput,
            skel::{OpenSkel, SkelBuilder as _},
        };
        use zerocopy::IntoBytes;

        use crate::skel::tc_container_ingress::{
            TcContainerIngressSkel, TcContainerIngressSkelBuilder,
        };
        use crate::tests::{
            TestSkb,
            helper::map::{
                LAN_ROUTE_TYPE, insert_ip_mac_v4, insert_ip_mac_v6, insert_route4_lan_entry,
                insert_route6_lan_entry,
            },
            isolated_pin_root,
            pkt::{simple_ipv4_tcp, simple_ipv6_tcp_syn},
        };

        const RET_UNSPEC: i32 = -1;
        const RET_REDIRECT: i32 = 7;

        const BR_LAN_IFINDEX: u32 = 5;
        const PODMAN_BRIDGE_IFINDEX: u32 = 12;
        const CONTAINER_VETH_IFINDEX: u32 = 15;

        const BR_LAN_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x05];
        const PODMAN_MAC: [u8; 6] = [0x02, 0x42, 0x0a, 0x59, 0x00, 0x01];
        const CLIENT_MAC: [u8; 6] = [0x0e, 0x8b, 0x6a, 0xc2, 0xb2, 0xd0];

        fn mac(octets: [u8; 6]) -> MacAddr {
            MacAddr(octets[0], octets[1], octets[2], octets[3], octets[4], octets[5])
        }

        // Declaration order guarantees `skel` drops before `_backing` even on
        // assertion-panic unwind.
        struct ContainerIngressTestHarness {
            skel: TcContainerIngressSkel<'static>,
            ctx: TestSkb,
            _backing: crate::landscape::OwnedOpenObject,
        }

        fn load_container_ingress_skel(bridge_ifindex: u32) -> ContainerIngressTestHarness {
            let mut builder = TcContainerIngressSkelBuilder::default();
            let pin_root = isolated_pin_root("tc-container-ingress");
            builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

            let (backing, obj) = crate::landscape::OwnedOpenObject::new();
            let mut open = builder.open(obj).expect("open tc_container_ingress");
            open.maps.rodata_data.as_deref_mut().unwrap().container_bridge_ifindex = bridge_ifindex;
            let skel = open.load().expect("load tc_container_ingress");

            // br_lan: 192.168.5.0/24 (gw 192.168.5.1) + fd00:5::/64 (gw fd00:5::1)
            insert_route4_lan_entry(
                &skel.maps.rt4_lan_map,
                24,
                Ipv4Addr::new(192, 168, 5, 1),
                Ipv4Addr::new(192, 168, 5, 1),
                LAN_ROUTE_TYPE,
                BR_LAN_IFINDEX,
                true,
                BR_LAN_MAC,
            );
            insert_route6_lan_entry(
                &skel.maps.rt6_lan_map,
                64,
                Ipv6Addr::from_str("fd00:5::1").unwrap(),
                Ipv6Addr::from_str("fd00:5::1").unwrap(),
                LAN_ROUTE_TYPE,
                BR_LAN_IFINDEX,
                true,
                BR_LAN_MAC,
            );

            // podman0: 10.89.0.0/24 (gw 10.89.0.1) + fd00:89::/64 (gw fd00:89::1)
            insert_route4_lan_entry(
                &skel.maps.rt4_lan_map,
                24,
                Ipv4Addr::new(10, 89, 0, 1),
                Ipv4Addr::new(10, 89, 0, 1),
                LAN_ROUTE_TYPE,
                PODMAN_BRIDGE_IFINDEX,
                true,
                PODMAN_MAC,
            );
            insert_route6_lan_entry(
                &skel.maps.rt6_lan_map,
                64,
                Ipv6Addr::from_str("fd00:89::1").unwrap(),
                Ipv6Addr::from_str("fd00:89::1").unwrap(),
                LAN_ROUTE_TYPE,
                PODMAN_BRIDGE_IFINDEX,
                true,
                PODMAN_MAC,
            );

            // Client neighbor entries on br_lan
            insert_ip_mac_v4(
                &skel.maps.ip_mac_v4,
                Ipv4Addr::new(192, 168, 5, 100),
                mac(CLIENT_MAC),
                mac(BR_LAN_MAC),
                BR_LAN_IFINDEX,
            );
            insert_ip_mac_v6(
                &skel.maps.ip_mac_v6,
                Ipv6Addr::from_str("fd00:5::100").unwrap(),
                mac(CLIENT_MAC),
                mac(BR_LAN_MAC),
                BR_LAN_IFINDEX,
            );

            let ctx = TestSkb {
                ingress_ifindex: CONTAINER_VETH_IFINDEX,
                ifindex: CONTAINER_VETH_IFINDEX,
                ..Default::default()
            };
            ContainerIngressTestHarness { skel, ctx, _backing: backing }
        }

        fn run_packet(harness: &mut ContainerIngressTestHarness, pkt: &[u8]) -> (i32, Vec<u8>) {
            let mut out = vec![0u8; pkt.len() + 64];
            let res = harness
                .skel
                .progs
                .tc_container_ingress
                .test_run(ProgramInput {
                    data_in: Some(pkt),
                    data_out: Some(&mut out),
                    context_in: Some(harness.ctx.as_mut_bytes()),
                    ..Default::default()
                })
                .expect("run tc_container_ingress");
            let data = res.data.unwrap_or_default().to_vec();
            (res.return_value as i32, data)
        }

        #[test]
        fn issue_265_ipv4_tproxy_return_redirects_to_br_lan_with_rewritten_macs() {
            let mut harness = load_container_ingress_skel(PODMAN_BRIDGE_IFINDEX);
            let pkt = simple_ipv4_tcp(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(192, 168, 5, 100));
            let (ret, out) = run_packet(&mut harness, &pkt);
            assert_eq!(ret, RET_REDIRECT);
            assert_eq!(&out[0..6], &CLIENT_MAC);
            assert_eq!(&out[6..12], &BR_LAN_MAC);
        }

        #[test]
        fn issue_265_ipv4_port_mapping_dnat_reply_from_container_subnet_passes_to_host() {
            let mut harness = load_container_ingress_skel(PODMAN_BRIDGE_IFINDEX);
            let pkt = simple_ipv4_tcp(Ipv4Addr::new(10, 89, 0, 2), Ipv4Addr::new(192, 168, 5, 100));
            let (ret, _) = run_packet(&mut harness, &pkt);
            assert_eq!(ret, RET_UNSPEC);
        }

        #[test]
        fn issue_265_ipv4_router_own_ip_own_bridge_and_internet_pass_to_host() {
            let mut harness = load_container_ingress_skel(PODMAN_BRIDGE_IFINDEX);

            // Container -> router's own br_lan IP
            let to_router =
                simple_ipv4_tcp(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(192, 168, 5, 1));
            assert_eq!(run_packet(&mut harness, &to_router).0, RET_UNSPEC);

            // Container -> its own bridge gateway / peer container
            let to_own_bridge =
                simple_ipv4_tcp(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(10, 89, 0, 3));
            assert_eq!(run_packet(&mut harness, &to_own_bridge).0, RET_UNSPEC);

            // Container's own outbound connection to Internet
            let to_internet =
                simple_ipv4_tcp(Ipv4Addr::new(10, 89, 0, 2), Ipv4Addr::new(203, 0, 113, 10));
            assert_eq!(run_packet(&mut harness, &to_internet).0, RET_UNSPEC);
        }

        #[test]
        fn issue_265_ipv6_tproxy_return_redirects_and_container_subnet_passes_to_host() {
            let mut harness = load_container_ingress_skel(PODMAN_BRIDGE_IFINDEX);

            let tproxy_v6 = simple_ipv6_tcp_syn(
                Ipv6Addr::from_str("2606:4700::1").unwrap(),
                Ipv6Addr::from_str("fd00:5::100").unwrap(),
            );
            let (ret, out) = run_packet(&mut harness, &tproxy_v6);
            assert_eq!(ret, RET_REDIRECT);
            assert_eq!(&out[0..6], &CLIENT_MAC);
            assert_eq!(&out[6..12], &BR_LAN_MAC);

            // Container-subnet IPv6 source stays on host conntrack stack
            let dnat_v6 = simple_ipv6_tcp_syn(
                Ipv6Addr::from_str("fd00:89::2").unwrap(),
                Ipv6Addr::from_str("fd00:5::100").unwrap(),
            );
            assert_eq!(run_packet(&mut harness, &dnat_v6).0, RET_UNSPEC);
        }

        #[test]
        fn issue_265_broadcast_and_non_ip_frames_pass_to_host() {
            let mut harness = load_container_ingress_skel(PODMAN_BRIDGE_IFINDEX);

            let mut bcast =
                simple_ipv4_tcp(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(192, 168, 5, 100));
            bcast[0..6].copy_from_slice(&[0xff; 6]);
            assert_eq!(run_packet(&mut harness, &bcast).0, RET_UNSPEC);

            // ARP frame (EtherType 0x0806)
            let mut arp = [0u8; 42];
            arp[0..6].copy_from_slice(&PODMAN_MAC);
            arp[6..12].copy_from_slice(&CLIENT_MAC);
            arp[12..14].copy_from_slice(&[0x08, 0x06]);
            assert_eq!(run_packet(&mut harness, &arp).0, RET_UNSPEC);
        }
    }
}
