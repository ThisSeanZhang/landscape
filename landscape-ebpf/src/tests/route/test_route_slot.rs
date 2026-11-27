use std::{mem::MaybeUninit, net::Ipv6Addr};

use libbpf_rs::{
    ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};

use landscape_common::sys_service::route_service::{RouteTargetInfo, WanRouteTarget};

use crate::tests::{
    isolated_pin_root,
    pkt::simple_ipv6_tcp_syn,
    route::test_route::{self, TestRouteSkelBuilder},
};

fn put_rt6_target(skel: &test_route::TestRouteSkel<'_>, flow_id: u32, ifindex: u32) {
    let target = WanRouteTarget::link(
        0,
        RouteTargetInfo::dummy(ifindex, "", std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    );
    crate::maps::route::seed_flow_targets_v6(
        &skel.maps.rt6_flow_target_map,
        flow_id,
        &[(target, 1)],
    );
}

#[test]
fn default_flow_reads_target_from_selector() {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root("route-helper-v6-slot-priority");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

    let mut open_object = MaybeUninit::uninit();
    let open = builder.open(&mut open_object).unwrap();
    let skel = open.load().unwrap();

    put_rt6_target(&skel, 0, 21);

    let packet = simple_ipv6_tcp_syn(Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
    let result = skel
        .progs
        .test_route6_pick_wan_by_flow_id_default
        .test_run(ProgramInput { data_in: Some(&packet), ..Default::default() })
        .expect("run test_route6_pick_wan_by_flow_id_default");

    assert_eq!(result.return_value as i32, 21);
}

#[test]
fn non_default_flow_reads_target_from_selector() {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root("route-helper-v6-slot-non-default");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

    let mut open_object = MaybeUninit::uninit();
    let open = builder.open(&mut open_object).unwrap();
    let skel = open.load().unwrap();

    put_rt6_target(&skel, 5, 21);

    let packet = simple_ipv6_tcp_syn(Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
    let result = skel
        .progs
        .test_route6_pick_wan_by_flow_id_non_default
        .test_run(ProgramInput { data_in: Some(&packet), ..Default::default() })
        .expect("run test_route6_pick_wan_by_flow_id_non_default");

    assert_eq!(result.return_value as i32, 21);
}

#[test]
fn default_flow_without_selector_passes() {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root("route-helper-v6-slot-default-miss");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

    let mut open_object = MaybeUninit::uninit();
    let open = builder.open(&mut open_object).unwrap();
    let skel = open.load().unwrap();

    let packet = simple_ipv6_tcp_syn(Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
    let result = skel
        .progs
        .test_route6_pick_wan_by_flow_id_default
        .test_run(ProgramInput { data_in: Some(&packet), ..Default::default() })
        .expect("run test_route6_pick_wan_by_flow_id_default miss");

    assert_eq!(result.return_value as i32, -1);
}

#[test]
fn non_default_flow_without_selector_drops() {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root("route-helper-v6-slot-non-default-miss");
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();

    let mut open_object = MaybeUninit::uninit();
    let open = builder.open(&mut open_object).unwrap();
    let skel = open.load().unwrap();

    let packet = simple_ipv6_tcp_syn(Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED);
    let result = skel
        .progs
        .test_route6_pick_wan_by_flow_id_non_default
        .test_run(ProgramInput { data_in: Some(&packet), ..Default::default() })
        .expect("run test_route6_pick_wan_by_flow_id_non_default miss");

    assert_eq!(result.return_value as i32, 2);
}
