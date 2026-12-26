//! Incremental views of the same set of visible connections.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use landscape_common::system::metric::connect::{
    ConnectMetric, IfaceRealtimeStat, IpAggregatedStats, IpRealtimeStat,
};

#[derive(Clone, Copy, Default)]
pub(super) struct Rates {
    pub ingress_bps: u64,
    pub egress_bps: u64,
    pub ingress_pps: u64,
    pub egress_pps: u64,
}

impl Rates {
    pub fn between(previous: Option<&ConnectMetric>, current: &ConnectMetric) -> Self {
        let start = previous.map_or_else(|| current.create_time_ms(), |m| m.report_time);
        let elapsed = current.report_time.saturating_sub(start);
        if elapsed == 0 {
            return Self::default();
        }

        let rate = |field: fn(&ConnectMetric) -> u64, scale| {
            let delta = field(current).saturating_sub(previous.map_or(0, field));
            delta.saturating_mul(scale) / elapsed
        };
        Self {
            ingress_bps: rate(|m| m.ingress_bytes, 8000),
            egress_bps: rate(|m| m.egress_bytes, 8000),
            ingress_pps: rate(|m| m.ingress_packets, 1000),
            egress_pps: rate(|m| m.egress_packets, 1000),
        }
    }
}

// Saturating a running sum loses information needed when a member leaves.
// Even usize::MAX simultaneous u64 contributions fit in u128.
#[derive(Default)]
struct Totals {
    ingress_bps: u128,
    egress_bps: u128,
    ingress_pps: u128,
    egress_pps: u128,
    count: usize,
}

impl Totals {
    fn add(&mut self, rates: Rates) {
        self.ingress_bps += u128::from(rates.ingress_bps);
        self.egress_bps += u128::from(rates.egress_bps);
        self.ingress_pps += u128::from(rates.ingress_pps);
        self.egress_pps += u128::from(rates.egress_pps);
        self.count += 1;
    }

    fn remove(&mut self, rates: Rates) {
        self.ingress_bps -= u128::from(rates.ingress_bps);
        self.egress_bps -= u128::from(rates.egress_bps);
        self.ingress_pps -= u128::from(rates.ingress_pps);
        self.egress_pps -= u128::from(rates.egress_pps);
        self.count -= 1;
    }

    fn snapshot(&self) -> IpAggregatedStats {
        IpAggregatedStats {
            ingress_bps: self.ingress_bps.try_into().unwrap_or(u64::MAX),
            egress_bps: self.egress_bps.try_into().unwrap_or(u64::MAX),
            ingress_pps: self.ingress_pps.try_into().unwrap_or(u64::MAX),
            egress_pps: self.egress_pps.try_into().unwrap_or(u64::MAX),
            active_conns: self.count.try_into().unwrap_or(u32::MAX),
        }
    }
}

#[derive(Default)]
struct Interface {
    totals: Totals,
    // The most recent member can close or change interfaces.
    reports: BTreeMap<u64, usize>,
}

impl Interface {
    fn add_report(&mut self, time: u64) {
        *self.reports.entry(time).or_default() += 1;
    }

    fn remove_report(&mut self, time: u64) {
        let count = self.reports.get_mut(&time).expect("missing report time");
        *count -= 1;
        if *count == 0 {
            self.reports.remove(&time);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Contribution {
    src: IpAddr,
    dst: IpAddr,
    ifindex: u32,
    time: u64,
    rates: Rates,
}

impl Contribution {
    pub fn new(metric: &ConnectMetric, rates: Rates) -> Self {
        Self {
            src: metric.src_ip(),
            dst: metric.dst_ip(),
            ifindex: metric.ifindex,
            time: metric.report_time,
            rates,
        }
    }
}

#[derive(Default)]
pub(super) struct Realtime {
    sources: HashMap<IpAddr, Totals>,
    destinations: HashMap<IpAddr, Totals>,
    interfaces: HashMap<u32, Interface>,
    pub count: usize,
}

fn remove_ip(map: &mut HashMap<IpAddr, Totals>, ip: IpAddr, rates: Rates) {
    let totals = map.get_mut(&ip).expect("missing active IP");
    totals.remove(rates);
    if totals.count == 0 {
        map.remove(&ip);
    }
}

impl Realtime {
    fn add_iface(&mut self, member: Contribution) {
        let iface = self.interfaces.entry(member.ifindex).or_default();
        iface.totals.add(member.rates);
        iface.add_report(member.time);
    }

    fn remove_iface(&mut self, member: Contribution) {
        let iface = self.interfaces.get_mut(&member.ifindex).expect("missing active interface");
        iface.totals.remove(member.rates);
        if iface.totals.count == 0 {
            self.interfaces.remove(&member.ifindex);
        } else {
            iface.remove_report(member.time);
        }
    }

    pub fn add(&mut self, member: Contribution) {
        self.sources.entry(member.src).or_default().add(member.rates);
        self.destinations.entry(member.dst).or_default().add(member.rates);
        self.add_iface(member);
        self.count += 1;
    }

    pub fn remove(&mut self, member: Contribution) {
        remove_ip(&mut self.sources, member.src, member.rates);
        remove_ip(&mut self.destinations, member.dst, member.rates);
        self.remove_iface(member);
        self.count -= 1;
    }

    pub fn update(&mut self, old: Option<Contribution>, new: Option<Contribution>) {
        match (old, new) {
            (Some(old), Some(new)) => {
                // Most updates keep both endpoints. Do one lookup per IP and
                // avoid deleting and recreating groups with a single member.
                for (map, before, after) in [
                    (&mut self.sources, old.src, new.src),
                    (&mut self.destinations, old.dst, new.dst),
                ] {
                    if before == after {
                        let totals = map.get_mut(&before).expect("missing active IP");
                        totals.remove(old.rates);
                        totals.add(new.rates);
                    } else {
                        remove_ip(map, before, old.rates);
                        map.entry(after).or_default().add(new.rates);
                    }
                }
                if old.ifindex == new.ifindex {
                    let iface =
                        self.interfaces.get_mut(&new.ifindex).expect("missing active interface");
                    iface.totals.remove(old.rates);
                    iface.totals.add(new.rates);
                    if old.time != new.time {
                        iface.remove_report(old.time);
                        iface.add_report(new.time);
                    }
                } else {
                    self.add_iface(new);
                    self.remove_iface(old);
                }
            }
            (None, Some(new)) => self.add(new),
            (Some(old), None) => self.remove(old),
            (None, None) => {}
        }
    }

    pub fn ip_stats(&self, is_src: bool) -> Vec<IpRealtimeStat> {
        let map = if is_src { &self.sources } else { &self.destinations };
        map.iter().map(|(&ip, totals)| IpRealtimeStat { ip, stats: totals.snapshot() }).collect()
    }

    pub fn iface_stats(&self) -> Vec<IfaceRealtimeStat> {
        self.interfaces
            .iter()
            .map(|(&ifindex, iface)| IfaceRealtimeStat {
                ifindex,
                stats: iface.totals.snapshot(),
                last_report_time: *iface.reports.last_key_value().unwrap().0,
            })
            .collect()
    }

    pub fn shrink(&mut self) {
        for map in [&mut self.sources, &mut self.destinations] {
            if map.capacity() > 64 && map.len() <= map.capacity() / 4 {
                map.shrink_to_fit();
            }
        }
        if self.interfaces.capacity() > 64
            && self.interfaces.len() <= self.interfaces.capacity() / 4
        {
            self.interfaces.shrink_to_fit();
        }
    }
}
