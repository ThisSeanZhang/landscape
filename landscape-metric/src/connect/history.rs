//! A bounded, chronological chart. Its newest sample shares the flow's last report.

use std::collections::VecDeque;

use landscape_common::system::metric::connect::{
    ConnectMetric, ConnectMetricPoint, ConnectStatusType,
};

// Most connections fit in 24 bytes per point instead of 48. The time origin is
// the creation time from the immutable connection key. Never truncate a field.
struct CompactPoint {
    elapsed: u32,
    ingress_bytes: u32,
    ingress_packets: u32,
    egress_bytes: u32,
    egress_packets: u32,
    status: ConnectStatusType,
}

impl CompactPoint {
    fn pack(point: &ConnectMetricPoint, origin: u64) -> Option<Self> {
        Some(Self {
            elapsed: point.report_time.checked_sub(origin)?.try_into().ok()?,
            ingress_bytes: point.ingress_bytes.try_into().ok()?,
            ingress_packets: point.ingress_packets.try_into().ok()?,
            egress_bytes: point.egress_bytes.try_into().ok()?,
            egress_packets: point.egress_packets.try_into().ok()?,
            status: point.status.clone(),
        })
    }

    fn unpack(&self, origin: u64) -> ConnectMetricPoint {
        ConnectMetricPoint {
            report_time: origin + u64::from(self.elapsed),
            ingress_bytes: self.ingress_bytes.into(),
            ingress_packets: self.ingress_packets.into(),
            egress_bytes: self.egress_bytes.into(),
            egress_packets: self.egress_packets.into(),
            status: self.status.clone(),
        }
    }
}

pub(super) struct History {
    previous: Points,
    // A synthetic close mutates the writer row, never the observed status.
    // A short chart window can also retire the sample before the flow goes stale.
    latest: Option<ConnectStatusType>,
}

enum Points {
    Compact(VecDeque<CompactPoint>),
    Full(VecDeque<ConnectMetricPoint>),
}

fn sample(metric: &ConnectMetric, status: ConnectStatusType) -> ConnectMetricPoint {
    ConnectMetricPoint {
        report_time: metric.report_time,
        ingress_bytes: metric.ingress_bytes,
        ingress_packets: metric.ingress_packets,
        egress_bytes: metric.egress_bytes,
        egress_packets: metric.egress_packets,
        status,
    }
}

impl History {
    pub fn new(metric: &ConnectMetric) -> Self {
        Self {
            previous: Points::Compact(VecDeque::new()),
            latest: Some(metric.status_type()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.latest.is_none()
    }

    pub fn len(&self) -> usize {
        let previous = match &self.previous {
            Points::Compact(points) => points.len(),
            Points::Full(points) => points.len(),
        };
        previous + usize::from(self.latest.is_some())
    }

    pub fn first_time(&self, last: &ConnectMetric) -> Option<u64> {
        self.latest.as_ref()?;
        let first = match &self.previous {
            Points::Compact(points) => {
                points.front().map(|p| last.create_time_ms() + u64::from(p.elapsed))
            }
            Points::Full(points) => points.front().map(|p| p.report_time),
        };
        Some(first.unwrap_or(last.report_time))
    }

    pub fn update(&mut self, last: &ConnectMetric, next: &ConnectMetric, window: u64, cap: usize) {
        if cap <= 1 {
            *self = Self::new(next);
            return;
        }
        self.trim(last, next.report_time.saturating_sub(window));
        if let Some(status) = self.latest.take() {
            self.push_previous(sample(last, status), last.create_time_ms(), cap - 1);
        }
        self.latest = Some(next.status_type());
    }

    fn push_previous(&mut self, point: ConnectMetricPoint, origin: u64, limit: usize) {
        match &mut self.previous {
            Points::Compact(points) => {
                if let Some(small) = CompactPoint::pack(&point, origin) {
                    push_bounded(points, small, limit);
                } else {
                    // Promote the entire ring once, including wrapped samples.
                    let mut full = VecDeque::with_capacity(points.capacity());
                    full.extend(points.iter().map(|p| p.unpack(origin)));
                    push_bounded(&mut full, point, limit);
                    self.previous = Points::Full(full);
                }
            }
            Points::Full(points) => push_bounded(points, point, limit),
        }
    }

    pub fn trim(&mut self, last: &ConnectMetric, cutoff: u64) {
        if last.report_time < cutoff {
            self.latest = None;
            self.previous = Points::Compact(VecDeque::new());
            return;
        }
        let origin = last.create_time_ms();
        match &mut self.previous {
            Points::Compact(points) => {
                let elapsed = cutoff.saturating_sub(origin);
                trim_before(points, |p| u64::from(p.elapsed) < elapsed);
            }
            Points::Full(points) => trim_before(points, |p| p.report_time < cutoff),
        }
    }

    pub fn since(&self, last: &ConnectMetric, cutoff: u64) -> Vec<ConnectMetricPoint> {
        let Some(status) = &self.latest else { return Vec::new() };
        if last.report_time < cutoff {
            return Vec::new();
        }
        let origin = last.create_time_ms();
        let mut out = match &self.previous {
            Points::Compact(points) => {
                let elapsed = cutoff.saturating_sub(origin);
                let start = points.partition_point(|p| u64::from(p.elapsed) < elapsed);
                let mut out = Vec::with_capacity(points.len() - start + 1);
                out.extend(points.range(start..).map(|p| p.unpack(origin)));
                out
            }
            Points::Full(points) => {
                let start = points.partition_point(|p| p.report_time < cutoff);
                let mut out = Vec::with_capacity(points.len() - start + 1);
                out.extend(points.range(start..).cloned());
                out
            }
        };
        out.push(sample(last, status.clone()));
        out
    }
}

fn push_bounded<T>(points: &mut VecDeque<T>, point: T, limit: usize) {
    debug_assert!(limit > 0);
    // Evict before appending so a full ring doesn't double its allocation.
    while points.len() >= limit {
        points.pop_front();
    }
    if points.len() == points.capacity() {
        let grow = points.len().max(4).min(limit - points.len());
        points.reserve_exact(grow);
    }
    points.push_back(point);
}

fn trim_before<T>(points: &mut VecDeque<T>, expired: impl Fn(&T) -> bool) {
    while points.front().is_some_and(&expired) {
        points.pop_front();
    }
    if points.capacity() > 16 && points.len() <= points.capacity() / 4 {
        points.shrink_to(points.len() * 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ring_does_not_grow_on_wrap_and_releases_excess_capacity() {
        let mut points = VecDeque::new();
        for n in 0..200 {
            push_bounded(&mut points, n, 67);
        }
        assert_eq!(points.len(), 67);
        assert_eq!(points.front(), Some(&133));
        assert_eq!(points.capacity(), 67);
        trim_before(&mut points, |&n| n < 198);
        assert_eq!(points, [198, 199]);
        assert!(points.capacity() < 67);
    }
}
