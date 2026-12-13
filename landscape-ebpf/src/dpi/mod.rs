//! DPI first-packet sample consumer (PoC).
//!
//! Drains the pinned `dpi_sample_events` ringbuf filled by the TC NAT4 stage
//! (`bpf/dpi/dpi_sample.h`), feeds the samples into
//! [`landscape_dpi::DpiEngine`] and logs one line per classified connection
//! under the `landscape::dpi` tracing target.
//!
//! Enabled with the `LANDSCAPE_DPI_POC=1` environment variable, which both
//! flips the `dpi_enabled` rodata knob in the NAT4 loader and makes the
//! [`crate::metric::EbpfMetricSourceFactory`] hand a [`DpiSampleSource`] to the
//! metric supervisor, which owns its lifecycle (graceful stop + restart on
//! unexpected exit). Results are only logged for now; joining them into the
//! connect metric store is the next step.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_dpi::{Direction, DpiEngine, FlowKey, Sample, Verdict};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use zerocopy::{FromBytes, IntoBytes, KnownLayout};

use crate::LandscapeMapPath;
use crate::metric::{
    EventSourceStopOutcome, MetricSourceHandle, dup_epoll_async_fd, run_ringbuf_loop,
};

/// Env switch for the PoC.
pub const DPI_POC_ENV: &str = "LANDSCAPE_DPI_POC";

/// Must match `DPI_SNAP_LEN` / `struct dpi_sample_event` in `dpi_sample.h`.
pub const DPI_SNAP_LEN: usize = 2048;
pub const DPI_SAMPLE_HEADER_LEN: usize = 72;
pub const DPI_SAMPLE_WIRE_LEN: usize = DPI_SAMPLE_HEADER_LEN + DPI_SNAP_LEN;

/// Userspace mirror of the fixed prefix of `struct dpi_sample_event`
/// (`dpi_sample.h`, minus `data[]`). Decoding reinterprets the ringbuf bytes
/// through this `zerocopy` layout — the same way `ConnectMetric` is read — so
/// field positions come from the type instead of magic byte offsets. `IntoBytes`
/// additionally asserts the mirror has no hidden padding; the size assertion
/// plus the C `_Static_assert` keep it in lockstep.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout)]
#[repr(C)]
struct DpiSampleHeader {
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    src_port: u16,
    dst_port: u16,
    l3_proto: u8,
    l4_proto: u8,
    pkt_idx: u8,
    flags: u8,
    _ifindex: u32,
    tcp_seq: u32,
    create_time: u64,
    payload_len: u16,
    cap_len: u16,
    stream_off: u32,
    dir: u8,
    version: u8,
    reserved: [u8; 2],
    generation: u32,
}

const _: () = assert!(std::mem::size_of::<DpiSampleHeader>() == DPI_SAMPLE_HEADER_LEN);

const DPI_L3_IPV4: u8 = 0;
const DPI_DIR_FROM_WAN: u8 = 1;
const DPI_FLAG_TRUNCATED: u8 = 0x01;
const DPI_FLAG_HAS_OFFSET: u8 = 0x02;

/// Whether the DPI PoC is switched on for this process.
pub fn poc_enabled() -> bool {
    std::env::var(DPI_POC_ENV).is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
}

/// Decode one `struct dpi_sample_event` (native endian, as written by BPF).
pub fn decode_sample(raw: &[u8]) -> Result<Sample, String> {
    if raw.len() != DPI_SAMPLE_WIRE_LEN {
        return Err(format!("invalid dpi sample length: {} != {DPI_SAMPLE_WIRE_LEN}", raw.len()));
    }
    let header = DpiSampleHeader::read_from_bytes(&raw[..DPI_SAMPLE_HEADER_LEN])
        .map_err(|error| format!("malformed dpi sample header: {error}"))?;

    let addr = |bytes: [u8; 16]| -> IpAddr {
        if header.l3_proto == DPI_L3_IPV4 {
            // in6 word 0 holds the network-order v4 address.
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
    };

    // v0 zeroed the whole seven-byte tail. Never merge it with v1 stream 0.
    let generation = match (header.version, header.generation, header.l4_proto) {
        (0, 0, _) | (1, 0, landscape_dpi::IPPROTO_UDP) => None,
        (1, n, landscape_dpi::IPPROTO_TCP) if n < (1 << 22) => Some(n),
        _ => return Err("invalid dpi version or generation".into()),
    };
    let cap_len = header.cap_len as usize;
    if header.reserved != [0; 2] || cap_len > DPI_SNAP_LEN || header.cap_len > header.payload_len {
        return Err("invalid dpi reserved bytes or capture length".into());
    }
    let flags = header.flags;
    Ok(Sample {
        key: FlowKey {
            src_addr: addr(header.src_addr),
            dst_addr: addr(header.dst_addr),
            src_port: header.src_port,
            dst_port: header.dst_port,
            l4_proto: header.l4_proto,
            create_time: header.create_time,
            generation,
        },
        dir: if header.dir == DPI_DIR_FROM_WAN { Direction::FromWan } else { Direction::FromLan },
        pkt_idx: header.pkt_idx,
        tcp_seq: header.tcp_seq,
        stream_off: (flags & DPI_FLAG_HAS_OFFSET != 0).then_some(header.stream_off),
        payload_len: header.payload_len as u32,
        truncated: flags & DPI_FLAG_TRUNCATED != 0,
        data: raw[DPI_SAMPLE_HEADER_LEN..DPI_SAMPLE_HEADER_LEN + cap_len].to_vec(),
    })
}

fn log_verdict(v: &Verdict) {
    let c = &v.class;
    tracing::info!(
        target: "landscape::dpi",
        flow = %v.key,
        create_time = v.key.create_time,
        generation = ?v.key.generation,
        dir = %v.dir,
        proto = %c.proto,
        server_name = c.server_name.as_deref().unwrap_or("-"),
        alpn = %c.alpn.join(","),
        tls13 = c.tls13,
        ech = c.ech,
        expired = v.expired,
        "dpi classified"
    );
}

/// Background consumer handle; dropping it stops the task. Supervised as an
/// independent [`MetricSourceHandle`] so it gets the same graceful-stop and
/// restart-on-exit treatment as the connect metric source.
pub struct DpiSampleSource {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl DpiSampleSource {
    pub fn spawn(paths: Arc<LandscapeMapPath>) -> Result<Self, String> {
        let map = libbpf_rs::MapHandle::from_pinned_path(&paths.dpi_sample_events)
            .map_err(|e| format!("failed to open pinned dpi_sample_events map: {e}"))?;

        let mut engine = DpiEngine::default();
        let callback = move |data: &[u8]| -> i32 {
            let sample = match decode_sample(data) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(target: "landscape::dpi", "{err}");
                    return 0;
                }
            };
            if let Some(v) = engine.feed(sample) {
                log_verdict(&v);
            }
            for v in engine.drain_expired() {
                log_verdict(&v);
            }
            0
        };

        let mut builder = libbpf_rs::RingBufferBuilder::new();
        builder
            .add(&map, callback)
            .map_err(|e| format!("failed to add dpi_sample_events ringbuf: {e}"))?;
        let ringbuf = builder.build().map_err(|e| format!("failed to build dpi ringbuf: {e}"))?;
        let async_fd = dup_epoll_async_fd(ringbuf.epoll_fd())?;
        let cancel = CancellationToken::new();
        let handle = spawn_task(
            task_label::task::METRIC_EBPF_DPI_SAMPLE_SOURCE,
            run_ringbuf_loop(ringbuf, async_fd, cancel.clone()),
        );
        tracing::info!(target: "landscape::dpi", "DPI PoC sample consumer started");
        Ok(Self { cancel, handle })
    }
}

#[async_trait::async_trait]
impl MetricSourceHandle for DpiSampleSource {
    fn request_stop(&self) {
        self.cancel.cancel();
    }

    async fn wait_for_exit(&mut self) {
        let _ = (&mut self.handle).await;
    }

    async fn stop_with_budget(mut self: Box<Self>, budget: Duration) -> EventSourceStopOutcome {
        self.cancel.cancel();
        match timeout(budget, &mut self.handle).await {
            Ok(Ok(())) => EventSourceStopOutcome::Clean,
            Ok(Err(_)) => {
                tracing::error!(target: "landscape::dpi", "DPI sample source task panicked");
                EventSourceStopOutcome::Panicked
            }
            Err(_) => {
                tracing::error!(
                    target: "landscape::dpi",
                    "timed out waiting for DPI sample source; aborting the stuck task"
                );
                self.handle.abort();
                let _ = (&mut self.handle).await;
                EventSourceStopOutcome::Aborted
            }
        }
    }
}

impl Drop for DpiSampleSource {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_v4_sample() {
        let mut raw = vec![0u8; DPI_SAMPLE_WIRE_LEN];
        raw[0..4].copy_from_slice(&[192, 168, 1, 10]);
        raw[16..20].copy_from_slice(&[1, 1, 1, 1]);
        raw[32..34].copy_from_slice(&50000u16.to_ne_bytes());
        raw[34..36].copy_from_slice(&443u16.to_ne_bytes());
        raw[36] = DPI_L3_IPV4;
        raw[37] = 6;
        raw[38] = 1;
        raw[39] = DPI_FLAG_TRUNCATED | DPI_FLAG_HAS_OFFSET;
        raw[40..44].copy_from_slice(&7u32.to_ne_bytes());
        raw[44..48].copy_from_slice(&0xdead_beefu32.to_ne_bytes());
        raw[48..56].copy_from_slice(&99u64.to_ne_bytes());
        raw[56..58].copy_from_slice(&3000u16.to_ne_bytes());
        raw[58..60].copy_from_slice(&4u16.to_ne_bytes());
        raw[60..64].copy_from_slice(&1448u32.to_ne_bytes());
        raw[64] = DPI_DIR_FROM_WAN;
        raw[72..76].copy_from_slice(b"\x16\x03\x01\x00");

        let s = decode_sample(&raw).unwrap();
        assert_eq!(s.key.src_addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(s.key.dst_addr, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!((s.key.src_port, s.key.dst_port, s.key.l4_proto), (50000, 443, 6));
        assert_eq!(s.key.create_time, 99);
        assert_eq!((s.pkt_idx, s.tcp_seq, s.payload_len), (1, 0xdead_beef, 3000));
        assert!(s.truncated);
        assert_eq!(s.stream_off, Some(1448));
        assert_eq!(s.dir, Direction::FromWan);
        assert_eq!(s.data, b"\x16\x03\x01\x00");
        assert!(decode_sample(&raw[..100]).is_err());

        raw[39] = 0;
        let s = decode_sample(&raw).unwrap();
        assert_eq!(s.stream_off, None, "no offset without DPI_FLAG_HAS_OFFSET");
        assert!(!s.truncated);
    }

    #[test]
    fn decode_generation_checks_version_and_lengths() {
        let mut raw = vec![0u8; DPI_SAMPLE_WIRE_LEN];
        raw[37] = landscape_dpi::IPPROTO_TCP;
        let legacy = decode_sample(&raw).unwrap();
        assert_eq!(legacy.key.generation, None);
        raw[65] = 1;
        assert_ne!(decode_sample(&raw).unwrap().key, legacy.key);
        raw[68..72].copy_from_slice(&12345u32.to_ne_bytes());
        assert_eq!(decode_sample(&raw).unwrap().key.generation, Some(12345));
        for version in [0, 2] {
            raw[65] = version;
            assert!(decode_sample(&raw).is_err());
        }
        raw[65] = 1;
        raw[66] = 1;
        assert!(decode_sample(&raw).is_err());
        raw[66] = 0;
        raw[58..60].copy_from_slice(&1u16.to_ne_bytes());
        assert!(decode_sample(&raw).is_err());
        raw[56..58].copy_from_slice(&3000u16.to_ne_bytes());
        raw[58..60].copy_from_slice(&2049u16.to_ne_bytes());
        assert!(decode_sample(&raw).is_err());
        raw[58..60].copy_from_slice(&2048u16.to_ne_bytes());
        assert!(decode_sample(&raw).is_ok());
        assert!(decode_sample(&raw[1..]).is_err());
        raw.push(0);
        assert!(decode_sample(&raw).is_err());
    }
}
