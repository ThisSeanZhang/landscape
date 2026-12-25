//! Raw packet capture and L2/L3 header parsing, used by the webserver
//! `/dump/{iface}` debug endpoint and the `tap` debug binary.
//!
//! Protocol payloads (e.g. DHCP) are decoded via `landscape_common::net_proto`
//! (a re-export seam over `dhcproto`) instead of hand-rolled parsers. Keep it
//! that way: this module must not grow protocol logic of its own.

use std::{io, time::Duration};

use eth::EthFram;
use landscape_common::{
    concurrency::{spawn_thread_with_key, thread_name},
    net::MacAddr,
};
pub use pnet::datalink::DataLinkReceiver;
use pnet::{
    datalink::{self, Channel},
    packet::ethernet::EthernetPacket,
};
use tokio::sync::{mpsc, oneshot};

pub mod eth;
pub mod icmp;
pub mod ipv4;
pub mod udp_packet;

const READ_TIMEOUT: Duration = Duration::from_millis(100);
const QUEUE_SIZE: usize = 1024;

/// Dropping the channels stops capture, including a worker waiting on an idle interface.
pub async fn create_dump(
    iface_name: String,
) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Box<EthFram>>) {
    let (in_tx, in_rx) = mpsc::channel(QUEUE_SIZE);
    (in_tx, open_dump(&iface_name, Some(in_rx)))
}

/// A read-only capture needs only the RX worker. Dropping the receiver stops it.
pub fn create_read_only_dump(iface_name: &str) -> mpsc::Receiver<Box<EthFram>> {
    open_dump(iface_name, None)
}

fn open_dump(
    iface_name: &str,
    input: Option<mpsc::Receiver<Vec<u8>>>,
) -> mpsc::Receiver<Box<EthFram>> {
    let (out_tx, out_rx) = mpsc::channel(QUEUE_SIZE);
    if let Err(error) = start_dump(iface_name, input, out_tx) {
        tracing::warn!(%iface_name, %error, "failed to start packet capture");
    }
    out_rx
}

fn start_dump(
    iface_name: &str,
    input: Option<mpsc::Receiver<Vec<u8>>>,
    output: mpsc::Sender<Box<EthFram>>,
) -> io::Result<()> {
    let interface = datalink::interfaces()
        .into_iter()
        .find(|iface| iface.name == iface_name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such network interface"))?;
    let config = datalink::Config {
        read_timeout: Some(READ_TIMEOUT),
        ..Default::default()
    };
    let Channel::Ethernet(mut tx, mut rx) = datalink::channel(&interface, config)? else {
        return Err(io::Error::other("unsupported capture channel"));
    };
    let mac = interface.mac.map(|mac| MacAddr::from(mac.octets()));
    let (stop_tx, stop_rx) = input.as_ref().map(|_| oneshot::channel()).unzip();
    spawn_thread_with_key(thread_name::prefix::DUMP_RX, iface_name, move || {
        if let Err(error) = capture_packets(rx.as_mut(), mac, output, stop_rx) {
            tracing::warn!(%error, "packet capture stopped");
        }
    })?;
    if let Some((mut input, stop_tx)) = input.zip(stop_tx) {
        spawn_thread_with_key(thread_name::prefix::DUMP_TX, iface_name, move || {
            while let Some(data) = input.blocking_recv() {
                tx.send_to(&data, Some(interface.clone()));
            }
            let _ = stop_tx.send(());
        })?;
    }
    Ok(())
}

/// Run a blocking capture until the consumer disconnects or the optional TX worker stops.
/// The packet source must use a finite read timeout to notice shutdown on an idle link.
pub fn capture_packets(
    rx: &mut dyn DataLinkReceiver,
    mac: Option<MacAddr>,
    output: mpsc::Sender<Box<EthFram>>,
    mut stop: Option<oneshot::Receiver<()>>,
) -> io::Result<()> {
    use io::ErrorKind::{Interrupted, TimedOut, WouldBlock};

    while !output.is_closed() {
        if let Some(stop) = &mut stop
            && !matches!(stop.try_recv(), Err(oneshot::error::TryRecvError::Empty))
        {
            break;
        }
        let packet = match rx.next() {
            Ok(packet) => packet,
            Err(e) if matches!(e.kind(), TimedOut | WouldBlock | Interrupted) => continue,
            Err(e) => return Err(e),
        };
        if packet.len() < EthernetPacket::minimum_packet_size() {
            continue;
        }
        // Drop excess frames before decoding. Waiting here would also block cancellation.
        if let Ok(permit) = output.try_reserve() {
            permit.send(Box::new(EthFram::new(packet, mac)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Arc, Barrier, mpsc as std_mpsc},
        thread,
    };

    const DEADLINE: Duration = Duration::from_secs(1);
    const FRAME: &[u8] = &[0x42; 64];

    struct MockReceiver<F>(F);

    impl<F: FnMut() -> io::Result<&'static [u8]> + Send> DataLinkReceiver for MockReceiver<F> {
        fn next(&mut self) -> io::Result<&[u8]> {
            (self.0)()
        }
    }

    #[test]
    fn disconnect_during_read_is_a_clean_exit() {
        let (tx, rx) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let (started, reading) = std_mpsc::channel();
        let release = Arc::new(Barrier::new(2));
        let barrier = release.clone();
        let worker = thread::spawn(move || {
            let mut packets = MockReceiver(|| {
                started.send(()).unwrap();
                barrier.wait();
                Ok(FRAME)
            });
            capture_packets(&mut packets, None, tx, Some(stopped))
        });

        reading.recv_timeout(DEADLINE).unwrap();
        drop((rx, stop, reading));
        release.wait();
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn idle_capture_observes_cancellation_on_timeout() {
        let (tx, _rx) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let (started, reading) = std_mpsc::channel();
        let (done, finished) = std_mpsc::channel();
        let worker = thread::spawn(move || {
            let mut packets = MockReceiver(|| {
                started.send(()).unwrap();
                thread::sleep(READ_TIMEOUT);
                Err(io::ErrorKind::TimedOut.into())
            });
            done.send(capture_packets(&mut packets, None, tx, Some(stopped))).unwrap();
        });

        reading.recv_timeout(DEADLINE).unwrap();
        stop.send(()).unwrap();
        finished.recv_timeout(DEADLINE).unwrap().unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn full_queue_does_not_block_cancellation_with_a_live_receiver() {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(Box::new(EthFram::new(FRAME, None))).unwrap();
        let (stop, stopped) = oneshot::channel();
        let (done, finished) = std_mpsc::channel();
        let worker = thread::spawn(move || {
            let mut stop = Some(stop);
            let mut packets = MockReceiver(|| {
                // Cancel during the read, immediately before delivery to a full queue.
                stop.take().unwrap().send(()).unwrap();
                Ok(FRAME)
            });
            done.send(capture_packets(&mut packets, None, tx, Some(stopped))).unwrap();
        });

        finished.recv_timeout(DEADLINE).unwrap().unwrap();
        worker.join().unwrap();
        assert!(rx.is_closed());
        assert_eq!(rx.len(), 1);
    }

    #[test]
    fn retries_transient_errors_and_stops_on_real_errors() {
        use io::ErrorKind::{BrokenPipe, Interrupted, TimedOut, WouldBlock};
        let (tx, mut rx) = mpsc::channel(2);
        let mut reads = [
            Err(TimedOut.into()),
            Err(WouldBlock.into()),
            Err(Interrupted.into()),
            Ok(&[0; 8][..]),
            Ok(FRAME),
            Err(BrokenPipe.into()),
        ]
        .into_iter();
        let mut packets = MockReceiver(|| reads.next().unwrap());
        let error = capture_packets(&mut packets, None, tx, None).unwrap_err();
        assert_eq!(error.kind(), BrokenPipe);
        assert_eq!(rx.try_recv().unwrap().eth_len, Some(50));
        assert!(rx.is_closed());
    }

    #[test]
    fn truncated_headers_fall_back_to_raw_payloads() {
        use ipv4::{EthIpType, Ipv4EthFrame};

        let mut ip = [0u8; 24];
        ip[0] = 0x45;
        ip[9] = 17;
        assert!(matches!(Ipv4EthFrame::new(&ip).unwrap().protocol, EthIpType::Raw(17, _)));
        ip[0] = 0x40;
        ip[9] = 4;
        assert!(Ipv4EthFrame::new(&ip).is_none());
    }
}
