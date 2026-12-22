//! Run the production driver from a particular point in a scripted session.
use super::{
    PPPoEClientConfig, PppoeError, PppoeResult,
    driver::{Driver, Transition},
    link::{PppoeLink, SessionCtx},
    ppp::{NegotiatedLcp, NegotiatedSession, PppSession},
    rx::PppoeRx,
};
use landscape_common::service::ServiceHandle;
use tokio::{sync::mpsc, time::Instant};

type Tx = mpsc::Sender<Vec<u8>>;
type Rx = mpsc::Receiver<Vec<u8>>;

#[derive(Clone)]
pub(super) struct Fixture {
    pub ctx: SessionCtx,
    pub lcp: NegotiatedLcp,
}

pub(super) async fn discover(
    config: &PPPoEClientConfig,
    tx: &mut Tx,
    rx: &mut Rx,
    status: &ServiceHandle,
) -> PppoeResult<Fixture> {
    let mut link = PppoeLink::new();
    let mut io = PppoeRx::merged(rx);
    let ctx = link.discover(config, &mut io, tx, status).await?;
    run_lcp(config, &ctx, &mut io, &mut link, tx, status).await
}

pub(super) async fn run_lcp(
    config: &PPPoEClientConfig,
    ctx: &SessionCtx,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    tx: &mut Tx,
    status: &ServiceHandle,
) -> PppoeResult<Fixture> {
    let mut driver = Driver {
        config,
        ctx,
        tx,
        rx,
        link,
        stop: status.stop_token(),
    };
    let mut session = PppSession::start(config, 0xabcde123, Instant::now().into_std());
    let Transition::Opened(lcp) = driver.next(&mut session).await? else {
        panic!("expected LCP Opened")
    };
    Ok(Fixture { ctx: ctx.clone(), lcp })
}

pub(super) async fn negotiate(
    config: &PPPoEClientConfig,
    fixture: &Fixture,
    tx: &mut Tx,
    rx: &mut Rx,
    status: &ServiceHandle,
) -> PppoeResult<NegotiatedSession> {
    let mut link = PppoeLink::for_session(&fixture.ctx);
    let mut io = PppoeRx::merged(rx);
    run_with_io(config, fixture, tx, &mut io, &mut link, status).await
}

pub(super) async fn run_with_io(
    config: &PPPoEClientConfig,
    fixture: &Fixture,
    tx: &mut Tx,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    status: &ServiceHandle,
) -> PppoeResult<NegotiatedSession> {
    let mut driver = Driver {
        config,
        ctx: &fixture.ctx,
        tx,
        rx,
        link,
        stop: status.stop_token(),
    };
    let mut session = PppSession::resume(config, fixture.lcp, false);
    loop {
        if let Transition::Online(negotiated) = driver.next(&mut session).await? {
            return Ok(negotiated);
        }
    }
}

pub(super) async fn keepalive(
    config: &PPPoEClientConfig,
    fixture: &Fixture,
    tx: &mut Tx,
    rx: &mut Rx,
    status: &ServiceHandle,
) -> PppoeResult<()> {
    let mut link = PppoeLink::for_session(&fixture.ctx);
    let mut io = PppoeRx::merged(rx);
    keepalive_with_io(config, fixture, tx, &mut io, &mut link, status).await
}

pub(super) async fn keepalive_with_io(
    config: &PPPoEClientConfig,
    fixture: &Fixture,
    tx: &mut Tx,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    status: &ServiceHandle,
) -> PppoeResult<()> {
    let mut driver = Driver {
        config,
        ctx: &fixture.ctx,
        tx,
        rx,
        link,
        stop: status.stop_token(),
    };
    let mut session = PppSession::resume(config, fixture.lcp, true);
    loop {
        match driver.next(&mut session).await {
            Err(err @ (PppoeError::ServiceStopped | PppoeError::PeerTerminated)) => {
                driver.close(&err).await;
                return Err(err);
            }
            Err(err) => return Err(err),
            Ok(_) => {}
        }
    }
}
