//! One IPv4 Portal worker per enabled WAN session. Only an explicit
//! login_required response may start a login sequence.
mod ruijie;
mod srun4000;
mod step;
#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use landscape_common::domain::wan::link::{
    LinkStateHandle, PortalHttpMethod, PortalHttpStep, PortalProbe, PortalProfile,
    PortalProfileConfig, PortalRuntime, SessionAccess, WanLinkPortalConfig, swap_if_changed,
};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use tokio::sync::broadcast;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::http_client::WanHttpClient;
use super::portal_profiles::PortalProfileService;
use landscape_common::database::controller::ConfigStoreController;
use step::{Failure, Variables, matches_response};

const MAX_VERIFY_ATTEMPTS: usize = 3;
const MAX_FOLLOWUP_RETRIES: usize = 3;

fn seconds(value: u16) -> Duration {
    Duration::from_secs(value.into())
}

enum ProtocolState {
    Http,
    Srun4000 { effective_ip: Option<String> },
    RuijieEportal { query_string: Option<String>, user_index: Option<String> },
}

/// Keep unfinished steps even after giving up. Their outputs are unavailable
/// and a partial login only owns the session after a positive online probe.
#[derive(Default)]
struct LoginFollowups<'a> {
    remaining: &'a [PortalHttpStep],
    failed_attempts: usize,
}

impl<'a> LoginFollowups<'a> {
    fn next(&self) -> Option<&'a PortalHttpStep> {
        let step = self.remaining.first()?;
        let retryable = step.request.method == PortalHttpMethod::Get
            && self.failed_attempts <= MAX_FOLLOWUP_RETRIES;
        (self.failed_attempts == 0 || retryable).then_some(step)
    }

    fn probe_delay(&self, config: &WanLinkPortalConfig) -> Duration {
        if self.next().is_some() {
            seconds(config.retry_interval_secs())
        } else {
            seconds(config.interval_secs())
        }
    }
}

struct Session<'a> {
    client: WanHttpClient,
    config: &'a WanLinkPortalConfig,
    profile: &'a PortalProfile,
    runtime: &'a ArcSwap<PortalRuntime>,
    wan_ip: Ipv4Addr,
    wan_mac: Option<String>,
    vars: Variables,
    state: ProtocolState,
    authenticated: bool,
}

impl<'a> Session<'a> {
    async fn run_http_probe(
        &mut self,
        probe: &PortalProbe,
        initial: bool,
    ) -> Result<bool, Failure> {
        let request = self.vars.build(&probe.request)?;
        let response = self.client.request(request).await.map_err(|_| Failure::Retry)?;
        if matches_response(&probe.online, &response) {
            return Ok(true);
        }
        if !matches_response(&probe.login_required, &response) {
            return Err(Failure::Retry);
        }
        if initial {
            self.vars.extract("probe", &probe.extract, &response)?;
        }
        Ok(false)
    }

    async fn online(&mut self, initial: bool) -> Result<bool, Failure> {
        match &self.profile.config {
            PortalProfileConfig::Http { probe, .. } => self.run_http_probe(probe, initial).await,
            PortalProfileConfig::Srun4000 { url, probe, .. } => match probe {
                Some(probe) => self.run_http_probe(probe, initial).await,
                None => srun4000::probe_status(&self.client, url).await,
            },
            PortalProfileConfig::RuijieEportal { probe_url, .. } => {
                match ruijie::probe(&self.client, probe_url).await? {
                    None => Ok(true),
                    Some(qs) => {
                        if initial
                            && let ProtocolState::RuijieEportal { query_string, .. } =
                                &mut self.state
                        {
                            *query_string = Some(qs);
                        }
                        Ok(false)
                    }
                }
            }
        }
    }

    /// Return only the steps after the final accepted credential submission.
    /// A failure before that point must never confer session ownership.
    async fn authenticate(&mut self) -> Result<&'a [PortalHttpStep], Failure> {
        match &self.profile.config {
            PortalProfileConfig::Http { login, .. } => {
                self.vars.set("username", self.config.credentials.username.clone());
                if let Some(password) = &self.config.credentials.password {
                    self.vars.set("password", password.clone());
                }
                let split = login
                    .iter()
                    .rposition(|step| step.request.uses_credentials())
                    .map_or(login.len(), |i| i + 1);
                let (required, followups) = login.split_at(split);
                for step in required {
                    self.vars.execute(&self.client, step).await?;
                }
                Ok(followups)
            }
            PortalProfileConfig::Srun4000 {
                url,
                ac_id,
                n,
                enc_type,
                os,
                device_name,
                double_stack,
                ..
            } => {
                let password =
                    self.config.credentials.password.as_deref().ok_or(Failure::InvalidConfig)?;
                let ac_id = self.config.params.get("ac_id").map(String::as_str).unwrap_or(ac_id);
                let params = srun4000::Srun4000Params {
                    url,
                    ac_id,
                    n,
                    enc_type,
                    os,
                    device_name,
                    double_stack,
                };
                let effective = srun4000::login(
                    &self.client,
                    &params,
                    &self.config.credentials.username,
                    password,
                    self.wan_ip,
                )
                .await?;
                if let ProtocolState::Srun4000 { effective_ip } = &mut self.state {
                    *effective_ip = Some(effective);
                }
                Ok(&[])
            }
            PortalProfileConfig::RuijieEportal { url, service, password_mode, .. } => {
                let password =
                    self.config.credentials.password.as_deref().ok_or(Failure::InvalidConfig)?;
                let service =
                    self.config.params.get("service").map(String::as_str).unwrap_or(service);
                let qs = match &self.state {
                    ProtocolState::RuijieEportal { query_string: Some(qs), .. } => qs.clone(),
                    _ => return Err(Failure::Retry),
                };
                let idx = ruijie::login(
                    &self.client,
                    url,
                    service,
                    *password_mode,
                    &self.config.credentials.username,
                    password,
                    &qs,
                    self.wan_mac.as_deref(),
                )
                .await?;
                if let ProtocolState::RuijieEportal { user_index, .. } = &mut self.state {
                    *user_index = idx;
                }
                Ok(&[])
            }
        }
    }

    async fn finish_login(&mut self, pending: &mut LoginFollowups<'_>) -> Result<(), Failure> {
        while let Some(step) = pending.next() {
            match self.vars.execute(&self.client, step).await {
                Ok(()) => {
                    pending.remaining = &pending.remaining[1..];
                    pending.failed_attempts = 0;
                }
                Err(Failure::Retry) => {
                    // A timeout or failed extraction can follow a successful POST.
                    // Leave the session intact and never replay such a request.
                    pending.failed_attempts += 1;
                    if pending.next().is_none() {
                        let reason = match step.request.method {
                            PortalHttpMethod::Post => "POST outcome uncertain",
                            PortalHttpMethod::Get => "GET retries exhausted",
                        };
                        tracing::warn!(profile = %self.profile.id, step = %step.name, reason,
                            "stopped retrying Portal login follow-up");
                    }
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn logout(&mut self) {
        match &self.profile.config {
            PortalProfileConfig::Http { logout: Some(step), .. } => {
                let _ = self.vars.execute(&self.client, step).await;
            }
            PortalProfileConfig::Http { logout: None, .. } => {}
            PortalProfileConfig::Srun4000 { url, ac_id, .. } => {
                let ip = match &self.state {
                    ProtocolState::Srun4000 { effective_ip: Some(ip) } => ip.clone(),
                    _ => self.wan_ip.to_string(),
                };
                let ac_id = self.config.params.get("ac_id").map(String::as_str).unwrap_or(ac_id);
                let _ = srun4000::logout(
                    &self.client,
                    url,
                    ac_id,
                    &self.config.credentials.username,
                    &ip,
                )
                .await;
            }
            PortalProfileConfig::RuijieEportal { url, .. } => {
                if let ProtocolState::RuijieEportal { user_index: Some(idx), .. } = &self.state {
                    let _ = ruijie::logout(&self.client, url, idx).await;
                }
            }
        }
    }

    async fn drive(&mut self) -> Result<(), Failure> {
        let mut pending = LoginFollowups::default();
        let retry_delay = seconds(self.config.retry_interval_secs());
        swap_if_changed(self.runtime, PortalRuntime::Probing);
        if !self.online(true).await? {
            swap_if_changed(self.runtime, PortalRuntime::Authenticating);
            pending.remaining = self.authenticate().await?;
            let mut captive_attempts = 0;
            loop {
                self.finish_login(&mut pending).await?;
                // A complete exchange owns its session even while verification
                // is retrying. A partial one also needs a positive online probe.
                self.authenticated = pending.remaining.is_empty();
                swap_if_changed(self.runtime, PortalRuntime::Verifying);
                match self.online(false).await {
                    Ok(true) => {
                        self.authenticated = true;
                        break;
                    }
                    Err(Failure::Retry) => {
                        // Transient probe error (timeout / 5xx): keep the authenticated
                        // session and reset consecutive login_required count.
                        captive_attempts = 0;
                        swap_if_changed(self.runtime, PortalRuntime::Retry);
                        sleep(retry_delay).await;
                    }
                    Ok(false) => {
                        // Explicit login_required response: allow brief gateway
                        // propagation delay, then reauthenticate from a fresh session.
                        captive_attempts += 1;
                        swap_if_changed(self.runtime, PortalRuntime::Retry);
                        if captive_attempts >= MAX_VERIFY_ATTEMPTS {
                            self.authenticated = false;
                            return Err(Failure::Retry);
                        }
                        sleep(retry_delay).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        swap_if_changed(self.runtime, PortalRuntime::Online);
        let mut next_probe = Instant::now() + pending.probe_delay(self.config);
        // Never keep alive or log out a session we did not establish.
        let keepalive = match &self.profile.config {
            PortalProfileConfig::Http { keepalive, .. } if self.authenticated => keepalive.as_ref(),
            _ => None,
        };
        let mut next_keepalive = keepalive.map(|k| Instant::now() + seconds(k.interval_secs));
        loop {
            tokio::select! {
                _ = sleep_until(next_probe) => {
                    match self.online(false).await {
                        Ok(true) => {
                            self.finish_login(&mut pending).await?;
                            swap_if_changed(self.runtime, PortalRuntime::Online);
                            next_probe = Instant::now() + pending.probe_delay(self.config);
                        }
                        Ok(false) => {
                            // The probe confirmed expiry. Reauthenticate with a fresh context.
                            self.authenticated = false;
                            return Ok(());
                        }
                        Err(Failure::Retry) => {
                            swap_if_changed(self.runtime, PortalRuntime::Retry);
                            next_probe = Instant::now() + retry_delay;
                        }
                        Err(e) => return Err(e),
                    }
                }
                _ = sleep_until(next_keepalive.unwrap_or(next_probe)), if next_keepalive.is_some() => {
                    if let Some(k) = keepalive {
                        if pending.remaining.iter().any(|s| k.step.request.uses_step_output(&s.name)) {
                            // If retries ended, no later step can supply the missing output.
                            next_keepalive = pending.next().map(|_| Instant::now() + seconds(k.interval_secs));
                            continue;
                        }
                        match self.vars.execute(&self.client, &k.step).await {
                            Ok(()) => {}
                            Err(e @ (Failure::Rejected | Failure::InvalidConfig)) => return Err(e),
                            Err(Failure::Retry) => {
                                // Keep cookies and extracted values until the probe confirms expiry.
                                swap_if_changed(self.runtime, PortalRuntime::Retry);
                                next_probe = Instant::now();
                            }
                        }
                        next_keepalive = Some(Instant::now() + seconds(k.interval_secs));
                    }
                }
            }
        }
    }
}

fn host_override(config: &PortalProfileConfig) -> Option<(String, Ipv4Addr)> {
    let (url, ip) = match config {
        PortalProfileConfig::Srun4000 { url, server_ip: Some(ip), .. } => (url, *ip),
        PortalProfileConfig::RuijieEportal { url, server_ip: Some(ip), .. } => (url, *ip),
        _ => return None,
    };
    let uri = url.parse::<http::Uri>().ok()?;
    let host = uri.host()?.to_owned();
    Some((host, ip))
}

pub(super) async fn run(
    link: LinkStateHandle,
    wan_id: uuid::Uuid,
    chain_id: u16,
    config: WanLinkPortalConfig,
    profiles: PortalProfileService,
    status: ServiceHandle,
    runtime: Arc<ArcSwap<PortalRuntime>>,
) {
    let stop = status.stop_token();
    status.just_change_status(ServiceStatus::Running);
    let state = link.snapshot();
    let session = state.session;
    // A pppd interface has no Ethernet header. Use the carrier's address only
    // for Portal variables, leaving the session's packet layout unchanged.
    let portal_mac = session.iface().and_then(|iface| match iface.access {
        SessionAccess::Pppd => iface.mac.or_else(|| state.carrier.as_ref()?.mac),
        _ => iface.mac,
    });
    let Some(IpAddr::V4(ip)) = session.v4_ip() else {
        status.just_change_status(ServiceStatus::Stop);
        return;
    };
    let active = || {
        let current = link.snapshot().session;
        current.epoch == session.epoch
            && current.v4_lease_generation == session.v4_lease_generation
            && current.v4_ip() == Some(IpAddr::V4(ip))
    };
    while !stop.is_cancelled() && active() {
        let Some(id) = config.profile_id else {
            swap_if_changed(&runtime, PortalRuntime::InvalidConfig);
            stop.cancelled().await;
            break;
        };
        // Subscribe before reading so a concurrent commit cannot be missed.
        let mut changes = profiles.subscribe();
        let interrupted = async {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    event = changes.recv() => match event {
                        Ok(changed) if changed != id => continue,
                        // Also reload after lag to recover the current version.
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => return,
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        };
        tokio::pin!(interrupted);
        let profile = tokio::select! {
            _ = &mut interrupted => continue,
            result = profiles.get_store().find_for_wan(wan_id, &config) => match result {
                Ok(Some(p)) if config.validate().is_ok() && p.validate_binding(&config).is_ok() => p,
                Ok(_) => {
                    swap_if_changed(&runtime, PortalRuntime::InvalidConfig);
                    interrupted.await;
                    continue;
                }
                Err(_) => {
                    // A stale WAN binding will normally stop this worker shortly.
                    // Retry the snapshot if watch updates coalesce back to this binding.
                    swap_if_changed(&runtime, PortalRuntime::Retry);
                    tokio::select! {
                        _ = &mut interrupted => (),
                        _ = sleep(seconds(config.retry_interval_secs())) => (),
                    }
                    continue;
                }
            }
        };
        while !stop.is_cancelled() && active() {
            let override_pair = host_override(&profile.config);
            let Ok(client) = WanHttpClient::for_portal(
                &link,
                chain_id,
                &config.dns_servers,
                override_pair.as_ref().map(|(h, ip)| (h.as_str(), *ip)),
            ) else {
                swap_if_changed(&runtime, PortalRuntime::InvalidConfig);
                interrupted.await;
                break;
            };
            // The lease may have changed between the loop guard and client construction.
            if !active() {
                break;
            }
            let mut vars = Variables::default();
            vars.set("wan.ipv4", ip.to_string());
            let mut wan_mac = None;
            if let Some(mac) = portal_mac {
                let formatted = mac.to_string();
                let plain: String = mac.octets().iter().map(|b| format!("{b:02x}")).collect();
                vars.set("wan.mac", formatted.clone());
                vars.set("wan.mac_plain", plain);
                wan_mac = Some(formatted);
            }
            if let PortalProfileConfig::Http { params, probe, login, keepalive, logout } =
                &profile.config
            {
                for (key, default_val) in params {
                    let val = config.params.get(key).unwrap_or(default_val);
                    vars.set(&format!("param.{key}"), val.clone());
                }
                let _ = vars.precompile_extracts(&probe.extract);
                for step in
                    login.iter().chain(keepalive.iter().map(|k| &k.step)).chain(logout.iter())
                {
                    let _ = vars.precompile_extracts(&step.extract);
                }
            } else if let PortalProfileConfig::Srun4000 { probe: Some(probe), .. } = &profile.config
            {
                let _ = vars.precompile_extracts(&probe.extract);
            }
            let state = match &profile.config {
                PortalProfileConfig::Http { .. } => ProtocolState::Http,
                PortalProfileConfig::Srun4000 { .. } => {
                    ProtocolState::Srun4000 { effective_ip: None }
                }
                PortalProfileConfig::RuijieEportal { .. } => {
                    ProtocolState::RuijieEportal { query_string: None, user_index: None }
                }
            };
            let mut worker = Session {
                client: client.with_cookie_jar(),
                config: &config,
                profile: &profile,
                runtime: &runtime,
                wan_ip: ip,
                wan_mac,
                vars,
                state,
                authenticated: false,
            };
            let result = tokio::select! {
                biased;
                _ = &mut interrupted => None,
                result = worker.drive() => Some(result),
            };
            match result {
                None => {}
                Some(Ok(())) => continue,
                Some(Err(Failure::Retry)) => {
                    swap_if_changed(&runtime, PortalRuntime::Retry);
                    tokio::select! {
                        _ = &mut interrupted => {}
                        _ = sleep(seconds(config.retry_interval_secs())) => continue,
                    }
                }
                Some(Err(error)) => {
                    // Keep the supervisor alive so it won't automatically retry bad credentials.
                    swap_if_changed(
                        &runtime,
                        if error == Failure::Rejected {
                            PortalRuntime::Rejected
                        } else {
                            PortalRuntime::InvalidConfig
                        },
                    );
                    interrupted.await;
                }
            }
            if worker.authenticated && active() {
                let _ = timeout(Duration::from_secs(2), worker.logout()).await;
            }
            break;
        }
    }
    swap_if_changed(&runtime, PortalRuntime::Stopped);
    status.just_change_status(ServiceStatus::Stop);
}
