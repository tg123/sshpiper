use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use sha2::Digest;
use ssh_encoding::Encode;
use ssh_key::{Algorithm, Signature};
use sshpiper_transport::{
    wire::{extensions, string, Reader},
    Certificate, Transport,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    config::Config,
    keys::{self, UpstreamVerifier},
    peer::{Event, RPC_TIMEOUT},
    plugin::{BoxConnection, Plugin},
    proto::{plugin::*, signer},
};

type Ssh = Transport<BoxConnection>;

pub(crate) const SUPPORTED_SIGNATURE_ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    sshpiper_transport::MLDSA44_ED25519,
];

pub struct Authenticated {
    pub downstream: Ssh,
    pub upstream: Ssh,
    pub meta: ConnMeta,
    pub upstream_user: String,
    pub upstream_addr: String,
    pub env: HashMap<String, String>,
}

#[derive(Default)]
struct Banners {
    seen: HashSet<Vec<u8>>,
    count: usize,
}

#[derive(Default)]
struct UpstreamAuthState {
    signature_algorithms: Option<HashSet<String>>,
}

impl UpstreamAuthState {
    fn extensions(&mut self, packet: &[u8]) -> Result<()> {
        if let Some(value) = extensions(packet)?.get("server-sig-algs") {
            self.signature_algorithms = Some(
                name_list(std::str::from_utf8(value)?)?
                    .into_iter()
                    .collect(),
            );
        }
        Ok(())
    }

    fn signature_algorithm(&self, key_algorithm: &str) -> Result<String> {
        sshpiper_transport::signature_algorithms(key_algorithm)
            .into_iter()
            .find(|candidate| {
                self.signature_algorithms
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(candidate))
            })
            .context("upstream does not support this key's signature algorithms")
    }
}

fn name_list(value: &str) -> Result<Vec<String>> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|name| {
            if name.is_empty() || !name.bytes().all(|byte| (33..=126).contains(&byte)) {
                bail!("invalid SSH algorithm or authentication method name");
            }
            Ok(name.to_owned())
        })
        .collect()
}

#[derive(Debug)]
struct UpstreamAuthFailure {
    method: String,
    allowed: Vec<String>,
    partial: bool,
}

impl UpstreamAuthFailure {
    fn parse(method: &str, packet: &[u8]) -> Result<Self> {
        let mut reader = Reader(packet);
        if reader.byte()? != 51 {
            bail!("unexpected upstream authentication response");
        }
        let allowed = name_list(reader.text()?)?;
        let partial = reader.boolean()?;
        reader.end()?;
        Ok(Self {
            method: method.to_owned(),
            allowed,
            partial,
        })
    }

    fn allowed_methods(&self) -> Vec<i32> {
        self.allowed
            .iter()
            .filter_map(|method| match method.as_str() {
                "none" => Some(AuthMethod::None as i32),
                "password" => Some(AuthMethod::Password as i32),
                "publickey" => Some(AuthMethod::Publickey as i32),
                "keyboard-interactive" => Some(AuthMethod::KeyboardInteractive as i32),
                _ => None,
            })
            .collect()
    }
}

impl std::fmt::Display for UpstreamAuthFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "upstream {} authentication failed (partial success: {}); allowed methods: {}",
            self.method,
            self.partial,
            self.allowed.join(",")
        )
    }
}

impl std::error::Error for UpstreamAuthFailure {}

impl Banners {
    async fn forward(&mut self, downstream: &mut Ssh, packet: Bytes, mode: &str) -> Result<()> {
        let mut reader = Reader(&packet[1..]);
        let message = reader.string()?.to_vec();
        reader.string()?;
        reader.end()?;
        let send = match mode {
            "ignore" => false,
            "first-only" => self.count == 0,
            "dedup" => !self.seen.contains(&message),
            _ => true,
        };
        if send {
            downstream.send(packet).await?;
        }
        self.seen.insert(message);
        self.count += 1;
        Ok(())
    }
}

async fn banner(downstream: &mut Ssh, message: &str) -> Result<()> {
    if !message.is_empty() {
        let mut packet = vec![53];
        string(&mut packet, message.as_bytes());
        string(&mut packet, b"");
        downstream.send(packet.into()).await?;
    }
    Ok(())
}

async fn plugin_banner(
    downstream: &mut Ssh,
    plugin: &Plugin,
    meta: &ConnMeta,
    config: &Config,
) -> Result<()> {
    if plugin.has("Banner") {
        let message = plugin
            .client()
            .banner(BannerRequest {
                meta: Some(meta.clone()),
            })
            .await?
            .into_inner()
            .message;
        return banner(downstream, &message).await;
    }
    if let Some(path) = config
        .banner_file
        .as_deref()
        .filter(|path| !path.is_empty())
    {
        match tokio::fs::read_to_string(path).await {
            Ok(message) => return banner(downstream, &message).await,
            Err(error) => {
                tracing::warn!(bannerfile = path, %error, "cannot read banner file");
            }
        }
    }
    if let Some(text) = &config.banner_text {
        banner(downstream, text).await?;
    }
    Ok(())
}

fn request(user: &str, method: &str) -> Vec<u8> {
    let mut packet = vec![50];
    string(&mut packet, user.as_bytes());
    string(&mut packet, b"ssh-connection");
    string(&mut packet, method.as_bytes());
    packet
}

async fn failure(
    downstream: &mut Ssh,
    plugins: &[Plugin],
    plugin: &Plugin,
    meta: &ConnMeta,
    partial: bool,
) -> Result<()> {
    let methods = route_methods(plugins, plugin, meta).await?;
    send_methods(downstream, &methods.join(","), partial).await
}

async fn route_methods(
    plugins: &[Plugin],
    plugin: &Plugin,
    meta: &ConnMeta,
) -> Result<Vec<&'static str>> {
    plugin.methods(meta).await.inspect_err(|_| {
        if plugin.peer {
            auth_failed(plugins, meta, "route.auth", None);
        }
    })
}

async fn send_methods(downstream: &mut Ssh, methods: &str, partial: bool) -> Result<()> {
    let mut packet = vec![51];
    string(&mut packet, methods.as_bytes());
    packet.push(u8::from(partial));
    downstream.send(packet.into()).await?;
    Ok(())
}

#[derive(Debug)]
pub struct LoginRejected;
impl std::fmt::Display for LoginRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("login rejected or interrupted")
    }
}
impl std::error::Error for LoginRejected {}

#[derive(Debug)]
struct PipeSetupFailed;
impl std::fmt::Display for PipeSetupFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("upstream pipe setup failed")
    }
}
impl std::error::Error for PipeSetupFailed {}

fn auth_failed(
    plugins: &[Plugin],
    meta: &ConnMeta,
    method: &str,
    upstream_methods: Option<Vec<i32>>,
) {
    let event = Event::AuthFailed(AuthFailureEvent {
        // Retry metadata is private to the claimant, including during method discovery.
        meta: Some(ConnMeta {
            user_name: meta.user_name.clone(),
            from_addr: meta.from_addr.clone(),
            uniq_id: meta.uniq_id.clone(),
            auth_context: meta.auth_context.clone(),
            ..Default::default()
        }),
        method: method.to_owned(),
        upstream: upstream_methods.is_some(),
        allowed_methods: upstream_methods.unwrap_or_default(),
    });
    for plugin in plugins {
        plugin.notify(&event);
    }
}

async fn lookup(plugins: &[Plugin], meta: &ConnMeta) -> Result<usize> {
    for (index, plugin) in plugins.iter().enumerate() {
        if !plugin.has("route.lookup") {
            continue;
        }
        let reply = tokio::time::timeout(
            RPC_TIMEOUT,
            plugin.peer_client().lookup(LookupRequest {
                meta: Some(meta.clone()),
            }),
        )
        .await??
        .into_inner();
        match RouteDecision::try_from(reply.decision)? {
            RouteDecision::NoMatch => continue,
            RouteDecision::Claim => return Ok(index),
            _ => bail!("route lookup denied or invalid"),
        }
    }
    bail!("no route for requested user")
}

#[derive(Default)]
enum LoginPhase {
    #[default]
    Setup,
    Downstream(&'static str),
    Upstream(&'static str),
}

#[derive(Default)]
struct Subject {
    meta: ConnMeta,
    claimant: Option<usize>,
    cached_key: Option<(String, Vec<u8>, Upstream)>,
    owner_metadata: HashMap<String, String>,
}

#[derive(Default)]
pub struct Login {
    phase: LoginPhase,
    subject: Option<Subject>,
}

#[derive(Debug, PartialEq)]
enum PendingChecks {
    NewSubject,
    ChallengeAndLookup,
    None,
}

impl Login {
    fn select_subject(&mut self, user: String, source: &str, peer: bool) -> Result<PendingChecks> {
        let uniq_id = match &self.subject {
            Some(subject) if subject.meta.user_name == user => {
                return Ok(if peer && subject.claimant.is_none() {
                    PendingChecks::ChallengeAndLookup
                } else {
                    PendingChecks::None
                });
            }
            Some(_) if !peer => bail!("username changed during authentication"),
            Some(subject) => subject.meta.uniq_id.clone(),
            None => uuid::Uuid::new_v4().to_string(),
        };
        self.subject = Some(Subject {
            meta: ConnMeta {
                user_name: user,
                from_addr: source.to_owned(),
                uniq_id,
                metadata: HashMap::new(),
                auth_context: peer.then(AuthContext::default),
            },
            ..Default::default()
        });
        Ok(PendingChecks::NewSubject)
    }

    pub fn timed_out(
        &self,
        plugins: &[Plugin],
        source: &str,
        error: tokio::time::error::Elapsed,
    ) -> anyhow::Error {
        if plugins.first().is_none_or(|p| !p.peer) {
            return error.into();
        }
        let (method, upstream) = match self.phase {
            LoginPhase::Setup => return error.into(),
            LoginPhase::Downstream(method) => (method, None),
            LoginPhase::Upstream(method) => (method, Some(Vec::new())),
        };
        let anonymous;
        let meta = match &self.subject {
            Some(subject) => &subject.meta,
            None => {
                anonymous = ConnMeta {
                    from_addr: source.to_owned(),
                    uniq_id: uuid::Uuid::new_v4().to_string(),
                    auth_context: Some(AuthContext::default()),
                    ..Default::default()
                };
                &anonymous
            }
        };
        auth_failed(plugins, meta, method, upstream);
        LoginRejected.into()
    }

    pub async fn authenticate(
        &mut self,
        downstream: Ssh,
        plugins: &[Plugin],
        source: &str,
        config: &Config,
    ) -> Result<Authenticated> {
        self.subject = None;
        self.phase = LoginPhase::Downstream("ssh-userauth");
        let result = authenticate_inner(self, downstream, plugins, source, config).await;
        if !plugins.first().is_some_and(|p| p.peer) {
            return result;
        }
        // Plugin status text can contain credentials. Do not send it to
        // subscribers or logs, or report an auth rejection as a setup error.
        result.map_err(|e| {
            if e.is::<PipeSetupFailed>() {
                e
            } else {
                LoginRejected.into()
            }
        })
    }
}

pub async fn authenticate(
    downstream: Ssh,
    plugins: &[Plugin],
    source: &str,
    config: &Config,
) -> Result<Authenticated> {
    Login::default()
        .authenticate(downstream, plugins, source, config)
        .await
}

async fn authenticate_inner(
    login: &mut Login,
    mut downstream: Ssh,
    plugins: &[Plugin],
    source: &str,
    config: &Config,
) -> Result<Authenticated> {
    if downstream.peer_accepts_extensions() {
        let mut extensions = vec![7];
        extensions.extend_from_slice(&1_u32.to_be_bytes());
        string(&mut extensions, b"server-sig-algs");
        let algorithms = if config.allowed_downstream_pubkey_algos.is_empty() {
            SUPPORTED_SIGNATURE_ALGORITHMS.join(",")
        } else {
            config.allowed_downstream_pubkey_algos.join(",")
        };
        string(&mut extensions, algorithms.as_bytes());
        downstream.send(extensions.into()).await?;
    }
    let mut service = downstream.recv().await?;
    if service[0] == 7 {
        extensions(&service)?;
        service = downstream.recv().await?;
    }
    let mut reader = Reader(&service);
    if reader.byte()? != 5 || reader.string()? != b"ssh-userauth" {
        bail!("expected ssh-userauth service request");
    }
    reader.end()?;
    let mut accept = vec![6];
    string(&mut accept, b"ssh-userauth");
    downstream.send(accept.into()).await?;
    let mut failures = 0;
    let mut banners = Banners::default();
    let peer = plugins.first().is_some_and(|p| p.peer);
    loop {
        if failures >= 6 {
            bail!("too many authentication failures");
        }
        let packet = downstream.recv().await?;
        if packet[0] == 7 {
            extensions(&packet)?;
            continue;
        }
        let mut reader = Reader(&packet);
        if reader.byte()? != 50 {
            bail!("expected SSH user authentication request");
        }
        let user = reader.text()?.to_owned();
        if reader.string()? != b"ssh-connection" {
            bail!("unsupported SSH authentication service");
        }
        let mut method = reader.text()?;
        let first_subject = login.subject.is_none();
        let checks = login.select_subject(user, source, peer)?;
        let Subject {
            meta,
            claimant,
            cached_key,
            owner_metadata,
        } = login
            .subject
            .as_mut()
            .context("missing connection metadata")?;
        if method != "publickey" {
            *cached_key = None;
        }
        if checks == PendingChecks::NewSubject {
            login.phase = LoginPhase::Downstream("connection.check");
            for plugin in plugins {
                if plugin.has("NewConnection") {
                    let result = plugin
                        .client()
                        .new_connection(NewConnectionRequest {
                            meta: Some(meta.clone()),
                        })
                        .await;
                    if peer && result.is_err() {
                        auth_failed(plugins, meta, "connection.check", None);
                    }
                    result?;
                }
            }
            if first_subject {
                login.phase = LoginPhase::Downstream("auth.banner");
                let banner = if peer {
                    plugins
                        .iter()
                        .find(|p| p.has("auth.banner"))
                        .unwrap_or(&plugins[0])
                } else {
                    &plugins[0]
                };
                plugin_banner(&mut downstream, banner, meta, config).await?;
            }
        }
        let mut challenged = false;
        if peer && checks != PendingChecks::None {
            challenged = plugins.iter().any(|p| p.has("auth.challenge"));
            if challenged {
                login.phase = LoginPhase::Downstream("auth.challenge");
                if method != "keyboard-interactive" {
                    if method != "none" {
                        failures += 1;
                    }
                    send_methods(&mut downstream, "keyboard-interactive", false).await?;
                    continue;
                }
                reader.string()?;
                reader.string()?;
                Reader(reader.0).end()?;
            }
            for challenge in plugins {
                if !challenge.has("auth.challenge") {
                    continue;
                }
                if let Err(err) = interactive_exchange(&mut downstream, challenge, meta, true).await
                {
                    auth_failed(plugins, meta, "auth.challenge", None);
                    send_methods(&mut downstream, "", false).await?;
                    return Err(err);
                }
                meta.auth_context
                    .as_mut()
                    .context("missing auth context")?
                    .verified_by
                    .push(challenge.name.clone());
            }
            login.phase = LoginPhase::Downstream("route.lookup");
            *claimant = Some(match lookup(plugins, meta).await {
                Ok(index) => index,
                Err(err) => {
                    auth_failed(plugins, meta, "route.lookup", None);
                    send_methods(&mut downstream, "", false).await?;
                    return Err(err);
                }
            });
        }
        let index = claimant.unwrap_or(0);
        let plugin = &plugins[index];
        login.phase = LoginPhase::Downstream("route.auth");
        // Legacy route retries can carry state (e.g. workingdir TOTP). Keep
        // it private to the claimant; the shared AuthContext stays read-only.
        let mut owner_view;
        let route_meta = if peer && !owner_metadata.is_empty() {
            owner_view = meta.clone();
            owner_view.metadata.clone_from(owner_metadata);
            &owner_view
        } else {
            &*meta
        };
        let methods = route_methods(plugins, plugin, route_meta).await?;
        if challenged {
            if plugin.has("NoneAuth") && methods.contains(&"none") {
                // SSH clients normally try "none" only before the first challenge.
                method = "none";
            } else {
                send_methods(&mut downstream, &methods.join(","), true).await?;
                continue;
            }
        }
        let Some(method) = methods.iter().copied().find(|allowed| *allowed == method) else {
            if method != "none" {
                failures += 1;
                if peer {
                    auth_failed(plugins, meta, "unsupported method", None);
                }
            }
            failure(&mut downstream, plugins, plugin, route_meta, false).await?;
            continue;
        };
        login.phase = LoginPhase::Downstream(method);
        let result: Result<Option<Upstream>> = async {
            let meta = route_meta;
            match method {
                "none" if plugin.has("NoneAuth") => {
                    reader.end()?;
                    Ok(plugin
                        .client()
                        .none_auth(NoneAuthRequest {
                            meta: Some(meta.clone()),
                        })
                        .await?
                        .into_inner()
                        .upstream)
                }
                "password" if plugin.has("PasswordAuth") => {
                    *cached_key = None;
                    if reader.boolean()? {
                        bail!("password changes are not supported");
                    }
                    let password = reader.string()?.to_vec();
                    reader.end()?;
                    Ok(plugin
                        .client()
                        .password_auth(PasswordAuthRequest {
                            meta: Some(meta.clone()),
                            password,
                        })
                        .await?
                        .into_inner()
                        .upstream)
                }
                "publickey" if plugin.has("PublicKeyAuth") => {
                    let signed = reader.boolean()?;
                    let algorithm = reader.text()?.to_owned();
                    let encoded = reader.string()?.to_vec();
                    let key = sshpiper_transport::VerifyingKey::from_bytes(&encoded)?;
                    let signature_algorithm = sshpiper_transport::signature_algorithm(&algorithm);
                    if !SUPPORTED_SIGNATURE_ALGORITHMS.contains(&signature_algorithm)
                        || (!config.allowed_downstream_pubkey_algos.is_empty()
                            && !config
                                .allowed_downstream_pubkey_algos
                                .iter()
                                .any(|name| name == signature_algorithm))
                    {
                        bail!("unsupported downstream public-key algorithm");
                    }
                    let encoded_algorithm = Reader(&encoded).text()?.to_owned();
                    let expected = if key.is_rsa() {
                        if algorithm.ends_with("-cert-v01@openssh.com") {
                            "ssh-rsa-cert-v01@openssh.com"
                        } else {
                            "ssh-rsa"
                        }
                    } else {
                        &algorithm
                    };
                    if encoded_algorithm != expected {
                        bail!("public-key algorithm does not match key");
                    }
                    if signed {
                        let signed_len = packet.len() - reader.0.len();
                        let signature = reader.string()?;
                        reader.end()?;
                        let mut signed_data = Vec::new();
                        string(&mut signed_data, downstream.session_id());
                        signed_data.extend_from_slice(&packet[..signed_len]);
                        key.verify(&signed_data, signature, &algorithm)?;
                    } else {
                        reader.end()?;
                    }
                    let upstream = match cached_key.take() {
                        Some((cached_algorithm, cached_encoded, upstream))
                            if cached_algorithm == algorithm && cached_encoded == encoded =>
                        {
                            Some(upstream)
                        }
                        _ => {
                            plugin
                                .client()
                                .public_key_auth(PublicKeyAuthRequest {
                                    meta: Some(meta.clone()),
                                    public_key: encoded.clone(),
                                })
                                .await?
                                .into_inner()
                                .upstream
                        }
                    }
                    .context("plugin returned no upstream for public-key authentication")?;
                    if !signed {
                        let mut reply = vec![60];
                        string(&mut reply, algorithm.as_bytes());
                        string(&mut reply, &encoded);
                        downstream.send(reply.into()).await?;
                        *cached_key = Some((algorithm, encoded, upstream));
                        return Ok(None);
                    }
                    Ok(Some(upstream))
                }
                "keyboard-interactive" if plugin.has("KeyboardInteractiveAuth") => {
                    *cached_key = None;
                    reader.string()?;
                    reader.string()?;
                    reader.end()?;
                    Ok(Some(
                        interactive_exchange(&mut downstream, plugin, meta, false)
                            .await?
                            .context("missing interactive auth result")?,
                    ))
                }
                _ => bail!("plugin does not implement authentication method {method}"),
            }
        }
        .await;
        login.phase = LoginPhase::Downstream("route.auth");
        let upstream = match result {
            Ok(Some(upstream)) => upstream,
            Ok(None) if cached_key.is_some() => continue,
            Ok(None) => {
                tracing::warn!(plugin = plugin.name, "plugin returned no upstream");
                if peer {
                    auth_failed(plugins, meta, method, None);
                }
                failures += 1;
                failure(&mut downstream, plugins, plugin, route_meta, false).await?;
                continue;
            }
            Err(error) => {
                if peer {
                    auth_failed(plugins, meta, method, None);
                } else {
                    tracing::warn!(plugin = plugin.name, %error, "downstream authentication failed");
                }
                failures += 1;
                failure(&mut downstream, plugins, plugin, route_meta, false).await?;
                continue;
            }
        };
        match &upstream.auth {
            Some(upstream::Auth::NextPlugin(next)) => {
                if peer {
                    bail!("v2 route.auth cannot transfer its claim");
                }
                if index + 1 >= plugins.len() {
                    bail!("plugin requested next plugin beyond end of chain");
                }
                meta.metadata.extend(next.meta.clone());
                *claimant = Some(index + 1);
                *cached_key = None;
                plugin_banner(&mut downstream, &plugins[index + 1], meta, config).await?;
                failure(&mut downstream, plugins, &plugins[index + 1], meta, true).await?;
            }
            Some(upstream::Auth::RetryCurrentPlugin(retry)) => {
                if peer {
                    owner_metadata.extend(retry.meta.clone());
                    let mut view = meta.clone();
                    view.metadata.clone_from(owner_metadata);
                    failures += 1;
                    failure(&mut downstream, plugins, plugin, &view, false).await?;
                    continue;
                }
                meta.metadata.extend(retry.meta.clone());
                failures += 1;
                failure(&mut downstream, plugins, plugin, meta, false).await?;
            }
            _ => match connect_upstream(
                &mut downstream,
                plugin,
                route_meta,
                &upstream,
                &mut banners,
                config,
                &mut login.phase,
            )
            .await
            {
                Ok((up, upstream_addr, upstream_user)) => {
                    login.phase = LoginPhase::Setup;
                    downstream.send(Bytes::from_static(&[52])).await?;
                    return Ok(Authenticated {
                        downstream,
                        upstream: up,
                        meta: meta.clone(),
                        upstream_addr,
                        upstream_user,
                        env: upstream.env,
                    });
                }
                Err(error) => {
                    if peer {
                        let Some(rejected) = error.downcast_ref::<UpstreamAuthFailure>() else {
                            login.phase = LoginPhase::Setup;
                            send_methods(&mut downstream, "", false).await?;
                            return Err(PipeSetupFailed.into());
                        };
                        login.phase = LoginPhase::Downstream("route.auth");
                        auth_failed(
                            plugins,
                            meta,
                            &rejected.method,
                            Some(rejected.allowed_methods()),
                        );
                        failures += 1;
                        failure(&mut downstream, plugins, plugin, route_meta, false).await?;
                        continue;
                    }
                    tracing::warn!(%error, "upstream authentication failed");
                    if let Some(rejected) = error.downcast_ref::<UpstreamAuthFailure>() {
                        for plugin in plugins {
                            if plugin.has("UpstreamAuthFailure") {
                                if let Err(notice_error) = plugin
                                    .client()
                                    .upstream_auth_failure_notice(
                                        UpstreamAuthFailureNoticeRequest {
                                            meta: Some(meta.clone()),
                                            method: rejected.method.clone(),
                                            error: error.to_string(),
                                            allowed_methods: rejected.allowed_methods(),
                                        },
                                    )
                                    .await
                                {
                                    tracing::warn!(%notice_error, "upstream failure notification failed");
                                }
                            }
                        }
                    }
                    failures += 1;
                    failure(&mut downstream, plugins, plugin, meta, false).await?;
                }
            },
        }
    }
}

async fn interactive_exchange(
    downstream: &mut Ssh,
    plugin: &Plugin,
    meta: &ConnMeta,
    challenge: bool,
) -> Result<Option<Upstream>> {
    use keyboard_interactive_auth_message::Message;
    let (tx, rx) = mpsc::channel(8);
    let requests = ReceiverStream::new(rx);
    let mut stream = if challenge {
        plugin.peer_client().challenge(requests).await?
    } else {
        plugin.client().keyboard_interactive_auth(requests).await?
    }
    .into_inner();
    while let Some(message) = stream.message().await? {
        let reply = match message
            .message
            .context("empty keyboard-interactive RPC message")?
        {
            Message::MetaRequest(_) => Message::MetaResponse(KeyboardInteractiveMetaResponse {
                meta: Some(meta.clone()),
            }),
            Message::ChallengePassed(_) if challenge => {
                drop(tx);
                if tokio::time::timeout(RPC_TIMEOUT, stream.message())
                    .await??
                    .is_some()
                {
                    bail!("unexpected data after challenge completion");
                }
                return Ok(None);
            }
            Message::FinishRequest(finish) if !challenge => {
                return finish
                    .upstream
                    .map(Some)
                    .context("keyboard-interactive finished without upstream")
            }
            Message::PromptRequest(prompt) => {
                let mut packet = vec![60];
                string(&mut packet, prompt.name.as_bytes());
                string(&mut packet, prompt.instruction.as_bytes());
                string(&mut packet, b"");
                packet.extend_from_slice(&u32::try_from(prompt.questions.len())?.to_be_bytes());
                for question in &prompt.questions {
                    string(&mut packet, question.text.as_bytes());
                    packet.push(u8::from(question.echo));
                }
                downstream.send(packet.into()).await?;
                let packet = downstream.recv().await?;
                let mut reader = Reader(&packet);
                if reader.byte()? != 61 || reader.uint()? as usize != prompt.questions.len() {
                    bail!("invalid keyboard-interactive response");
                }
                let mut answers = Vec::with_capacity(prompt.questions.len());
                for _ in &prompt.questions {
                    answers.push(reader.text()?.to_owned());
                }
                reader.end()?;
                if answers.is_empty() {
                    continue;
                }
                Message::UserResponse(KeyboardInteractiveUserResponse { answers })
            }
            _ => bail!("unexpected keyboard-interactive RPC message"),
        };
        tx.send(KeyboardInteractiveAuthMessage {
            message: Some(reply),
        })
        .await?;
    }
    bail!("keyboard-interactive RPC ended before authentication completed")
}

async fn upstream_packet(
    upstream: &mut Ssh,
    downstream: &mut Ssh,
    banners: &mut Banners,
    mode: &str,
    state: &mut UpstreamAuthState,
) -> Result<Bytes> {
    loop {
        let packet = upstream.recv().await?;
        match packet[0] {
            7 => state.extensions(&packet)?,
            53 => banners.forward(downstream, packet, mode).await?,
            _ => return Ok(packet),
        }
    }
}

#[allow(deprecated)]
async fn connect_upstream(
    downstream: &mut Ssh,
    plugin: &Plugin,
    meta: &ConnMeta,
    selected: &Upstream,
    banners: &mut Banners,
    config: &Config,
    phase: &mut LoginPhase,
) -> Result<(Ssh, String, String)> {
    *phase = LoginPhase::Setup;
    let uri = if selected.uri.is_empty() {
        let port = if selected.port == 0 {
            22
        } else {
            u16::try_from(selected.port)?
        };
        if selected.host.is_empty() {
            bail!("empty upstream address");
        }
        let host = if selected.host.contains(':') {
            format!("[{}]", selected.host)
        } else {
            selected.host.clone()
        };
        format!("tcp://{host}:{port}")
    } else {
        selected.uri.clone()
    };
    let parsed = url::Url::parse(&uri)?;
    let address = if let Some(host) = parsed.host_str() {
        let host = host.trim_matches(['[', ']']);
        let port = parsed.port().unwrap_or(22);
        if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    } else {
        uri.clone()
    };
    let (connection, netaddress): (BoxConnection, String) = if plugin.has("CreateConn") {
        (plugin.create_connection(uri.clone()).await?, uri.clone())
    } else {
        match parsed.scheme() {
            "tcp" | "tcp4" | "tcp6" => {
                let addresses = tokio::net::lookup_host(&address).await?;
                let addresses: Vec<_> = addresses
                    .filter(|addr| match parsed.scheme() {
                        "tcp4" => addr.is_ipv4(),
                        "tcp6" => addr.is_ipv6(),
                        _ => true,
                    })
                    .collect();
                let stream = tokio::net::TcpStream::connect(addresses.as_slice()).await?;
                stream.set_nodelay(true)?;
                let remote = stream.peer_addr()?.to_string();
                (Box::new(stream), remote)
            }
            #[cfg(unix)]
            "unix" => (
                Box::new(tokio::net::UnixStream::connect(parsed.path()).await?),
                uri.clone(),
            ),
            scheme => bail!("unsupported upstream URI scheme {scheme}"),
        }
    };
    let verifier = UpstreamVerifier {
        plugin: plugin.clone(),
        meta: meta.clone(),
        hostname: address.clone(),
        netaddress,
        known_hosts: selected.known_hosts_data.clone(),
    };
    let mut upstream = Transport::connect_verified(connection, Arc::new(verifier)).await?;
    let mut service = vec![5];
    string(&mut service, b"ssh-userauth");
    upstream.send(service.into()).await?;
    let mut state = UpstreamAuthState::default();
    let packet = upstream_packet(
        &mut upstream,
        downstream,
        banners,
        &config.upstream_banner_mode,
        &mut state,
    )
    .await?;
    let mut reader = Reader(&packet);
    if reader.byte()? != 6 || reader.string()? != b"ssh-userauth" {
        bail!("upstream rejected authentication service");
    }
    reader.end()?;
    let user = if selected.user_name.is_empty() {
        &meta.user_name
    } else {
        &selected.user_name
    };
    *phase = LoginPhase::Upstream("none");
    upstream.send(request(user, "none").into()).await?;
    let packet = upstream_packet(
        &mut upstream,
        downstream,
        banners,
        &config.upstream_banner_mode,
        &mut state,
    )
    .await?;
    if packet.as_ref() == [52] {
        return Ok((upstream, address, user.clone()));
    }
    let none_failure = UpstreamAuthFailure::parse("none", &packet)?;
    let method = match &selected.auth {
        Some(upstream::Auth::Password(_)) => "password",
        Some(upstream::Auth::PrivateKey(_) | upstream::Auth::RemoteSigner(_)) => "publickey",
        _ => return Err(none_failure.into()),
    };
    if !none_failure.allowed.iter().any(|allowed| allowed == method) {
        return Err(UpstreamAuthFailure {
            method: method.to_owned(),
            ..none_failure
        }
        .into());
    }
    *phase = LoginPhase::Upstream(method);
    let mut packet = match &selected.auth {
        Some(upstream::Auth::Password(password)) => {
            let mut packet = request(user, "password");
            packet.push(0);
            string(&mut packet, password.password.as_bytes());
            packet
        }
        Some(upstream::Auth::PrivateKey(credentials)) => {
            let private = keys::signing_key(&credentials.private_key)?;
            let signature_algorithm = state.signature_algorithm(&private.algorithm())?;
            let (encoded, algorithm) = if credentials.ca_public_key.is_empty() {
                (private.public_key_bytes()?, signature_algorithm.clone())
            } else {
                let cert =
                    Certificate::from_openssh(std::str::from_utf8(&credentials.ca_public_key)?)?;
                if private
                    .ssh()
                    .is_none_or(|key| cert.public_key() != key.public_key().key_data())
                {
                    bail!("upstream certificate does not match private key");
                }
                let algorithm = if private.algorithm() == "ssh-rsa" {
                    format!("{signature_algorithm}-cert-v01@openssh.com")
                } else {
                    cert.algorithm().to_certificate_type()
                };
                (cert.to_bytes(), algorithm)
            };
            let (mut packet, signed) = public_key_request(&upstream, user, &encoded, &algorithm);
            string(&mut packet, &private.sign(&signed, &algorithm)?);
            packet
        }
        Some(upstream::Auth::RemoteSigner(remote)) => {
            let mut client = signer::signer_client::SignerClient::new(plugin.channel.clone());
            let key = client
                .public_key(signer::PublicKeyRequest {
                    metadata: remote.meta.clone(),
                })
                .await?
                .into_inner();
            let key = keys::remote_public_key(&key.r#type, &key.data)?;
            let algorithm = state.signature_algorithm(key.algorithm().as_str())?;
            let (mut packet, signed) =
                public_key_request(&upstream, user, &key.to_bytes()?, &algorithm);
            let (digest, remote_algorithm) = match algorithm.as_str() {
                "rsa-sha2-256" => (
                    sha2::Sha256::digest(&signed).to_vec(),
                    "RSASSA_PKCS1_V1_5_SHA_256",
                ),
                "rsa-sha2-512" => (
                    sha2::Sha512::digest(&signed).to_vec(),
                    "RSASSA_PKCS1_V1_5_SHA_512",
                ),
                "ecdsa-sha2-nistp256" => (sha2::Sha256::digest(&signed).to_vec(), "ECDSA_SHA_256"),
                "ecdsa-sha2-nistp384" => (sha2::Sha384::digest(&signed).to_vec(), "ECDSA_SHA_384"),
                "ecdsa-sha2-nistp521" => (sha2::Sha512::digest(&signed).to_vec(), "ECDSA_SHA_512"),
                _ => bail!("unsupported remote signature algorithm {algorithm}"),
            };
            let signature = client
                .sign(signer::SignRequest {
                    digest,
                    algorithm: remote_algorithm.into(),
                    metadata: remote.meta.clone(),
                })
                .await?
                .into_inner()
                .signature;
            let signature = match algorithm.as_str() {
                "ecdsa-sha2-nistp256" => {
                    Signature::try_from(p256::ecdsa::Signature::from_der(&signature)?)?
                }
                "ecdsa-sha2-nistp384" => {
                    Signature::try_from(p384::ecdsa::Signature::from_der(&signature)?)?
                }
                "ecdsa-sha2-nistp521" => {
                    Signature::try_from(p521::ecdsa::Signature::from_der(&signature)?)?
                }
                _ => Signature::new(Algorithm::new(&algorithm)?, signature)?,
            };
            let mut encoded = Vec::new();
            signature.encode(&mut encoded)?;
            sshpiper_transport::verify_signature(&key, &signed, &encoded, &algorithm)?;
            string(&mut packet, &encoded);
            packet
        }
        _ => bail!("upstream rejected none authentication"),
    };
    upstream.send(std::mem::take(&mut packet).into()).await?;
    let packet = upstream_packet(
        &mut upstream,
        downstream,
        banners,
        &config.upstream_banner_mode,
        &mut state,
    )
    .await?;
    if packet.as_ref() != [52] {
        return Err(UpstreamAuthFailure::parse(method, &packet)?.into());
    }
    Ok((upstream, address, user.clone()))
}

fn public_key_request(
    upstream: &Ssh,
    user: &str,
    key: &[u8],
    algorithm: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut packet = request(user, "publickey");
    packet.push(1);
    string(&mut packet, algorithm.as_bytes());
    string(&mut packet, key);
    let mut signed = Vec::new();
    string(&mut signed, upstream.session_id());
    signed.extend_from_slice(&packet);
    (packet, signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_subject_restarts_checks_challenges_and_lookup() {
        let mut login = Login::default();
        let source = "127.0.0.1:22";
        let checks = |login: &mut Login, user: &str| {
            login.select_subject(user.to_owned(), source, true).unwrap()
        };

        assert_eq!(checks(&mut login, "alice"), PendingChecks::NewSubject);
        assert_eq!(
            checks(&mut login, "alice"),
            PendingChecks::ChallengeAndLookup
        );
        let alice = login.subject.as_mut().unwrap();
        let connection = alice.meta.uniq_id.clone();
        alice
            .meta
            .auth_context
            .as_mut()
            .unwrap()
            .verified_by
            .push("otp".into());
        alice.claimant = Some(1);
        alice.cached_key = Some(("ssh-ed25519".into(), vec![1], Upstream::default()));
        alice
            .owner_metadata
            .insert("retry".into(), "alice only".into());
        assert_eq!(checks(&mut login, "alice"), PendingChecks::None);

        assert_eq!(checks(&mut login, "bob"), PendingChecks::NewSubject);
        assert_eq!(checks(&mut login, "bob"), PendingChecks::ChallengeAndLookup);
        let bob = login.subject.as_ref().unwrap();
        assert_eq!(bob.meta.uniq_id, connection);
        assert_eq!(bob.meta.user_name, "bob");
        assert!(bob
            .meta
            .auth_context
            .as_ref()
            .unwrap()
            .verified_by
            .is_empty());
        assert!(bob.claimant.is_none());
        assert!(bob.cached_key.is_none());
        assert!(bob.owner_metadata.is_empty());
    }

    #[test]
    fn upstream_signature_extensions_select_supported_algorithms() {
        let rsa = "ssh-rsa";
        let mut state = UpstreamAuthState::default();
        assert_eq!(state.signature_algorithm(rsa).unwrap(), "rsa-sha2-512");
        for (value, expected) in [
            ("rsa-sha2-256", Some("rsa-sha2-256")),
            ("rsa-sha2-256,rsa-sha2-512", Some("rsa-sha2-512")),
            ("ssh-rsa", None),
            ("", None),
        ] {
            let mut packet = vec![7, 0, 0, 0, 1];
            string(&mut packet, b"server-sig-algs");
            string(&mut packet, value.as_bytes());
            state.extensions(&packet).unwrap();
            assert_eq!(state.signature_algorithm(rsa).ok().as_deref(), expected);
        }
        for invalid in ["rsa-sha2-256,", ",rsa-sha2-512", "ssh ed25519", "\u{80}"] {
            assert!(name_list(invalid).is_err());
        }
    }

    #[test]
    fn upstream_failures_preserve_method_and_allowed_methods() {
        let mut packet = vec![51];
        string(&mut packet, b"publickey,keyboard-interactive,unknown@test");
        packet.push(1);
        let failure = UpstreamAuthFailure::parse("password", &packet).unwrap();
        assert_eq!(failure.method, "password");
        assert!(failure.partial);
        assert_eq!(failure.allowed_methods(), [2, 3]);
        for length in 0..packet.len() {
            assert!(UpstreamAuthFailure::parse("password", &packet[..length]).is_err());
        }
        packet.push(0);
        assert!(UpstreamAuthFailure::parse("password", &packet).is_err());
    }
}
