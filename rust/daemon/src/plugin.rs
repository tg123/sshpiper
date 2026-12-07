use std::{
    collections::HashSet,
    ffi::OsString,
    io,
    pin::Pin,
    process::Stdio,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{anyhow, bail, Context as _, Result};
use clap::Parser;
use futures_util::Stream;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    process::Command,
    sync::{mpsc, Mutex},
    task::JoinSet,
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::PollSender;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tower::service_fn;

use crate::proto::{
    connection::{self, packet::Payload},
    plugin::{self, ssh_piper_plugin_client::SshPiperPluginClient},
};

pub type Client = SshPiperPluginClient<Channel>;
pub trait Connection: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Connection for T {}
pub type BoxConnection = Box<dyn Connection>;

#[derive(Clone)]
pub struct Plugin {
    pub name: String,
    pub channel: Channel,
    callbacks: HashSet<String>,
    pub peer: bool,
    events: Option<crate::peer::Events>,
}

impl Plugin {
    pub fn notify(&self, event: &crate::peer::Event) {
        if self.has(event.callback()) {
            if let Some(events) = &self.events {
                events.push(event);
            }
        }
    }
    pub fn peer_client(&self) -> plugin::plugin_v2_client::PluginV2Client<Channel> {
        plugin::plugin_v2_client::PluginV2Client::new(self.channel.clone())
    }
    pub fn client(&self) -> Client {
        Client::new(self.channel.clone())
    }

    pub fn has(&self, callback: &str) -> bool {
        self.callbacks.contains(callback)
    }

    pub async fn methods(&self, meta: &plugin::ConnMeta) -> Result<Vec<&'static str>> {
        if self.has("NextAuthMethods") {
            let reply = self
                .client()
                .next_auth_methods(plugin::NextAuthMethodsRequest {
                    meta: Some(meta.clone()),
                })
                .await?
                .into_inner();
            return reply
                .methods
                .into_iter()
                .map(|method| match method {
                    0 => Ok("none"),
                    1 => Ok("password"),
                    2 => Ok("publickey"),
                    3 => Ok("keyboard-interactive"),
                    _ => Err(anyhow!(
                        "plugin returned unknown authentication method {method}"
                    )),
                })
                .collect();
        }
        Ok([
            ("NoneAuth", "none"),
            ("PasswordAuth", "password"),
            ("PublicKeyAuth", "publickey"),
            ("KeyboardInteractiveAuth", "keyboard-interactive"),
        ]
        .into_iter()
        .filter_map(|(callback, method)| self.has(callback).then_some(method))
        .collect())
    }

    pub async fn create_connection(&self, uri: String) -> Result<BoxConnection> {
        let (tx, rx) = mpsc::channel(8);
        tx.send(connection::Packet {
            payload: Some(Payload::DialRequest(connection::DialRequest { uri })),
        })
        .await?;
        let incoming =
            connection::conn_over_grpc_client::ConnOverGrpcClient::new(self.channel.clone())
                .create_conn(ReceiverStream::new(rx))
                .await?
                .into_inner();
        Ok(Box::new(GrpcConnection {
            incoming,
            outgoing: PollSender::new(tx),
            pending: bytes::Bytes::new(),
        }))
    }
}

pub struct Runtime {
    pub plugins: Vec<Plugin>,
    pub packet_peers: Vec<Arc<crate::packet_hooks::PacketPeer>>,
    tasks: JoinSet<Result<()>>,
}

impl Runtime {
    pub async fn start(
        config: &crate::config::Config,
        global: crate::peer::GlobalContext,
        active: crate::admin::ActiveSessions,
    ) -> Result<Self> {
        let mut runtime = Self {
            plugins: Vec::new(),
            packet_peers: Vec::new(),
            tasks: JoinSet::new(),
        };
        let mut previous = Vec::new();
        let mut peers = Vec::new();
        let mut names = HashSet::new();
        let commands = config.plugin_commands()?;
        let count = commands.len();
        let mut grants = config.packet_hooks.clone();
        for (index, command) in commands
            .into_iter()
            .chain(config.recorder_command()?)
            .enumerate()
        {
            let recorder = index == count;
            let base = std::path::Path::new(&command[0])
                .file_name()
                .context("invalid plugin executable")?
                .to_string_lossy();
            let base = base.strip_suffix(".exe").unwrap_or(&base);
            let name = (1..)
                .map(|n| {
                    if n == 1 {
                        base.to_owned()
                    } else {
                        format!("{base}#{n}")
                    }
                })
                .find(|id| names.insert(id.clone()))
                .expect("available instance ID");
            let channel = tokio::time::timeout(
                Duration::from_secs(30),
                plugin_channel(&command, &mut runtime.tasks),
            )
            .await
            .with_context(|| format!("plugin {name} transport startup timed out"))??;
            let mut client = Client::new(channel.clone());
            let registration = tokio::time::timeout(
                crate::peer::RPC_TIMEOUT,
                plugin::plugin_v2_client::PluginV2Client::new(channel.clone()).register(
                    plugin::RegisterRequest {
                        version: 2,
                        instance_id: name.clone(),
                        previous: previous.clone(),
                    },
                ),
            )
            .await
            .with_context(|| format!("plugin {name} registration timed out"))?;
            let (peer, callbacks) = match registration {
                Ok(reply) => {
                    let reg = reply.into_inner();
                    crate::peer::validate(&name, &reg, &previous)?;
                    if recorder {
                        if reg.callbacks != ["packet.observe"] {
                            bail!("bundled screenrecorder must only register packet.observe");
                        }
                        grants.push(format!("{name}:observe:up:90,91,92,97,98").parse()?);
                        grants.push(format!("{name}:observe:down:90,91,92,94,95,97").parse()?);
                    }
                    if let Some(hook) =
                        crate::packet_hooks::PacketPeer::new(&name, channel.clone(), &reg, &grants)?
                    {
                        runtime.packet_peers.push(hook);
                    }
                    previous.push(plugin::AcceptedPeer {
                        instance_id: name.clone(),
                        callbacks: reg.callbacks.clone(),
                    });
                    let mut callbacks: HashSet<_> = reg
                        .callbacks
                        .iter()
                        .chain(&reg.route_operations)
                        .cloned()
                        .collect();
                    // Reuse the typed RPC implementations, never v1 chain dispatch.
                    for (id, op) in [
                        ("connection.check", "NewConnection"),
                        ("auth.banner", "Banner"),
                        ("pipe.started", "PipeStart"),
                        ("pipe.closed", "PipeError"),
                        ("pipe.create_failed", "PipeCreateError"),
                    ] {
                        if callbacks.contains(id) {
                            callbacks.insert(op.to_owned());
                        }
                    }
                    peers.push((name.clone(), channel.clone(), reg));
                    (true, callbacks)
                }
                Err(err) if err.code() == tonic::Code::Unimplemented => {
                    if recorder {
                        bail!("bundled screenrecorder does not support packet.observe");
                    }
                    let callbacks = tokio::time::timeout(
                        crate::peer::RPC_TIMEOUT,
                        client.list_callbacks(plugin::ListCallbackRequest {}),
                    )
                    .await
                    .with_context(|| format!("v1 plugin {name} discovery timed out"))??
                    .into_inner()
                    .callbacks;
                    for callback in &callbacks {
                        if ![
                            "NewConnection",
                            "CreateConn",
                            "NextAuthMethods",
                            "NoneAuth",
                            "PasswordAuth",
                            "PublicKeyAuth",
                            "KeyboardInteractiveAuth",
                            "UpstreamAuthFailure",
                            "Banner",
                            "VerifyHostKey",
                            "PipeStart",
                            "PipeError",
                            "PipeCreateError",
                        ]
                        .contains(&callback.as_str())
                        {
                            bail!("unknown plugin callback {callback} for {name}");
                        }
                    }
                    (false, callbacks.into_iter().collect())
                }
                Err(err) => return Err(err).with_context(|| format!("registering {name}")),
            };
            if let Some(first) = runtime.plugins.first() {
                if !recorder && first.peer != peer {
                    bail!(
                        "cannot mix v1 and v2 plugins on one listener: {} and {name}",
                        first.name
                    );
                }
            }
            let log_level = config.log_level.clone();
            let log_name = name.clone();
            runtime.tasks.spawn(async move {
                let result: Result<()> = async {
                    let mut logs = client
                        .logs(plugin::StartLogRequest {
                            uniq_id: uuid::Uuid::new_v4().to_string(),
                            level: log_level,
                            tty: false,
                        })
                        .await?
                        .into_inner();
                    while let Some(log) = logs.message().await? {
                        eprintln!("{}", log.message);
                    }
                    Ok(())
                }
                .await;
                if let Err(error) = result {
                    tracing::error!(plugin = log_name, %error, "plugin log stream stopped");
                }
                Ok(())
            });
            if recorder {
                continue;
            } // Never insert the compatibility recorder into a v1 auth chain.
            runtime.plugins.push(Plugin {
                events: peer.then(|| {
                    crate::peer::events(
                        name.clone(),
                        channel.clone(),
                        (callbacks.contains("pipe.started") && callbacks.contains("pipe.closed"))
                            .then(|| active.clone()),
                        &mut runtime.tasks,
                    )
                }),
                name,
                channel,
                callbacks,
                peer,
            });
        }
        for grant in &grants {
            if !runtime
                .packet_peers
                .iter()
                .any(|p| p.instance() == grant.instance)
            {
                bail!(
                    "packet-hook refers to unknown or unsupported peer {}",
                    grant.instance
                )
            }
        }
        crate::peer::start_bus(
            peers,
            global,
            runtime.packet_peers.clone(),
            &mut runtime.tasks,
        )
        .await?;
        Ok(runtime)
    }

    pub async fn wait(&mut self) -> Result<()> {
        while let Some(result) = self.tasks.join_next().await {
            result??;
        }
        bail!("all plugin tasks stopped")
    }
}

async fn plugin_channel(command: &[OsString], tasks: &mut JoinSet<Result<()>>) -> Result<Channel> {
    if command[0] == "grpc" {
        return network_channel(command).await;
    }
    let executable = command[0].to_string_lossy().into_owned();
    let mut child = plugin_command(command)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting plugin {executable}"))?;
    let reader = child.stdout.take().context("plugin stdout unavailable")?;
    let writer = child.stdin.take().context("plugin stdin unavailable")?;
    let io = Arc::new(Mutex::new(Some(tokio::io::join(reader, writer))));
    tasks.spawn(async move {
        let status = child.wait().await?;
        bail!("plugin {executable} exited: {status}");
    });
    Ok(Endpoint::from_static("http://127.0.0.1")
        .connect_with_connector(service_fn(move |_| {
            let io = io.clone();
            async move {
                io.lock().await.take().map(TokioIo::new).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "plugin stdio connection closed")
                })
            }
        }))
        .await?)
}

fn plugin_command(args: &[OsString]) -> Result<Command> {
    #[cfg(target_os = "linux")]
    {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("--internal-plugin-parent")
            .arg(std::process::id().to_string())
            .args(args);
        Ok(command)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut command = Command::new(&args[0]);
        command.args(&args[1..]);
        Ok(command)
    }
}

#[derive(Parser)]
struct GrpcOptions {
    #[arg(long, env = "SSHPIPERD_GRPC_ENDPOINT")]
    endpoint: String,
    #[arg(long, env = "SSHPIPERD_GRPC_INSECURE")]
    insecure: bool,
    #[arg(long, env = "SSHPIPERD_GRPC_KEY")]
    key: Option<String>,
    #[arg(long, env = "SSHPIPERD_GRPC_CERT")]
    cert: Option<String>,
    #[arg(long, env = "SSHPIPERD_GRPC_CACERT")]
    cacert: Option<String>,
}

async fn network_channel(args: &[OsString]) -> Result<Channel> {
    let options = GrpcOptions::try_parse_from(args)?;
    let scheme = if options.insecure { "http" } else { "https" };
    let mut endpoint = Endpoint::from_shared(format!("{scheme}://{}", options.endpoint))?
        .connect_timeout(Duration::from_secs(30));
    if !options.insecure {
        let cert = tokio::fs::read(
            options
                .cert
                .context("gRPC TLS client certificate is required")?,
        )
        .await?;
        let key = tokio::fs::read(options.key.context("gRPC TLS client key is required")?).await?;
        let mut tls = ClientTlsConfig::new().identity(Identity::from_pem(cert, key));
        tls = if let Some(path) = options.cacert {
            tls.ca_certificate(Certificate::from_pem(tokio::fs::read(path).await?))
        } else {
            tls.with_native_roots()
        };
        endpoint = endpoint.tls_config(tls)?;
    }
    Ok(endpoint.connect().await?)
}

struct GrpcConnection {
    incoming: tonic::Streaming<connection::Packet>,
    outgoing: PollSender<connection::Packet>,
    pending: bytes::Bytes,
}

impl AsyncRead for GrpcConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.pending.is_empty() {
                let count = buf.remaining().min(self.pending.len());
                buf.put_slice(&self.pending.split_to(count));
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(Pin::new(&mut self.incoming).poll_next(cx)) {
                Some(Ok(packet)) => match packet.payload {
                    Some(Payload::Data(data)) => self.pending = data.into(),
                    _ => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected gRPC connection data",
                        )))
                    }
                },
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for GrpcConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.outgoing.poll_reserve(cx)).map_err(io::Error::other)?;
        let count = data.len().min(32768);
        self.outgoing
            .send_item(connection::Packet {
                payload: Some(Payload::Data(data[..count].to_vec())),
            })
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outgoing.close();
        Poll::Ready(Ok(()))
    }
}
