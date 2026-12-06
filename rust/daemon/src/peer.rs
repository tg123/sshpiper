use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::proto::plugin::{host_request::Operation, plugin_v2_client::PluginV2Client, *};

pub(crate) const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_VALUE: usize = 64 * 1024;
const MAX_STORE: usize = 4 * 1024 * 1024;
const MAX_KEYS: usize = 4096;

#[derive(Clone)]
pub enum Event {
    AuthFailed(AuthFailureEvent),
    CreateFailed(String),
    Started(ConnMeta),
    Closed(ConnMeta),
}

impl Event {
    pub(crate) fn callback(&self) -> &'static str {
        match self {
            Self::AuthFailed(_) => "auth.failed",
            Self::CreateFailed(_) => "pipe.create_failed",
            Self::Started(_) => "pipe.started",
            Self::Closed(_) => "pipe.closed",
        }
    }
}

// A subscriber cannot hold open a login, reorder its lifecycle events, or
// turn an accepted login into a denial by failing or timing out.
pub(crate) fn events(
    id: String,
    channel: Channel,
    tasks: &mut JoinSet<Result<()>>,
) -> mpsc::Sender<Event> {
    let (tx, mut rx) = mpsc::channel(256);
    tasks.spawn(async move {
        let mut peer = PluginV2Client::new(channel.clone());
        let mut client = ssh_piper_plugin_client::SshPiperPluginClient::new(channel);
        while let Some(event) = rx.recv().await {
            let deliver = async {
                match event {
                    Event::AuthFailed(event) => {
                        peer.auth_failed(event).await?;
                    }
                    Event::CreateFailed(from_addr) => {
                        client
                            .pipe_create_error_notice(PipeCreateErrorNoticeRequest {
                                from_addr,
                                error: "pipe setup failed".into(),
                            })
                            .await?;
                    }
                    Event::Started(meta) => {
                        client
                            .pipe_start_notice(PipeStartNoticeRequest { meta: Some(meta) })
                            .await?;
                    }
                    Event::Closed(meta) => {
                        client
                            .pipe_error_notice(PipeErrorNoticeRequest {
                                meta: Some(meta),
                                error: "pipe closed".into(),
                            })
                            .await?;
                    }
                }
                Ok::<_, tonic::Status>(())
            };
            if !matches!(timeout(RPC_TIMEOUT, deliver).await, Ok(Ok(()))) {
                tracing::warn!(plugin = id, "outcome notification failed");
            }
        }
        Ok(())
    });
    tx
}

pub(crate) fn validate(id: &str, reg: &Registration, previous: &[AcceptedPeer]) -> Result<()> {
    let mut accepted = HashSet::new();
    for callback in &reg.callbacks {
        ensure!(
            matches!(
                callback.as_str(),
                "connection.check"
                    | "auth.challenge"
                    | "route.lookup"
                    | "route.auth"
                    | "auth.failed"
                    | "pipe.create_failed"
                    | "pipe.started"
                    | "pipe.closed"
                    | "auth.banner"
            ),
            "unsupported callback {callback} for {id}"
        );
        ensure!(
            accepted.insert(callback.as_str()),
            "repeated callback {callback} for {id}"
        );
        if callback == "auth.banner" {
            if let Some(owner) = previous
                .iter()
                .find(|peer| peer.callbacks.contains(callback))
            {
                bail!(
                    "cannot register {callback} for {id}: already registered by {}",
                    owner.instance_id
                );
            }
        }
    }
    let router = accepted.contains("route.auth");
    ensure!(
        router == accepted.contains("route.lookup"),
        "{id} must register route.lookup and route.auth together"
    );
    let mut ops = HashSet::new();
    for op in &reg.route_operations {
        ensure!(
            router
                && matches!(
                    op.as_str(),
                    "NextAuthMethods"
                        | "NoneAuth"
                        | "PasswordAuth"
                        | "PublicKeyAuth"
                        | "KeyboardInteractiveAuth"
                        | "VerifyHostKey"
                        | "CreateConn"
                ),
            "invalid route.auth operation {op} for {id}"
        );
        ensure!(
            ops.insert(op.as_str()),
            "repeated route.auth operation {op} for {id}"
        );
    }
    ensure!(
        !router
            || [
                "NoneAuth",
                "PasswordAuth",
                "PublicKeyAuth",
                "KeyboardInteractiveAuth"
            ]
            .iter()
            .any(|op| ops.contains(op)),
        "route.auth for {id} has no authentication exchange"
    );
    let mut topics = HashSet::new();
    for topic in &reg.topics {
        validate_name(topic)?;
        ensure!(topics.insert(topic), "duplicate topic {topic} for {id}");
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 256,
        "name must be 1 to 256 bytes"
    );
    Ok(())
}

#[derive(Default)]
struct Values {
    bytes: usize,
    keys: HashMap<String, Vec<u8>>,
}

// Daemon-owned, not listener- or SSH-session-owned. Clones share storage.
#[derive(Default, Clone)]
pub struct GlobalContext(Arc<Mutex<Values>>);

impl GlobalContext {
    fn save(&self, entry: SharedValue) -> Result<()> {
        validate_name(&entry.key)?;
        ensure!(entry.value.len() <= MAX_VALUE, "value too large");
        let mut store = self.0.lock().map_err(|_| anyhow!("store unavailable"))?;
        let new_size = if let Some(old) = store.keys.get(&entry.key) {
            store.bytes - old.len() + entry.value.len()
        } else {
            ensure!(store.keys.len() < MAX_KEYS, "too many shared keys");
            store.bytes + entry.key.len() + entry.value.len()
        };
        ensure!(new_size <= MAX_STORE, "shared store full");
        store.keys.insert(entry.key, entry.value);
        store.bytes = new_size;
        Ok(())
    }

    fn load(&self, key: &str) -> Result<HostReply> {
        validate_name(key)?;
        let store = self.0.lock().map_err(|_| anyhow!("store unavailable"))?;
        Ok(match store.keys.get(key) {
            Some(value) => HostReply {
                found: true,
                value: value.clone(),
                ..Default::default()
            },
            None => HostReply::default(),
        })
    }
}

struct Subscriber {
    id: String,
    topics: HashSet<String>,
    queue: mpsc::Sender<PluginMessage>,
}

struct Bus {
    subscribers: Vec<Subscriber>,
    global: GlobalContext,
}

impl Bus {
    fn dispatch(&self, sender: &str, target: Option<&str>, msg: Publication) -> Result<()> {
        validate_name(&msg.topic)?;
        ensure!(msg.payload.len() <= MAX_VALUE, "message too large");
        let mut slots = Vec::new();
        for peer in &self.subscribers {
            if target.is_some_and(|id| id != peer.id) || !peer.topics.contains(&msg.topic) {
                continue;
            }
            slots.push(
                peer.queue
                    .try_reserve()
                    .context("subscriber queue unavailable")?,
            );
        }
        ensure!(
            target.is_none() || !slots.is_empty(),
            "unknown target or unsupported topic"
        );
        let event = PluginMessage {
            sender: sender.to_owned(),
            topic: msg.topic,
            payload: msg.payload,
        };
        for slot in slots {
            slot.send(event.clone());
        }
        Ok(())
    }

    fn apply(&self, sender: &str, operation: Operation) -> Result<HostReply> {
        match operation {
            Operation::Save(entry) => self.global.save(entry)?,
            Operation::Load(key) => return self.global.load(&key.key),
            Operation::Publish(msg) => self.dispatch(sender, None, msg)?,
            Operation::Send(send) => self.dispatch(
                sender,
                Some(&send.instance_id),
                send.message.context("missing message")?,
            )?,
            Operation::Ready(_) => bail!("duplicate host ready"),
        }
        Ok(HostReply::default())
    }
}

pub(crate) async fn start_bus(
    peers: Vec<(String, Channel, Registration)>,
    global: GlobalContext,
    tasks: &mut JoinSet<Result<()>>,
) -> Result<()> {
    let mut subscribers = Vec::new();
    for (id, channel, reg) in &peers {
        let (queue, mut rx) = mpsc::channel(32);
        subscribers.push(Subscriber {
            id: id.clone(),
            topics: reg.topics.iter().cloned().collect(),
            queue,
        });
        let mut client = PluginV2Client::new(channel.clone());
        let id = id.clone();
        tasks.spawn(async move {
            while let Some(message) = rx.recv().await {
                if !matches!(
                    timeout(RPC_TIMEOUT, client.deliver(message)).await,
                    Ok(Ok(_))
                ) {
                    tracing::warn!(plugin = id, "message delivery failed");
                }
            }
            Ok(())
        });
    }
    let bus = Arc::new(Bus {
        subscribers,
        global,
    });
    let mut startup = Vec::new();
    for (id, channel, reg) in peers {
        if !reg.host_stream {
            continue;
        }
        let bus = bus.clone();
        let (ready, started) = oneshot::channel();
        startup.push((id.clone(), started));
        tasks.spawn(async move {
            let (tx, rx) = mpsc::channel(1);
            let mut requests = PluginV2Client::new(channel)
                .host(ReceiverStream::new(rx))
                .await?
                .into_inner();
            let mut ready = Some(ready);
            while let Some(req) = requests.message().await? {
                let op = req.operation.context("missing host operation")?;
                let started = if matches!(op, Operation::Ready(_)) {
                    ready.take()
                } else {
                    None
                };
                let reply = if started.is_some() {
                    HostReply::default()
                } else {
                    bus.apply(&id, op).unwrap_or_else(|err| HostReply {
                        error: err.to_string(),
                        ..Default::default()
                    })
                };
                tx.send(reply).await?;
                if let Some(done) = started {
                    let _ = done.send(());
                }
            }
            bail!("plugin host stream for {id} closed")
        });
    }
    for (id, started) in startup {
        timeout(RPC_TIMEOUT, started)
            .await
            .with_context(|| format!("plugin {id} startup timed out"))?
            .with_context(|| format!("plugin {id} host startup failed"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_registrations_fail_before_dispatch() {
        for ids in [
            vec!["unknown"],
            vec!["route.lookup"],
            vec!["route.auth"],
            vec!["auth.challenge", "auth.challenge"],
            vec!["route.lookup", "route.auth"],
        ] {
            let reg = Registration {
                callbacks: ids.into_iter().map(str::to_owned).collect(),
                ..Default::default()
            };
            assert!(validate("example", &reg, &[]).is_err());
        }
        let listener_only = Registration {
            route_operations: vec!["CreateConn".into()],
            ..Default::default()
        };
        assert!(validate("observer", &listener_only, &[]).is_err());
    }

    #[test]
    fn aggregate_store_limit_is_atomic_and_shared_across_listener_buses() {
        let global = GlobalContext::default();
        let listener = || Bus {
            subscribers: Vec::new(),
            global: global.clone(),
        };
        let (one, two) = (listener(), listener());
        let save = |bus: &Bus, key: String, len| {
            bus.apply(
                "sender",
                Operation::Save(SharedValue {
                    key,
                    value: vec![1; len],
                }),
            )
        };
        for n in 0..63 {
            save(&one, n.to_string(), MAX_VALUE).unwrap();
        }
        save(&one, "last".into(), 1).unwrap();
        assert!(save(&two, "last".into(), MAX_VALUE).is_err());
        assert_eq!(two.global.load("last").unwrap().value, [1]);
        save(&two, "0".into(), 0).unwrap();
        save(&one, "last".into(), MAX_VALUE).unwrap();
        assert_eq!(two.global.load("last").unwrap().value.len(), MAX_VALUE);
    }
}
