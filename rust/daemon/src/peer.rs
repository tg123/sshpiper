use std::{
    collections::{HashMap, HashSet, VecDeque},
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

use crate::admin::ActiveSessions;
use crate::proto::plugin::{host_request::Operation, plugin_v2_client::PluginV2Client, *};

pub(crate) const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_VALUE: usize = 64 * 1024;
const MAX_STORE: usize = 4 * 1024 * 1024;
const MAX_KEYS: usize = 4096;
const OUTCOME_CAPACITY: usize = 256;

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

#[derive(Default)]
struct Pending {
    queue: VecDeque<Event>,
    gap: Option<OutcomeGap>,
}

impl Pending {
    fn push(&mut self, event: &Event) {
        if self.gap.is_none() && self.queue.len() < OUTCOME_CAPACITY {
            self.queue.push_back(event.clone());
            return;
        }
        // Once a gap opens, fold the entire suffix until the worker takes it:
        // no later incremental update can overtake its recovery.
        let gap = self.gap.get_or_insert_with(OutcomeGap::default);
        let (counter, source) = match event {
            Event::Started(_) => (&mut gap.started, None),
            Event::Closed(_) => (&mut gap.closed, None),
            Event::CreateFailed(source) => (&mut gap.create_failed, Some(source.as_str())),
            Event::AuthFailed(failure) => (
                &mut gap.auth_failed,
                failure.meta.as_ref().map(|m| m.from_addr.as_str()),
            ),
        };
        *counter = counter.saturating_add(1);
        if matches!(event, Event::AuthFailed(_) | Event::CreateFailed(_)) {
            if let Some(addr) = source.and_then(|s| s.parse::<std::net::SocketAddr>().ok()) {
                let ip = addr.ip().to_string();
                if gap.failures_by_ip.len() < OUTCOME_CAPACITY
                    || gap.failures_by_ip.contains_key(&ip)
                {
                    let count = gap.failures_by_ip.entry(ip).or_default();
                    *count = count.saturating_add(1);
                    return;
                }
                // Retain lower bounds for frequent sources, not just the
                // first 256 IPs. Never charge an unidentified failure to an IP.
                gap.failures_by_ip.retain(|_, count| {
                    *count -= 1;
                    *count != 0
                });
                gap.unattributed_failures = gap
                    .unattributed_failures
                    .saturating_add(OUTCOME_CAPACITY as u64);
            }
            gap.unattributed_failures = gap.unattributed_failures.saturating_add(1);
        }
    }

    fn pop(&mut self) -> Option<Delivery> {
        self.queue
            .pop_front()
            .map(Delivery::Event)
            .or_else(|| self.gap.take().map(Delivery::Gap))
    }
}

enum Delivery {
    Event(Event),
    Gap(OutcomeGap),
}

impl Delivery {
    async fn send(
        self,
        id: &str,
        peer: &mut PluginV2Client<Channel>,
        client: &mut crate::plugin::Client,
        active: Option<&ActiveSessions>,
    ) -> Result<(), tonic::Status> {
        match self {
            Self::Event(Event::AuthFailed(event)) => {
                peer.auth_failed(event).await?;
            }
            Self::Event(Event::CreateFailed(from_addr)) => {
                client
                    .pipe_create_error_notice(PipeCreateErrorNoticeRequest {
                        from_addr,
                        error: "pipe setup failed".into(),
                    })
                    .await?;
            }
            Self::Event(Event::Started(meta)) => {
                client
                    .pipe_start_notice(PipeStartNoticeRequest { meta: Some(meta) })
                    .await?;
            }
            Self::Event(Event::Closed(meta)) => {
                client
                    .pipe_error_notice(PipeErrorNoticeRequest {
                        meta: Some(meta),
                        error: "pipe closed".into(),
                    })
                    .await?;
            }
            Self::Gap(gap) => {
                let inventory = active
                    .filter(|_| gap.started != 0 || gap.closed != 0)
                    .cloned();
                tracing::warn!(
                    plugin = id,
                    auth_failed = gap.auth_failed,
                    create_failed = gap.create_failed,
                    started = gap.started,
                    closed = gap.closed,
                    unattributed = gap.unattributed_failures,
                    "recovering subscriber outcome gap"
                );
                let stream = async_stream::stream! {
                    use outcome_recovery::Item;
                    yield OutcomeRecovery { item: Some(Item::Gap(gap)) };
                    if let Some(active) = inventory {
                        let mut after = String::new();
                        while let Some(meta) = active.next_after(&after) {
                            after.clone_from(&meta.uniq_id);
                            yield OutcomeRecovery { item: Some(Item::OpenPipe(meta)) };
                        }
                    }
                };
                peer.recover(stream).await?;
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Events {
    pending: Arc<parking_lot::Mutex<Pending>>,
    wake: mpsc::Sender<()>,
}

impl Events {
    pub(crate) fn push(&self, event: &Event) {
        self.pending.lock().push(event);
        // One wakeup is enough: the worker drains and checks under the lock.
        let _ = self.wake.try_send(());
    }
}

pub(crate) fn events(
    id: String,
    channel: Channel,
    active: Option<ActiveSessions>,
    tasks: &mut JoinSet<Result<()>>,
) -> Events {
    let (wake, mut rx) = mpsc::channel(1);
    let pending = Arc::new(parking_lot::Mutex::new(Pending::default()));
    let events = Events {
        pending: pending.clone(),
        wake,
    };
    tasks.spawn(async move {
        let mut peer = PluginV2Client::new(channel.clone());
        let mut client = ssh_piper_plugin_client::SshPiperPluginClient::new(channel);
        while rx.recv().await.is_some() {
            loop {
                let delivery = pending.lock().pop();
                let Some(delivery) = delivery else { break };
                // The Go callback may ignore cancellation. This worker, not
                // the login, must wait for its acknowledgement before the next.
                let rpc = delivery.send(&id, &mut peer, &mut client, active.as_ref());
                tokio::pin!(rpc);
                let result = match timeout(RPC_TIMEOUT, &mut rpc).await {
                    Ok(result) => result,
                    Err(_) => {
                        tracing::warn!(plugin = id, "outcome callback still running; waiting for acknowledgement");
                        rpc.await
                    }
                };
                if let Err(error) = result {
                    tracing::warn!(plugin = id, code = ?error.code(), "outcome notification failed");
                }
            }
        }
        Ok(())
    });
    events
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
                    | "packet.filter"
                    | "packet.observe"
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
    packet_peers: Vec<Arc<crate::packet_hooks::PacketPeer>>,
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
            Operation::Detach(req) => self
                .packet_peers
                .iter()
                .find(|p| p.instance() == sender)
                .context("no packet hooks for sender")?
                .detach(req)?,
        }
        Ok(HostReply::default())
    }
}

pub(crate) async fn start_bus(
    peers: Vec<(String, Channel, Registration)>,
    global: GlobalContext,
    packet_peers: Vec<Arc<crate::packet_hooks::PacketPeer>>,
    tasks: &mut JoinSet<Result<()>>,
) -> Result<()> {
    let mut subscribers = Vec::new();
    let mut hosts = Vec::new();
    for (id, channel, reg) in peers {
        let (queue, mut rx) = mpsc::channel(32);
        subscribers.push(Subscriber {
            id: id.clone(),
            topics: reg.topics.iter().cloned().collect(),
            queue,
        });
        let mut client = PluginV2Client::new(channel.clone());
        let initialized = reg.host_stream.then(|| {
            let (ready, initialized) = oneshot::channel();
            hosts.push((id.clone(), channel, ready));
            initialized
        });
        tasks.spawn(async move {
            if let Some(initialized) = initialized {
                initialized.await?;
            }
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
        packet_peers,
    });
    let mut startup = Vec::new();
    for (id, channel, initialized) in hosts {
        let bus = bus.clone();
        let (ready, started) = oneshot::channel();
        startup.push((id.clone(), started));
        tasks.spawn(async move {
            let (tx, rx) = mpsc::channel(1);
            let mut requests = PluginV2Client::new(channel)
                .host(ReceiverStream::new(rx))
                .await?
                .into_inner();
            let mut ready = Some((ready, initialized));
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
                if let Some((done, initialized)) = started {
                    let _ = initialized.send(());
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
    fn overflow_is_a_bounded_ordered_suffix_with_failure_lower_bounds() {
        let mut pending = Pending::default();
        for _ in 0..OUTCOME_CAPACITY {
            pending.push(&Event::Started(ConnMeta::default()));
        }
        pending.push(&Event::Closed(ConnMeta::default()));
        assert!(matches!(
            pending.pop(),
            Some(Delivery::Event(Event::Started(_)))
        ));
        for i in 0..=OUTCOME_CAPACITY {
            pending.push(&Event::CreateFailed(format!("[2001:db8::{i:x}]:22")));
        }
        for port in [1, 2] {
            pending.push(&Event::AuthFailed(AuthFailureEvent {
                meta: Some(ConnMeta {
                    from_addr: format!("127.0.0.1:{port}"),
                    ..Default::default()
                }),
                ..Default::default()
            }));
        }
        for _ in 1..OUTCOME_CAPACITY {
            assert!(matches!(
                pending.pop(),
                Some(Delivery::Event(Event::Started(_)))
            ));
        }
        let Some(Delivery::Gap(gap)) = pending.pop() else {
            panic!("missing recovery")
        };
        assert_eq!(gap.closed, 1);
        assert_eq!(gap.create_failed, OUTCOME_CAPACITY as u64 + 1);
        assert_eq!(gap.auth_failed, 2);
        assert_eq!(gap.failures_by_ip["127.0.0.1"], 2);
        assert_eq!(gap.unattributed_failures, OUTCOME_CAPACITY as u64 + 1);
        pending.push(&Event::Closed(ConnMeta::default()));
        assert!(matches!(
            pending.pop(),
            Some(Delivery::Event(Event::Closed(_)))
        ));
        assert!(pending.pop().is_none());
    }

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
            packet_peers: Vec::new(),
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
