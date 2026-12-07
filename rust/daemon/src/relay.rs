use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Instant,
};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use sshpiper_transport::{
    wire::{string, Reader},
    PacketSender,
};
use tokio::{sync::mpsc, task::JoinSet};

use crate::{
    admin::{timestamp, LiveSession},
    auth::Authenticated,
    config::Config,
    packet_hooks::PipeHooks,
    proto::admin::{session_frame::Frame, AsciicastEvent, AsciicastHeader, SessionFrame},
    typepolicy::TypePolicy,
};

const BUFFER_LIMIT: usize = 4 * 1024 * 1024;
const CHANNEL_LIMIT: usize = 65536;

struct Outbound {
    packet: Bytes,
    // Locally generated replies and injected environment are not peer traffic.
    forwarded: bool,
}

impl Outbound {
    fn local(packet: Bytes) -> Self {
        Self {
            packet,
            forwarded: false,
        }
    }
    fn forwarded(packet: Bytes) -> Self {
        Self {
            packet,
            forwarded: true,
        }
    }
    fn selected(self, origin: usize, hooks: &mut Option<PipeHooks>) -> Bytes {
        if self.forwarded {
            if let Some(hooks) = hooks {
                hooks.forwarded(origin, &self.packet);
            }
        }
        self.packet
    }
}

struct Terminal {
    client_id: u32,
    width: u32,
    height: u32,
    env: HashMap<String, String>,
    started: Option<Instant>,
}

struct Policy {
    config: Arc<Config>,
    live: Arc<LiveSession>,
    env: BTreeMap<String, String>,
    client_ids: HashSet<u32>,
    pending_sessions: HashSet<u32>,
    channels: HashMap<u32, Terminal>,
    globals: [VecDeque<Option<Bytes>>; 2],
    channel_policy: TypePolicy,
    global_request_policy: TypePolicy,
}

impl Policy {
    fn new(config: Arc<Config>, session: &Authenticated, live: Arc<LiveSession>) -> Result<Self> {
        let mut env = BTreeMap::new();
        for entry in &config.inject_env {
            let (key, value) = entry.split_once('=').context("invalid inject-env")?;
            env.insert(key.to_owned(), value.to_owned());
        }
        env.extend(session.env.clone());
        Ok(Self {
            channel_policy: config.channel_policy()?,
            global_request_policy: config.global_request_policy()?,
            config,
            live,
            env,
            client_ids: HashSet::new(),
            pending_sessions: HashSet::new(),
            channels: HashMap::new(),
            globals: [VecDeque::new(), VecDeque::new()],
        })
    }

    fn event(live: &LiveSession, terminal: &mut Terminal, kind: &str, data: &[u8]) -> Result<()> {
        let Some(started) = terminal.started else {
            return Ok(());
        };
        let time = started.elapsed().as_secs_f64();
        live.publish(SessionFrame {
            frame: Some(Frame::Event(AsciicastEvent {
                time,
                kind: kind.to_owned(),
                data: data.to_vec(),
                channel_id: terminal.client_id,
            })),
        });
        Ok(())
    }

    fn drain_globals(&mut self, origin: usize, output: &mut [VecDeque<Outbound>; 2]) {
        while self.globals[origin].front().is_some_and(Option::is_some) {
            if let Some(Some(packet)) = self.globals[origin].pop_front() {
                output[origin].push_back(Outbound::local(packet));
            }
        }
    }

    // Recordings attribute upstream output by client channel id, so a client must
    // not reuse an id until the upstream has closed the channel.
    fn reserve_client_id(&mut self, client_id: u32) -> Result<()> {
        if self.client_ids.len() >= CHANNEL_LIMIT {
            bail!("too many SSH channels");
        }
        if !self.client_ids.insert(client_id) {
            bail!("SSH channel id {client_id} is already in use");
        }
        Ok(())
    }

    async fn receive(
        &mut self,
        hooks: Option<&PipeHooks>,
        origin: usize,
        packet: Bytes,
        output: &mut [VecDeque<Outbound>; 2],
    ) -> Result<()> {
        if let Some(hooks) = hooks {
            let pass = tokio::select! {
                biased;
                _ = self.live.cancel.cancelled() => return Ok(()),
                result = hooks.passes(origin, &packet) => result?,
            };
            if !pass {
                return Ok(());
            }
        }
        self.handle(origin, packet, output)
    }

    fn handle(
        &mut self,
        origin: usize,
        packet: Bytes,
        output: &mut [VecDeque<Outbound>; 2],
    ) -> Result<()> {
        let destination = 1 - origin;
        let mut reader = Reader(&packet[1..]);
        match packet[0] {
            192 if self.config.reply_ping => {
                let data = reader.string()?;
                reader.end()?;
                let mut pong = vec![193];
                string(&mut pong, data);
                output[origin].push_back(Outbound::local(pong.into()));
                return Ok(());
            }
            80 => {
                let kind = reader.text()?;
                let want_reply = reader.boolean()?;
                let blocked = (origin == 0 && self.global_request_policy.blocked(kind))
                    || (origin == 1
                        && self.config.drop_hostkeys_message
                        && kind == "hostkeys-00@openssh.com");
                if want_reply {
                    if self.globals[origin].len() >= 1024 {
                        bail!("too many outstanding global requests");
                    }
                    self.globals[origin].push_back(blocked.then(|| Bytes::from_static(&[82])));
                    self.drain_globals(origin, output);
                }
                if blocked {
                    return Ok(());
                }
            }
            81 | 82 => {
                if self.globals[destination].pop_front() != Some(None) {
                    bail!("unsolicited SSH global reply");
                }
                output[destination].push_back(Outbound::forwarded(packet));
                self.drain_globals(destination, output);
                return Ok(());
            }
            90 if origin == 0 => {
                let kind = reader.text()?;
                let client_id = reader.uint()?;
                if self.channel_policy.blocked(kind) {
                    let mut reply = vec![92];
                    reply.extend_from_slice(&client_id.to_be_bytes());
                    reply.extend_from_slice(&1_u32.to_be_bytes());
                    string(&mut reply, b"channel type is not allowed");
                    string(&mut reply, b"");
                    output[0].push_back(Outbound::local(reply.into()));
                    return Ok(());
                }
                self.reserve_client_id(client_id)?;
                if kind == "session" {
                    if self.channels.len() + self.pending_sessions.len() >= 32768 {
                        bail!("too many SSH session channels");
                    }
                    self.pending_sessions.insert(client_id);
                }
            }
            91 if origin == 0 => {
                reader.uint()?;
                let client_id = reader.uint()?;
                self.reserve_client_id(client_id)?;
            }
            91 if origin == 1 => {
                let client_id = reader.uint()?;
                let server_id = reader.uint()?;
                if self.pending_sessions.remove(&client_id) {
                    self.channels.insert(
                        server_id,
                        Terminal {
                            client_id,
                            width: 80,
                            height: 24,
                            env: HashMap::new(),
                            started: None,
                        },
                    );
                }
            }
            92 if origin == 1 => {
                let client_id = reader.uint()?;
                self.pending_sessions.remove(&client_id);
                self.client_ids.remove(&client_id);
            }
            97 => {
                let recipient = reader.uint()?;
                let server_id = if origin == 0 {
                    Some(recipient)
                } else {
                    self.client_ids.remove(&recipient);
                    self.channels.iter().find_map(|(server, channel)| {
                        (channel.client_id == recipient).then_some(*server)
                    })
                };
                if let Some(server_id) = server_id {
                    if let Some(channel) = self.channels.remove(&server_id) {
                        self.live.close_channel(channel.client_id);
                    }
                }
            }
            94 if origin == 1 => {
                let client_id = reader.uint()?;
                let data = reader.string()?;
                reader.end()?;
                if let Some(channel) = self
                    .channels
                    .values_mut()
                    .find(|channel| channel.client_id == client_id)
                {
                    Self::event(&self.live, channel, "o", data)?;
                }
            }
            98 if origin == 0 => {
                let server_id = reader.uint()?;
                let kind = reader.text()?;
                reader.boolean()?;
                if ["shell", "exec", "subsystem"].contains(&kind) {
                    // A request sent before the open is confirmed would bypass recording.
                    if !self.channels.contains_key(&server_id) {
                        bail!("SSH {kind} request for an unconfirmed session channel");
                    }
                    for (key, value) in &self.env {
                        let mut env = vec![98];
                        env.extend_from_slice(&server_id.to_be_bytes());
                        string(&mut env, b"env");
                        env.push(0);
                        string(&mut env, key.as_bytes());
                        string(&mut env, value.as_bytes());
                        output[1].push_back(Outbound::local(env.into()));
                    }
                }
                if let Some(channel) = self.channels.get_mut(&server_id) {
                    match kind {
                        "pty-req" => {
                            channel.env.insert("TERM".into(), reader.text()?.to_owned());
                            channel.width = reader.uint()?;
                            channel.height = reader.uint()?;
                        }
                        "env" => {
                            channel
                                .env
                                .insert(reader.text()?.to_owned(), reader.text()?.to_owned());
                        }
                        "window-change" => {
                            channel.width = reader.uint()?;
                            channel.height = reader.uint()?;
                            let size = format!("{}x{}", channel.width, channel.height);
                            Self::event(&self.live, channel, "r", size.as_bytes())?;
                        }
                        "shell" | "exec" if channel.started.is_none() => {
                            let header = AsciicastHeader {
                                width: i32::try_from(channel.width)?,
                                height: i32::try_from(channel.height)?,
                                timestamp: timestamp(),
                                env: channel.env.clone(),
                                channel_id: channel.client_id,
                            };
                            channel.started = Some(Instant::now());
                            self.live.publish(SessionFrame {
                                frame: Some(Frame::Header(header)),
                            });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        output[destination].push_back(Outbound::forwarded(packet));
        Ok(())
    }
}

async fn writer(mut packets: mpsc::Receiver<Bytes>, sender: PacketSender) -> Result<()> {
    let mut pending = None;
    loop {
        let packet = match pending.take() {
            Some(packet) => packet,
            None => match packets.recv().await {
                Some(packet) => packet,
                None => return Ok(()),
            },
        };
        let Ok(second) = packets.try_recv() else {
            sender.send(packet).await?;
            continue;
        };
        let mut size = packet.len() + second.len();
        if size > sshpiper_transport::MAX_PACKET {
            pending = Some(second);
            sender.send(packet).await?;
            continue;
        }
        let mut batch = vec![packet, second];
        while batch.len() < 8 {
            let Ok(packet) = packets.try_recv() else {
                break;
            };
            if size + packet.len() > sshpiper_transport::MAX_PACKET {
                pending = Some(packet);
                break;
            }
            size += packet.len();
            batch.push(packet);
        }
        sender.send_batch(batch).await?;
    }
}

pub async fn relay(
    session: Authenticated,
    config: Arc<Config>,
    mut hooks: Option<PipeHooks>,
    live: Arc<LiveSession>,
) -> Result<()> {
    let mut policy = Policy::new(config, &session, live.clone())?;
    let (down_tx, mut down_rx) = session.downstream.split();
    let (up_tx, mut up_rx) = session.upstream.split();
    let (down_queue, down_packets) = mpsc::channel(8);
    let (up_queue, up_packets) = mpsc::channel(8);
    let mut writers = JoinSet::new();
    let writer_tasks = [
        writers.spawn(async move { (0, writer(down_packets, down_tx).await) }),
        writers.spawn(async move { (1, writer(up_packets, up_tx).await) }),
    ];
    let mut output: [VecDeque<Outbound>; 2] = [VecDeque::new(), VecDeque::new()];
    async {
        let mut closing = None;
        let (closed, error) = loop {
            let sizes: [usize; 2] = std::array::from_fn(|index| output[index].iter().map(|p| p.packet.len()).sum());
            if sizes.iter().any(|size| *size > BUFFER_LIMIT + sshpiper_transport::MAX_PACKET) {
                bail!("relay policy output exceeds buffering limit");
            }
            tokio::select! {
                _ = live.cancel.cancelled() => return Ok(()),
                result = writers.join_next() => {
                    let (origin, result) = result.context("relay writers stopped")??;
                    let error = result.err().context("relay writer stopped unexpectedly")?;
                    if closing.is_some_and(|closed| closed != origin) {
                        return Err(error);
                    }
                    tracing::debug!(origin, %error, "relay writer stopped; draining received packets");
                    closing = Some(origin);
                    output[origin].clear();
                }
                packet = down_rx.recv(), if closing.is_none_or(|origin| origin == 0) && sizes.iter().all(|size| *size < BUFFER_LIMIT) => match packet {
                    Ok(packet) => policy.receive(hooks.as_ref(), 0, packet, &mut output).await?,
                    Err(error) => break (0, error),
                },
                packet = up_rx.recv(), if closing.is_none_or(|origin| origin == 1) && sizes.iter().all(|size| *size < BUFFER_LIMIT) => match packet {
                    Ok(packet) => policy.receive(hooks.as_ref(), 1, packet, &mut output).await?,
                    Err(error) => break (1, error),
                },
                permit = down_queue.reserve(), if !output[0].is_empty() => match permit {
                    Ok(permit) => permit.send(output[0].pop_front().context("missing downstream packet")?.selected(1, &mut hooks)),
                    Err(error) => {
                        if closing == Some(1) { return Err(error.into()); }
                        closing = Some(0);
                    }
                },
                permit = up_queue.reserve(), if !output[1].is_empty() => match permit {
                    Ok(permit) => permit.send(output[1].pop_front().context("missing upstream packet")?.selected(0, &mut hooks)),
                    Err(error) => {
                        if closing == Some(0) { return Err(error.into()); }
                        closing = Some(1);
                    }
                },
            }
            if let Some(origin) = closing {
                output[origin].clear();
            }
        };
        // A read can observe EOF while the other writer still owns final data
        // or exit-status packets. Flush that direction before dropping it.
        writer_tasks[closed].abort();
        let destination = 1 - closed;
        let queues = [down_queue, up_queue];
        let queue = queues[destination].clone();
        drop(queues);
        let drain = async {
            while let Some(packet) = output[destination].pop_front() {
                queue.reserve().await?.send(packet.selected(closed, &mut hooks));
            }
            drop(queue);
            while let Some(result) = writers.join_next().await {
                match result {
                    Ok((origin, result)) if origin == destination => result?,
                    Ok(_) => {}
                    Err(error) if error.is_cancelled() && error.id() == writer_tasks[closed].id() => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok::<(), anyhow::Error>(())
        };
        tokio::pin!(drain);
        let surviving_rx = if destination == 0 { &mut down_rx } else { &mut up_rx };
        loop {
            tokio::select! {
                _ = live.cancel.cancelled() => return Ok(()),
                result = &mut drain => {
                    result.context("flushing final relay packets")?;
                    return Err(error.into());
                },
                packet = surviving_rx.recv() => { packet?; }
            }
        }
    }.await
}
