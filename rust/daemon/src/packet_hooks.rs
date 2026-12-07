use std::{
    collections::HashMap,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Weak,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tonic::transport::Channel;

use crate::{
    peer::RPC_TIMEOUT,
    proto::plugin::{filter_result::Decision, plugin_v2_client::PluginV2Client, *},
};

const QUEUE_BYTES: usize = 4 << 20;
const QUEUE_MESSAGES: usize = 64;

#[derive(Clone, Debug)]
pub struct Grant {
    pub instance: String,
    callback: &'static str,
    direction: usize,
    types: Vec<u8>,
}

impl FromStr for Grant {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        let fields: Vec<_> = value.split(':').collect();
        let [instance, kind, direction, numbers] = fields.as_slice() else {
            bail!("packet-hook expects INSTANCE:filter|observe:up|down:TYPE[,TYPE...]")
        };
        ensure!(!instance.is_empty(), "missing packet hook instance");
        let callback = match *kind {
            "filter" => "packet.filter",
            "observe" => "packet.observe",
            _ => bail!("invalid packet hook kind"),
        };
        let direction = match *direction {
            "up" => 0,
            "down" => 1,
            _ => bail!("invalid packet direction"),
        };
        let types = numbers
            .split(',')
            .map(|s| -> Result<u8> {
                let n = s.parse()?;
                ensure!(
                    n >= 80,
                    "packet hooks only accept connection-layer message numbers"
                );
                Ok(n)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            instance: instance.to_string(),
            callback,
            direction,
            types,
        })
    }
}

type Mask = [[bool; 256]; 2];
type Tokens = [CancellationToken; 2];

pub struct PacketPeer {
    name: String,
    channel: Channel,
    filter: Mask,
    observe: Mask,
    budget: Arc<Semaphore>,
    pipes: Mutex<HashMap<String, Weak<Tokens>>>,
}

impl PacketPeer {
    pub(crate) fn instance(&self) -> &str {
        &self.name
    }
    pub(crate) fn new(
        name: &str,
        channel: Channel,
        reg: &Registration,
        grants: &[Grant],
    ) -> Result<Option<Arc<Self>>> {
        let mut masks = [[[false; 256]; 2]; 2];
        let mut any = false;
        for (i, callback) in ["packet.filter", "packet.observe"].into_iter().enumerate() {
            let mut granted = false;
            for grant in grants
                .iter()
                .filter(|g| g.instance == name && g.callback == callback)
            {
                for &n in &grant.types {
                    masks[i][grant.direction][usize::from(n)] = true;
                }
                granted = true;
            }
            ensure!(
                reg.callbacks.iter().any(|c| c == callback) == granted,
                "registration and operator grant for {name} {callback} do not match"
            );
            any |= granted;
        }
        let [filter, observe] = masks;
        Ok(any.then(|| {
            Arc::new(Self {
                name: name.into(),
                channel,
                filter,
                observe,
                budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
                pipes: Default::default(),
            })
        }))
    }

    pub(crate) fn detach(&self, req: DetachPacketHook) -> Result<()> {
        let index = match req.callback.as_str() {
            "packet.filter" if self.filter.iter().flatten().any(|b| *b) => 0,
            "packet.observe" if self.observe.iter().flatten().any(|b| *b) => 1,
            _ => bail!("packet hook not granted to this peer"),
        };
        let pipes = self.pipes.lock();
        let tokens = pipes
            .get(&req.pipe_id)
            .and_then(Weak::upgrade)
            .context("unknown pipe for this peer")?;
        tokens[index].cancel();
        Ok(())
    }
}

struct Queued {
    packet: PacketSample,
    gap: u64,
    _permit: OwnedSemaphorePermit,
}

struct Observer {
    tx: mpsc::Sender<Queued>,
    lost: Arc<AtomicU64>,
    ending: CancellationToken,
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.ending.cancel();
    }
}

impl Observer {
    fn offer(
        &self,
        budget: &Arc<Semaphore>,
        id: &str,
        origin: usize,
        sequence: u64,
        packet: &Bytes,
    ) {
        if let Ok(slot) = self.tx.try_reserve() {
            if let Ok(permit) = budget
                .clone()
                .try_acquire_many_owned((packet.len() + 128) as u32)
            {
                slot.send(Queued {
                    packet: sample(id, origin, sequence, packet),
                    gap: self.lost.swap(0, Ordering::AcqRel),
                    _permit: permit,
                });
                return;
            }
        }
        self.lost.fetch_add(1, Ordering::Relaxed);
    }

    fn start(peer: &PacketPeer, id: &str, user: &str, detached: CancellationToken) -> Self {
        let (tx, mut rx) = mpsc::channel::<Queued>(QUEUE_MESSAGES);
        let lost = Arc::new(AtomicU64::default());
        let remaining = lost.clone();
        let ending = CancellationToken::new();
        let closed = ending.clone();
        let (pipe, user, name) = (id.to_owned(), user.to_owned(), peer.name.clone());
        let mut client = PluginV2Client::new(peer.channel.clone());
        tokio::spawn(async move {
            let label = pipe.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let sent = finished.clone();
            let batches = async_stream::stream! {
                let mut pending = None;
                loop {
                    let first = tokio::select! {
                        biased;
                        _ = detached.cancelled() => None,
                        value = async { match pending.take() { Some(p) => Some(p), None => rx.recv().await } } => value,
                    };
                    let Some(first) = first else { break };
                    let gap = first.gap;
                    let mut packets = vec![first.packet];
                    let mut permits = vec![first._permit];
                    while packets.len() < 8 {
                        let Ok(next) = rx.try_recv() else { break };
                        if next.gap != 0 { pending = Some(next); break; }
                        packets.push(next.packet);
                        permits.push(next._permit);
                    }
                    yield PacketBatch { pipe_id: pipe.clone(), user_name: user.clone(), packets, lost_before: gap, finished: false };
                    drop(permits);
                }
                sent.store(true, Ordering::Release);
                yield PacketBatch { pipe_id: pipe, user_name: user, packets: Vec::new(), lost_before: remaining.load(Ordering::Acquire), finished: true };
            };
            let rpc = client.observe_packets(batches);
            tokio::pin!(rpc);
            let result = tokio::select! {
                result = &mut rpc => result,
                _ = closed.cancelled() => match tokio::time::timeout(RPC_TIMEOUT, rpc).await {
                    Ok(result) => result,
                    Err(_) => {
                        tracing::warn!(plugin = name, pipe = label, "packet recording incomplete: observer did not drain");
                        return;
                    }
                },
            };
            if let Err(status) = result {
                tracing::warn!(plugin = name, pipe = label, code = ?status.code(), "packet recording incomplete: observer stream failed");
            } else if !finished.load(Ordering::Acquire) {
                tracing::warn!(
                    plugin = name,
                    pipe = label,
                    "packet recording incomplete: observer closed early"
                );
            }
        });
        Self { tx, lost, ending }
    }
}

struct PipePeer {
    peer: Arc<PacketPeer>,
    tokens: Arc<Tokens>,
    observer: Option<Observer>,
}

pub struct PipeHooks {
    id: String,
    user: String,
    peers: Vec<PipePeer>,
    sequence: [u64; 2],
}

fn sample(id: &str, direction: usize, seq: u64, packet: &Bytes) -> PacketSample {
    PacketSample {
        pipe_id: id.to_owned(),
        direction: direction as i32,
        sequence: seq,
        unix_nanos: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .min(i64::MAX as u128) as i64,
        payload: packet.to_vec(),
    }
}

impl PipeHooks {
    pub fn new(peers: &[Arc<PacketPeer>], meta: &ConnMeta) -> Option<Self> {
        if peers.is_empty() {
            return None;
        }
        let peers = peers
            .iter()
            .map(|peer| {
                let tokens = Arc::new(Tokens::default());
                peer.pipes
                    .lock()
                    .insert(meta.uniq_id.clone(), Arc::downgrade(&tokens));
                PipePeer {
                    peer: peer.clone(),
                    tokens,
                    observer: None,
                }
            })
            .collect();
        Some(Self {
            id: meta.uniq_id.clone(),
            user: meta.user_name.clone(),
            peers,
            sequence: [0; 2],
        })
    }

    pub async fn passes(&self, origin: usize, packet: &Bytes) -> Result<bool> {
        for p in &self.peers {
            if !p.peer.filter[origin][usize::from(packet[0])] || p.tokens[0].is_cancelled() {
                continue;
            }
            let mut client = PluginV2Client::new(p.peer.channel.clone());
            let reply = tokio::time::timeout(
                RPC_TIMEOUT,
                client.filter_packet(sample(&self.id, origin, 0, packet)),
            )
            .await
            .context("packet filter timed out")?
            .map_err(|status| {
                anyhow::anyhow!("packet filter {} failed ({})", p.peer.name, status.code())
            })?
            .into_inner();
            if reply.detach {
                p.tokens[0].cancel();
            }
            match Decision::try_from(reply.decision)? {
                Decision::Pass => (),
                Decision::Drop => return Ok(false),
                Decision::Invalid => bail!("packet filter {} returned no decision", p.peer.name),
            }
        }
        Ok(true)
    }

    pub fn forwarded(&mut self, origin: usize, packet: &Bytes) {
        self.sequence[origin] += 1;
        for p in &mut self.peers {
            if !p.peer.observe[origin][usize::from(packet[0])] || p.tokens[1].is_cancelled() {
                continue;
            }
            let obs = p.observer.get_or_insert_with(|| {
                Observer::start(&p.peer, &self.id, &self.user, p.tokens[1].clone())
            });
            obs.offer(
                &p.peer.budget,
                &self.id,
                origin,
                self.sequence[origin],
                packet,
            );
        }
    }
}

impl Drop for PipeHooks {
    fn drop(&mut self) {
        for p in &self.peers {
            p.peer.pipes.lock().remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_pipes_share_one_byte_budget_and_report_trailing_loss() {
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let pair = || {
            let (tx, rx) = mpsc::channel(QUEUE_MESSAGES);
            (
                Observer {
                    tx,
                    lost: Default::default(),
                    ending: CancellationToken::new(),
                },
                rx,
            )
        };
        let (a, mut a_rx) = pair();
        let (b, b_rx) = pair();
        let data = Bytes::from(vec![94; 64 << 10]);
        let size = data.len() + 128;
        let count = QUEUE_BYTES / size;
        for i in 0..100 {
            [&a, &b][i % 2].offer(&budget, "pipe", 0, i as u64, &data);
        }
        assert_eq!(a_rx.len() + b_rx.len(), count);
        assert_eq!(budget.available_permits(), QUEUE_BYTES - count * size);
        let lost = a.lost.load(Ordering::Acquire);
        assert_eq!(lost + b.lost.load(Ordering::Acquire), 100 - count as u64);
        drop(a_rx.try_recv().unwrap());
        a.offer(&budget, "pipe", 0, 101, &data);
        let mut last = a_rx.try_recv().unwrap();
        while let Ok(next) = a_rx.try_recv() {
            last = next;
        }
        assert_eq!(last.gap, lost);
        assert_eq!(last.packet.sequence, 101);
    }
}
