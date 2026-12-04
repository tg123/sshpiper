use std::sync::Arc;

use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
    task::AbortHandle,
};

use crate::{transport::next_relay_packet, Error, Result, Transport};

enum Command {
    Send(Bytes, oneshot::Sender<Result<()>>),
    SendBatch(Vec<Bytes>, oneshot::Sender<Result<()>>),
    Rekey(oneshot::Sender<Result<()>>),
}

struct Lifetime(AbortHandle);

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Send half of a full-duplex transport. Clones share one ordered packet queue.
#[derive(Clone)]
pub struct PacketSender {
    commands: mpsc::Sender<Command>,
    _lifetime: Arc<Lifetime>,
}

impl PacketSender {
    /// Write and flush one payload. Cancelling the wait does not cancel the
    /// driver's write; a queued payload can still be delivered.
    pub async fn send(&self, packet: Bytes) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Send(packet, tx))
            .await
            .map_err(|_| Error::Disconnected)?;
        rx.await.map_err(|_| Error::Disconnected)?
    }

    /// Write an ordered batch and flush once, with the same completion and
    /// cancellation semantics as `send`. Batches are bounded like one packet.
    pub async fn send_batch(&self, packets: Vec<Bytes>) -> Result<()> {
        if packets.is_empty()
            || packets.len() > 8
            || packets
                .iter()
                .try_fold(0usize, |size, packet| {
                    size.checked_add(packet.len())
                        .filter(|size| *size <= crate::MAX_PACKET)
                })
                .is_none()
        {
            return Err(Error::Protocol("invalid packet batch size"));
        }
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::SendBatch(packets, tx))
            .await
            .map_err(|_| Error::Disconnected)?;
        rx.await.map_err(|_| Error::Disconnected)?
    }

    /// Request rekeying and wait for it to complete.
    pub async fn rekey(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Rekey(tx))
            .await
            .map_err(|_| Error::Disconnected)?;
        rx.await.map_err(|_| Error::Disconnected)?
    }
}

/// Receive half of a full-duplex transport. Dropping both halves closes the
/// stream and aborts its driver, including a driver blocked in key exchange.
pub struct PacketReceiver {
    incoming: mpsc::Receiver<Result<Bytes>>,
    _lifetime: Arc<Lifetime>,
}

impl PacketReceiver {
    /// Receive an opaque payload or the transport's terminal error. Unlike
    /// `Transport::recv`, this operation is cancellation-safe.
    pub async fn recv(&mut self) -> Result<Bytes> {
        self.incoming.recv().await.ok_or(Error::Disconnected)?
    }
}

pub(crate) fn spawn<S>(transport: Transport<S>) -> (PacketSender, PacketReceiver)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (commands, receiver) = mpsc::channel(8);
    let (incoming, packets) = mpsc::channel(8);
    let task = tokio::spawn(drive(transport, receiver, incoming));
    let lifetime = Arc::new(Lifetime(task.abort_handle()));
    (
        PacketSender {
            commands,
            _lifetime: lifetime.clone(),
        },
        PacketReceiver {
            incoming: packets,
            _lifetime: lifetime,
        },
    )
}

async fn drive<S>(
    transport: Transport<S>,
    commands: mpsc::Receiver<Command>,
    incoming: mpsc::Sender<Result<Bytes>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut delivery = None;
    if let Err(error) = run(transport, commands, &incoming, &mut delivery).await {
        // The socket and command waiters are gone before waiting on a slow reader.
        if let Some(packet) = delivery {
            let _ = incoming.send(Ok(packet)).await;
        }
        let _ = incoming.send(Err(error)).await;
    }
}

async fn run<S>(
    mut transport: Transport<S>,
    mut commands: mpsc::Receiver<Command>,
    incoming: &mpsc::Sender<Result<Bytes>>,
    delivery: &mut Option<Bytes>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    transport.ensure_usable()?;
    let mut commands_closed = false;
    loop {
        if transport.needs_rekey() {
            transport.rekey().await?;
        }
        tokio::select! {
            _ = incoming.closed() => return Ok(()),
            permit = incoming.reserve(), if delivery.is_some() => {
                permit.map_err(|_| Error::Disconnected)?
                    .send(Ok(delivery.take().expect("pending delivery")));
            }
            command = commands.recv(), if !commands_closed => {
                let Some(command) = command else {
                    commands_closed = true;
                    continue;
                };
                let (reply, result) = match command {
                    Command::Send(packet, reply) => (reply, transport.send(packet).await),
                    Command::SendBatch(packets, reply) => (reply, transport.send_batch(packets).await),
                    Command::Rekey(reply) => (reply, transport.rekey().await),
                };
                let terminal = result.as_ref().err().map(|error| Error::Driver(error.to_string()));
                // Cancelled send/rekey waiters do not cancel the wire operation.
                let _ = reply.send(result);
                if let Some(error) = terminal {
                    return Err(error);
                }
            }
            packet = next_relay_packet(&mut transport), if delivery.is_none() => {
                *delivery = transport.handle_packet(packet?).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::poll;
    use rand_core::OsRng;
    use ssh_key::{Algorithm, PrivateKey};
    use std::{io::ErrorKind, time::Duration};
    use tokio::{
        io::{duplex, join, AsyncWriteExt},
        time::timeout,
    };

    #[tokio::test]
    async fn failed_write_drains_pending_delivery_after_releasing_waiters() {
        timeout(Duration::from_secs(5), async {
            let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
            let trusted = key.public_key().clone();
            let (server_read, mut peer_write) = duplex(65536);
            let (peer_read, server_write) = duplex(65536);
            let (server, mut peer) = tokio::try_join!(
                Transport::accept(join(server_read, server_write), key),
                Transport::connect(join(peer_read, &mut peer_write), trusted)
            )
            .unwrap();
            let first = Bytes::from_static(b"\x5efirst");
            let last = Bytes::from_static(b"\x5elast");
            peer.send(first.clone()).await.unwrap();
            peer.send(last.clone()).await.unwrap();

            let (incoming, mut packets) = mpsc::channel(1);
            let (commands, receiver) = mpsc::channel(2);
            let driver = drive(server, receiver, incoming);
            tokio::pin!(driver);
            // Both packets are on the wire. Run until delivery of the second blocks.
            assert!(poll!(tokio::task::unconstrained(&mut driver)).is_pending());
            assert_eq!(packets.len(), 1);
            drop(peer);

            let (write, failed) = oneshot::channel();
            commands
                .try_send(Command::Send(first.clone(), write))
                .unwrap();
            let (rekey, queued) = oneshot::channel();
            commands.try_send(Command::Rekey(rekey)).unwrap();
            let checks = async {
                let error = failed.await.unwrap().unwrap_err();
                assert!(matches!(&error, Error::Io(e) if e.kind() == ErrorKind::BrokenPipe));
                assert!(queued.await.is_err());
                assert!(commands.is_closed());
                assert_eq!(
                    peer_write.write(b"x").await.unwrap_err().kind(),
                    ErrorKind::BrokenPipe
                );
                assert_eq!(packets.recv().await.unwrap().unwrap(), first);
                assert_eq!(packets.recv().await.unwrap().unwrap(), last);
                assert!(matches!(
                    packets.recv().await.unwrap(),
                    Err(Error::Driver(message)) if message == error.to_string()
                ));
                assert!(packets.recv().await.is_none());
            };
            tokio::join!(driver, checks);
        })
        .await
        .unwrap();
    }
}
