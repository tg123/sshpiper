use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use rand_core::OsRng;
use ssh_key::{Algorithm, PrivateKey};
use sshpiper_transport::{
    relay, Error, HostIdentity, MlDsa44Ed25519PrivateKey, Transport, VerifyingKey, MAX_PACKET,
    MLDSA44_ED25519,
};
use tokio::io::{duplex, AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::timeout;

async fn pair() -> (Transport<DuplexStream>, Transport<DuplexStream>) {
    pair_with_capacity(MAX_PACKET * 2).await
}

async fn pair_with_capacity(capacity: usize) -> (Transport<DuplexStream>, Transport<DuplexStream>) {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let trusted = key.public_key().clone();
    let (left, right) = duplex(capacity);
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            Transport::accept(left, key),
            Transport::connect(right, trusted)
        )
    })
    .await
    .unwrap()
    .unwrap()
}

struct CountWrites {
    stream: DuplexStream,
    writes: Arc<AtomicUsize>,
}

impl AsyncRead for CountWrites {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountWrites {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn batching_reduces_writes_without_delaying_single_packets() {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let trusted = key.public_key().clone();
    let (left, right) = duplex(MAX_PACKET * 2);
    let writes = Arc::new(AtomicUsize::new(0));
    let (server, mut client) = tokio::try_join!(
        Transport::accept(
            CountWrites {
                stream: left,
                writes: writes.clone()
            },
            key
        ),
        Transport::connect(right, trusted),
    )
    .unwrap();
    let (tx, _rx) = server.split();
    let payload = Bytes::from(vec![200; 4096]);
    writes.store(0, Ordering::Relaxed);
    for _ in 0..8 {
        tx.send(payload.clone()).await.unwrap();
        assert_eq!(client.recv().await.unwrap(), payload);
    }
    assert_eq!(writes.load(Ordering::Relaxed), 8);
    writes.store(0, Ordering::Relaxed);
    tx.send_batch(vec![payload.clone(); 8]).await.unwrap();
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    for _ in 0..8 {
        assert_eq!(client.recv().await.unwrap(), payload);
    }
}

#[tokio::test]
async fn batches_preserve_order_through_duplex_backpressure_and_rekeys() {
    timeout(Duration::from_secs(20), async {
        let (server, client) = pair_with_capacity(64).await;
        let (server_tx, mut server_rx) = server.split();
        let (client_tx, mut client_rx) = client.split();
        let batch: Vec<_> = (0..8u8)
            .map(|index| {
                let mut packet = vec![index; 32768];
                packet[0] = 200;
                Bytes::from(packet)
            })
            .collect();
        for _ in 0..3 {
            tokio::try_join!(
                server_tx.send_batch(batch.clone()),
                client_tx.send_batch(batch.clone()),
            )
            .unwrap();
            for packet in &batch {
                assert_eq!(server_rx.recv().await.unwrap(), *packet);
                assert_eq!(client_rx.recv().await.unwrap(), *packet);
            }
            tokio::try_join!(server_tx.send_batch(batch.clone()), client_tx.rekey(),).unwrap();
            for packet in &batch {
                assert_eq!(client_rx.recv().await.unwrap(), *packet);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_batch_waiter_does_not_cancel_queued_packets() {
    timeout(Duration::from_secs(10), async {
        let (server, mut client) = pair_with_capacity(64).await;
        let (tx, _rx) = server.split();
        let batch = vec![Bytes::from(vec![200; 32768]); 4];
        assert!(
            timeout(Duration::from_millis(10), tx.send_batch(batch.clone()))
                .await
                .is_err()
        );
        for packet in batch {
            assert_eq!(client.recv().await.unwrap(), packet);
        }
        let marker = Bytes::from_static(&[200, 9]);
        let (sent, received) = tokio::join!(tx.send(marker.clone()), client.recv());
        sent.unwrap();
        assert_eq!(received.unwrap(), marker);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn batches_reject_excess_size_and_transport_injection() {
    let (server, mut client) = pair().await;
    let (tx, mut rx) = server.split();
    for batch in [
        vec![],
        vec![Bytes::from_static(&[200]); 9],
        vec![Bytes::from(vec![200; MAX_PACKET + 1])],
        vec![Bytes::from(vec![200; MAX_PACKET / 2 + 1]); 2],
    ] {
        assert!(matches!(
            tx.send_batch(batch).await,
            Err(Error::Protocol("invalid packet batch size"))
        ));
    }
    tx.send(Bytes::from_static(&[200])).await.unwrap();
    assert_eq!(client.recv().await.unwrap().as_ref(), &[200]);
    assert!(matches!(
        tx.send_batch(vec![Bytes::from_static(&[200]), Bytes::from_static(&[20])])
            .await,
        Err(Error::Protocol(_))
    ));
    assert!(matches!(rx.recv().await, Err(Error::Driver(_))));
    assert!(
        client.recv().await.is_err(),
        "invalid batch partially reached peer"
    );
}

#[tokio::test]
async fn full_duplex_drivers_do_not_deadlock_small_io_buffers() {
    timeout(Duration::from_secs(10), async {
        let (server, client) = pair_with_capacity(64).await;
        let (server_tx, mut server_rx) = server.split();
        let (client_tx, mut client_rx) = client.split();
        let payload = Bytes::from(vec![200; 32768]);
        tokio::try_join!(
            server_tx.send(payload.clone()),
            client_tx.send(payload.clone())
        )
        .unwrap();
        assert_eq!(server_rx.recv().await.unwrap(), payload);
        assert_eq!(client_rx.recv().await.unwrap(), payload);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_preserves_opaque_messages_and_terminates_each_rekey_locally() {
    timeout(Duration::from_secs(10), async {
        let (downstream, client) = pair_with_capacity(512).await;
        let (server, upstream) = pair_with_capacity(512).await;
        let (client_tx, mut client_rx) = client.split();
        let (server_tx, mut server_rx) = server.split();
        let task = tokio::spawn(relay(downstream, upstream));
        for _ in 0..3 {
            tokio::try_join!(client_tx.rekey(), server_tx.rekey()).unwrap();
            let mut opaque_channel = vec![90];
            opaque_channel.extend_from_slice(b"\0\0\0\x11vendor@example.io");
            opaque_channel.extend_from_slice(&[0xab; 32768]);
            let payload = Bytes::from(opaque_channel);
            tokio::try_join!(
                client_tx.send(payload.clone()),
                server_tx.send(payload.clone())
            )
            .unwrap();
            assert_eq!(server_rx.recv().await.unwrap(), payload);
            assert_eq!(client_rx.recv().await.unwrap(), payload);
        }
        drop((client_tx, client_rx));
        drop((server_tx, server_rx));
        assert!(task.await.unwrap().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_a_driver_receive_preserves_connection() {
    let (server, client) = pair().await;
    let (_server_tx, mut server_rx) = server.split();
    let (client_tx, _client_rx) = client.split();
    assert!(timeout(Duration::from_millis(10), server_rx.recv())
        .await
        .is_err());
    client_tx
        .send(Bytes::from_static(b"\x5estill connected"))
        .await
        .unwrap();
    assert_eq!(server_rx.recv().await.unwrap(), b"\x5estill connected"[..]);
}

#[tokio::test]
async fn dropping_driver_halves_closes_peer() {
    let (server, mut client) = pair().await;
    let halves = server.split();
    drop(halves);
    assert!(timeout(Duration::from_secs(5), client.recv())
        .await
        .unwrap()
        .is_err());
}

#[tokio::test]
async fn driver_errors_reach_both_halves() {
    let (server, _client) = pair().await;
    let (tx, mut rx) = server.split();
    assert!(matches!(
        tx.send(Bytes::from_static(&[20])).await,
        Err(Error::Protocol(_))
    ));
    assert!(matches!(rx.recv().await, Err(Error::Driver(_))));
}

#[tokio::test]
async fn splitting_a_poisoned_transport_cannot_resume_it() {
    let (mut server, _client) = pair().await;
    assert!(timeout(Duration::from_millis(10), server.recv())
        .await
        .is_err());
    let (_tx, mut rx) = server.split();
    assert!(matches!(rx.recv().await, Err(Error::Poisoned)));
}

#[tokio::test]
async fn opaque_connection_packets_survive_in_both_directions() {
    let (mut server, mut client) = pair().await;
    assert!(server.strict_kex() && client.strict_kex());
    assert_eq!(server.session_id(), client.session_id());
    for size in [1, 16, 32768, MAX_PACKET - 32, MAX_PACKET - 21] {
        let mut bytes = (0..size).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        bytes[0] = 200;
        let payload = Bytes::from(bytes);
        let (sent, received) = tokio::join!(server.send(payload.clone()), client.recv());
        sent.unwrap();
        assert_eq!(received.unwrap(), payload);
        let (sent, received) = tokio::join!(client.send(payload.clone()), server.recv());
        sent.unwrap();
        assert_eq!(received.unwrap(), payload);
    }
}

#[tokio::test]
async fn initiated_peer_and_simultaneous_rekeys_preserve_session_id() {
    timeout(Duration::from_secs(10), async {
        let (mut server, mut client) = pair().await;
        let id = *server.session_id();
        for _ in 0..3 {
            tokio::try_join!(server.rekey(), client.rekey()).unwrap();
            let (sent, received) = tokio::join!(
                async {
                    server.rekey().await?;
                    server
                        .send(Bytes::from_static(b"\x5eafter server rekey"))
                        .await
                },
                client.recv(),
            );
            sent.unwrap();
            assert_eq!(received.unwrap(), b"\x5eafter server rekey"[..]);
            let (sent, received) = tokio::join!(
                async {
                    client.rekey().await?;
                    client
                        .send(Bytes::from_static(b"\x5eafter client rekey"))
                        .await
                },
                server.recv(),
            );
            sent.unwrap();
            assert_eq!(received.unwrap(), b"\x5eafter client rekey"[..]);
            assert_eq!(server.session_id(), &id);
            assert_eq!(client.session_id(), &id);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rekey_keeps_already_in_flight_packets_in_order() {
    timeout(Duration::from_secs(5), async {
        let (mut server, mut client) = pair().await;
        client
            .send(Bytes::from_static(b"\x5ebefore one"))
            .await
            .unwrap();
        client
            .send(Bytes::from_static(b"\x5ebefore two"))
            .await
            .unwrap();
        tokio::try_join!(server.rekey(), client.rekey()).unwrap();
        client.send(Bytes::from_static(b"\x5eafter")).await.unwrap();
        assert_eq!(server.recv().await.unwrap(), b"\x5ebefore one"[..]);
        assert_eq!(server.recv().await.unwrap(), b"\x5ebefore two"[..]);
        assert_eq!(server.recv().await.unwrap(), b"\x5eafter"[..]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_host_key_fails_closed() {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let wrong = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let (left, right) = duplex(65536);
    let outcome = timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            Transport::accept(left, key),
            Transport::connect(right, wrong.public_key().clone())
        )
    })
    .await
    .unwrap();
    assert!(matches!(outcome, Err(Error::HostKey)));
}

#[tokio::test]
async fn mldsa44_ed25519_host_keys_authenticate_the_key_exchange() {
    let key = MlDsa44Ed25519PrivateKey::random().unwrap();
    let trusted = VerifyingKey::MlDsa44Ed25519(key.public_key().clone());
    let identity = HostIdentity::new(key, None).unwrap();
    assert_eq!(identity.algorithms(), [MLDSA44_ED25519]);
    let (left, right) = duplex(65536);
    let (mut server, mut client) = timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            Transport::accept_identities(left, vec![identity.clone()]),
            Transport::connect_verified(right, Arc::new(trusted))
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(server.session_id(), client.session_id());
    let packet = Bytes::from_static(&[200, 1, 2, 3]);
    client.send(packet.clone()).await.unwrap();
    assert_eq!(server.recv().await.unwrap(), packet);

    let wrong = MlDsa44Ed25519PrivateKey::random().unwrap();
    let wrong = VerifyingKey::MlDsa44Ed25519(wrong.public_key().clone());
    let (left, right) = duplex(65536);
    let outcome = timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            Transport::accept_identities(left, vec![identity]),
            Transport::connect_verified(right, Arc::new(wrong))
        )
    })
    .await
    .unwrap();
    assert!(matches!(outcome, Err(Error::HostKey)));
}

#[tokio::test]
async fn cancelled_operation_cannot_resume_half_finished_state() {
    let (mut server, _client) = pair().await;
    assert!(timeout(Duration::from_millis(10), server.recv())
        .await
        .is_err());
    assert!(matches!(server.recv().await, Err(Error::Poisoned)));
}

#[tokio::test]
async fn application_cannot_inject_transport_messages() {
    for id in [0, 1, 2, 3, 4, 20, 21, 30, 49] {
        let (mut server, _client) = pair().await;
        assert!(matches!(
            server.send(Bytes::from(vec![id])).await,
            Err(Error::Protocol(_))
        ));
    }
}

#[tokio::test]
async fn bounded_identification_input() {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let (left, mut right) = duplex(4096);
    right.write_all(&[b'A'; 256]).await.unwrap();
    let outcome = timeout(Duration::from_secs(5), Transport::accept(left, key))
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        Err(Error::Protocol("identification line too long"))
    ));
}
