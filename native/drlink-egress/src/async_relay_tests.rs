use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (client.unwrap(), server.unwrap().0)
}

#[tokio::test]
async fn full_duplex_half_close_and_receipt() {
    let (mut client, a) = pair().await;
    let (b, mut origin) = pair().await;
    let (_tx, rx) = tokio::sync::watch::channel(true);
    let worker = tokio::spawn(run(
        a,
        b,
        Duration::from_secs(1),
        Duration::from_secs(5),
        rx,
        || async { true },
    ));
    let upload = vec![0x5a; 1024 * 1024];
    let download = vec![0xa5; 512 * 1024];
    let (got_download, got_upload) = tokio::join!(
        async {
            client.write_all(&upload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        },
        async {
            let mut got = Vec::new();
            origin.read_to_end(&mut got).await.unwrap();
            origin.write_all(&download).await.unwrap();
            origin.shutdown().await.unwrap();
            got
        }
    );
    assert_eq!(got_upload, upload);
    assert_eq!(got_download, download);
    let receipt = worker.await.unwrap();
    assert!(matches!(
        receipt.outcome,
        Outcome::ClientClosed | Outcome::UpstreamClosed
    ));
    assert_eq!(receipt.upstream_bytes, upload.len() as u64);
    assert_eq!(receipt.downstream_bytes, download.len() as u64);
}

#[tokio::test]
async fn deny_before_any_forwarding() {
    let (mut client, a) = pair().await;
    let (b, mut origin) = pair().await;
    let (_tx, rx) = tokio::sync::watch::channel(true);
    client.write_all(b"must not forward").await.unwrap();
    let receipt = run(
        a,
        b,
        Duration::from_millis(50),
        Duration::from_secs(2),
        rx,
        || async { false },
    )
    .await;
    assert_eq!(receipt.outcome, Outcome::PolicyRevoked);
    assert_eq!(receipt.upstream_bytes, 0);
    let mut received = Vec::new();
    origin.read_to_end(&mut received).await.unwrap();
    assert!(received.is_empty());
}

#[tokio::test]
async fn closed_authority_channel_revokes_even_if_last_value_is_allow() {
    let (_client, a) = pair().await;
    let (b, _origin) = pair().await;
    let (tx, rx) = tokio::sync::watch::channel(true);
    drop(tx);
    let receipt = run(
        a,
        b,
        Duration::from_secs(1),
        Duration::from_secs(2),
        rx,
        || async { true },
    )
    .await;
    assert_eq!(receipt.outcome, Outcome::PolicyRevoked);
}

#[tokio::test]
async fn revalidation_timeout_is_fail_closed() {
    let (_client, a) = pair().await;
    let (b, _origin) = pair().await;
    let (_tx, rx) = tokio::sync::watch::channel(true);
    let mut checks = 0;
    let receipt = tokio::time::timeout(
        Duration::from_secs(2),
        run(
            a,
            b,
            Duration::from_millis(30),
            Duration::from_secs(1),
            rx,
            || {
                checks += 1;
                let initial = checks == 1;
                async move {
                    if !initial {
                        std::future::pending::<()>().await;
                    }
                    true
                }
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(receipt.outcome, Outcome::PolicyRevoked);
    assert_eq!(checks, 2);
}

#[tokio::test]
async fn many_idle_connections_cancel_on_one_runtime_thread() {
    let mut handles = Vec::new();
    let mut peers = Vec::new();
    let (tx, rx) = tokio::sync::watch::channel(true);
    for _ in 0..32 {
        let (client, a) = pair().await;
        let (b, origin) = pair().await;
        peers.push((client, origin));
        handles.push(tokio::spawn(run(
            a,
            b,
            Duration::from_secs(1),
            Duration::from_secs(3),
            rx.clone(),
            || async { true },
        )));
    }
    tx.send(false).unwrap();
    for handle in handles {
        let receipt = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.outcome, Outcome::PolicyRevoked);
    }
    drop(peers);
}

#[tokio::test]
async fn idle_timeout_releases_both_streams() {
    let (mut client, a) = pair().await;
    let (b, mut origin) = pair().await;
    let (_tx, rx) = tokio::sync::watch::channel(true);
    let receipt = run(
        a,
        b,
        Duration::from_millis(20),
        Duration::from_millis(90),
        rx,
        || async { true },
    )
    .await;
    assert_eq!(receipt.outcome, Outcome::IdleTimeout);
    assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
    assert_eq!(origin.read(&mut [0u8; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn bounded_pool_rejects_overload_and_releases_on_abort() {
    assert!(matches!(
        RelayPool::new(0),
        Err(AdmissionError::InvalidLimit)
    ));
    let pool = RelayPool::new(1).unwrap();
    let (_client, a) = pair().await;
    let (b, _origin) = pair().await;
    let (tx, rx) = tokio::sync::watch::channel(true);
    let task = pool
        .try_start(
            a,
            b,
            Duration::from_secs(1),
            Duration::from_secs(5),
            rx.clone(),
            || async { true },
        )
        .unwrap();
    assert_eq!(pool.active(), 1);

    let (mut rejected_client, a) = pair().await;
    let (b, mut rejected_origin) = pair().await;
    assert!(matches!(
        pool.try_start(
            a,
            b,
            Duration::from_secs(1),
            Duration::from_secs(5),
            rx.clone(),
            || async { true }
        ),
        Err(AdmissionError::AtCapacity)
    ));
    assert_eq!(rejected_client.read(&mut [0; 1]).await.unwrap(), 0);
    assert_eq!(rejected_origin.read(&mut [0; 1]).await.unwrap(), 0);
    assert_eq!(pool.active(), 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(pool.active(), 0);

    let (_client, a) = pair().await;
    let (b, _origin) = pair().await;
    let task = pool
        .try_start(
            a,
            b,
            Duration::from_secs(1),
            Duration::from_secs(5),
            rx,
            || async { true },
        )
        .unwrap();
    tx.send(false).unwrap();
    assert_eq!(task.await.unwrap().outcome, Outcome::PolicyRevoked);
    assert_eq!(pool.active(), 0);
}

#[tokio::test]
async fn revoke_active_stream_before_forwarding_new_payload() {
    let (mut client, a) = pair().await;
    let (b, mut origin) = pair().await;
    let (tx, rx) = tokio::sync::watch::channel(true);
    let task = tokio::spawn(run(
        a,
        b,
        Duration::from_secs(10),
        Duration::from_secs(10),
        rx,
        || async { true },
    ));
    client.write_all(b"allowed").await.unwrap();
    let mut received = [0; 7];
    origin.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"allowed");
    // Even a repeated allow is a one-shot authority version change.
    tx.send(true).unwrap();
    let _ = client.write_all(b"not allowed after revocation").await;
    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.outcome, Outcome::PolicyRevoked);
    assert_eq!(result.upstream_bytes, 7);
    let mut extra = Vec::new();
    origin.read_to_end(&mut extra).await.unwrap();
    assert!(extra.is_empty());
}

#[tokio::test]
async fn http_response_mode_discards_pipeline_and_closes_after_response() {
    let (mut client, a) = pair().await;
    let (b, mut origin) = pair().await;
    let (_tx, rx) = tokio::sync::watch::channel(true);
    let worker = tokio::spawn(run_mode(
        a,
        b,
        Duration::from_secs(1),
        Duration::from_secs(3),
        rx,
        Mode::HttpResponse,
        || async { true },
    ));
    client
        .write_all(b"second request must never reach origin")
        .await
        .unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), origin.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert!(received.is_empty());
    origin.write_all(b"HTTP response").await.unwrap();
    origin.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"HTTP response");
    let receipt = worker.await.unwrap();
    assert_eq!(receipt.outcome, Outcome::UpstreamClosed);
    assert_eq!(receipt.upstream_bytes, 0);
    assert_eq!(receipt.downstream_bytes, 13);
}

#[tokio::test]
async fn direct_read_buffer_preserves_pending_bytes_and_bound() {
    let (mut sender, receiver) = pair().await;
    let mut pending = RelayBuffer::new();
    assert_eq!(pending.available(), MAX_BUFFER);
    assert!(pending.bytes.is_empty());
    let expected: Vec<u8> = (0..MAX_BUFFER + CHUNK / 2).map(|i| (i % 251) as u8).collect();
    sender.write_all(&expected[..CHUNK]).await.unwrap();
    receiver.readable().await.unwrap();
    while pending.len() < CHUNK {
        match pending.try_read_from(&receiver) {
            Ok(n) => assert!(n > 0 && n <= CHUNK),
            Err(e) if retryable(&e) => { receiver.readable().await.unwrap(); }
            Err(e) => panic!("{e}"),
        }
    }
    pending.consume(CHUNK / 2);
    assert_eq!(pending.pending(), &expected[CHUNK / 2..CHUNK]);
    let remainder = expected[CHUNK..].to_vec();
    let send = tokio::spawn(async move {
        sender.write_all(&remainder).await.unwrap();
        sender.shutdown().await.unwrap();
    });
    while pending.len() < MAX_BUFFER {
        receiver.readable().await.unwrap();
        match pending.try_read_from(&receiver) {
            Ok(n) => assert!(n > 0 && n <= CHUNK),
            Err(e) if retryable(&e) => continue,
            Err(e) => panic!("{e}"),
        }
    }
    send.await.unwrap();
    assert_eq!(pending.pending(), &expected[CHUNK / 2..]);
    assert_eq!(pending.available(), 0);
    pending.consume(pending.len());
    assert!(pending.is_empty());
    assert_eq!(pending.available(), MAX_BUFFER);
}
