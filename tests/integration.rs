//! Интеграционные тесты всех трёх транспортов.
//! Запуск: `cargo test -- --nocapture`.

use spatial_aead::transport::{TcpTransport, Transport, UdpTransport, WsTransport};
use spatial_aead::{Handshake, Session};
use std::collections::HashSet;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

async fn alice<T: Transport>(mut t: T, count: usize) -> Result<Vec<Vec<u8>>, BoxErr> {
    let hs = Handshake::new()?;
    let hello = t.recv_frame().await?;
    if hello.len() != 32 {
        return Err("bad ClientHello".into());
    }
    let mut bob_pub = [0u8; 32];
    bob_pub.copy_from_slice(&hello);

    let alice_pub = hs.public_bytes();
    t.send_frame(&alice_pub).await?;
    let state = hs.complete(bob_pub)?;

    let mut session = Session::new(state);
    println!("    [Alice] start coord = {:?}", session.coord());

    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let frame = t.recv_frame().await?;
        frames.push(frame.clone());
        let msg = session.decrypt(&frame)?;
        let ct_hex = hex::encode(&frame[..frame.len().min(24)]);
        println!(
            "    [Alice] recv #{}: len={} ct={}… new coord={:?}",
            i,
            msg.len(),
            ct_hex,
            session.coord()
        );
        let reply = session.encrypt(&msg)?;
        t.send_frame(&reply).await?;
    }
    Ok(frames)
}

async fn bob<T: Transport>(mut t: T, count: usize) -> Result<Vec<Vec<u8>>, BoxErr> {
    let hs = Handshake::new()?;
    let bob_pub = hs.public_bytes();
    t.send_frame(&bob_pub).await?;

    let hello = t.recv_frame().await?;
    if hello.len() != 32 {
        return Err("bad ServerHello".into());
    }
    let mut alice_pub = [0u8; 32];
    alice_pub.copy_from_slice(&hello);

    let state = hs.complete(alice_pub)?;
    let mut session = Session::new(state);
    println!("    [Bob]   start coord = {:?}", session.coord());

    // Одинаковое сообщение каждый раз — проверяем, что ct разный.
    let payload = b"identical-payload-for-non-determinism";

    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let frame = session.encrypt(payload)?;
        let ct_hex = hex::encode(&frame[..frame.len().min(24)]);
        println!(
            "    [Bob]   send #{}: ct={}… new coord={:?}",
            i,
            ct_hex,
            session.coord()
        );
        frames.push(frame.clone());
        t.send_frame(&frame).await?;

        let reply = t.recv_frame().await?;
        let back = session.decrypt(&reply)?;
        assert_eq!(back, payload, "bob: reply mismatch");
    }
    Ok(frames)
}

fn assert_unique(frames: &[Vec<u8>], label: &str) {
    let mut set = HashSet::new();
    for f in frames {
        assert!(
            set.insert(f.clone()),
            "{}: ciphertext collision detected",
            label
        );
    }
}

// ───────────── TCP ─────────────

#[tokio::test]
async fn tcp_roundtrip() {
    println!("\n=== TCP ===");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        alice(TcpTransport::new(stream), 5).await
    });
    let c = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        bob(TcpTransport::new(stream), 5).await
    });

    let (sr, cr) = tokio::join!(s, c);
    let alice_frames = sr.unwrap().unwrap();
    let bob_frames = cr.unwrap().unwrap();

    assert_unique(&bob_frames, "tcp/bob");
    assert_unique(&alice_frames, "tcp/alice");
}

// ───────────── UDP ─────────────

#[tokio::test]
async fn udp_roundtrip() {
    println!("\n=== UDP ===");
    let alice_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice_addr = alice_sock.local_addr().unwrap();
    let bob_addr = bob_sock.local_addr().unwrap();

    let s = tokio::spawn(async move {
        alice(UdpTransport::with_peer(alice_sock, bob_addr), 5).await
    });
    let c = tokio::spawn(async move {
        bob(UdpTransport::with_peer(bob_sock, alice_addr), 5).await
    });

    let (sr, cr) = tokio::join!(s, c);
    let alice_frames = sr.unwrap().unwrap();
    let bob_frames = cr.unwrap().unwrap();

    assert_unique(&bob_frames, "udp/bob");
    assert_unique(&alice_frames, "udp/alice");
}

// ───────────── WebSocket ─────────────

#[tokio::test]
async fn ws_roundtrip() {
    println!("\n=== WebSocket ===");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{}/", addr);

    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        alice(WsTransport::new(ws), 5).await
    });
    let c = tokio::spawn(async move {
        let (ws, _) = tokio_tungstenite::connect_async(url.as_str()).await.unwrap();
        bob(WsTransport::new(ws), 5).await
    });

    let (sr, cr) = tokio::join!(s, c);
    let alice_frames = sr.unwrap().unwrap();
    let bob_frames = cr.unwrap().unwrap();

    assert_unique(&bob_frames, "ws/bob");
    assert_unique(&alice_frames, "ws/alice");
}
