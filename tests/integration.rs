//! Сквозные тесты TCP / UDP / WebSocket.

use spatial_aead::transport::{TcpTransport, Transport, UdpTransport, WsTransport};
use spatial_aead::{Handshake, Session, SessionError};
use std::collections::HashSet;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

async fn handshake_alice<T: Transport>(t: &mut T) -> Result<Session, BoxErr> {
    let hs = Handshake::new()?;
    let hello = t.recv_frame().await?;
    if hello.len() != 32 {
        return Err("bad ClientHello".into());
    }
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&hello);
    t.send_frame(&hs.public_bytes()).await?;
    Ok(Session::new(hs.complete(peer)?))
}

async fn handshake_bob<T: Transport>(t: &mut T) -> Result<Session, BoxErr> {
    let hs = Handshake::new()?;
    t.send_frame(&hs.public_bytes()).await?;
    let hello = t.recv_frame().await?;
    if hello.len() != 32 {
        return Err("bad ServerHello".into());
    }
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&hello);
    Ok(Session::new(hs.complete(peer)?))
}

async fn alice_run<T: Transport>(mut t: T, count: usize) -> Result<Vec<Vec<u8>>, BoxErr> {
    let mut session = handshake_alice(&mut t).await?;
    println!("    [Alice] start coord = {:?}", session.coord());

    let mut frames = Vec::new();
    for i in 0..count {
        let f = t.recv_frame().await?;
        frames.push(f.clone());
        let msg = session.decrypt(&f)?;
        println!(
            "    [Alice] recv #{}: len={} ct={}… new coord={:?}",
            i, msg.len(),
            hex::encode(&f[..f.len().min(24)]),
            session.coord()
        );
        let reply = session.encrypt(&msg)?;
        t.send_frame(&reply).await?;
    }
    Ok(frames)
}

async fn bob_run<T: Transport>(mut t: T, count: usize) -> Result<Vec<Vec<u8>>, BoxErr> {
    let mut session = handshake_bob(&mut t).await?;
    println!("    [Bob]   start coord = {:?}", session.coord());

    let payload = b"identical-payload-for-non-determinism";
    let mut frames = Vec::new();
    for i in 0..count {
        let f = session.encrypt(payload)?;
        println!(
            "    [Bob]   send #{}: ct={}… new coord={:?}",
            i,
            hex::encode(&f[..f.len().min(24)]),
            session.coord()
        );
        frames.push(f.clone());
        t.send_frame(&f).await?;

        let reply = t.recv_frame().await?;
        assert_eq!(session.decrypt(&reply)?, payload);
    }
    Ok(frames)
}

fn assert_unique(frames: &[Vec<u8>], label: &str) {
    let mut set = HashSet::new();
    for f in frames {
        assert!(set.insert(f.clone()), "{label}: collision");
    }
}

#[tokio::test]
async fn tcp_roundtrip() {
    println!("\n=== TCP ===");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        alice_run(TcpTransport::new(stream), 5).await
    });
    let c = tokio::spawn(async move {
        bob_run(TcpTransport::new(TcpStream::connect(addr).await.unwrap()), 5).await
    });
    let (a, b) = tokio::join!(s, c);
    assert_unique(&a.unwrap().unwrap(), "tcp/alice");
    assert_unique(&b.unwrap().unwrap(), "tcp/bob");
}

#[tokio::test]
async fn udp_roundtrip() {
    println!("\n=== UDP ===");
    let asock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bsock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (aa, ba) = (asock.local_addr().unwrap(), bsock.local_addr().unwrap());
    let s = tokio::spawn(async move { alice_run(UdpTransport::with_peer(asock, ba), 5).await });
    let c = tokio::spawn(async move { bob_run(UdpTransport::with_peer(bsock, aa), 5).await });
    let (a, b) = tokio::join!(s, c);
    assert_unique(&a.unwrap().unwrap(), "udp/alice");
    assert_unique(&b.unwrap().unwrap(), "udp/bob");
}

#[tokio::test]
async fn ws_roundtrip() {
    println!("\n=== WebSocket ===");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{addr}/");
    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        alice_run(WsTransport::new(ws), 5).await
    });
    let c = tokio::spawn(async move {
        let (ws, _) = tokio_tungstenite::connect_async(url.as_str()).await.unwrap();
        bob_run(WsTransport::new(ws), 5).await
    });
    let (a, b) = tokio::join!(s, c);
    assert_unique(&a.unwrap().unwrap(), "ws/alice");
    assert_unique(&b.unwrap().unwrap(), "ws/bob");
}

#[tokio::test]
async fn tcp_replay_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut t = TcpTransport::new(stream);
        let mut session = handshake_alice(&mut t).await.unwrap();
        let f = t.recv_frame().await.unwrap();
        session.decrypt(&f).unwrap();
        assert!(matches!(session.decrypt(&f), Err(SessionError::Replay(_))));
    });
    let c = tokio::spawn(async move {
        let mut t = TcpTransport::new(TcpStream::connect(addr).await.unwrap());
        let mut session = handshake_bob(&mut t).await.unwrap();
        let f = session.encrypt(b"once").unwrap();
        t.send_frame(&f).await.unwrap();
        t.send_frame(&f).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    });
    let _ = tokio::join!(s, c);
}