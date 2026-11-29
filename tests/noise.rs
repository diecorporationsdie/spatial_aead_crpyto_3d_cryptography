//! Сквозные тесты Noise_XX + UDP ACK.

use spatial_aead::{
    noise_client_handshake, noise_server_handshake, NoiseIdentity, ReliableConfig,
    Session,
};
use spatial_aead::transport::{TcpTransport, Transport, UdpTransport};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

#[tokio::test]
async fn noise_xx_tcp_roundtrip() -> Result<(), BoxErr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_id = NoiseIdentity::generate()?;
    let client_id = NoiseIdentity::generate()?;
    let server_pub = server_id.public();
    let client_pub = client_id.public();

    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut t = TcpTransport::new(stream);
        let mut sess: Session =
            noise_server_handshake(&mut t, &server_id, Some(client_pub), None)
                .await
                .unwrap();
        let f = t.recv_frame().await.unwrap();
        let msg = sess.decrypt(&f).unwrap();
        assert_eq!(msg, b"hello-noise");
        let reply = sess.encrypt(b"ack-noise").unwrap();
        t.send_frame(&reply).await.unwrap();
    });

    let c = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut t = TcpTransport::new(stream);
        let mut sess: Session =
            noise_client_handshake(&mut t, &client_id, Some(server_pub), None)
                .await
                .unwrap();
        let f = sess.encrypt(b"hello-noise").unwrap();
        t.send_frame(&f).await.unwrap();
        let back = t.recv_frame().await.unwrap();
        assert_eq!(sess.decrypt(&back).unwrap(), b"ack-noise");
    });

    let _ = tokio::join!(s, c);
    Ok(())
}

#[tokio::test]
async fn noise_pinning_rejects_wrong_peer() -> Result<(), BoxErr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_id = NoiseIdentity::generate()?;
    let client_id = NoiseIdentity::generate()?;

    // Клиент ожидает "не того" сервера → PeerMismatch на его стороне.
    let wrong_pub = [0u8; 32];

    let s = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut t = TcpTransport::new(stream);
        let _ = noise_server_handshake(&mut t, &server_id, None, None).await;
    });

    let c = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut t = TcpTransport::new(stream);
        let res = noise_client_handshake(&mut t, &client_id, Some(wrong_pub), None).await;
        assert!(res.is_err());
    });

    let _ = tokio::join!(s, c);
    Ok(())
}

#[tokio::test]
async fn udp_reliable_roundtrip() -> Result<(), BoxErr> {
    let asock = UdpSocket::bind("127.0.0.1:0").await?;
    let bsock = UdpSocket::bind("127.0.0.1:0").await?;
    let (aa, ba) = (asock.local_addr()?, bsock.local_addr()?);

    let cfg = ReliableConfig {
        max_retries: 5,
        timeout: Duration::from_millis(100),
    };

    let s = tokio::spawn(async move {
        let mut t = UdpTransport::with_peer(asock, ba);
        let mut sess = spatial_aead::server_handshake(&mut t).await.unwrap();
        for _ in 0..3 {
            let msg = sess.recv_reliable(&mut t).await.unwrap();
            let reply = {
                let mut v = msg.clone();
                v.extend_from_slice(b"!");
                v
            };
            sess.send_reliable(&mut t, &reply, &cfg).await.unwrap();
        }
    });

    let c = tokio::spawn(async move {
        let mut t = UdpTransport::with_peer(bsock, aa);
        let mut sess = spatial_aead::client_handshake(&mut t).await.unwrap();
        for i in 0..3 {
            let msg = format!("ping-{i}");
            sess.send_reliable(&mut t, msg.as_bytes(), &cfg).await.unwrap();
            let back = sess.recv_reliable(&mut t).await.unwrap();
            assert_eq!(back, format!("{msg}!").as_bytes());
        }
    });

    let _ = tokio::join!(s, c);
    Ok(())
}
