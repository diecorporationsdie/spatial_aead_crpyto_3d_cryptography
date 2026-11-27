//! Единый CLI для запуска Alice (server) и Bob (client).
//!
//! cargo run --example demo -- --role alice --proto tcp --addr 127.0.0.1:9000
//! cargo run --example demo -- --role bob   --proto tcp --addr 127.0.0.1:9000

use clap::{Parser, ValueEnum};
use spatial_aead::transport::{TcpTransport, Transport, UdpTransport, WsTransport};
use spatial_aead::{Handshake, Session};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Parser, Debug)]
#[command(about = "Spatial AEAD demo")]
struct Args {
    #[arg(long, value_enum)]
    role: Role,
    #[arg(long, value_enum)]
    proto: Proto,
    /// Для сервера — bind-адрес, для клиента — адрес сервера.
    #[arg(long)]
    addr: String,
    /// Сколько сообщений переслать.
    #[arg(long, default_value_t = 3)]
    count: usize,
    /// Сообщение (одинаковое каждый раз — доказываем уникальность шифротекста).
    #[arg(long, default_value = "hello spatial")]
    msg: String,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Role {
    Alice,
    Bob,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Proto {
    Tcp,
    Udp,
    Ws,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let a = Args::parse();
    match (a.role, a.proto) {
        (Role::Alice, Proto::Tcp) => tcp_alice(&a).await,
        (Role::Bob, Proto::Tcp) => tcp_bob(&a).await,
        (Role::Alice, Proto::Udp) => udp_alice(&a).await,
        (Role::Bob, Proto::Udp) => udp_bob(&a).await,
        (Role::Alice, Proto::Ws) => ws_alice(&a).await,
        (Role::Bob, Proto::Ws) => ws_bob(&a).await,
    }
}

// ─────────── общая логика ───────────

async fn run_alice<T: Transport>(
    mut t: T,
    count: usize,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    println!("[Alice] handshake ok, start coord = {:?}", session.coord());

    for i in 0..count {
        let frame = t.recv_frame().await?;
        let msg = session.decrypt(&frame)?;
        println!(
            "[Alice] recv #{}: {:?} | ct={}… | new coord={:?}",
            i,
            String::from_utf8_lossy(&msg),
            hex::encode(&frame[..frame.len().min(24)]),
            session.coord()
        );
        let reply = session.encrypt(&msg)?;
        t.send_frame(&reply).await?;
    }
    Ok(())
}

async fn run_bob<T: Transport>(
    mut t: T,
    count: usize,
    msg: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    println!("[Bob]   handshake ok, start coord = {:?}", session.coord());

    for i in 0..count {
        let frame = session.encrypt(msg.as_bytes())?;
        println!(
            "[Bob]   send #{}: {:?} | ct={}… | new coord={:?}",
            i,
            msg,
            hex::encode(&frame[..frame.len().min(24)]),
            session.coord()
        );
        t.send_frame(&frame).await?;

        let reply = t.recv_frame().await?;
        let back = session.decrypt(&reply)?;
        assert_eq!(back, msg.as_bytes(), "Bob: reply mismatch");
    }
    Ok(())
}

// ─────────── TCP ───────────

async fn tcp_alice(a: &Args) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(&a.addr).await?;
    println!("[Alice/TCP] listening on {}", a.addr);
    let (stream, peer) = listener.accept().await?;
    println!("[Alice/TCP] accepted from {}", peer);
    run_alice(TcpTransport::new(stream), a.count).await
}

async fn tcp_bob(a: &Args) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let stream = TcpStream::connect(&a.addr).await?;
    println!("[Bob/TCP] connected to {}", a.addr);
    run_bob(TcpTransport::new(stream), a.count, &a.msg).await
}

// ─────────── UDP ───────────

async fn udp_alice(a: &Args) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let socket = UdpSocket::bind(&a.addr).await?;
    println!("[Alice/UDP] bound on {}", a.addr);
    run_alice(UdpTransport::new(socket), a.count).await
}

async fn udp_bob(a: &Args) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Соединяемся в UDP-смысле: "connect" фиксирует peer.
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(&a.addr).await?;
    let peer = a.addr.parse()?;
    println!("[Bob/UDP] connected to {}", a.addr);
    run_bob(UdpTransport::with_peer(socket, peer), a.count, &a.msg).await
}

// ─────────── WebSocket ───────────

async fn ws_alice(a: &Args) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(&a.addr).await?;
    println!("[Alice/WS] listening on {}", a.addr);
    let (stream, peer) = listener.accept().await?;
    println!("[Alice/WS] accepted from {}", peer);
    let ws = tokio_tungstenite::accept_async(stream).await?;
    run_alice(WsTransport::new(ws), a.count).await
}

async fn ws_bob(a: &Args) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let url = format!("ws://{}/", a.addr);
    let (ws, _resp) = tokio_tungstenite::connect_async(url.as_str()).await?;
    println!("[Bob/WS] connected to {}", url);
    run_bob(WsTransport::new(ws), a.count, &a.msg).await
}
