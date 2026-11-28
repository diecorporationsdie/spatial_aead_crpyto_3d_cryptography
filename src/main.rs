//! CLI: запускает Alice (server) или Bob (client) на TCP/UDP/WS.

use clap::{Parser, ValueEnum};
use spatial_aead::transport::{TcpTransport, Transport, UdpTransport, WsTransport};
use spatial_aead::{Handshake, Session};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser, Debug)]
#[command(version, about = "Spatial AEAD CLI")]
struct Args {
    #[arg(long, value_enum)]
    role: Role,
    #[arg(long, value_enum)]
    proto: Proto,
    #[arg(long)]
    addr: String,
    #[arg(long, default_value_t = 3)]
    count: usize,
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
async fn main() -> Result<(), BoxErr> {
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

async fn run_alice<T: Transport>(mut t: T, count: usize) -> Result<(), BoxErr> {
    let mut s = handshake_alice(&mut t).await?;
    println!("[Alice] handshake ok coord={:?}", s.coord());
    for i in 0..count {
        let f = t.recv_frame().await?;
        let m = s.decrypt(&f)?;
        println!(
            "[Alice] recv #{} len={} ct={}… coord={:?}",
            i, m.len(), hex::encode(&f[..f.len().min(24)]), s.coord()
        );
        let reply = s.encrypt(&m)?;
        t.send_frame(&reply).await?;
    }
    Ok(())
}

async fn run_bob<T: Transport>(mut t: T, count: usize, msg: &str) -> Result<(), BoxErr> {
    let mut s = handshake_bob(&mut t).await?;
    println!("[Bob]   handshake ok coord={:?}", s.coord());
    for i in 0..count {
        let f = s.encrypt(msg.as_bytes())?;
        println!(
            "[Bob]   send #{} len={} ct={}… coord={:?}",
            i, msg.len(), hex::encode(&f[..f.len().min(24)]), s.coord()
        );
        t.send_frame(&f).await?;
        let back = t.recv_frame().await?;
        assert_eq!(s.decrypt(&back)?, msg.as_bytes());
    }
    Ok(())
}

async fn tcp_alice(a: &Args) -> Result<(), BoxErr> {
    let l = TcpListener::bind(&a.addr).await?;
    println!("[Alice/TCP] listening on {}", a.addr);
    let (s, peer) = l.accept().await?;
    println!("[Alice/TCP] accepted from {}", peer);
    run_alice(TcpTransport::new(s), a.count).await
}

async fn tcp_bob(a: &Args) -> Result<(), BoxErr> {
    let s = TcpStream::connect(&a.addr).await?;
    println!("[Bob/TCP] connected to {}", a.addr);
    run_bob(TcpTransport::new(s), a.count, &a.msg).await
}

async fn udp_alice(a: &Args) -> Result<(), BoxErr> {
    let s = UdpSocket::bind(&a.addr).await?;
    println!("[Alice/UDP] bound on {}", a.addr);
    run_alice(UdpTransport::new(s), a.count).await
}

async fn udp_bob(a: &Args) -> Result<(), BoxErr> {
    let s = UdpSocket::bind("0.0.0.0:0").await?;
    s.connect(&a.addr).await?;
    println!("[Bob/UDP] connected to {}", a.addr);
    run_bob(UdpTransport::with_peer(s, a.addr.parse()?), a.count, &a.msg).await
}

async fn ws_alice(a: &Args) -> Result<(), BoxErr> {
    let l = TcpListener::bind(&a.addr).await?;
    println!("[Alice/WS] listening on {}", a.addr);
    let (s, peer) = l.accept().await?;
    println!("[Alice/WS] accepted from {}", peer);
    let ws = tokio_tungstenite::accept_async(s).await?;
    run_alice(WsTransport::new(ws), a.count).await
}

async fn ws_bob(a: &Args) -> Result<(), BoxErr> {
    let url = format!("ws://{}/", a.addr);
    let (ws, _) = tokio_tungstenite::connect_async(url.as_str()).await?;
    println!("[Bob/WS] connected to {}", url);
    run_bob(WsTransport::new(ws), a.count, &a.msg).await
}
