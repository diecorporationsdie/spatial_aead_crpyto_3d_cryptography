use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

pub const MAX_FRAME_LEN: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("websocket error: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("frame too large: {0} > {1}")]
    FrameTooLarge(usize, usize),
    #[error("connection closed")]
    Closed,
    #[error("udp peer not set yet")]
    NoPeer,
}

#[async_trait]
pub trait Transport: Send {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError>;
    async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError>;
}

pub struct TcpTransport {
    stream: TcpStream,
}

impl TcpTransport {
    pub fn new(stream: TcpStream) -> Self {
        Self { stream }
    }
}

#[async_trait]
impl Transport for TcpTransport {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::FrameTooLarge(frame.len(), MAX_FRAME_LEN));
        }
        self.stream.write_all(&(frame.len() as u32).to_be_bytes()).await?;
        self.stream.write_all(frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_FRAME_LEN {
            return Err(TransportError::FrameTooLarge(len, MAX_FRAME_LEN));
        }
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;
        Ok(buf)
    }
}

pub struct UdpTransport {
    socket: UdpSocket,
    peer: Option<SocketAddr>,
}

impl UdpTransport {
    pub fn new(socket: UdpSocket) -> Self {
        Self { socket, peer: None }
    }

    pub fn with_peer(socket: UdpSocket, peer: SocketAddr) -> Self {
        Self { socket, peer: Some(peer) }
    }
}

#[async_trait]
impl Transport for UdpTransport {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::FrameTooLarge(frame.len(), MAX_FRAME_LEN));
        }
        let peer = self.peer.ok_or(TransportError::NoPeer)?;
        self.socket.send_to(frame, peer).await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut buf = vec![0u8; MAX_FRAME_LEN];
        let (n, addr) = self.socket.recv_from(&mut buf).await?;
        if self.peer.is_none() {
            self.peer = Some(addr);
        }
        buf.truncate(n);
        Ok(buf)
    }
}

pub struct WsTransport<S> {
    ws: WebSocketStream<S>,
}

impl<S> WsTransport<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self { ws }
    }
}

#[async_trait]
impl<S> Transport for WsTransport<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    async fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::FrameTooLarge(frame.len(), MAX_FRAME_LEN));
        }
        self.ws.send(Message::Binary(frame.to_vec())).await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(b))) => {
                    if b.len() > MAX_FRAME_LEN {
                        return Err(TransportError::FrameTooLarge(b.len(), MAX_FRAME_LEN));
                    }
                    return Ok(b);
                }
                Some(Ok(Message::Close(_))) | None => return Err(TransportError::Closed),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(TransportError::Ws(e)),
            }
        }
    }
}
