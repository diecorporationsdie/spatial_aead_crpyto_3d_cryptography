use std::time::Duration;

use thiserror::Error;
use tokio::time::timeout;

use crate::config::HANDSHAKE_TIMEOUT;
use crate::handshake::{Handshake, HandshakeError};
use crate::session::Session;
use crate::transport::{Transport, TransportError};

pub const HELLO_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum HandshakeHelperError {
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("bad hello: expected {HELLO_LEN} bytes, got {0}")]
    BadHello(usize),
    #[error("handshake timeout")]
    Timeout,
}

#[derive(Clone, Copy)]
enum Role {
    Server,
    Client,
}

pub async fn server_handshake<T: Transport>(
    t: &mut T,
) -> Result<Session, HandshakeHelperError> {
    server_handshake_with_timeout(t, HANDSHAKE_TIMEOUT).await
}

pub async fn client_handshake<T: Transport>(
    t: &mut T,
) -> Result<Session, HandshakeHelperError> {
    client_handshake_with_timeout(t, HANDSHAKE_TIMEOUT).await
}

pub async fn server_handshake_with_timeout<T: Transport>(
    t: &mut T,
    dur: Duration,
) -> Result<Session, HandshakeHelperError> {
    exchange(t, Role::Server, dur).await
}

pub async fn client_handshake_with_timeout<T: Transport>(
    t: &mut T,
    dur: Duration,
) -> Result<Session, HandshakeHelperError> {
    exchange(t, Role::Client, dur).await
}

async fn exchange<T: Transport>(
    t: &mut T,
    role: Role,
    dur: Duration,
) -> Result<Session, HandshakeHelperError> {
    timeout(dur, exchange_inner(t, role))
        .await
        .map_err(|_| HandshakeHelperError::Timeout)?
}

async fn exchange_inner<T: Transport>(
    t: &mut T,
    role: Role,
) -> Result<Session, HandshakeHelperError> {
    let hs = Handshake::new()?;
    let our = hs.public_bytes();
    let peer_bytes = match role {
        Role::Server => {
            let b = t.recv_frame().await?;
            t.send_frame(&our).await?;
            b
        }
        Role::Client => {
            t.send_frame(&our).await?;
            t.recv_frame().await?
        }
    };
    finish(hs, &peer_bytes)
}

fn finish(hs: Handshake, peer_bytes: &[u8]) -> Result<Session, HandshakeHelperError> {
    if peer_bytes.len() != HELLO_LEN {
        return Err(HandshakeHelperError::BadHello(peer_bytes.len()));
    }
    let mut peer = [0u8; HELLO_LEN];
    peer.copy_from_slice(peer_bytes);
    Ok(Session::new(hs.complete(peer)?))
}
