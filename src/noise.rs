use std::time::Duration;

use hkdf::Hkdf;
use sha2::Sha256;
use snow::HandshakeState;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::config::HANDSHAKE_TIMEOUT;
use crate::handshake::{DerivedState, HandshakeError};
use crate::session::Session;
use crate::transport::{Transport, TransportError};

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const MAX_NOISE_MSG: usize = 65535;

#[derive(Debug, Error)]
pub enum NoiseError {
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    #[error("peer static key mismatch (pinning)")]
    PeerMismatch,
    #[error("noise handshake finished without remote static key")]
    NoRemoteStatic,
    #[error("noise handshake produced unexpected hash length")]
    BadHash,
    #[error("handshake timeout")]
    Timeout,
    #[error("OS randomness unavailable")]
    Rng,
}

pub struct NoiseIdentity {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl NoiseIdentity {
    pub fn generate() -> Result<Self, NoiseError> {
        let mut sk = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut sk[..]).map_err(|_| NoiseError::Rng)?;
        Ok(Self::from_bytes(*sk))
    }

    pub fn from_bytes(secret: [u8; 32]) -> Self {
        let public = x25519_dalek::PublicKey::from(
            &x25519_dalek::StaticSecret::from(secret),
        )
        .to_bytes();
        Self { secret: Zeroizing::new(secret), public }
    }

    pub fn public(&self) -> [u8; 32] {
        self.public
    }
}

pub async fn noise_server_handshake<T: Transport>(
    t: &mut T,
    identity: &NoiseIdentity,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
) -> Result<Session, NoiseError> {
    noise_server_handshake_with_timeout(t, identity, expected_peer, psk, HANDSHAKE_TIMEOUT).await
}

pub async fn noise_client_handshake<T: Transport>(
    t: &mut T,
    identity: &NoiseIdentity,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
) -> Result<Session, NoiseError> {
    noise_client_handshake_with_timeout(t, identity, expected_peer, psk, HANDSHAKE_TIMEOUT).await
}

pub async fn noise_server_handshake_with_timeout<T: Transport>(
    t: &mut T,
    identity: &NoiseIdentity,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
    dur: Duration,
) -> Result<Session, NoiseError> {
    let fut = noise_server_inner(t, identity, expected_peer, psk);
    timeout(dur, fut).await.map_err(|_| NoiseError::Timeout)?
}

pub async fn noise_client_handshake_with_timeout<T: Transport>(
    t: &mut T,
    identity: &NoiseIdentity,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
    dur: Duration,
) -> Result<Session, NoiseError> {
    let fut = noise_client_inner(t, identity, expected_peer, psk);
    timeout(dur, fut).await.map_err(|_| NoiseError::Timeout)?
}

async fn noise_server_inner<T: Transport>(
    t: &mut T,
    identity: &NoiseIdentity,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
) -> Result<Session, NoiseError> {
    let mut state = build_responder(identity)?;
    // XX: <- e
    read_noise(t, &mut state).await?;
    // XX: -> e, ee, s, es
    write_noise(t, &mut state, &[]).await?;
    // XX: -> s, se
    read_noise(t, &mut state).await?;
    finish(state, expected_peer, psk)
}

async fn noise_client_inner<T: Transport>(
    t: &mut T,
    identity: &NoiseIdentity,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
) -> Result<Session, NoiseError> {
    let mut state = build_initiator(identity)?;
    // XX: -> e
    write_noise(t, &mut state, &[]).await?;
    // XX: <- e, ee, s, es
    read_noise(t, &mut state).await?;
    // XX: -> s, se
    write_noise(t, &mut state, &[]).await?;
    finish(state, expected_peer, psk)
}

fn build_initiator(id: &NoiseIdentity) -> Result<HandshakeState, NoiseError> {
    let params: snow::params::NoiseParams = PATTERN.parse()?;
    let builder = snow::Builder::new(params).local_private_key(&id.secret[..]);
    Ok(builder.build_initiator()?)
}

fn build_responder(id: &NoiseIdentity) -> Result<HandshakeState, NoiseError> {
    let params: snow::params::NoiseParams = PATTERN.parse()?;
    let builder = snow::Builder::new(params).local_private_key(&id.secret[..]);
    Ok(builder.build_responder()?)
}

async fn write_noise<T: Transport>(
    t: &mut T,
    state: &mut HandshakeState,
    payload: &[u8],
) -> Result<(), NoiseError> {
    let mut out = vec![0u8; MAX_NOISE_MSG];
    let n = state.write_message(payload, &mut out)?;
    t.send_frame(&out[..n]).await?;
    Ok(())
}

async fn read_noise<T: Transport>(
    t: &mut T,
    state: &mut HandshakeState,
) -> Result<Vec<u8>, NoiseError> {
    let msg = t.recv_frame().await?;
    let mut payload = vec![0u8; MAX_NOISE_MSG];
    let n = state.read_message(&msg, &mut payload)?;
    payload.truncate(n);
    Ok(payload)
}

fn finish(
    state: HandshakeState,
    expected_peer: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
) -> Result<Session, NoiseError> {
    let hash_bytes = state.get_handshake_hash();
    let hh: [u8; 32] = hash_bytes.try_into().map_err(|_| NoiseError::BadHash)?;

    let remote = state.get_remote_static().ok_or(NoiseError::NoRemoteStatic)?;
    if let Some(expected) = expected_peer {
        if !bool::from(expected.as_slice().ct_eq(remote)) {
            return Err(NoiseError::PeerMismatch);
        }
    }

    let derived_key = mix_psk(&hh, psk)?;
    let ds = DerivedState::derive(&derived_key, None)?;
    Ok(Session::new(ds))
}

fn mix_psk(hh: &[u8; 32], psk: Option<[u8; 32]>) -> Result<[u8; 32], NoiseError> {
    match psk {
        None => Ok(*hh),
        Some(psk) => {
            let hk = Hkdf::<Sha256>::new(Some(&psk), hh);
            let mut out = Zeroizing::new([0u8; 32]);
            hk.expand(b"noise-psk-mix", &mut out[..])
                .map_err(|_| HandshakeError::Hkdf)?;
            Ok(*out)
        }
    }
}
