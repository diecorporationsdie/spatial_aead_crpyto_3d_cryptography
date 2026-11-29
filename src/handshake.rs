use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::matrix::{Coord, SpatialMatrix, KEY_SIZE};

#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("invalid peer public key (degenerate DH)")]
    InvalidPublicKey,
    #[error("peer public key mismatch (pinning)")]
    PeerMismatch,
    #[error("OS randomness unavailable")]
    Rng,
}

pub struct Handshake {
    secret: StaticSecret,
    public: PublicKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    expected_peer: Option<[u8; 32]>,
}

impl Handshake {
    pub fn new() -> Result<Self, HandshakeError> {
        Self::build(None, None)
    }

    pub fn with_psk(psk: [u8; 32]) -> Result<Self, HandshakeError> {
        Self::build(Some(Zeroizing::new(psk)), None)
    }

    pub fn with_expected_peer(peer: [u8; 32]) -> Result<Self, HandshakeError> {
        Self::build(None, Some(peer))
    }

    pub fn with_psk_and_peer(psk: [u8; 32], peer: [u8; 32]) -> Result<Self, HandshakeError> {
        Self::build(Some(Zeroizing::new(psk)), Some(peer))
    }

    fn build(
        psk: Option<Zeroizing<[u8; 32]>>,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self, HandshakeError> {
        let mut sk = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut sk[..]).map_err(|_| HandshakeError::Rng)?;
        let secret = StaticSecret::from(*sk);
        let public = PublicKey::from(&secret);
        Ok(Self { secret, public, psk, expected_peer })
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn complete(self, peer_pub: [u8; 32]) -> Result<DerivedState, HandshakeError> {
        if let Some(expected) = self.expected_peer {
            if expected != peer_pub {
                return Err(HandshakeError::PeerMismatch);
            }
        }
        let peer = PublicKey::from(peer_pub);
        let shared = self.secret.diffie_hellman(&peer);
        if shared.as_bytes() == &[0u8; 32] {
            return Err(HandshakeError::InvalidPublicKey);
        }
        DerivedState::derive(shared.as_bytes(), self.psk.as_deref())
    }
}

pub struct DerivedState {
    matrix: SpatialMatrix,
    coord: Coord,
    hidden_seed: Zeroizing<[u8; 32]>,
}

impl DerivedState {
    pub(crate) fn derive(shared: &[u8; 32], psk: Option<&[u8; 32]>) -> Result<Self, HandshakeError> {
        let hk = Hkdf::<Sha256>::new(Some(b"spatial-aead-v2-salt"), shared);

        let mut master = Zeroizing::new([0u8; KEY_SIZE]);
        hk.expand(b"spatial-master-v2", &mut master[..])
            .map_err(|_| HandshakeError::Hkdf)?;

        if let Some(psk) = psk {
            let hk_psk = Hkdf::<Sha256>::new(Some(psk), &master[..]);
            let mut mixed = Zeroizing::new([0u8; KEY_SIZE]);
            hk_psk.expand(b"spatial-psk-mix-v2", &mut mixed[..])
                .map_err(|_| HandshakeError::Hkdf)?;
            *master = *mixed;
        }

        let matrix = SpatialMatrix::expand(&master[..]);
        let hk_m = Hkdf::<Sha256>::new(None, &master[..]);

        let mut coord_bytes = Zeroizing::new([0u8; 3]);
        hk_m.expand(b"spatial-start-coord-v2", &mut coord_bytes[..])
            .map_err(|_| HandshakeError::Hkdf)?;
        let coord = Coord::new(coord_bytes[0], coord_bytes[1], coord_bytes[2]);

        let mut hidden_seed = Zeroizing::new([0u8; 32]);
        hk_m.expand(b"spatial-hidden-seed-v2", &mut hidden_seed[..])
            .map_err(|_| HandshakeError::Hkdf)?;

        Ok(Self { matrix, coord, hidden_seed })
    }

    pub(crate) fn into_parts(self) -> (SpatialMatrix, Coord, Zeroizing<[u8; 32]>) {
        (self.matrix, self.coord, self.hidden_seed)
    }
}
