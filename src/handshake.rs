use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::matrix::{Coord, SpatialMatrix, KEY_SIZE, MATRIX_N};

/// RFC 5869: HKDF-Expand ограничен `255 * HashLen` байт = 8160 для SHA-256.
const HKDF_MAX_EXPAND: usize = 255 * 32;
const MATRIX_BYTES: usize = MATRIX_N * MATRIX_N * MATRIX_N * KEY_SIZE;

#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("invalid peer public key (degenerate DH)")]
    InvalidPublicKey,
    #[error("OS randomness unavailable")]
    Rng,
}

pub struct Handshake {
    secret: StaticSecret,
    public: PublicKey,
}

impl Handshake {
    pub fn new() -> Result<Self, HandshakeError> {
        let mut sk = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut sk[..]).map_err(|_| HandshakeError::Rng)?;
        let secret = StaticSecret::from(*sk);
        let public = PublicKey::from(&secret);
        Ok(Self { secret, public })
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn complete(self, peer_pub: [u8; 32]) -> Result<DerivedState, HandshakeError> {
        let peer = PublicKey::from(peer_pub);
        let shared = self.secret.diffie_hellman(&peer);
        if shared.as_bytes() == &[0u8; 32] {
            return Err(HandshakeError::InvalidPublicKey);
        }
        DerivedState::derive(shared.as_bytes())
    }
}

/// Секретное производное состояние. Поля приватны — наружу отдаются
/// только через `into_parts` (zeroizing-обёртки переезжают вместе с данными).
pub struct DerivedState {
    matrix: SpatialMatrix,
    coord: Coord,
    hidden_seed: Zeroizing<[u8; 32]>,
}

impl DerivedState {
    fn derive(shared: &[u8; 32]) -> Result<Self, HandshakeError> {
        let hk = Hkdf::<Sha256>::new(Some(b"spatial-aead-v1-salt"), shared);

        // 16384 байт матрицы не влезают в один HKDF-Expand: дробим на куски
        // по 8160 байт с уникальными info-метками.
        let mut matrix_bytes = Zeroizing::new(vec![0u8; MATRIX_BYTES]);
        for (i, chunk) in matrix_bytes.chunks_mut(HKDF_MAX_EXPAND).enumerate() {
            let info = format!("spatial-matrix-v1-{i}");
            hk.expand(info.as_bytes(), chunk)
                .map_err(|_| HandshakeError::Hkdf)?;
        }
        let matrix = SpatialMatrix::from_bytes(&matrix_bytes[..]).ok_or(HandshakeError::Hkdf)?;

        let mut coord_bytes = Zeroizing::new([0u8; 3]);
        hk.expand(b"spatial-start-coord-v1", &mut coord_bytes[..])
            .map_err(|_| HandshakeError::Hkdf)?;
        let coord = Coord::new(coord_bytes[0], coord_bytes[1], coord_bytes[2]);

        let mut hidden_seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"spatial-hidden-seed-v1", &mut hidden_seed[..])
            .map_err(|_| HandshakeError::Hkdf)?;

        Ok(Self { matrix, coord, hidden_seed })
    }

    pub(crate) fn into_parts(self) -> (SpatialMatrix, Coord, Zeroizing<[u8; 32]>) {
        (self.matrix, self.coord, self.hidden_seed)
    }
}