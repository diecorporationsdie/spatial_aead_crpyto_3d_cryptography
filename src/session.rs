use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::handshake::DerivedState;
use crate::matrix::{Coord, Direction, SpatialMatrix};

pub const PLAINTEXT_FRAME_SIZE: usize = 256;
pub const MAX_MSG_LEN: usize = 248;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const CIPHERTEXT_FRAME_SIZE: usize = PLAINTEXT_FRAME_SIZE + TAG_SIZE;
pub const FULL_FRAME_SIZE: usize = NONCE_SIZE + CIPHERTEXT_FRAME_SIZE;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("message too long: {0} > {1}")]
    MessageTooLong(usize, usize),
    #[error("bad frame size: {0} != {1}")]
    BadFrameSize(usize, usize),
    #[error("AEAD encryption/decryption failed")]
    Aead,
    #[error("invalid length field: {0}")]
    InvalidLength(usize),
    #[error("OS randomness unavailable")]
    Rng,
}

pub struct Session {
    matrix: SpatialMatrix,
    coord: Coord,
    hidden_seed: Zeroizing<[u8; 32]>,
    send_counter: u64,
    recv_counter: u64,
}

impl Session {
    pub fn new(state: DerivedState) -> Self {
        let (matrix, coord, hidden_seed) = state.into_parts();
        Self {
            matrix,
            coord,
            hidden_seed,
            send_counter: 0,
            recv_counter: 0,
        }
    }

    pub fn coord(&self) -> Coord {
        self.coord
    }

    fn hidden_pos(&self, counter: u64, len: usize) -> usize {
        let mut h = Sha256::new();
        h.update(&self.hidden_seed[..]);
        h.update(counter.to_be_bytes());
        h.update((len as u64).to_be_bytes());
        let d = h.finalize();
        let range = (PLAINTEXT_FRAME_SIZE - 2 - len).max(1);
        2 + len + (d[0] as usize % range)
    }

    pub fn encrypt(&mut self, msg: &[u8]) -> Result<Vec<u8>, SessionError> {
        if msg.len() > MAX_MSG_LEN {
            return Err(SessionError::MessageTooLong(msg.len(), MAX_MSG_LEN));
        }

        let key_bytes = *self.matrix.get(self.coord);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

        let offset_byte: u8 = rand::random();

        let mut pt = Zeroizing::new([0u8; PLAINTEXT_FRAME_SIZE]);
        pt[0..2].copy_from_slice(&(msg.len() as u16).to_be_bytes());
        pt[2..2 + msg.len()].copy_from_slice(msg);

        let h = self.hidden_pos(self.send_counter, msg.len());
        pt[h] = offset_byte;

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| SessionError::Rng)?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct = cipher
            .encrypt(nonce, &pt[..])
            .map_err(|_| SessionError::Aead)?;

        let mut frame = Vec::with_capacity(FULL_FRAME_SIZE);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ct);

        self.coord.step(Direction::from_byte(offset_byte));
        self.send_counter = self.send_counter.wrapping_add(1);

        Ok(frame)
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, SessionError> {
        if frame.len() != FULL_FRAME_SIZE {
            return Err(SessionError::BadFrameSize(frame.len(), FULL_FRAME_SIZE));
        }
        let nonce_bytes = &frame[..NONCE_SIZE];
        let ct = &frame[NONCE_SIZE..];

        let key_bytes = *self.matrix.get(self.coord);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let pt = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(nonce_bytes), ct)
                .map_err(|_| SessionError::Aead)?,
        );

        if pt.len() != PLAINTEXT_FRAME_SIZE {
            return Err(SessionError::Aead);
        }

        let len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
        if len > MAX_MSG_LEN {
            return Err(SessionError::InvalidLength(len));
        }

        let h = self.hidden_pos(self.recv_counter, len);
        let offset_byte = pt[h];

        let msg = pt[2..2 + len].to_vec();

        self.coord.step(Direction::from_byte(offset_byte));
        self.recv_counter = self.recv_counter.wrapping_add(1);

        Ok(msg)
    }
}