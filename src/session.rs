use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::handshake::DerivedState;
use crate::matrix::{Coord, Direction, SpatialMatrix, KEY_SIZE};

pub const PLAINTEXT_FRAME_SIZE: usize = 256;
pub const MAX_MSG_LEN: usize = 248;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const SEQ_SIZE: usize = 8;
pub const CIPHERTEXT_FRAME_SIZE: usize = PLAINTEXT_FRAME_SIZE + TAG_SIZE;
pub const FULL_FRAME_SIZE: usize = SEQ_SIZE + NONCE_SIZE + CIPHERTEXT_FRAME_SIZE;

/// Авто-rekey по умолчанию **отключён**: при наличии in-flight сообщений
/// счётчики `sent + received` на сторонах расходятся и триггер срабатывает
/// несинхронно. Включайте только в строгом lockstep-режиме (ping-pong без
/// пайплайна) либо вызывайте `Session::rekey()` вручную в безопасной точке.
pub const DEFAULT_REKEY_INTERVAL: u64 = 0;
const REPLAY_WINDOW_BITS: usize = 64;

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
    #[error("replay detected: seq {0}")]
    Replay(u64),
    #[error("rekey failed")]
    Rekey,
    #[error("OS randomness unavailable")]
    Rng,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SessionStats {
    pub sent: u64,
    pub received: u64,
    pub rekeys: u64,
    pub epoch: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    pub max_msg_len: usize,
    /// 0 — авто-rekey выключен (рекомендуется в продакшене).
    pub rekey_interval: u64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_msg_len: MAX_MSG_LEN,
            rekey_interval: DEFAULT_REKEY_INTERVAL,
        }
    }
}

struct ReplayWindow {
    last: u64,
    bits: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self { last: 0, bits: 0 }
    }

    /// `true`, если пакет можно принять (новый или in-window невиденный).
    /// `diff >= window` — reject, а не accept.
    fn precheck(&self, seq: u64) -> bool {
        if seq > self.last {
            return true;
        }
        let diff = self.last - seq;
        diff < REPLAY_WINDOW_BITS as u64 && (self.bits & (1u64 << diff)) == 0
    }

    fn commit(&mut self, seq: u64) {
        if seq > self.last {
            let shift = seq - self.last;
            self.bits = if shift >= REPLAY_WINDOW_BITS as u64 {
                0
            } else {
                self.bits << shift
            };
            self.bits |= 1;
            self.last = seq;
        } else {
            let diff = self.last - seq;
            if diff < REPLAY_WINDOW_BITS as u64 {
                self.bits |= 1u64 << diff;
            }
        }
    }

    fn reset(&mut self) {
        self.last = 0;
        self.bits = 0;
    }
}

pub struct Session {
    config: SessionConfig,
    matrix: SpatialMatrix,
    coord: Coord,
    hidden_seed: Zeroizing<[u8; 32]>,
    epoch: u64,
    send_counter: u64,
    total: u64,
    replay: ReplayWindow,
    stats: SessionStats,
}

impl Session {
    pub fn new(state: DerivedState) -> Self {
        Self::with_config(state, SessionConfig::default())
    }

    pub fn with_config(state: DerivedState, config: SessionConfig) -> Self {
        let (matrix, coord, hidden_seed) = state.into_parts();
        Self {
            config,
            matrix,
            coord,
            hidden_seed,
            epoch: 0,
            send_counter: 0,
            total: 0,
            replay: ReplayWindow::new(),
            stats: SessionStats::default(),
        }
    }

    pub fn coord(&self) -> Coord {
        self.coord
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn stats(&self) -> SessionStats {
        SessionStats { epoch: self.epoch, ..self.stats }
    }

    fn hidden_pos(&self, seq: u64, len: usize) -> usize {
        let mut h = Sha256::new();
        h.update(&self.hidden_seed[..]);
        h.update(seq.to_be_bytes());
        h.update((len as u64).to_be_bytes());
        let d = h.finalize();
        let range = (PLAINTEXT_FRAME_SIZE - 2 - len).max(1);
        2 + len + (d[0] as usize % range)
    }

    fn maybe_rekey(&mut self) -> Result<(), SessionError> {
        let interval = self.config.rekey_interval;
        if interval > 0 && self.total >= interval {
            self.rekey()?;
        }
        Ok(())
    }

    /// Детерминирован от `(hidden_seed, epoch)` — обе стороны придут
    /// к одинаковому состоянию, если вызовут в одной точке.
    pub fn rekey(&mut self) -> Result<(), SessionError> {
        let hk = Hkdf::<Sha256>::new(Some(&self.hidden_seed[..]), b"spatial-rekey-v2");

        let mut master = Zeroizing::new([0u8; KEY_SIZE]);
        hk.expand(&self.epoch.to_be_bytes(), &mut master[..])
            .map_err(|_| SessionError::Rekey)?;

        let hk_m = Hkdf::<Sha256>::new(None, &master[..]);

        let mut coord_bytes = Zeroizing::new([0u8; 3]);
        hk_m.expand(b"rekey-coord", &mut coord_bytes[..])
            .map_err(|_| SessionError::Rekey)?;

        let mut seed = Zeroizing::new([0u8; 32]);
        hk_m.expand(b"rekey-seed", &mut seed[..])
            .map_err(|_| SessionError::Rekey)?;

        self.matrix = SpatialMatrix::expand(&master[..]);
        self.coord = Coord::new(coord_bytes[0], coord_bytes[1], coord_bytes[2]);
        self.hidden_seed = seed;
        self.epoch = self.epoch.wrapping_add(1);
        self.send_counter = 0;
        self.total = 0;
        self.replay.reset();
        self.stats.rekeys += 1;
        Ok(())
    }

    pub fn encrypt(&mut self, msg: &[u8]) -> Result<Vec<u8>, SessionError> {
        self.maybe_rekey()?;

        if msg.len() > self.config.max_msg_len {
            return Err(SessionError::MessageTooLong(msg.len(), self.config.max_msg_len));
        }

        let seq = self.send_counter;
        let seq_bytes = seq.to_be_bytes();

        let key_bytes = *self.matrix.get(self.coord);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

        let offset_byte: u8 = rand::random();

        let mut pt = Zeroizing::new([0u8; PLAINTEXT_FRAME_SIZE]);
        pt[0..2].copy_from_slice(&(msg.len() as u16).to_be_bytes());
        pt[2..2 + msg.len()].copy_from_slice(msg);
        let h = self.hidden_pos(seq, msg.len());
        pt[h] = offset_byte;

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| SessionError::Rng)?;

        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &pt[..], aad: &seq_bytes },
            )
            .map_err(|_| SessionError::Aead)?;

        let mut frame = Vec::with_capacity(FULL_FRAME_SIZE);
        frame.extend_from_slice(&seq_bytes);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ct);

        self.coord.step(Direction::from_byte(offset_byte));
        self.send_counter = self.send_counter.wrapping_add(1);
        self.total += 1;
        self.stats.sent += 1;
        Ok(frame)
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, SessionError> {
        self.maybe_rekey()?;

        if frame.len() != FULL_FRAME_SIZE {
            return Err(SessionError::BadFrameSize(frame.len(), FULL_FRAME_SIZE));
        }

        let mut seq_bytes = [0u8; SEQ_SIZE];
        seq_bytes.copy_from_slice(&frame[..SEQ_SIZE]);
        let seq = u64::from_be_bytes(seq_bytes);

        if !self.replay.precheck(seq) {
            return Err(SessionError::Replay(seq));
        }

        let nonce_bytes = &frame[SEQ_SIZE..SEQ_SIZE + NONCE_SIZE];
        let ct = &frame[SEQ_SIZE + NONCE_SIZE..];

        let key_bytes = *self.matrix.get(self.coord);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce_bytes),
                    Payload { msg: ct, aad: &seq_bytes },
                )
                .map_err(|_| SessionError::Aead)?,
        );

        if pt.len() != PLAINTEXT_FRAME_SIZE {
            return Err(SessionError::Aead);
        }

        let len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
        if len > self.config.max_msg_len {
            return Err(SessionError::InvalidLength(len));
        }

        let h = self.hidden_pos(seq, len);
        let offset_byte = pt[h];
        let msg = pt[2..2 + len].to_vec();

        self.replay.commit(seq);
        self.coord.step(Direction::from_byte(offset_byte));
        self.total += 1;
        self.stats.received += 1;
        Ok(msg)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // hidden_seed: Zeroizing сам обнулит; явно для читаемости.
        self.hidden_seed.fill(0);
        self.send_counter = 0;
        self.total = 0;
        self.replay.reset();
        // matrix: SpatialMatrix::Drop zeroize'ит все ячейки.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::Handshake;

    fn pair() -> (Session, Session) {
        let a = Handshake::new().unwrap();
        let b = Handshake::new().unwrap();
        let (ap, bp) = (a.public_bytes(), b.public_bytes());
        let as_ = a.complete(bp).unwrap();
        let bs_ = b.complete(ap).unwrap();
        (Session::new(as_), Session::new(bs_))
    }

    #[test]
    fn roundtrip_and_replay_rejected() {
        let (mut a, mut b) = pair();
        let f = b.encrypt(b"ping").unwrap();
        assert_eq!(a.decrypt(&f).unwrap(), b"ping");
        assert!(matches!(a.decrypt(&f), Err(SessionError::Replay(0))));
    }

    #[test]
    fn ancient_replay_rejected() {
        let (mut a, mut b) = pair();
        let f0 = b.encrypt(b"first").unwrap();
        a.decrypt(&f0).unwrap();
        for _ in 0..100 {
            let f = b.encrypt(b"x").unwrap();
            a.decrypt(&f).unwrap();
        }
        assert!(matches!(a.decrypt(&f0), Err(SessionError::Replay(0))));
    }

    #[test]
    fn out_of_order_fails_at_aead() {
        // Skip 1 (нечётный сдвиг) гарантирует другой ключ: чётные сдвиги могут
        // взаимно сократиться на циклической матрице 8³.
        let (mut a, mut b) = pair();
        let f0 = b.encrypt(b"0").unwrap();
        let f1 = b.encrypt(b"1").unwrap();

        assert!(matches!(a.decrypt(&f1), Err(SessionError::Aead)));
        assert_eq!(a.decrypt(&f0).unwrap(), b"0");
        assert_eq!(a.decrypt(&f1).unwrap(), b"1");
        assert!(matches!(a.decrypt(&f1), Err(SessionError::Replay(1))));
    }

    #[test]
    fn in_window_but_chain_mismatch_fails_at_aead() {
        // a обработал 0..2 (last=2, coord на шаге 3). frames[6] в окне (6 > 2),
        // но ключ цепочки на шаге 6; разница 3 (нечётная) гарантирует mismatch.
        // Провал AEAD не портит состояние — последующие кадры идут по порядку.
        let (mut a, mut b) = pair();
        let frames: Vec<_> = (0..7).map(|_| b.encrypt(b"x").unwrap()).collect();
        for f in &frames[..3] {
            a.decrypt(f).unwrap();
        }
        assert!(matches!(a.decrypt(&frames[6]), Err(SessionError::Aead)));
        assert_eq!(a.decrypt(&frames[3]).unwrap(), b"x");
        assert_eq!(a.decrypt(&frames[4]).unwrap(), b"x");
    }

    #[test]
    fn tampered_aad_rejected() {
        let (mut a, mut b) = pair();
        let mut f = b.encrypt(b"ping").unwrap();
        f[0] ^= 0xFF;
        assert!(matches!(a.decrypt(&f), Err(_)));
    }

    #[test]
    fn psk_match_required() {
        let psk = [7u8; 32];
        let a = Handshake::with_psk(psk).unwrap();
        let b = Handshake::with_psk(psk).unwrap();
        let (ap, bp) = (a.public_bytes(), b.public_bytes());
        let mut sa = Session::new(a.complete(bp).unwrap());
        let mut sb = Session::new(b.complete(ap).unwrap());
        let f = sb.encrypt(b"x").unwrap();
        assert_eq!(sa.decrypt(&f).unwrap(), b"x");

        let c = Handshake::with_psk([0u8; 32]).unwrap();
        let d = Handshake::with_psk([1u8; 32]).unwrap();
        let (cp, dp) = (c.public_bytes(), d.public_bytes());
        let mut bad = Session::new(c.complete(dp).unwrap());
        let _ = d.complete(cp).unwrap();
        assert!(bad.decrypt(&f).is_err());
    }

    #[test]
    fn pinned_peer_mismatch() {
        let a = Handshake::new().unwrap();
        let b = Handshake::new().unwrap();
        let (ap, bp) = (a.public_bytes(), b.public_bytes());

        let pinned = Handshake::with_expected_peer([0u8; 32]).unwrap();
        assert!(matches!(
            pinned.complete(ap),
            Err(crate::handshake::HandshakeError::PeerMismatch)
        ));
        let good = Handshake::with_expected_peer(ap).unwrap();
        assert!(good.complete(ap).is_ok());

        let _ = b.complete(ap).unwrap();
        let _ = bp;
    }

    #[test]
    fn rekey_keeps_sync() {
        let cfg = SessionConfig { max_msg_len: MAX_MSG_LEN, rekey_interval: 3 };
        let a = Handshake::new().unwrap();
        let b = Handshake::new().unwrap();
        let (ap, bp) = (a.public_bytes(), b.public_bytes());
        let mut sa = Session::with_config(a.complete(bp).unwrap(), cfg);
        let mut sb = Session::with_config(b.complete(ap).unwrap(), cfg);

        for i in 0..10 {
            let msg = format!("m{i}");
            let f = sb.encrypt(msg.as_bytes()).unwrap();
            assert_eq!(sa.decrypt(&f).unwrap(), msg.as_bytes());
        }
        assert_eq!(sa.stats().rekeys, sb.stats().rekeys);
        assert_eq!(sa.epoch(), sb.epoch());
    }

    #[test]
    fn manual_rekey_stays_synced() {
        let a = Handshake::new().unwrap();
        let b = Handshake::new().unwrap();
        let (ap, bp) = (a.public_bytes(), b.public_bytes());
        let mut sa = Session::new(a.complete(bp).unwrap());
        let mut sb = Session::new(b.complete(ap).unwrap());

        for _ in 0..3 {
            let f = sb.encrypt(b"pre").unwrap();
            assert_eq!(sa.decrypt(&f).unwrap(), b"pre");
        }
        sa.rekey().unwrap();
        sb.rekey().unwrap();
        let f = sb.encrypt(b"post").unwrap();
        assert_eq!(sa.decrypt(&f).unwrap(), b"post");
        assert_eq!(sa.epoch(), 1);
        assert_eq!(sb.epoch(), 1);
    }
}