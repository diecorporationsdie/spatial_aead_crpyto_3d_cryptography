use std::time::{Duration, Instant};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{REPLAY_ACK_BUDGET, REPLAY_ACK_WINDOW};
use crate::handshake::DerivedState;
use crate::heuristics::{
    ThreatLevel, ACK_RATE_LIMITED_HIGH, ACK_RATE_LIMITED_MEDIUM, ACK_TIMEOUT_HIGH,
    ACK_TIMEOUT_MEDIUM, FAILURES_HIGH, FAILURES_LOW, FAILURES_MEDIUM,
};
use crate::matrix::{Coord, Direction, SpatialMatrix, KEY_SIZE};
use crate::transport::TransportError;

pub const PLAINTEXT_FRAME_SIZE: usize = 256;
pub const MAX_MSG_LEN: usize = 248;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const SEQ_SIZE: usize = 8;
pub const CIPHERTEXT_FRAME_SIZE: usize = PLAINTEXT_FRAME_SIZE + TAG_SIZE;
pub const FULL_FRAME_SIZE: usize = SEQ_SIZE + NONCE_SIZE + CIPHERTEXT_FRAME_SIZE;
pub const ACK_TAG_LEN: usize = 16;
pub const ACK_LEN: usize = SEQ_SIZE + ACK_TAG_LEN;

/// Авто-rekey по умолчанию **отключён**: при наличии in-flight сообщений
/// счётчики `sent + received` на сторонах расходятся и триггер срабатывает
/// несинхронно. Включайте только в строгом lockstep-режиме (ping-pong без
/// пайплайна) либо вызывайте `Session::rekey()` вручную в безопасной точке.
pub const DEFAULT_REKEY_INTERVAL: u64 = 0;
const REPLAY_WINDOW_BITS: usize = 64;

type HmacSha256 = Hmac<Sha256>;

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
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("reliable send: too many retries")]
    TooManyRetries,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SessionStats {
    pub sent: u64,
    pub received: u64,
    pub rekeys: u64,
    pub epoch: u64,
    pub aead_failures: u64,
    pub replay_attempts: u64,
    pub ack_timeouts: u64,
    pub ack_rate_limited: u64,
    pub bad_frames: u64,
}

impl SessionStats {
    pub fn threat_level(&self) -> ThreatLevel {
        let failures = self.aead_failures + self.replay_attempts + self.bad_frames;
        if self.ack_timeouts >= ACK_TIMEOUT_HIGH
            || self.ack_rate_limited >= ACK_RATE_LIMITED_HIGH
            || failures >= FAILURES_HIGH
        {
            ThreatLevel::High
        } else if self.ack_timeouts >= ACK_TIMEOUT_MEDIUM
            || self.ack_rate_limited >= ACK_RATE_LIMITED_MEDIUM
            || failures >= FAILURES_MEDIUM
        {
            ThreatLevel::Medium
        } else if failures >= FAILURES_LOW {
            ThreatLevel::Low
        } else {
            ThreatLevel::None
        }
    }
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

/// Ограничивает число ACK, отправляемых на ретрансмиты одного `seq`.
/// Защищает от amplification-атаки: атакующий не сможет заставить
/// получателя генерировать неограниченный поток HMAC-ACK.
pub(crate) struct AckRateLimiter {
    budget: u32,
    window: Duration,
    state: Option<(u64, u32, Instant)>,
}

impl AckRateLimiter {
    pub(crate) fn new(budget: u32, window: Duration) -> Self {
        Self { budget: budget.max(1), window, state: None }
    }

    /// `true` — можно отправить ACK; иначе — дропнуть без ответа.
    pub(crate) fn allow(&mut self, seq: u64) -> bool {
        let now = Instant::now();
        match self.state {
            Some((s, rem, start)) if s == seq => {
                if now.duration_since(start) >= self.window {
                    self.state = Some((seq, self.budget.saturating_sub(1), now));
                    true
                } else if rem > 0 {
                    self.state = Some((seq, rem - 1, start));
                    true
                } else {
                    false
                }
            }
            _ => {
                self.state = Some((seq, self.budget.saturating_sub(1), now));
                true
            }
        }
    }

    pub(crate) fn reset(&mut self) {
        self.state = None;
    }
}

pub struct Session {
    config: SessionConfig,
    matrix: SpatialMatrix,
    coord: Coord,
    hidden_seed: Zeroizing<[u8; 32]>,
    ack_key: Zeroizing<[u8; 32]>,
    epoch: u64,
    pub(crate) send_counter: u64,
    total: u64,
    replay: ReplayWindow,
    pub(crate) last_decrypted_seq: Option<u64>,
    pub(crate) ack_limiter: AckRateLimiter,
    pub(crate) stats: SessionStats,
}

impl Session {
    pub fn new(state: DerivedState) -> Self {
        Self::with_config(state, SessionConfig::default())
    }

    pub fn with_config(state: DerivedState, config: SessionConfig) -> Self {
        let (matrix, coord, hidden_seed) = state.into_parts();
        let ack_key = Zeroizing::new(derive_ack_key(&hidden_seed[..], 0));
        Self {
            config,
            matrix,
            coord,
            hidden_seed,
            ack_key,
            epoch: 0,
            send_counter: 0,
            total: 0,
            replay: ReplayWindow::new(),
            last_decrypted_seq: None,
            ack_limiter: AckRateLimiter::new(REPLAY_ACK_BUDGET, REPLAY_ACK_WINDOW),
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

    pub fn threat_level(&self) -> ThreatLevel {
        self.stats.threat_level()
    }

    pub(crate) fn last_received_seq(&self) -> Option<u64> {
        self.last_decrypted_seq
    }

    pub(crate) fn make_ack(&self, seq: u64) -> Vec<u8> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.ack_key[..])
            .expect("32-byte key is valid for HMAC-SHA256");
        mac.update(&seq.to_be_bytes());
        let tag = mac.finalize().into_bytes();
        let mut out = Vec::with_capacity(ACK_LEN);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&tag[..ACK_TAG_LEN]);
        out
    }

    #[allow(dead_code)]
    pub(crate) fn verify_ack(&self, ack: &[u8]) -> Option<u64> {
        if ack.len() != ACK_LEN {
            return None;
        }
        let seq = u64::from_be_bytes(ack[..SEQ_SIZE].try_into().ok()?);
        let expected = self.make_ack(seq);
        if bool::from(expected.ct_eq(ack)) {
            Some(seq)
        } else {
            None
        }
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
        self.ack_key = Zeroizing::new(derive_ack_key(
            &self.hidden_seed[..],
            self.epoch.wrapping_add(1),
        ));
        self.epoch = self.epoch.wrapping_add(1);
        self.send_counter = 0;
        self.total = 0;
        self.replay.reset();
        self.last_decrypted_seq = None;
        self.ack_limiter.reset();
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
            self.stats.bad_frames += 1;
            return Err(SessionError::BadFrameSize(frame.len(), FULL_FRAME_SIZE));
        }

        let mut seq_bytes = [0u8; SEQ_SIZE];
        seq_bytes.copy_from_slice(&frame[..SEQ_SIZE]);
        let seq = u64::from_be_bytes(seq_bytes);

        if !self.replay.precheck(seq) {
            if Some(seq) != self.last_decrypted_seq {
                self.stats.replay_attempts += 1;
            }
            return Err(SessionError::Replay(seq));
        }

        let nonce_bytes = &frame[SEQ_SIZE..SEQ_SIZE + NONCE_SIZE];
        let ct = &frame[SEQ_SIZE + NONCE_SIZE..];

        let key_bytes = *self.matrix.get(self.coord);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

        let pt = match cipher.decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload { msg: ct, aad: &seq_bytes },
        ) {
            Ok(p) => Zeroizing::new(p),
            Err(_) => {
                self.stats.aead_failures += 1;
                return Err(SessionError::Aead);
            }
        };

        if pt.len() != PLAINTEXT_FRAME_SIZE {
            self.stats.bad_frames += 1;
            return Err(SessionError::Aead);
        }

        let len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
        if len > self.config.max_msg_len {
            self.stats.bad_frames += 1;
            return Err(SessionError::InvalidLength(len));
        }

        let h = self.hidden_pos(seq, len);
        let offset_byte = pt[h];
        let msg = pt[2..2 + len].to_vec();

        self.replay.commit(seq);
        self.last_decrypted_seq = Some(seq);
        self.coord.step(Direction::from_byte(offset_byte));
        self.total += 1;
        self.stats.received += 1;
        Ok(msg)
    }
}

fn derive_ack_key(hidden_seed: &[u8], epoch: u64) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(hidden_seed), b"spatial-ack-v1");
    let mut out = [0u8; 32];
    hk.expand(&epoch.to_be_bytes(), &mut out)
        .expect("32 bytes fits HKDF");
    out
}

impl Drop for Session {
    fn drop(&mut self) {
        self.hidden_seed.fill(0);
        self.ack_key.fill(0);
        self.send_counter = 0;
        self.total = 0;
        self.replay.reset();
        self.last_decrypted_seq = None;
        self.ack_limiter.reset();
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

    #[test]
    fn threat_level_rises_on_aead_failures() {
        let (mut a, mut b) = pair();
        let f = b.encrypt(b"ping").unwrap();
        assert_eq!(a.threat_level(), ThreatLevel::None);
        let mut tampered = f.clone();
        tampered[0] ^= 0xFF;
        let _ = a.decrypt(&tampered);
        assert_eq!(a.threat_level(), ThreatLevel::Low);
    }

    #[test]
    fn ack_limiter_budget() {
        let mut lim = AckRateLimiter::new(3, Duration::from_secs(3600));
        assert!(lim.allow(7));
        assert!(lim.allow(7));
        assert!(lim.allow(7));
        assert!(!lim.allow(7));
        assert!(lim.allow(8));
    }

    #[test]
    fn ack_limiter_resets_window() {
        let mut lim = AckRateLimiter::new(1, Duration::from_secs(0));
        assert!(lim.allow(5));
        std::thread::sleep(Duration::from_millis(1));
        assert!(lim.allow(5));
    }
}
