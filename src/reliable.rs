//! Надёжная доставка для UDP через ACK по схеме stop-and-wait.
//!
//! Режим рассчитан на строгий ping-pong (без пайплайна).
//! Для TCP/WS методы не нужны — они уже дают in-order доставку.

use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::time::timeout;

use crate::session::{Session, SessionError};
use crate::transport::Transport;

pub use crate::session::{ACK_LEN, ACK_TAG_LEN};

#[derive(Debug, Clone, Copy)]
pub struct ReliableConfig {
    pub max_retries: usize,
    pub timeout: Duration,
}

impl Default for ReliableConfig {
    fn default() -> Self {
        Self { max_retries: 5, timeout: Duration::from_millis(200) }
    }
}

impl Session {
    pub async fn send_reliable<T: Transport>(
        &mut self,
        t: &mut T,
        msg: &[u8],
        cfg: &ReliableConfig,
    ) -> Result<(), SessionError> {
        let frame = self.encrypt(msg)?;
        let seq = self.send_counter.wrapping_sub(1);
        let expected_ack = self.make_ack(seq);

        for _ in 0..=cfg.max_retries {
            t.send_frame(&frame).await?;
            match timeout(cfg.timeout, t.recv_frame()).await {
                Ok(Ok(reply)) => {
                    if reply.len() == expected_ack.len()
                        && bool::from(reply.ct_eq(&expected_ack))
                    {
                        return Ok(());
                    }
                    self.stats.bad_frames += 1;
                }
                Ok(Err(e)) => return Err(SessionError::Transport(e)),
                Err(_) => {
                    self.stats.ack_timeouts += 1;
                }
            }
        }
        Err(SessionError::TooManyRetries)
    }

    pub async fn recv_reliable<T: Transport>(
        &mut self,
        t: &mut T,
    ) -> Result<Vec<u8>, SessionError> {
        loop {
            let frame = t.recv_frame().await?;
            match self.decrypt(&frame) {
                Ok(msg) => {
                    let seq = self.last_received_seq().ok_or(SessionError::Aead)?;
                    let ack = self.make_ack(seq);
                    t.send_frame(&ack).await?;
                    return Ok(msg);
                }
                Err(SessionError::Replay(seq)) if Some(seq) == self.last_received_seq() => {
                    // Легитимный ретрансмит: предыдущий ACK потерялся. ACK'аем
                    // повторно, но не более `REPLAY_ACK_BUDGET` раз за окно —
                    // иначе атакующий получит amplification-вектор.
                    if self.ack_limiter.allow(seq) {
                        let ack = self.make_ack(seq);
                        t.send_frame(&ack).await?;
                    } else {
                        self.stats.ack_rate_limited += 1;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}
