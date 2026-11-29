//! Эвристика трафика для раннего обнаружения MITM-попыток.
//!
//! Счётчики инкрементируются на события, которые в норме редки:
//! AEAD-провал, replay, неверный размер кадра, ack-timeout. Уровень
//! угрозы — монотонная функция от накопленных счётчиков.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ThreatLevel {
    #[default]
    None,
    /// Единичные AEAD/replay-сбои. Обычно шум или единичная попытка.
    Low,
    /// Повторяющиеся сбои. Возможен активный зонд.
    Medium,
    /// Устойчивые сбои или потеря ACK. Вероятный MITM/DoS.
    High,
}

pub const ACK_TIMEOUT_MEDIUM: u64 = 1;
pub const ACK_TIMEOUT_HIGH: u64 = 3;
pub const FAILURES_LOW: u64 = 1;
pub const FAILURES_MEDIUM: u64 = 3;
pub const FAILURES_HIGH: u64 = 10;