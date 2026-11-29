use std::time::Duration;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const REPLAY_ACK_BUDGET: u32 = 5;
pub const REPLAY_ACK_WINDOW: Duration = Duration::from_secs(1);
