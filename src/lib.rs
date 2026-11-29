//! Spatial AEAD — гибридный AEAD с 3D-матрицей ключей, replay-window,
//! явным rekey, pinning пира, аутентифицированным рукопожатием (Noise_XX),
//! надёжной доставкой для UDP (ACK) и эвристикой обнаружения MITM.

pub mod config;
pub mod handshake;
pub mod heuristics;
pub mod helpers;
pub mod matrix;
pub mod noise;
pub mod reliable;
pub mod session;
pub mod transport;

pub use config::{HANDSHAKE_TIMEOUT, REPLAY_ACK_BUDGET, REPLAY_ACK_WINDOW};
pub use handshake::{DerivedState, Handshake, HandshakeError};
pub use heuristics::ThreatLevel;
pub use helpers::{
    client_handshake, client_handshake_with_timeout, server_handshake,
    server_handshake_with_timeout, HandshakeHelperError,
};
pub use matrix::{Coord, Direction, SpatialMatrix, KEY_SIZE, MATRIX_N};
pub use noise::{
    noise_client_handshake, noise_client_handshake_with_timeout,
    noise_server_handshake, noise_server_handshake_with_timeout, NoiseError,
    NoiseIdentity,
};
pub use reliable::{ReliableConfig, ACK_LEN};
pub use session::{
    Session, SessionConfig, SessionError, SessionStats, CIPHERTEXT_FRAME_SIZE,
    DEFAULT_REKEY_INTERVAL, FULL_FRAME_SIZE, MAX_MSG_LEN, NONCE_SIZE,
};
pub use transport::{TcpTransport, Transport, TransportError, UdpTransport, WsTransport};
