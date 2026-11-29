//! Spatial AEAD — гибридный AEAD с 3D-матрицей ключей, replay-window,
//! явным rekey, pinning пира, аутентифицированным рукопожатием (Noise_XX),
//! надёжной доставкой для UDP (ACK) и эвристикой обнаружения MITM.

pub mod handshake;
pub mod heuristics;
pub mod helpers;
pub mod matrix;
pub mod noise;
pub mod reliable;
pub mod session;
pub mod transport;

pub use handshake::{DerivedState, Handshake, HandshakeError};
pub use heuristics::ThreatLevel;
pub use helpers::{client_handshake, server_handshake, HandshakeHelperError};
pub use matrix::{Coord, Direction, SpatialMatrix, KEY_SIZE, MATRIX_N};
pub use noise::{
    noise_client_handshake, noise_server_handshake, NoiseError, NoiseIdentity,
};
pub use reliable::{ReliableConfig, ACK_LEN};
pub use session::{
    Session, SessionConfig, SessionError, SessionStats, CIPHERTEXT_FRAME_SIZE,
    DEFAULT_REKEY_INTERVAL, FULL_FRAME_SIZE, MAX_MSG_LEN, NONCE_SIZE,
};
pub use transport::{TcpTransport, Transport, TransportError, UdpTransport, WsTransport};