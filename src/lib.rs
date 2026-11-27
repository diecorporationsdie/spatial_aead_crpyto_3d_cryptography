//! Spatial AEAD — гибридный AEAD с 3D-матрицей ключей и
//! стеганографической передачей направления мутации.
//!
//! Основные компоненты:
//! * [`matrix::SpatialMatrix`] — 3D-матрица ключей N×N×N.
//! * [`handshake::Handshake`]   — X25519 + HKDF.
//! * [`session::Session`]       — шифрование/дешифрование с мутацией состояния.
//! * [`transport`]              — TCP/UDP/WebSocket.

pub mod matrix;
pub mod handshake;
pub mod session;
pub mod transport;

pub use matrix::{Coord, Direction, SpatialMatrix, KEY_SIZE, MATRIX_N};
pub use handshake::{DerivedState, Handshake, HandshakeError};
pub use session::{Session, SessionError, CIPHERTEXT_FRAME_SIZE, MAX_MSG_LEN, NONCE_SIZE};
pub use transport::{
    TcpTransport, Transport, TransportError, UdpTransport, WsTransport,
};
