# 04. Транспорты и CLI

## 4.1. Бинарь и пример

* `src/main.rs` — `cargo run --bin spatial-aead`
* `examples/demo.rs` — `cargo run --example demo`

Аргументы: `--role {alice,bob}`, `--proto {tcp,udp,ws}`, `--addr`,
`--count`, `--msg`.

## 4.2. TCP

```bash
cargo run --bin spatial-aead -- --role alice --proto tcp --addr 127.0.0.1:9000
cargo run --bin spatial-aead -- --role bob   --proto tcp --addr 127.0.0.1:9000
```

Фрейминг: `u32 BE length` + body. In-order нативно — цепочка координат
работает без доработок.

## 4.3. UDP

```bash
cargo run --bin spatial-aead -- --role alice --proto udp --addr 127.0.0.1:9001
cargo run --bin spatial-aead -- --role bob   --proto udp --addr 127.0.0.1:9001
```

Демо на loopback не требует ACK. В реальной сети используйте:

```rust
use spatial_aead::ReliableConfig;
use std::time::Duration;

let cfg = ReliableConfig {
    max_retries: 5,
    timeout: Duration::from_millis(200),
};

session.send_reliable(&mut t, msg, &cfg).await?;
let msg = session.recv_reliable(&mut t).await?;
```

**Ограничение:** strict ping-pong. Для пайплайна — TCP/QUIC.

## 4.4. WebSocket

```bash
cargo run --bin spatial-aead -- --role alice --proto ws --addr 127.0.0.1:9002
cargo run --bin spatial-aead -- --role bob   --proto ws --addr 127.0.0.1:9002
```

Кадр — binary message.

## 4.5. Интеграция

### Классический Handshake (TCP/WS)

```rust
use spatial_aead::{server_handshake, client_handshake};

let mut session = server_handshake(&mut t).await?;
```

### Noise_XX + pinning

```rust
use spatial_aead::{NoiseIdentity, noise_server_handshake, noise_client_handshake};

let id = NoiseIdentity::generate()?;
let mut session = noise_server_handshake(&mut t, &id, Some(peer_pub), None).await?;
```

### Ручной Handshake (pinning / PSK без Noise)

```rust
use spatial_aead::{Handshake, Session};

let hs = Handshake::with_psk_and_peer(psk, peer_pub)?;
// ... обмен 32-байтными ключами через transport ...
let state = hs.complete(peer_pub)?;
let mut session = Session::new(state);
```

## 4.6. Эвристика

```rust
use spatial_aead::ThreatLevel;

match session.threat_level() {
    ThreatLevel::None => {}
    ThreatLevel::Low => log::warn!("единичный сбой"),
    ThreatLevel::Medium => log::error!("вероятный зонд, включите аудит"),
    ThreatLevel::High => {
        // рвать сессию, эскалировать
    }
}
```

## 4.7. Release-профиль

```toml
[profile.release]
lto           = true
codegen-units = 1
```

Дополнительно для продакшена: `panic = "abort"`, `strip = "symbols"`.
