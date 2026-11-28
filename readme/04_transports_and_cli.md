# readme/04_transports_and_cli.md

# 04. Транспорты и CLI

## 4.1. Бинарь и пример

Крейт поставляет **два** идентичных по CLI интерфейса:

* `src/main.rs` — `cargo run --bin spatial-aead`
* `examples/demo.rs` — `cargo run --example demo`

Аргументы:

| Флаг | Значения |
|------|----------|
| `--role`  | `alice` (server) / `bob` (client) |
| `--proto` | `tcp` / `udp` / `ws` |
| `--addr`  | bind-адрес (server) или адрес сервера (client) |
| `--count` | число сообщений (по умолчанию 3) |
| `--msg`   | текст (по умолчанию `hello spatial`) |

## 4.2. TCP

```bash
cargo run --bin spatial-aead -- --role alice --proto tcp --addr 127.0.0.1:9000
cargo run --bin spatial-aead -- --role bob   --proto tcp --addr 127.0.0.1:9000
```

Фрейминг: `u32 BE length` + body. TCP даёт in-order доставку,
необходимую цепочке координат.

## 4.3. UDP

```bash
cargo run --bin spatial-aead -- --role alice --proto udp --addr 127.0.0.1:9001
cargo run --bin spatial-aead -- --role bob   --proto udp --addr 127.0.0.1:9001
```

Сервер узнаёт адрес клиента из первого пакета; клиент фиксирует peer
через `UdpSocket::connect`.

**Важно:** UDP не гарантирует порядок и доставку. Демо работает на
loopback, где потерь и переупорядочивания нет. В реальной сети нужен
свой ACK/rollback.

## 4.4. WebSocket

```bash
cargo run --bin spatial-aead -- --role alice --proto ws --addr 127.0.0.1:9002
cargo run --bin spatial-aead -- --role bob   --proto ws --addr 127.0.0.1:9002
```

Клиент соединяется по `ws://127.0.0.1:9002/`. Кадр — binary message.

## 4.5. Интеграция в свой проект

### Через хелперы (без pinning/PSK)

```rust
use spatial_aead::{server_handshake, client_handshake};
use spatial_aead::transport::{TcpTransport, Transport};

// Server (Alice)
let (stream, _) = listener.accept().await?;
let mut t = TcpTransport::new(stream);
let mut session = server_handshake(&mut t).await?;

// Client (Bob)
let stream = TcpStream::connect(addr).await?;
let mut t = TcpTransport::new(stream);
let mut session = client_handshake(&mut t).await?;
```

`HandshakeHelperError` объединяет `HandshakeError`, `TransportError` и
`BadHello(len)` — достаточно привести к своему `Box<dyn Error>`.

### Вручную (pinning / PSK)

```rust
use spatial_aead::{Handshake, Session};
use spatial_aead::transport::{Transport, TcpTransport};

let hs = Handshake::with_psk_and_peer(psk, expected_peer_pub)?;
let my_pub = hs.public_bytes();
transport.send_frame(&my_pub).await?;

let peer_pub = transport.recv_frame().await?;
let mut peer = [0u8; 32];
peer.copy_from_slice(&peer_pub);
let state = hs.complete(peer)?;

let mut session = Session::new(state);

let frame = session.encrypt(b"hello")?;
transport.send_frame(&frame).await?;

let back = transport.recv_frame().await?;
let msg = session.decrypt(&back)?;
```

## 4.6. Тесты

```bash
cargo test -- --nocapture
```

Тест поднимает на loopback TCP, UDP и WebSocket пары сервер/клиент.
Для каждого протокола: X25519-handshake → 5 сообщений → вывод координат
и hex-префикса шифротекста → проверка попарной уникальности шифротекстов.

## 4.7. Release-профиль

`Cargo.toml` включает:

```toml
[profile.release]
lto           = true
codegen-units = 1
```

Для продакшена дополнительно: `panic = "abort"`, `strip = "symbols"`,
`opt-level = "z"` (по вкусу).