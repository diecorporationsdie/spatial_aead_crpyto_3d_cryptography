# 04. Транспорты и CLI

## 6.1. TCP

```bash
cargo run --example demo -- --role alice --proto tcp --addr 127.0.0.1:9000
cargo run --example demo -- --role bob   --proto tcp --addr 127.0.0.1:9000
```

Фрейминг: `u32 BE length` + body.

## 6.2. UDP

```bash
cargo run --example demo -- --role alice --proto udp --addr 127.0.0.1:9001
cargo run --example demo -- --role bob   --proto udp --addr 127.0.0.1:9001
```

Сервер узнаёт адрес клиента из первого пакета; клиент использует
`UdpSocket::connect` для фиксации peer.

## 6.3. WebSocket

```bash
cargo run --example demo -- --role alice --proto ws --addr 127.0.0.1:9002
cargo run --example demo -- --role bob   --proto ws --addr 127.0.0.1:9002
```

Клиент соединяется по `ws://127.0.0.1:9002/`. Кадр — binary message.

## 6.4. Интеграция в свой проект

```rust
use spatial_aead::{Handshake, Session};
use spatial_aead::transport::{Transport, TcpTransport};

let hs = Handshake::new()?;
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

## 6.5. Тесты

```bash
cargo test -- --nocapture
```

Тест поднимает на loopback TCP, UDP и WebSocket пары сервер/клиент.
Для каждого протокола: X25519-handshake → 5 сообщений → вывод координат
и hex-префикса шифротекста → проверка попарной уникальности шифротекстов.
