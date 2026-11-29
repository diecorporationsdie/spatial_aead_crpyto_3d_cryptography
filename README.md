# README.md

# spatial-aead

> Гибридный AEAD с **3D-матрицей ключей** (N×N×N), стеганографической
> передачей направления мутации, аутентифицированным рукопожатием
> (Noise_XX), надёжной доставкой для UDP (ACK) и эвристикой
> обнаружения MITM.

---

## Суть проекта

1. Стороны выполняют **X25519 Diffie-Hellman** либо **Noise_XX**
   (аутентифицированный вариант с pinning/PSK).
2. Из общего секрета через **HKDF-SHA256** выводится master-ключ, из которого
   **keystream ChaCha20** детерминированно разворачивает матрицу
   `8×8×8 = 512` ячеек по 32 байта. Отдельные HKDF-домены дают
   стартовые координаты `(x, y, z)` и seed для скрытой позиции.
3. На каждое сообщение:
   * берётся ключ из текущей ячейки;
   * генерируется случайный `offset_byte` (0..255);
   * байт прячется в padding фиксированного 256-байтного plaintext
     по позиции `h = SHA256(hidden_seed ‖ seq ‖ len)`;
   * plaintext шифруется **ChaCha20Poly1305** (AAD = seq);
   * координаты сдвигаются по одной из 6 осей.
4. Получатель расшифровывает, извлекает `offset_byte`, сдвигается.

> **Требование:** доставка в порядке отправки. Цепочка координат делает
> переупорядочивание невозможным — «перепрыгнутый» кадр шифровался
> другим ключом и не пройдёт AEAD.

## Ключевые возможности

| Возможность | Модуль |
|-------------|--------|
| Stateful AEAD (цепочка ключей) | `session` |
| Аутентифицированное рукопожатие (Noise_XX + pinning + PSK) | `noise` |
| Классический X25519 + PSK + pinning | `handshake` |
| Replay-window (64 бита) | `session` |
| Надёжная доставка для UDP (ACK, stop-and-wait) | `reliable` |
| Эвристика MITM (`ThreatLevel`) | `heuristics` |
| Хелперы рукопожатия для TCP/WS/UDP | `helpers` |

## Быстрый старт

```bash
cargo build
cargo test

# Бинарь
cargo run --bin spatial-aead -- --role alice --proto tcp --addr 127.0.0.1:9000
cargo run --bin spatial-aead -- --role bob   --proto tcp --addr 127.0.0.1:9000
```

Для UDP в реальной сети используйте `Session::send_reliable` /
`Session::recv_reliable` (см. `readme/04`).

## Для интеграторов

```rust
use spatial_aead::{server_handshake, client_handshake};

let mut session = server_handshake(&mut transport).await?;  // сервер
let mut session = client_handshake(&mut transport).await?;  // клиент
```

Для Noise_XX и pinning — `noise_server_handshake` / `noise_client_handshake`
(см. `readme/03 § 3.4`).

## Оглавление документации

| Файл | О чём |
|------|-------|
| [`readme/01_architecture.md`](readme/01_architecture.md) | Архитектура: 3D-матрица, стеганография, in-order |
| [`readme/02_cryptography_and_security.md`](readme/02_cryptography_and_security.md) | Модель угроз, Noise, ACK, эвристики, продакшен |
| [`readme/03_handshake_and_protocol.md`](readme/03_handshake_and_protocol.md) | Спецификация кадров, Noise XX, ACK |
| [`readme/04_transports_and_cli.md`](readme/04_transports_and_cli.md) | Запуск TCP/UDP/WS, надёжный UDP |
| [`readme/05_production.md`](readme/05_production.md) | Чеклист для боевого режима и пентеста |

## Лицензия

Apache-2.0.
