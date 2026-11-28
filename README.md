# README.md

# spatial-aead

> Прототип гибридного протокола аутентифицированного шифрования
> с **3D-матрицей ключей** (N×N×N), стеганографической передачей
> направления мутации и рукопожатием на X25519.

---

## Суть проекта

1. Стороны выполняют **X25519 Diffie-Hellman** (опционально — с pinning пира).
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
   * координаты сдвигаются по одной из 6 осей
     (Up/Down/Left/Right/Forward/Backward) по модулю N.
4. Получатель расшифровывает кадр ключом своей текущей ячейки, извлекает
   `offset_byte`, сдвигает координаты — состояния остаются синхронизированными.

> **Требование:** доставка в порядке отправки. Цепочка координат делает
> переупорядочивание невозможным — «перепрыгнутый» кадр шифровался
> другим ключом и не пройдёт AEAD.

## Быстрый старт

```bash
cargo build
cargo test

# Бинарь
cargo run --bin spatial-aead -- --role alice --proto tcp --addr 127.0.0.1:9000
cargo run --bin spatial-aead -- --role bob   --proto tcp --addr 127.0.0.1:9000 \
    --count 5 --msg "hello spatial"

# Пример (тот же CLI)
cargo run --example demo -- --role alice --proto tcp --addr 127.0.0.1:9000
cargo run --example demo -- --role bob   --proto tcp --addr 127.0.0.1:9000
```

Аналогично для `--proto udp` и `--proto ws`.

## Для интеграторов

Готовые хелперы рукопожатия — без ручной сборки кадров:

```rust
use spatial_aead::{server_handshake, client_handshake};

let mut session = server_handshake(&mut transport).await?;  // сервер
let mut session = client_handshake(&mut transport).await?;  // клиент
```

Для pinning/PSK — `Handshake` вручную (см. `readme/04_transports_and_cli.md § 4.5`).

## Оглавление документации

| Файл | О чём |
|------|-------|
| [`readme/01_architecture.md`](readme/01_architecture.md) | Архитектура: 3D-матрица, стеганография смещения, связка с AEAD |
| [`readme/02_cryptography_and_security.md`](readme/02_cryptography_and_security.md) | Модель угроз, replay-window, pinning, rekey, ограничения |
| [`readme/03_handshake_and_protocol.md`](readme/03_handshake_and_protocol.md) | Спецификация кадров, handshake, формат plaintext |
| [`readme/04_transports_and_cli.md`](readme/04_transports_and_cli.md) | Запуск TCP/UDP/WS, интеграция крейта |

## Лицензия

Apache-2.0.