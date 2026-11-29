# 03. Handshake и формат кадров

## 3.1. Классический X25519 (без аутентификации)

### ClientHello (Bob → Alice)

```
body: [32 байта X25519 public key Bob]
```

### ServerHello (Alice → Bob)

```
body: [32 байта X25519 public key Alice]
```

Pinning/PSK — см. `Handshake::with_expected_peer` /
`with_psk_and_peer`. Хелперы — `server_handshake` / `client_handshake`
в `spatial_aead::helpers`.

### Data

```
frame = seq(8 BE) ‖ nonce(12) ‖ ciphertext‖tag(272)
AAD   = seq (8 байт)
```

`FULL_FRAME_SIZE = 8 + 12 + 272 = 292` байта.

## 3.2. Вывод состояния (классический)

```
shared = X25519(sk, peer_pk)                      // [u8; 32]
```

Проверка вырожденного DH:

```rust
if shared.as_bytes() == &[0u8; 32] {
    return Err(HandshakeError::InvalidPublicKey);
}
```

Далее:

```
master := HKDF(shared, salt="spatial-aead-v2-salt", info="spatial-master-v2")
если PSK: master := HKDF(master, salt=psk, info="spatial-psk-mix-v2")
matrix := ChaCha20-keystream(master, nonce=0¹², 512 × 32 байт)
coord  := HKDF(master, info="spatial-start-coord-v2")[0..3] mod N
seed   := HKDF(master, info="spatial-hidden-seed-v2")
```

## 3.3. Формат plaintext (внутри AEAD)

| Смещение | Размер  | Поле |
|----------|---------|------|
| 0        | 2       | `message_len` (u16 BE) |
| 2        | len     | message |
| 2+len    | 254−len | padding = 0 |
| `h`      | 1       | `offset_byte` поверх padding |

где `h = 2 + len + (SHA256(hidden_seed ‖ seq ‖ len)[0] % (254 − len))`.

## 3.4. Noise_XX

Паттерн `Noise_XX_25519_ChaChaPoly_SHA256`.

Сообщения (внутренний Noise-фрейминг, размеры — с overhead):

```
1. initiator → responder:  e                       (~32 байт)
2. responder → initiator:  e, ee, s, es            (~128 байт)
3. initiator → responder:  s, se                   (~48 байт)
```

После handshake:

```
hh = handshake_hash                        // [u8; 32]
remote_pub = remote_static                 // для pinning
derived_key = HKDF(salt=psk, ikm=hh, info="noise-psk-mix")   // если PSK
            = hh                                              // иначе
state = DerivedState::derive(&derived_key, None)
```

Использование:

```rust
use spatial_aead::{NoiseIdentity, noise_server_handshake, noise_client_handshake};

let id = NoiseIdentity::generate()?;

// Server
let mut t = TcpTransport::new(stream);
let mut session = noise_server_handshake(&mut t, &id, Some(client_pub), None).await?;

// Client
let mut t = TcpTransport::new(stream);
let mut session = noise_client_handshake(&mut t, &id, Some(server_pub), None).await?;
```

## 3.5. ACK-кадр (только для UDP)

```
frame = seq(8 BE) ‖ HMAC-SHA256(ack_key, seq)[..16]
```

`ACK_LEN = 24`. Не шифруется (MAC защищает от подделки, replay ACK
безвреден). `ack_key` симметричен: выводится из `(hidden_seed, epoch)`.

## 3.6. Транспортный фрейминг

| Транспорт  | Как передаётся data-фрейм |
|------------|---------------------------|
| TCP        | `u32 BE length` ‖ body    |
| UDP        | одна дейтаграмма = body   |
| WebSocket  | binary message = body     |

`MAX_FRAME_LEN = 64 KiB` — проверка на отправку и на приём.

## 3.7. In-order

См. `readme/01 § 1.6`. Переупорядоченные кадры отвергаются AEAD; replay
window отсекает дубли и устаревшие повторы. Для UDP используйте
`send_reliable` / `recv_reliable`.
