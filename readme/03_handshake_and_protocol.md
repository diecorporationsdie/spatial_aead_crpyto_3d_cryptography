# readme/03_handshake_and_protocol.md

# 03. Handshake и формат кадров

## 3.1. Фазы (в текущей реализации)

Handshake — обмен «голыми» 32-байтными X25519-ключами без обрамляющих
полей типа `frame_type`. Тип кадра различается по контексту (handshake
до открытия сессии, data после), а data-кадры имеют фиксированный размер.

### ClientHello (Bob → Alice)

```
body: [32 байта X25519 public key Bob]
```

### ServerHello (Alice → Bob)

```
body: [32 байта X25519 public key Alice]
```

### Data (любая сторона, после handshake)

```
frame = seq(8 BE) ‖ nonce(12) ‖ ciphertext‖tag(272)
AAD   = seq (8 байт)
```

Итого `FULL_FRAME_SIZE = 8 + 12 + 272 = 292` байта.

## 3.2. Вывод состояния

```
shared = X25519(sk, peer_pk)                      // [u8; 32]
```

Проверка вырожденного DH:

```rust
if shared.as_bytes() == &[0u8; 32] {
    return Err(HandshakeError::InvalidPublicKey);
}
```

Затем:

```
master := HKDF(shared, salt="spatial-aead-v2-salt", info="spatial-master-v2")
если PSK: master := HKDF(master, salt=psk, info="spatial-psk-mix-v2")
matrix := ChaCha20-keystream(master, nonce=0¹², 512 × 32 байт)
coord  := HKDF(master, info="spatial-start-coord-v2")[0..3] mod N
seed   := HKDF(master, info="spatial-hidden-seed-v2")
```

Pinning: если задан `expected_peer`, `Handshake::complete` сравнивает
`peer_pub` до DH и возвращает `PeerMismatch` при расхождении.

## 3.3. Хелперы рукопожатия

Для стандартного случая (без pinning/PSK) — две асинхронные функции в
`spatial_aead::helpers`:

```rust
pub async fn server_handshake<T: Transport>(t: &mut T)
    -> Result<Session, HandshakeHelperError>;
pub async fn client_handshake<T: Transport>(t: &mut T)
    -> Result<Session, HandshakeHelperError>;
```

Обе выполняют: обмен 32-байтными ключами, проверку длины (`HELLO_LEN`),
`Handshake::complete`, создание `Session`. Порядок send/recv различается
по роли; парсинг и валидация вынесены в общий `finish`.

## 3.4. Формат plaintext (внутри AEAD)

| Смещение | Размер  | Поле |
|----------|---------|------|
| 0        | 2       | `message_len` (u16 BE) |
| 2        | len     | message |
| 2+len    | 254−len | padding = 0 |
| `h`      | 1       | `offset_byte` поверх padding |

где `h = 2 + len + (SHA256(hidden_seed ‖ seq ‖ len)[0] % (254 − len))`.

## 3.5. Псевдокод отправителя

```python
def send(msg):
    seq  = send_counter
    key  = matrix[x][y][z]
    off  = random_byte()                 # 0..255
    pt   = build_plaintext(msg, off)     # 256 байт, off в позиции h
    n    = random_nonce()                # 12 байт
    ct   = AEAD_encrypt(key, n, pt, aad=seq_be)
    send_frame(seq_be ‖ n ‖ ct)
    (x, y, z) = step(x, y, z, off % 6)
    send_counter += 1
```

## 3.6. Псевдокод получателя

```python
def recv(frame):
    seq, n, ct = parse(frame)            # 8 ‖ 12 ‖ 272
    if not replay.precheck(seq): reject("replay")
    key = matrix[x][y][z]
    pt  = AEAD_decrypt(key, n, ct, aad=seq)    # проверяет Poly1305
    len = u16_be(pt[0:2])
    h   = compute_h(pt, len)
    off = pt[h]
    msg = pt[2:2+len]
    replay.commit(seq)
    (x, y, z) = step(x, y, z, off % 6)
    return msg
```

## 3.7. Транспортный фрейминг

| Транспорт  | Как передаётся data-фрейм |
|------------|---------------------------|
| TCP        | `u32 BE length` ‖ body    |
| UDP        | одна дейтаграмма = body   |
| WebSocket  | binary message = body     |

На всех транспортах действует `MAX_FRAME_LEN = 64 KiB` (проверка и на
отправку, и на приём).

## 3.8. In-order

См. `readme/01_architecture.md § 1.6`. Переупорядоченные кадры
отвергаются AEAD; replay window отсекает дубли и заведомо устаревшие
повторы.