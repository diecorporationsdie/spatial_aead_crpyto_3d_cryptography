# 03. Handshake и формат пакетов

## 5.1. Фазы

### Фаза A. ClientHello (Bob → Alice)

```
body: [u8 frame_type = 0x10] [32 байта X25519 public key Bob]
```

### Фаза B. ServerHello (Alice → Bob)

```
body: [u8 frame_type = 0x11] [32 байта X25519 public key Alice]
```

### Фаза C. Data-фрейм (любая сторона)

```
body: [u8 frame_type = 0x20] [12 байт nonce] [272 байта ciphertext ‖ tag]
```

### Фаза D. Close (опционально)

```
body: [u8 frame_type = 0x30]
```

## 5.2. Вывод состояния

После обмена ключами **обе** стороны вычисляют:

```
shared = X25519(sk, peer_pk)                     // [u8; 32]
matrix = HKDF(shared, "spatial-matrix-v1")       // 16 KiB → 512 ключей
coord  = HKDF(shared, "spatial-start-coord-v1")  // 3 байта mod 8
hidden = HKDF(shared, "spatial-hidden-seed-v1")  // [u8; 32]
```

Проверка вырожденного DH:

```rust
if shared.as_bytes() == &[0u8; 32] {
    return Err(HandshakeError::InvalidPublicKey);
}
```

## 5.3. Формат plaintext (внутри AEAD)

| Смещение | Размер  | Поле |
|----------|---------|------|
| 0        | 2       | `message_len` (u16 BE) |
| 2        | len     | message |
| 2+len    | 254−len | padding = 0 |
| `h`      | 1       | offset_byte (записан поверх padding) |

где `h = 2 + len + (SHA256(hidden_seed ‖ ctr ‖ len)[0] % (254 − len))`.

## 5.4. Псевдокод отправителя

```python
def send(msg):
    key  = matrix[x][y][z]
    off  = random_byte()                 # 0..255
    dir  = off % 6
    pt   = build_plaintext(msg, off)     # 256 байт, off в позиции h
    n    = random_nonce()                # 12 байт
    ct   = AEAD_encrypt(key, n, pt)
    send_frame(n || ct)
    (x, y, z) = step(x, y, z, dir)
```

## 5.5. Псевдокод получателя

```python
def recv():
    n, ct = parse_frame()
    key   = matrix[x][y][z]
    pt    = AEAD_decrypt(key, n, ct)     # проверит Poly1305
    len   = u16_be(pt[0:2])
    h     = compute_h(pt, len)
    off   = pt[h]
    dir   = off % 6
    msg   = pt[2:2+len]
    (x, y, z) = step(x, y, z, dir)
    return msg
```

## 5.6. Транспортный фрейминг

| Транспорт  | Как передаётся data-фрейм |
|------------|---------------------------|
| TCP        | `u32 BE length` ‖ body    |
| UDP        | одна дейтаграмма = body   |
| WebSocket  | binary message = body     |
