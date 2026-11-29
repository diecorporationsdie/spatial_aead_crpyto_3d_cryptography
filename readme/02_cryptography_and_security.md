# 02. Криптография и безопасность

## 2.1. Модель угроз

| Угроза | Защита |
|--------|--------|
| Подмена/искажение пакета | AEAD-тег Poly1305 (16 байт) |
| Чтение трафика | ChaCha20Poly1305 (IND-CPA) |
| Атака на повтор (replay) | Случайный nonce + `ReplayWindow` (64 бита) |
| Активный MITM при pinning | `Handshake::with_expected_peer` / `with_psk_and_peer` |
| Активный MITM с аутентификацией | **Noise_XX** + pinning static-ключа |
| Потеря ACK на UDP | `send_reliable` / `recv_reliable` (stop-and-wait) |
| Утечка ключей из RAM | `zeroize` + явный `Drop for Session` |
| Утечка длины сообщения | Фиксированный plaintext 256 байт |
| Обнаружение MITM-попытки | `Session::threat_level` (эвристика) |

## 2.2. Что НЕ защищено

* **MITM без pinning (классический Handshake).** `Handshake::new()` не
  аутентифицирует пира. Используйте `with_expected_peer` / `with_psk_and_peer`
  либо **Noise_XX** (`noise_server_handshake` / `noise_client_handshake`).
* **Потеря и переупорядочивание пакетов.** Цепочка координат требует
  in-order доставки. TCP/QUIC — нативно. UDP — через `send_reliable`.
* **Метаданные.** Размер кадра фиксирован (292 байта), но сам факт обмена
  виден; долговременные корреляции возможны.
* **DoS через ACK-flood.** `recv_reliable` ack'ает ретрансмиты последнего
  seq. Злоумышленник, спамящий ретрансмитами, удержит сессию в цикле.
  См. `readme/05 § rate-limit`.

## 2.3. Replay window

`ReplayWindow` — 64-битное скользящее окно, аналог IPsec.

* `seq > last` — принимаем (новый).
* `last − seq < 64` и бит не установлен — принимаем (in-window).
* `last − seq >= 64` — **отвергаем** (`Replay`).
* `commit(seq)` — только после успешного AEAD-дешифрования.

Повтор **последнего успешно расшифрованного** `seq` не инкрементирует
`replay_attempts` (это легитимный ретрансмит при потере ACK). Все прочие
повторы считаются атакой.

## 2.4. Noise_XX (аутентификация)

`Noise_XX_25519_ChaChaPoly_SHA256` — обе стороны аутентифицируют
друг друга по static X25519-ключам, эфемерные ключи дают forward secrecy.

* Pinning: `expected_peer` сравнивается с `state.get_remote_static()`
  после handshake → `PeerMismatch`.
* PSK: `psk` миксуется через HKDF поверх `handshake_hash` до вывода
  `DerivedState`. Пассивный MITM без PSK не сможет расшифровать сессию
  даже при утечке static-ключей.

## 2.5. UDP ACK

`send_reliable` отправляет кадр, ждёт `ACK_LEN = 24` байта
(`seq(8) ‖ HMAC-SHA256(ack_key, seq)[..16]`), при таймауте — ретрансмит
до `max_retries`. `recv_reliable` после успешного `decrypt` отправляет
ACK; на ретрансмит последнего seq отвечает ACK'ом повторно.

* `ack_key` выводится из `(hidden_seed, epoch)` через HKDF, симметричен.
* Сравнение ACK — `subtle::ConstantTimeEq`.
* Режим рассчитан на **строгий ping-pong** (без пайплайна). Для пайплайна
  используйте TCP/QUIC.

## 2.6. Эвристика MITM

`Session::threat_level()` агрегирует счётчики `SessionStats`:

| Счётчик | Инкремент на |
|---------|--------------|
| `aead_failures` | провал AEAD-тега |
| `replay_attempts` | replay не-последнего seq |
| `ack_timeouts` | таймаут ACK в `send_reliable` |
| `bad_frames` | неверный размер/длина/ответ |

Уровни:

| Условие | `ThreatLevel` |
|---------|---------------|
| всё 0 | `None` |
| `failures ≥ 1` | `Low` |
| `failures ≥ 3` или `ack_timeouts ≥ 1` | `Medium` |
| `failures ≥ 10` или `ack_timeouts ≥ 3` | `High` |

**Интерпретация.** `Low` — шум или единичная попытка. `Medium` — активный
зонд; включите детальный лог. `High` — вероятный MITM/DoS; рвите сессию,
эскалируйте.

## 2.7. Zeroize

* `SpatialMatrix::drop` — все ячейки.
* `Session::drop` — `hidden_seed`, `ack_key`, сброс счётчиков.
* `DerivedState::drop` — `hidden_seed`.
* Plaintext-буфер — `Zeroizing`.
* `NoiseIdentity::secret` — `Zeroizing<[u8; 32]>`.

## 2.8. Constant-time

Арифметика координат — `i32` с `rem_euclid`. Тег Poly1305 и ACK-HMAC
проверяются `subtle::ConstantTimeEq`.

## 2.9. Rekey

* `Session::rekey()` детерминирован от `(hidden_seed, epoch)`.
* `DEFAULT_REKEY_INTERVAL = 0` — авто-rekey выключен по умолчанию.
* При `reliable` используйте `rekey_interval = 0` (иначе триггер может
  сработать несинхронно с ACK-циклом).