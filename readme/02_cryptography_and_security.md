# readme/02_cryptography_and_security.md

# 02. Криптография и безопасность

## 2.1. Модель угроз

| Угроза | Защита |
|--------|--------|
| Подмена/искажение пакета | AEAD-тег Poly1305 (16 байт) |
| Чтение трафика | ChaCha20Poly1305 (IND-CPA) |
| Атака на повтор (replay) | Случайный nonce + `ReplayWindow` (64 бита) |
| Активный MITM при pinning | `Handshake::with_expected_peer` / `with_psk_and_peer` |
| Утечка ключей из RAM | `zeroize` + явный `Drop for Session` |
| Утечка длины сообщения | Фиксированный plaintext 256 байт |
| Пассивный MITM без pinning | X25519 ECDH (**ограничение!**) |

## 2.2. Что НЕ защищено

* **MITM без pinning.** `Handshake::new()` не аутентифицирует пира — как
  и любой голый ECDH. Используйте `with_expected_peer` / `with_psk_and_peer`
  либо оборачивайте handshake в Noise XX / TLS 1.3.
* **Потеря и переупорядочивание пакетов.** Цепочка координат требует
  in-order доставки. Для UDP нужен свой ACK/rollback (вне прототипа).
* **Метаданные.** Размер кадра фиксирован (292 байта), но сам факт обмена
  виден; долговременные корреляции возможны.

## 2.3. Replay window

`ReplayWindow` — 64-битное скользящее окно, аналог IPsec.

* `seq > last` — принимаем (новый).
* `last − seq < 64` и бит не установлен — принимаем (in-window, не видели).
* `last − seq >= 64` — **отвергаем** (`Replay`): «древние» кадры не
  проходят даже как edge-case.
* `commit(seq)` вызывается **только после успешного AEAD-дешифрования**,
  так что неудачная попытка не сдвигает состояние.

Замечание: переупорядоченный in-window кадр всё равно отвергается — но
уже на уровне AEAD (другой ключ из-за цепочки координат), а не окна.
Окно отсекает дубли и заведомо устаревшие повторы; цепочка отсекает
пропуски.

## 2.4. Nonce

На каждый кадр — свежий случайный 12-байтный nonce (OsRng). Вероятность
коллизии `(key, nonce)` при разумных объёмах пренебрежима. Для
долгоживущих сессий разумно перейти на per-cell counter nonce.

## 2.5. Zeroize

* `SpatialMatrix::drop` → `zeroize()` всех ячеек.
* `Session::drop` → явный `hidden_seed.fill(0)`, сброс `send_counter`,
  `total` и `replay`. Поле `hidden_seed: Zeroizing<[u8; 32]>` дополнительно
  обнуляется на своём `Drop`.
* `DerivedState::drop` → `zeroize()` `hidden_seed`.
* Plaintext-буфер обнуляется через `Zeroizing`.

## 2.6. Constant-time

Арифметика координат — `i32` с `rem_euclid`, ветвлений по секрету нет.
Тег Poly1305 проверяется AEAD-библиотекой (constant-time).

## 2.7. Rekey

* `Session::rekey()` публичный, детерминирован от `(hidden_seed, epoch)`.
* `DEFAULT_REKEY_INTERVAL = 0` — авто-rekey выключен по умолчанию
  (небезопасен при in-flight пайплайне).
* Включайте `rekey_interval` только в строгом lockstep-режиме
  (ping-pong без пайплайна).

## 2.8. Рекомендации для продакшена

1. X25519 с pinning либо Noise_XX / TLS 1.3.
2. Per-cell монотонный nonce-counter.
3. Принудительная in-order доставка (TCP/QUIC) или ACK-rollback для UDP.
4. Отдельный процесс / анклав для матрицы ключей.
5. Ротация PSK и pinning-ключей вне протокола.
6. Сборка с `lto = true`, `codegen-units = 1` (уже в `[profile.release]`).