# 05. Боевой режим и пентест

## 5.1. Что уже закрыто в коде

- [x] Аутентифицированное рукопожатие (Noise_XX + pinning static-ключа)
- [x] PSK-микс поверх handshake-hash
- [x] Replay-window (64 бита)
- [x] Надёжная доставка UDP (ACK + retransmit)
- [x] Эвристика MITM (`threat_level()`)
- [x] `zeroize` ключевых секретов + явные `Drop`
- [x] Constant-time сравнение тегов и ACK
- [x] Фиксированный размер кадра
- [x] Release LTO

## 5.2. Что нужно добавить для боевого режима

### Крипто-гигиена

- [ ] **Хранение static-ключей**: TPM / Secure Enclave / OS keychain.
  Не храните `NoiseIdentity::from_bytes` в конфиге.
- [ ] **Ротация PSK** и pinning-ключей вне протокола.
- [ ] **Per-cell nonce-counter** вместо случайного nonce (защита от
  birthday collision при >2³² кадрах на одной ячейке).
- [ ] **Forward secrecy per-frame**: ratchet ключей поверх существующего
  rekey (сейчас FS только на уровне эпох).
- [ ] **Формальный аудит HKDF info-строк** (`spatial-*`, `noise-psk-mix`,
  `rekey-*`) — они и есть domain separation.
- [ ] **Сравнение по `subtle`** во всех местах, где сравниваются секреты.
- [ ] **Запрет деградации** классический Handshake → Noise: при
  production-конфиге требовать `noise_*`, не `Handshake::new()`.

### Устойчивость

- [ ] **Rate-limit на replay-ack-loop** в `recv_reliable`: не более
  N ACK на один seq за окно времени.
- [ ] **Rate-limit на handshake**: ограничение попыток на IP.
- [ ] **Таймауты на handshake** (сейчас нет — потенциальный hang).
- [ ] **Ограничение размера очереди**: `MAX_FRAME_LEN` есть, но нет
  ограничения на число in-flight кадров.
- [ ] **Graceful close**: опциональный `Close`-кадр, чтобы обе стороны
  знали, что сессия завершается (сейчас — только `Drop`).
- [ ] **Метрики**: экспорт `SessionStats` в Prometheus / OTel.

### Код

- [ ] **Fuzz-тесты** на `Session::decrypt` (парсер кадра), `noise`-
  handshake, `reliable`-ACK.
- [ ] **`cargo deny`** (лицензии, аудит CVE зависимостей).
- [ ] **`cargo audit`** в CI.
- [ ] **Miri** на `replay`/`coord` (UB, integer overflow).
- [ ] **Изоляция процесса**: ключи в отдельном процессе / sandbox.
- [ ] **`panic = "abort"`** в release (сейчас default `unwind`).
- [ ] **`strip = "symbols"`** в release.

## 5.3. Чеклист пентеста

### Рукопожатие

- [ ] MITM-прокси на TCP: `PeerMismatch` при pinning; AEAD-fail без pinning.
- [ ] MITM-прокси на Noise_XX: `PeerMismatch` (pinning), либо
  `aead_failures` на первом data-кадре.
- [ ] Downgrade-атака (Noise → классический Handshake): production-конфиг
  должен явно требовать `noise_*`.
- [ ] PSK-мисматч: `Aead` на первом кадре; `threat_level` растёт.
- [ ] Handshake без ответа: убедиться, что клиент не виснет навсегда
  (TODO: таймаут).

### Data-плоскость

- [ ] Инъекция случайного кадра 292 Б: `aead_failures++`, `ThreatLevel::Low`.
- [ ] Инъекция кадра неверного размера: `bad_frames++`.
- [ ] Replay старого `seq`: `replay_attempts++`, `Replay`.
- [ ] Replay последнего `seq`: ack'ается в `recv_reliable`, `replay_attempts`
  не растёт — убедиться, что не DoS.
- [ ] Подмена `offset_byte` в plaintext → `aead_failures++`.
- [ ] Подмена `seq` в AAD → `aead_failures++`.
- [ ] Подмена nonce → `aead_failures++`.
- [ ] Перестановка кадров (skip 1) → `Aead` на пропущенном; `replay_attempts`
  на повторном.
- [ ] Ack-flood: отправить 1000 валидных ACK — убедиться, что нет
  amplification (TODO: rate-limit).

### Состояние

- [ ] Network jitter 100–500 мс на UDP → `send_reliable` переживает
  (тест `udp_reliable_roundtrip`).
- [ ] Потеря 100% ACK на 2 раунда → `TooManyRetries`.
- [ ] Параллельные сессии с одним `NoiseIdentity` → независимые
  `DerivedState` (эфемерные ключи).
- [ ] `Session::drop` → heap-dump не содержит `hidden_seed`/`ack_key`.
- [ ] `rekey()` в разных точках → обе стороны синхронны.
- [ ] `rekey()` под нагрузкой (auto + in-flight) → осознанный выбор:
  `rekey_interval = 0`.

### Тайминг

- [ ] `coord.step` — нет ветвлений по секрету (аудит `matrix.rs`).
- [ ] `ct_eq` на MAC — постоянное время.
- [ ] `diff < REPLAY_WINDOW_BITS` — не секрет, ветвление допустимо.

### Сайд-каналы

- [ ] Аудит `zeroize` на предмет `#[derive(Copy)]` / клонирования
  секретов.
- [ ] Логи: не выводить `msg`, `key`, `ack_key`, `hidden_seed`.
- [ ] Трассы: `SessionStats` не содержит секретов.

## 5.4. Roadmap

Приоритеты для перехода из прототипа в продакшен:

1. **Хранение static-ключей** в TPM/enclave — блокирует всё остальное.
2. **Таймаут на handshake** — тривиальная DoS-дыра.
3. **Rate-limit на replay-ack** — тривиальная DoS-дыра.
4. **Per-cell nonce-counter** — убирает теоретическую границу 2³².
5. **Fuzz-тесты** — закрыть крайние случаи парсера.
6. **`cargo audit` + `cargo deny`** в CI.
7. **Метрики** — без них эвристика не работает в проде.
8. **Аудит HKDF-доменов** — единственное место, где легко ошибиться.
