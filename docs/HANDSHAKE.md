# HANDSHAKE — дизайн и спецификация этапа 4

Статус: **в работе**. Этот документ фиксирует схему до кода, потому что
хендшейк — самая дорогая для переделки часть протокола.

## 0. Принятые решения (уже в ROADMAP)

1. **Стандартный 2-DH обмен** (pattern Noise_IK), как в WireGuard, — а не
   однодховская схема из SPEC §3.3. Причина: схема §3.3 не проверена на
   эквивалентность схемам компрометации; строить на ней весь датапайн
   значило бы рисковать всем сразу. DH-кэш добавляется поверх
   стандартного обмена позже (ROADMAP этап 6) как отключаемая опция.
2. **Pattern IK**: инициатор заранее знает статический публичный ключ
   ответчика, ответчик узнаёт статический ключ инициатора из Init.
   Это WireGuard-модель: статические ключи раздаются вне канала.
3. Не совместимы с WireGuard по байту. Свои константы, свои размеры,
   свой KDF. Совместимость не нужна и вредна: она сделала бы нас
   сигнатурой.

## 1. Ключевое расписание (key schedule)

Обозначения: `H(x)` — BLAKE2s-256 (`blake2s(∅, x)`), `HKDF32(salt, ikm,
info)` — 32 байта через `hkdf_blake2s`, `AEAD(k, n, aad, pt)` —
ChaCha20-Poly1305 (для хендшейка примитив фиксирован, см. §4),
`DH(a, B)` — X25519.

Начальное состояние цепочки:

```
c = H("WireLite v1 handshake construction")
h = H(c || "wirelite-handshake-v1")
```

### 1.1 Init (инициатор → ответчик)

```
1. e = ephemeral()                          # свежая пара на каждый хендшейк
2. h = H(h || e.pub)
3. dh1 = DH(e, S_r.pub)
   c = HKDF32(salt=c, ikm=dh1, info="wl-mix-dh1")
   k1 = HKDF32(salt=c, ikm=dh1, info="wl-init-static")
4. enc_s = AEAD(k1, n=0, aad=h, pt = S_i.pub || aead_kind(1 байт))   # 49 байт (33 + 16 тег)
5. h = H(h || enc_s)
6. static_dh = DH(S_i.priv, S_r.pub)
   c = HKDF32(salt=c, ikm=static_dh, info="wl-mix-dh2")
   k2 = HKDF32(salt=c, ikm=static_dh, info="wl-init-ts")
7. enc_ts = AEAD(k2, n=0, aad=h, pt = timestamp(8, u64 наносекунд LE)) # 24 с тегом
8. h = H(h || enc_ts)
9. mac1 = blake2s(key = H(H(S_r.pub) || "wirelite-mac1-v1"), data = msg[..mac1_offset])
```

Поле `aead_kind` в шаге 4 — **согласование примитива датапайна** (1 байт,
значения из `AeadKind`): инициатор предлагает, ответчик либо принимает
(строит транспортные сессии с этим примитивом), либо отказывает. Это
закрывает известную дыру `Session::new`: на гетерогенных пирах стороны
выбирали разные примитивы по своему железу и не понимали друг друга.
Сам хендшейк всегда ChaCha20-Poly1305 — договариваться о примитиве
договаривания нечем.

`static_dh` в шаге 6 — кэшируемый DH (DESIGN §3.2): инициатор и ответчик
могут посчитать его один раз на пару статических ключей.

### 1.2 Response (ответчик → инициатор)

```
1. e_r = ephemeral()
2. h = H(h || e_r.pub)
3. dh3 = DH(e_r, e.pub)
   c = HKDF32(salt=c, ikm=dh3, info="wl-mix-dh3")                  # эпх-эпх в цепочку
4. dh4 = DH(e_r, S_i.pub)
   c = HKDF32(salt=c, ikm=dh4, info="wl-mix-dh4")
   k3 = HKDF32(salt=c, ikm=dh4, info="wl-resp-static")
5. empty = AEAD(k3, n=0, aad=h, pt = b"")                          # 16 байт тега
6. h = H(h || empty)
7. mac1 = blake2s(key = H(H(S_i.pub) || "wirelite-mac1-v1"), data = msg[..mac1_offset])
8. Транспортные ключи и соли:
   (k_t1, k_t2) = derive_direction_keys(c, salt = H("wirelite-transport-v1"))
   (salt_i, salt_r) = salts_from_seed(blake2s(c, "wl-seed"))
   Инициатор: send = k_t1, recv = k_t2, send_salt = salt_i, recv_salt = salt_r.
   Ответчик:  send = k_t2, recv = k_t1, send_salt = salt_r, recv_salt = salt_i.
```

Шаг 5 — доказательство владения статическим ключом: тег под `k3` может
поставить только владелец `S_r.priv` (он участвует в `DH(e_r, S_i.pub)`).

### 1.3 PSK

Слот под pre-shared key зарезервирован (32 нуля по умолчанию), в расписание
войдёт после базовой проверки на стенде: `c = HKDF32(salt=c, ikm=psk,
info="wl-psk")` между шагами Response 3 и 4. В первый заход не включаем —
меньше движущихся частей до первой проверки на проводе.

## 2. Формат сообщений

Все числа little-endian, как весь WireLite (SPEC §0).

### Init — 129 байт

```
offset  size  поле
0       1     type = 1
1       3     reserved = 0
4       4     sender_idx      — локальный индекс сессии инициатора (u32)
8       32    e.pub
40      49    enc_s           — S_i.pub (32) || aead_kind (1), тег 16
89      24    enc_ts          — timestamp (8), тег 16
113     16    mac1
```

Точный расчёт: 1 + 3 + 4 + 32 + 49 + 24 + 16 = **129 байт**.
(В WG Init 148; у нас меньше, потому что timestamp 8 байт вместо
TAI64N 12 и нет mac2.)

`mac1_offset` = 113 (mac1 закрывает всё до себя). `mac2` — 16 байт после
mac1, только когда ответчик под нагрузкой прислал Cookie reply; такой
повтор имеет размер 145 байт и проверяется через `accept_init_checked`.

### Response — 76 байт

```
offset  size  поле
0       1     type = 2
1       3     reserved = 0
4       4     sender_idx      — локальный индекс сессии ответчика
8       4     receiver_idx    — эхо sender_idx из Init
12      32    e_r.pub
44      16    empty           — тег AEAD(k3, n=0, aad=h, ∅)
60      16    mac1
```

1 + 3 + 4 + 4 + 32 + 16 + 16 = **76 байт**, mac1_offset = 60. Плюс mac2
(16) при работе под нагрузкой → 92, как у WG Response. В первой
реализации — ровно 76.

### 2.1 CookieReply — 64 байта (работа под нагрузкой)

```
offset  size  поле
0       1     type = 3
1       3     reserved = 0
4       4     receiver_idx    — эхо sender_idx из Init-нарушителя
8       24    nonce           — случайный, XChaCha-нonce
32      32    enc_cookie      — cookie (16) + тег (16)
```

Механика повторяет `wireguard-go/device/cookie.go`:

- Секретный элемент — `CookieChecker.secret` ответчика (32 случайных
  байта, ротация — политика демона; у WG 120 с).
- `cookie = MAC(secret, src_addr)[..16]`, где `src_addr` — ip-октеты +
  порт BE. Ключ секрета не публичен: cookie нельзя вычислить со стороны.
- `enc_cookie = XChaCha20Poly1305(key = H(pub || LABEL_MAC2), nonce,
  pt = cookie, aad = mac1_init'а)`. Ключ шифрования выводится из
  ПУБЛИЧНЫХ данных — секретен сам cookie; AAD привязывает ответ к
  конкретной попытке, переигрывать его под другое сообщение нельзя.
  XChaCha (24-байтный nonce) вместо 96-битного — как у WG: ответы
  шлются без rate limit под DoS.
- mac2 в повторном Init: `mac2 = MAC(cookie, msg[..129])` — закрывает
  всё до себя, включая mac1. Повтор имеет размер 145 байт.
- mac1 проверяется всегда; mac2 — только когда сообщение 145 байт и
  ответчик решил, что он под нагрузкой. Проверка mac2 до любых DH.

Инициатор держит `CookieGenerator`: mac1 своей последней попытки
(AAD для расшифровки), полученный cookie, сборку mac2.

## 3. Состояния и таймеры

```
Инициатор (InitiatorDriver, driver.rs):
    Idle ──start()──> InitSent ──handle_response()──> Established
                          │      │
                          │      └── on_timeout(): повтор Init каждые
                          │           handshake_retry_ms; при исчерпании
                          │           max_attempts или handshake_timeout_ms
                          │           → Expired
                          └── on_cookie_reply(): cookie запомнен, повтор
                               уходит с mac2
    Established ──needs_rekey()──> новый start() параллельно старой сессии

Ответчик (Responder, без состояний): accept_init → PendingInit →
    create_response → TransportKeys. Под нагрузкой: accept_init_checked
    с CookieChecker.
```

- Часы не читаются крейтом: `now_ms` передаётся в методы. Драйвер
  чистый, тесты двигают время руками.
- Таймеры берутся из `wirelite_proto::timers::SessionTimers`
  (per-session рандомизация из seed): retry 200–600 мс, бюджет
  handshake 20–30 с (у WG ~90 с), rekey 100–140 с, keepalive 8–15 с.
  `HandshakeTimeout` — это ПОЛНЫЙ бюджет попыток, а не ожидание одного
  ответа.
- Keepalive — пустой transport-пакет поверх `Session`; интервал даёт
  `keepalive_ms`, решение — за демоном. Побочный эффект: keepalive от
  переехавшего клиента обновляет адрес пира (роуминг, этап 3).
- Timestamp растёт внутри драйвера на 1 мс за попытку — монотонность
  независимо от стены.

## 4. Отклонения от WireGuard (честный список)

| Что | WG | WireLite | Почему |
|---|---|---|---|
| Хэш/KDF | HMAC-BLAKE2s (RFC) | `hkdf_blake2s` — extract как keyed-BLAKE2s с префиксом | уже задокументировано в `hash.rs`; не HMAC, эквивалентность не доказана |
| mac1 | RFC keyed-BLAKE2s | `blake2s(key, data)` — вариант с префиксом | та же цена; при переходе на строгий MAC менять здесь |
| Timestamp | TAI64N, 12 байт | u64 наносекунды LE, 8 байт | проще; главное — строгий рост per peer |
| Согласование AEAD | нет (фикс. ChaChaPoly) | 1 байт в enc_s | у нас датапайн выбирается по железу |
| Согласование данных о сессии | sender/receiver idx | те же | паритет |
| Cookie reply | mac2 под нагрузкой | реализовано (CookieReply 64 байта, mac2, XChaCha20Poly1305) | этап 4; политика включения/DisableCookies — этап 5 |
| PSK | опция в шедуле | слот зарезервирован, не включён | §1.3 |

## 5. Что НЕ защищает этот хендшейк (THREAT-MODEL §4)

- IQ-атаки: responder не доказывает, что peer обладает ключом ДО
  расшифровки timestamp — как в WG, защита в строгом росте timestamp.
- Подмену sender_idx коллизией: индексы случайные 32 бита; коллизия
  двух сессий на одном сокете даёт отброс по тегу, а не перепутывание.
- DPI-классификацию handshake: тип сообщения (1/2) открыт. Переезд
  handshake в transport-формат (SPEC §3.1 TODO) — отдельная работа
  вместе с Header Protection.

## 6. Статус

| Компонент | Состояние |
|---|---|
| Крейт `wirelite-handshake` | **реализовано ядро**: 27 юнит-тестов (lib/cookie/driver) + 3 UDP-теста |
| Key schedule §1 | **реализовано** |
| Init/Response форматы §2 | **реализовано** (129/76 байт) |
| mac1 | **реализовано**, проверка до DH |
| Timestamp replay | **реализовано** |
| Согласование AEAD | **реализовано** |
| CookieReply + mac2 §2.1 | **реализовано**, тест под нагрузкой на UDP |
| State machine §3 (driver) | **реализовано**: retry, бюджет, rekey-флаг |
| Keepalive | механика есть (пустой пакет), политика — за демоном |
| UDP-интеграция | **сделано** в примере `handshake_relay` (полный путь, keepalive, --under-load) |
| Проверка на проводе | **выполнена** на VPS (два netns, veth): `notes/handshake-test-wire.md` |
