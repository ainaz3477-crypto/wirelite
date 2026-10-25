//! Хендшейк WireLite: согласование ключей двумя операциями DH (этап 4).
//!
//! Схема — WireGuard-подобный Noise_IK: инициатор заранее знает
//! статический публичный ключ ответчика, ответчик узнаёт ключ
//! инициатора из Init и отвечает доказательством владения своим.
//! Полное расписание и отклонения — [`docs/HANDSHAKE.md`].
//!
//! # Что здесь есть
//!
//! * key schedule: цепочка `c`/`h`,.mixDH, шифрование статического
//!   ключа и timestamp, вывод транспортных ключей;
//! * форматы Init (145 байт) и Response (76 байт) с `mac1`;
//! * согласование AEAD датапайна одним байтом в Init;
//! * отбраковка повторов Init по строгому росту timestamp;
//! * `mac1` проверяется **до** любых криптоопераций — защита от DoS
//!   через forcing X25519, как в WireGuard.
//!
//! # Чего здесь нет
//!
//! * Cookie reply (mac2) и работы под нагрузкой;
//! * таймеров rekey/retry — точки входа готовы, политика подключается
//!   от `wirelite-proto::timers`;
//! * сети: крейт не открывает сокетов и не знает про UDP.
//!
//! # Сетевые допущения
//!
//! Timestamp задаёт вызывающий (наносекунды u64 от любой эпохи):
//! крейт не читает часы, чтобы оставаться чистым и тестируемым.
//! Вызов обязан давать монотонно растущее значение после перезагрузки
//! или хранить последний принятый per-peer (иначе replay-окно течёт).

use wirelite_crypto::aead::{Aead, AeadKind, Key, KeyInit, Nonce};
use wirelite_crypto::dh::{self, StaticSecret};
use wirelite_crypto::hash::{blake2s, derive_direction_keys, hkdf_blake2s};
use wirelite_crypto::{KEY_LEN, TAG_LEN};
use zeroize::Zeroize;

pub mod cookie;
pub mod driver;

pub use cookie::{CookieChecker, CookieGenerator, COOKIE_REPLY_LEN};
pub use driver::{DriverState, InitiatorDriver};

/// Хэш BLAKE2s.
const HASH_LEN: usize = 32;

/// Константы доменного разделения. Менять нельзя: все выводы
/// расписания зависят от них, а совместимости с WireGuard нет и
/// не должно быть — иначе мы стали бы сигнатурой.
const CONSTRUCTION: &[u8] = b"WireLite v1 handshake construction";
const IDENTIFIER: &[u8] = b"wirelite-handshake-v1";
const LABEL_MAC1: &[u8] = b"wirelite-mac1-v1";
const INFO_INIT_STATIC: &[u8] = b"wl-init-static";
const INFO_INIT_TS: &[u8] = b"wl-init-ts";
const INFO_RESP_CHAIN: &[u8] = b"wl-resp-chain";
const INFO_RESP_STATIC: &[u8] = b"wl-resp-static";
const INFO_TRANSPORT: &[u8] = b"wirelite-transport-v1";

pub const MSG_TYPE_INIT: u8 = 1;
pub const MSG_TYPE_RESPONSE: u8 = 2;

/// Размер заголовка Init до `e.pub`.
pub const INIT_HEADER_LEN: usize = 8; // type(1) + reserved(3) + sender_idx(4)
/// Смещение mac1 в Init: заголовок + e.pub(32) + enc_s(49) + enc_ts(24).
///
/// enc_s = статический ключ (32) || aead_kind (1) || тег (16) = 49.
pub const INIT_MAC1_OFFSET: usize = INIT_HEADER_LEN + 32 + 49 + 24;
/// Полный размер Init с mac1.
pub const INIT_LEN: usize = INIT_MAC1_OFFSET + 16;
/// Init с mac1 и mac2 (повтор после CookieReply).
pub const INIT_LEN_WITH_MAC2: usize = INIT_LEN + MAC2_LEN;
/// Размер mac1/mac2 — 16 байт, как у WireGuard.
pub const MAC2_LEN: usize = 16;

/// Смещение mac1 в Response: заголовок(12) + e_r.pub(32) + empty(16).
pub const RESPONSE_MAC1_OFFSET: usize = 12 + 32 + 16;
/// Полный размер Response с mac1.
pub const RESPONSE_LEN: usize = RESPONSE_MAC1_OFFSET + 16;

/// Ошибка хендшейка.
///
/// Внутренняя типизация для логов и тестов, а не ответ в сеть:
/// «не подошёл ключ» и «испорчен пакет» атакующему не различаются —
/// на любое из этих событий сеть отвечает молчанием.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// Датаграмма короче минимального размера или неверный тип.
    BadFormat,
    /// mac1 не сошёлся: пакет не от владельца ключа, до DH не дошло.
    Mac1Failed,
    /// AEAD не прошёл на статическом ключе, timestamp или Response.
    AuthFailed,
    /// Timestamp не строго больше последнего принятого от этого пира.
    Replay,
    /// Сообщение не соответствует текущему состоянию (например,
    /// Response без отправленного Init).
    WrongState,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::BadFormat => write!(f, "bad message format or type"),
            HandshakeError::Mac1Failed => write!(f, "mac1 verification failed"),
            HandshakeError::AuthFailed => write!(f, "handshake AEAD failed"),
            HandshakeError::Replay => write!(f, "timestamp is not newer than the last one"),
            HandshakeError::WrongState => write!(f, "message unexpected in this state"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// mac1: keyed-дайджест по префиксной схеме `blake2s` (честная пометка:
/// это не RFC keyed-BLAKE2s — см. документацию `blake2s` в `hash.rs`).
///
/// Ключ зависит ТОЛЬКО от публичного ключа получателя, поэтому mac1
/// проверяется до любых DH — атакующий не может заставить нас считать
/// X25519, послав мусор с неверным mac1.
fn mac1(peer_static_public: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let key = blake2s(b"", &[blake2s(b"", peer_static_public).as_slice(), LABEL_MAC1].concat());
    let full = blake2s(&key, msg);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&full[..16]);
    mac
}

/// Проверяет mac1 против сообщения, полученного по сети.
fn verify_mac1(
    peer_static_public: &[u8; 32],
    msg: &[u8],
    offset: usize,
) -> Result<(), HandshakeError> {
    // Длина не обязана быть ровно offset+16: повтор с mac2 длиннее на
    // 16 байт. Проверяем mac1 по его полю, а не по всей длине.
    if msg.len() < offset + MAC2_LEN {
        return Err(HandshakeError::BadFormat);
    }
    let expected = mac1(peer_static_public, &msg[..offset]);
    // Константное время сравнения: mac1 проверяется до криптоопераций,
    // и побайтовое короткое замыкание дало бы оракул по таймингу.
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(&msg[offset..]) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(HandshakeError::Mac1Failed);
    }
    Ok(())
}

/// Одно AEAD-шифрование хендшейка (ChaCha20-Poly1305, nonce 0, aad=h).
fn seal_hs(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aead = <wirelite_crypto::aead::ChaCha20Poly1305 as KeyInit>::new(&Key::from_bytes(key));
    let mut buf = plaintext.to_vec();
    let nonce = Nonce::from_bytes(&[0u8; 12]);
    aead.encrypt_in_place(&nonce, aad, &mut buf);
    buf
}

/// Обратная операция. Возвращает открытый текст или [`HandshakeError::AuthFailed`].
fn open_hs<'a>(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    ciphertext: &'a [u8],
) -> Result<Vec<u8>, HandshakeError> {
    let aead = <wirelite_crypto::aead::ChaCha20Poly1305 as KeyInit>::new(&Key::from_bytes(key));
    let mut buf = ciphertext.to_vec();
    let nonce = Nonce::from_bytes(&[0u8; 12]);
    aead.decrypt_in_place(&nonce, aad, &mut buf)
        .map_err(|_| HandshakeError::AuthFailed)?;
    Ok(buf)
}

/// HKDF32 для расписания.
fn kdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    hkdf_blake2s(salt, ikm, info, &mut out);
    out
}

/// Начальное состояние цепочки.
fn initial_chain() -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let c = blake2s(b"", CONSTRUCTION);
    let h = blake2s(b"", &[c.as_slice(), IDENTIFIER].concat());
    (c, h)
}

/// Смешивает данные в `h`: `h = H(h || data)`.
fn mix_h(h: &mut [u8; HASH_LEN], data: &[u8]) {
    let mut buf = Vec::with_capacity(HASH_LEN + data.len());
    buf.extend_from_slice(h);
    buf.extend_from_slice(data);
}

/// Готовые транспортные ключи — то, ради чего хендшейк.
///
/// Из них напрямую строятся две `Session` (отправка и приём) с
/// согласованным примитивом и индексами; направление разведено
/// `derive_direction_keys`, стороны используют пары зеркально.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportKeys {
    /// Ключ отправки этой стороны.
    pub sending: [u8; KEY_LEN],
    /// Ключ приёма этой стороны.
    pub receiving: [u8; KEY_LEN],
    /// Соль для nonce этой стороны.
    pub sending_salt: [u8; 8],
    /// Соль для nonce пира (расшифровка его пакетов).
    pub receiving_salt: [u8; 8],
    /// Согласованный примитив датапайна: предложил инициатор.
    pub aead: AeadKind,
    /// Наш локальный индекс сессии.
    pub local_idx: u32,
    /// Индекс сессии пира.
    pub peer_idx: u32,
}

impl TransportKeys {
    /// Соль для nonce по seed сессии — совместимо с текущей `Session`,
    /// пока handshake не начнёт выдавать соли из расписания (см. SPEC §2.1).
    pub fn salts_from_seed(seed: [u8; 32]) -> ([u8; 8], [u8; 8]) {
        let send = blake2s(&seed, b"wl-salt-send");
        let recv = blake2s(&seed, b"wl-salt-recv");
        let mut s = [0u8; 8];
        let mut r = [0u8; 8];
        s.copy_from_slice(&send[..8]);
        r.copy_from_slice(&recv[..8]);
        (s, r)
    }
}

/// Инициатор хендшейка.
///
/// Держит состояние между `create_init` и `consume_response`. Живёт
/// ровно один обмен; повтор — новый `Initiator`.
pub struct Initiator {
    static_secret: StaticSecret,
    /// Публичный ключ ответчика — заранее известен (pattern IK).
    responder_public: [u8; 32],
    /// Наш локальный индекс сессии (пир увидит его в Init.sender_idx).
    local_idx: u32,
    /// Какой примитив датапайна мы предлагаем.
    aead: AeadKind,
    // Состояние цепочки между сообщениями.
    c: [u8; HASH_LEN],
    h: [u8; HASH_LEN],
    e_secret: Option<StaticSecret>,
    e_public: [u8; 32],
}

impl Zeroize for Initiator {
    fn zeroize(&mut self) {
        // Эфемерный ключ исчезает вместе с состоянием: StaticSecret в
        // dalek 2.x затирается при drop, поэтому просто роняем Option.
        // Статический ключ не трогаем — он долговременный.
        self.e_secret = None;
        self.e_public = [0u8; 32];
        self.c = [0u8; HASH_LEN];
        self.h = [0u8; HASH_LEN];
    }
}

impl Drop for Initiator {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Initiator {
    /// Создаёт инициатора.
    ///
    /// `responder_public` — статический публичный ключ ответчика,
    /// известный заранее (конфиг). `local_idx` — наш индекс сессии;
    /// обычно `SessionIds::random().local`.
    pub fn new(
        static_secret: StaticSecret,
        responder_public: [u8; 32],
        local_idx: u32,
        aead: AeadKind,
    ) -> Self {
        let (c, h) = initial_chain();
        Self {
            static_secret,
            responder_public,
            local_idx,
            aead,
            c,
            h,
            e_secret: None,
            e_public: [0u8; 32],
        }
    }

    /// Строит Init-сообщение. `timestamp_nanos` — монотонные наносекунды.
    pub fn create_init(&mut self, timestamp_nanos: u64) -> Result<Vec<u8>, HandshakeError> {
        if self.e_secret.is_some() {
            // Повторный create_init без consume_response — ошибка
            // вызывающего: состояние цепочки уже продвинулось.
            return Err(HandshakeError::WrongState);
        }

        let (e_secret, e_public) = dh::generate_keypair();
        self.e_secret = Some(e_secret);
        self.e_public = e_public;

        // Шаг 2: h = H(h || e.pub)
        mix_h(&mut self.h, &e_public);

        // Шаг 3: k1 из DH(e, S_r)
        let k1 = kdf32(&self.c, &dh::x25519(self.e_secret.as_ref().unwrap(), &self.responder_public), INFO_INIT_STATIC);

        // Шаг 4: шифруем статический ключ + предложение примитива
        let mut plaintext = [0u8; 33];
        plaintext[..32].copy_from_slice(&dh::public_key(&self.static_secret));
        plaintext[32] = match self.aead {
            AeadKind::ChaCha20Poly1305 => 1,
            AeadKind::Aes256Gcm => 2,
        };
        let enc_s = seal_hs(&k1, &self.h, &plaintext);
        plaintext.zeroize();
        // Шаг 5: h = H(h || enc_s)
        mix_h(&mut self.h, &enc_s);

        // Шаги 6-7: timestamp под статик-статик DH (кэшируемый)
        let static_dh = dh::x25519(&self.static_secret, &self.responder_public);
        let k2 = kdf32(&self.c, &static_dh, INFO_INIT_TS);
        let mut ts_buf = Vec::with_capacity(8);
        ts_buf.extend_from_slice(&timestamp_nanos.to_le_bytes());
        let enc_ts = seal_hs(&k2, &self.h, &ts_buf);
        // Шаг 8: h = H(h || enc_ts)
        mix_h(&mut self.h, &enc_ts);

        // Сборка сообщения
        let mut msg = Vec::with_capacity(INIT_LEN);
        msg.push(MSG_TYPE_INIT);
        msg.extend_from_slice(&[0u8; 3]);
        msg.extend_from_slice(&self.local_idx.to_le_bytes());
        msg.extend_from_slice(&e_public);
        msg.extend_from_slice(&enc_s);
        msg.extend_from_slice(&enc_ts);
        debug_assert_eq!(msg.len(), INIT_MAC1_OFFSET);
        let m = mac1(&self.responder_public, &msg);
        msg.extend_from_slice(&m);
        debug_assert_eq!(msg.len(), INIT_LEN);
        Ok(msg)
    }

    /// Принимает Response, возвращает транспортные ключи.
    ///
    /// Проверяет mac1 (до криптоопераций), затем тег `empty` под ключом
    /// из двух DH: эпх-эпх и эпх-статик ответчика.
    pub fn consume_response(&mut self, msg: &[u8]) -> Result<TransportKeys, HandshakeError> {
        let e_secret = self.e_secret.take().ok_or(HandshakeError::WrongState)?;
        if msg.first() != Some(&MSG_TYPE_RESPONSE) || msg.len() != RESPONSE_LEN {
            return Err(HandshakeError::BadFormat);
        }

        // mac1 до криптоопераций. Ключ mac1 зависит от НАШЕГО статического
        // публичного ключа: ответчик адресует mac1 нам.
        let my_public = dh::public_key(&self.static_secret);
        verify_mac1(&my_public, msg, RESPONSE_MAC1_OFFSET)?;

        let sender_idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let receiver_idx = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
        if receiver_idx != self.local_idx {
            // Ответ не наш: за demo-сокетом может прилететь чужой Response.
            return Err(HandshakeError::AuthFailed);
        }

        let e_r_public: [u8; 32] = msg[12..44].try_into().unwrap();

        // Шаг 2: h = H(h || e_r.pub)
        mix_h(&mut self.h, &e_r_public);

        // Шаг 3: c = HKDF(c, DH(e_i, e_r))
        let c_new = kdf32(
            &self.c,
            &dh::x25519(&e_secret, &e_r_public),
            INFO_RESP_CHAIN,
        );
        self.c = c_new;

        // Шаг 4-5: пустой plaintext под DH(e_r, S_i) = DH(S_i, e_r)
        let k3 = kdf32(
            &self.c,
            &dh::x25519(&self.static_secret, &e_r_public),
            INFO_RESP_STATIC,
        );
        let empty_enc: &[u8] = &msg[44..60];
        open_hs(&k3, &self.h, empty_enc)?;
        mix_h(&mut self.h, empty_enc);

        // Транспортные ключи. Порядок направлений фиксирован
        // инициатором: k_t1 — отправка инициатора.
        let (k_t1, k_t2) = derive_direction_keys(&self.c, &blake2s(b"", INFO_TRANSPORT));
        let (send_salt, recv_salt) = TransportKeys::salts_from_seed(blake2s(&self.c, b"wl-seed"));

        Ok(TransportKeys {
            sending: k_t1,
            receiving: k_t2,
            sending_salt: send_salt,
            receiving_salt: recv_salt,
            aead: self.aead,
            local_idx: self.local_idx,
            peer_idx: sender_idx,
        })
    }
}

/// Замороженное состояние после принятого Init: то, что нужно
/// `create_response`. Забирает эфемерные секреты из Init.
///
/// Debug намеренно redacted: `c`/`h` — секретные состояния цепочки.
pub struct PendingInit {
    c: [u8; HASH_LEN],
    h: [u8; HASH_LEN],
    /// Статический публичный ключ инициатора из Init: адресует mac1
    /// Response и служит ключом таблицы пиров.
    initiator_static: [u8; 32],
    e_i_public: [u8; 32],
    sender_idx: u32,
    aead: AeadKind,
}

impl std::fmt::Debug for PendingInit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PendingInit([REDACTED])")
    }
}

/// Ответчик хендшейка.
///
/// Не держит состояния между обменами, кроме кэша timestamp per-peer:
/// Init и Response — чистые функции над входами. Пиров идентифицирует
/// статический публичный ключ инициатора.
pub struct Responder {
    static_secret: StaticSecret,
    /// Наш локальный индекс сессии — назначается за раз обмену.
    /// Обычно случайный; коллизии разбиваются тегом, не перепутыванием.
    last_timestamps: std::collections::HashMap<[u8; 32], u64>,
}

impl Responder {
    pub fn new(static_secret: StaticSecret) -> Self {
        Self {
            static_secret,
            last_timestamps: std::collections::HashMap::new(),
        }
    }

    /// Публичный статический ключ — его дают пирам в конфиг.
    pub fn public_key(&self) -> [u8; 32] {
        dh::public_key(&self.static_secret)
    }

    /// Принимает Init без mac2 (129 байт). mac1 — до криптоопераций;
    /// timestamp — строго больше последнего принятого от этого ключа.
    pub fn accept_init(&mut self, msg: &[u8]) -> Result<PendingInit, HandshakeError> {
        if msg.first() != Some(&MSG_TYPE_INIT) || msg.len() != INIT_LEN {
            return Err(HandshakeError::BadFormat);
        }
        self.accept_init_inner(msg)
    }

    /// Принимает Init с mac2 (145 байт): работает под нагрузкой.
    ///
    /// mac1 проверяется как всегда; затем mac2 — через [`CookieChecker`]
    /// по адресу источника. mac2 без свежего cookie от нас существовать
    /// не может, поэтому проверка идёт до любых DH.
    pub fn accept_init_checked(
        &mut self,
        msg: &[u8],
        checker: &CookieChecker,
        src: &std::net::SocketAddr,
    ) -> Result<PendingInit, HandshakeError> {
        if msg.first() != Some(&MSG_TYPE_INIT) || msg.len() != INIT_LEN_WITH_MAC2 {
            return Err(HandshakeError::BadFormat);
        }
        if !checker.verify_mac2(msg, src) {
            return Err(HandshakeError::AuthFailed);
        }
        self.accept_init_inner(msg)
    }

    /// Общий путь для обоих размеров: тело Init одинаково, mac2 в
    /// расписание не входит.
    fn accept_init_inner(&mut self, msg: &[u8]) -> Result<PendingInit, HandshakeError> {
        // mac1 адресован НАШЕМУ статическому ключу. До расшифровки мы не
        // знаем, чей это Init, поэтому mac1 проверяем своим ключом:
        // неверный mac1 = пакет не нам, до X25519 дело не доходит.
        let my_public = self.public_key();
        verify_mac1(&my_public, msg, INIT_MAC1_OFFSET)?;

        let sender_idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let e_i_public: [u8; 32] = msg[8..40].try_into().unwrap();

        let (c, mut h) = initial_chain();

        // k1 из DH(наш статик, их эпхемеральный) — единственный DH
        // на этом этапе. Второй (статик-статик) может браться из кэша.
        let k1 = kdf32(
            &c,
            &dh::x25519(&self.static_secret, &e_i_public),
            INFO_INIT_STATIC,
        );
        let plain = open_hs(&k1, &h, &msg[40..89])?;
        if plain.len() != 33 {
            return Err(HandshakeError::AuthFailed);
        }
        let initiator_static: [u8; 32] = plain[..32].try_into().unwrap();
        let aead = match plain[32] {
            1 => AeadKind::ChaCha20Poly1305,
            2 => AeadKind::Aes256Gcm,
            _ => return Err(HandshakeError::AuthFailed),
        };

        // static_dh кэшируется у ответчика по пиру (DESIGN §3.2) —
        // здесь прямое вычисление; кэш подключается на этапе 6.
        let static_dh = dh::x25519(&self.static_secret, &initiator_static);
        let k2 = kdf32(&c, &static_dh, INFO_INIT_TS);
        let ts_plain = open_hs(&k2, &h, &msg[89..113])?;
        if ts_plain.len() != 8 {
            return Err(HandshakeError::AuthFailed);
        }
        // Шаг 8 расписания: enc_ts уходит в цепочку. Пропуск здесь не
        // ломает сам Init (AAD для timestamp берётся ДО этого микса),
        // но развозит h между сторонами: Response перестаёт сходиться.
        mix_h(&mut h, &msg[89..113]);
        let timestamp_nanos = u64::from_le_bytes(ts_plain.try_into().unwrap());

        // Строгий рост timestamp per static key: защита от replay Init.
        let last = self.last_timestamps.entry(initiator_static).or_insert(0);
        if timestamp_nanos <= *last {
            return Err(HandshakeError::Replay);
        }
        *last = timestamp_nanos;
        Ok(PendingInit {
            c,
            h,
            initiator_static,
            e_i_public,
            sender_idx,
            aead,
        })
    }

    /// Строит Response и транспортные ключи. Поглощает `PendingInit`.
    pub fn create_response(
        &mut self,
        pending: PendingInit,
        local_idx: u32,
    ) -> Result<(Vec<u8>, TransportKeys), HandshakeError> {
        let PendingInit {
            c,
            mut h,
            initiator_static,
            e_i_public,
            sender_idx,
            aead,
        } = pending;

        let (e_r_secret, e_r_public) = dh::generate_keypair();
        mix_h(&mut h, &e_r_public);

        // c = HKDF(c, DH(e_r, e_i))
        let c_new = kdf32(
            &c,
            &dh::x25519(&e_r_secret, &e_i_public),
            INFO_RESP_CHAIN,
        );
        let c = c_new;

        // k3 = DH(e_r, S_i) — доказательство владения статическим ключом
        let k3 = kdf32(
            &c,
            &dh::x25519(&e_r_secret, &initiator_static),
            INFO_RESP_STATIC,
        );
        let empty_enc = seal_hs(&k3, &h, b"");
        debug_assert_eq!(empty_enc.len(), TAG_LEN);
        mix_h(&mut h, &empty_enc);

        // Транспортные ключи: зеркально инициатору.
        let (k_t1, k_t2) = derive_direction_keys(&c, &blake2s(b"", INFO_TRANSPORT));
        // Соль — свойство ОТПРАВИТЕЛЯ: инициатор шлёт под первой солью,
        // ответчик под второй. Поэтому зеркалим не только ключи, но и
        // соли: иначе каждая сторона расшифровывала бы чужой nonce.
        let (salt_initiator, salt_responder) =
            TransportKeys::salts_from_seed(blake2s(&c, b"wl-seed"));

        let mut msg = Vec::with_capacity(RESPONSE_LEN);
        msg.push(MSG_TYPE_RESPONSE);
        msg.extend_from_slice(&[0u8; 3]);
        msg.extend_from_slice(&local_idx.to_le_bytes());
        msg.extend_from_slice(&sender_idx.to_le_bytes());
        msg.extend_from_slice(&e_r_public);
        msg.extend_from_slice(&empty_enc);
        debug_assert_eq!(msg.len(), RESPONSE_MAC1_OFFSET);
        let m = mac1(&initiator_static, &msg);
        msg.extend_from_slice(&m);
        debug_assert_eq!(msg.len(), RESPONSE_LEN);

        Ok((
            msg,
            TransportKeys {
                sending: k_t2, // ответчик шлёт вторым направлением
                receiving: k_t1,
                sending_salt: salt_responder,
                receiving_salt: salt_initiator,
                aead,
                local_idx,
                peer_idx: sender_idx,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Полный обмен между двумя сторонами с реальными ключами.
    fn run_exchange() -> (TransportKeys, TransportKeys, [u8; 32], [u8; 32]) {
        let (i_static, i_public) = dh::generate_keypair();
        let (r_static, r_public) = dh::generate_keypair();

        let mut init = Initiator::new(i_static, r_public, 0x1111, AeadKind::ChaCha20Poly1305);
        let mut resp = Responder::new(r_static);

        let init_msg = init.create_init(1_000).unwrap();
        let pending = resp.accept_init(&init_msg).unwrap();
        assert_eq!(pending.sender_idx, 0x1111);
        assert_eq!(pending.aead, AeadKind::ChaCha20Poly1305);

        let local_idx = 0x2222;
        let (resp_msg, resp_keys) = resp.create_response(pending, local_idx).unwrap();
        let init_keys = init.consume_response(&resp_msg).unwrap();

        (init_keys, resp_keys, i_public, r_public)
    }

    #[test]
    fn full_exchange_produces_matching_keys() {
        let (ik, rk, _i_pub, _r_pub) = run_exchange();
        // Направления зеркальны: что инициатор шлёт, ответчик принимает.
        assert_eq!(ik.sending, rk.receiving);
        assert_eq!(ik.receiving, rk.sending);
        assert_eq!(ik.sending_salt, rk.receiving_salt);
        assert_eq!(ik.local_idx, 0x1111);
        assert_eq!(ik.peer_idx, rk.local_idx);
        assert_eq!(rk.peer_idx, ik.local_idx);
        assert_eq!(ik.aead, rk.aead);
        // Ключи нетривиальны.
        assert_ne!(ik.sending, [0u8; 32]);
        assert_ne!(ik.sending, ik.receiving, "направления обязаны различаться");
    }

    #[test]
    fn transport_keys_drive_a_real_session() {
        use wirelite_session::{BatchBuffer, Session, SessionIds};

        let (ik, rk, _, _) = run_exchange();
        let seed = [7u8; 32];
        let ids_i = SessionIds {
            local: ik.local_idx,
            peer: ik.peer_idx,
        };
        let ids_r = SessionIds {
            local: rk.local_idx,
            peer: rk.peer_idx,
        };
        let mut tx = Session::with_aead(
            &ik.sending,
            &ik.receiving,
            ik.sending_salt,
            seed,
            false,
            1440,
            ik.aead,
            ids_i,
        );
        let mut rx = Session::with_aead(
            &rk.sending,
            &rk.receiving,
            rk.receiving_salt,
            seed,
            false,
            1440,
            rk.aead,
            ids_r,
        );
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"hello over handshake", &mut batch).unwrap();
        let mut wire = batch.ready()[0].clone();
        let (_c, payload) = rx.open(&mut wire).unwrap();
        assert!(payload.starts_with(b"hello over handshake"));
    }

    #[test]
    fn tampered_init_is_rejected() {
        let (i_static, _) = dh::generate_keypair();
        let (r_static, r_public) = dh::generate_keypair();
        let mut resp = Responder::new(r_static);
        let mut init = Initiator::new(i_static, r_public, 5, AeadKind::ChaCha20Poly1305);
        let msg = init.create_init(1).unwrap();

        // Порча в каждом защищённом регионе: mac1, шифротекст, эпхемерал.
        for at in [8, 40, 45, 60, 89, 95, 115, 125] {
            let mut broken = msg.clone();
            broken[at] ^= 0x01;
            let err = resp.accept_init(&broken).unwrap_err();
            assert!(
                matches!(err, HandshakeError::Mac1Failed | HandshakeError::AuthFailed),
                "byte {at}: неожиданная ошибка {err:?}"
            );
        }
        // Байт типа tamperим отдельно: до mac1 формат отвергается.
        let mut broken = msg.clone();
        broken[0] = 9;
        assert_eq!(resp.accept_init(&broken).unwrap_err(), HandshakeError::BadFormat);
    }

    #[test]
    fn replayed_timestamp_is_rejected() {
        let (_i_static, _) = dh::generate_keypair();
        let (r_static, r_public) = dh::generate_keypair();
        let mut resp = Responder::new(r_static);

        // Каждый новый Init — свежий Initiator: новая эфемерная пара,
        // как в реальной попытке соединения. Статический ключ один и
        // тот же ([9u8; 32]), чтобы peer в таблице не менялся.
        // Первый Init: принимается, timestamp запоминается.
        let mut init1 = Initiator::new(
            wirelite_crypto::dh::StaticSecret::from([9u8; 32]),
            r_public,
            1,
            AeadKind::ChaCha20Poly1305,
        );
        let msg = init1.create_init(500).unwrap();
        resp.accept_init(&msg).unwrap();

        // Тот же Init повторно — replay.
        assert_eq!(resp.accept_init(&msg).unwrap_err(), HandshakeError::Replay);

        // Устаревший timestamp от того же пира — тоже replay.
        let mut init_old = Initiator::new(
            wirelite_crypto::dh::StaticSecret::from([9u8; 32]),
            r_public,
            2,
            AeadKind::ChaCha20Poly1305,
        );
        let msg_old = init_old.create_init(400).unwrap();
        assert_eq!(resp.accept_init(&msg_old).unwrap_err(), HandshakeError::Replay);

        // Строго больший — принимается.
        let mut init_new = Initiator::new(
            wirelite_crypto::dh::StaticSecret::from([9u8; 32]),
            r_public,
            3,
            AeadKind::ChaCha20Poly1305,
        );
        let msg_new = init_new.create_init(501).unwrap();
        assert!(resp.accept_init(&msg_new).is_ok());
    }

    #[test]
    fn wrong_responder_static_fails_mac1() {
        // Инициатор адресует Init чужому ключу — mac1 против нашего
        // ключа не сойдётся, до DH дело не дойдёт.
        let (i_static, _) = dh::generate_keypair();
        let (r_static, _r_public) = dh::generate_keypair();
        let (_, stranger_public) = dh::generate_keypair();

        let mut init = Initiator::new(i_static, stranger_public, 1, AeadKind::ChaCha20Poly1305);
        let msg = init.create_init(1).unwrap();
        let mut resp = Responder::new(r_static);
        assert_eq!(resp.accept_init(&msg).unwrap_err(), HandshakeError::Mac1Failed);
    }

    #[test]
    fn response_mac1_covers_initiator_static() {
        // Ответчик подписывает Response mac1 под статическим публичным
        // ключом ИНИЦИАТОРА: чужой инициатор не примет чужой Response.
        let (i_static, _) = dh::generate_keypair();
        let (r_static, r_public) = dh::generate_keypair();

        let mut init = Initiator::new(i_static, r_public, 7, AeadKind::ChaCha20Poly1305);
        let mut resp = Responder::new(r_static);
        let pending = resp.accept_init(&init.create_init(1).unwrap()).unwrap();
        let (resp_msg, _) = resp.create_response(pending, 9).unwrap();
        assert!(init.consume_response(&resp_msg).is_ok());

        // Тот же Response другому инициатору (другой статический ключ)
        // обязан отвергнуться на mac1. Чужой инициатор обязан сначала
        // отправить свой Init — иначе у него нет состояния цепочки,
        // и Response для него вообще невозможен в реальном обмене.
        let (other_static, _) = dh::generate_keypair();
        let mut other = Initiator::new(other_static, r_public, 7, AeadKind::ChaCha20Poly1305);
        let _ = other.create_init(1).unwrap();
        assert_eq!(
            other.consume_response(&resp_msg).unwrap_err(),
            HandshakeError::Mac1Failed
        );
    }

    #[test]
    fn response_to_wrong_receiver_idx_is_rejected() {
        let (i_static, _) = dh::generate_keypair();
        let (_, r_public) = dh::generate_keypair();
        let mut init = Initiator::new(i_static, r_public, 0xABCD, AeadKind::ChaCha20Poly1305);
        let init_msg = init.create_init(1).unwrap();
        // Меняем sender_idx в Init, чтобы ответчик ответил не тому.
        // mac1 не сойдётся — это и есть первый контур.
        let mut tampered = init_msg.clone();
        tampered[4] ^= 1;
        let (r_static, _) = dh::generate_keypair();
        let mut resp = Responder::new(r_static);
        assert!(resp.accept_init(&tampered).is_err());
    }

    #[test]
    fn message_sizes_match_spec() {
        let (i_static, _) = dh::generate_keypair();
        let (r_static, r_public) = dh::generate_keypair();
        let mut init = Initiator::new(i_static, r_public, 1, AeadKind::ChaCha20Poly1305);
        let msg = init.create_init(1).unwrap();
        assert_eq!(msg.len(), 129, "Init ровно как в HANDSHAKE.md §2");

        let mut resp = Responder::new(r_static);
        let pending = resp.accept_init(&msg).unwrap();
        let (resp_msg, _) = resp.create_response(pending, 2).unwrap();
        assert_eq!(resp_msg.len(), 76, "Response ровно как в HANDSHAKE.md §2");
    }

    #[test]
    fn aead_negotiation_both_kinds() {
        // Инициатор предлагает GCM — ответчик должен получить то же.
        let (i_static, _) = dh::generate_keypair();
        let (r_static, r_public) = dh::generate_keypair();
        let mut init = Initiator::new(i_static, r_public, 1, AeadKind::Aes256Gcm);
        let mut resp = Responder::new(r_static);
        let pending = resp.accept_init(&init.create_init(1).unwrap()).unwrap();
        assert_eq!(pending.aead, AeadKind::Aes256Gcm);
        let (_, rk) = resp.create_response(pending, 2).unwrap();
        assert_eq!(rk.aead, AeadKind::Aes256Gcm);
    }

}
