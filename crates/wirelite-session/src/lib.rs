//! Сессии, батчинг и шифрование транспортных пакетов.
//!
//! **Этот крейт не работает с сетью.** Здесь нет TUN-устройства, нет
//! UDP-сокета и нет демона — только буферы, счётчики и AEAD поверх них.
//! Соединение установить нечем, для этого нужны ещё `handshake`
//! (state machine) и `tun` (чтение устройства и сокет).
//!
//! Прежнее имя крейта было `wirelite-tun`, что вводило в заблуждение:
//! устройства TUN здесь нет.
//!
//! Заложенные решения для слабого сервера:
//!
//! * **Батчинг.** Несколько пакетов на один батч, чтобы будущий
//!   `sendmsg`/`recvmsg` обрабатывал их за один системный вызов.
//!   Вызов на слабом CPU стоит микросекунды, и при тысячах пакетов
//!   в секунду это заметно.
//! * **Шифрование на месте.** Буферы переиспользуются между пакетами.
//!   Копирование пакета — это лишние байты на каждый байт трафика.
//! * **Нет аллокаций в горячем пути.** `BatchBuffer` и scratch-буфер
//!   живут дольше одной операции.

use std::net::SocketAddr;

use wirelite_crypto::aead::{default_aead, Aead, AeadKind, Key, KeyInit, Nonce};
use wirelite_crypto::{
    KEY_LEN, MAX_AEAD_PAYLOAD, MAX_PACKET_SIZE, SESSION_IDX_LEN, TAG_LEN, TRANSPORT_HEADER_LEN,
};
use wirelite_proto::camouflage::{Camouflage, SizeClass};
use zeroize::Zeroize;

/// Максимум пакетов в одном батче.
pub const MAX_BATCH: usize = 32;

/// Верхняя граница счётчика отправки.
///
/// **Почему не `u32::MAX`.** Счётчик входит в nonce, и повтор nonce под
/// тем же ключом ломает AEAD катастрофически. `wrapping_add` на `u32`
/// после 2^32 пакетов вернул бы счётчик к нулю с той же солью — то есть
/// повтор. При 100 тыс. пакетов в секунду 2^32 набирается за ~12 часов,
/// так что это не теоретическая проблема.
///
/// Дальше этой границы сессия обязана переkeyиться (этап 4). Пока rekey
/// не реализован, `seal_into` возвращает [`SealError::CounterExhausted`]
/// и перестаёт шифровать: лучше отказ, чем повтор nonce.
pub const MAX_SEND_COUNTER: u32 = u32::MAX - 1;

/// Буфер для батчевой обработки.
///
/// Живёт дольше одной операции, поэтому аллокаций в датапайте нет.
pub struct BatchBuffer {
    /// Слот под каждый пакет батча.
    packets: Vec<Vec<u8>>,
    /// Позиция следующего свободного слота.
    next: usize,
    /// Размер, до которого заранее резервируем память в слоте.
    ///
    /// Хранится здесь, потому что слот создаётся один раз, а резервировать
    /// надо на каждый пакет заново.
    max_packet: usize,
}

impl Default for BatchBuffer {
    fn default() -> Self {
        Self::new(MAX_PACKET_SIZE)
    }
}

impl BatchBuffer {
    /// Создаёт буфер под пакеты до `max_packet` байт.
    pub fn new(max_packet: usize) -> Self {
        let mut packets = Vec::with_capacity(MAX_BATCH);
        for _ in 0..MAX_BATCH {
            // Запас на заголовок и тег — иначе первый же пакет в классе
            // 1440 вылезет за зарезервированное и вызовет перевыделение.
            packets.push(Vec::with_capacity(
                max_packet + TRANSPORT_HEADER_LEN + TAG_LEN,
            ));
        }
        Self {
            packets,
            next: 0,
            max_packet,
        }
    }

    /// Возвращает индекс свободного слота под пакет длиной `len`.
    ///
    /// `len` — только подсказка для `reserve`, слот возвращается пустым:
    /// заполняет его `seal_into`, а не вызывающий. Счётчик nonce намеренно
    /// **не** выдаётся здесь: он принадлежит сессии, а не буферу. Иначе
    /// при нескольких сессиях в одном буфере счётчики разъедутся,
    /// и пакеты получат повторяющиеся nonce.
    ///
    /// # Panics
    /// Паникует, если батч переполнен. Это ошибка вызывающего кода —
    /// он должен отправлять пачку прежде, чем брать новый слот.
    pub fn take_slot(&mut self, len: usize) -> usize {
        assert!(
            self.next < MAX_BATCH,
            "batch is full; flush before taking more slots"
        );
        let idx = self.next;
        self.next += 1;

        let slot = &mut self.packets[idx];
        slot.clear();
        // Резервируем с запасом на паддинг, иначе пакет, выросший до
        // размера класса, вызовет realloc прямо в горячем пути — то
        // есть на каждом байте трафика. Запас берём от `max_packet`,
        // который не меньше потолка маскировки.
        slot.reserve(len.max(self.max_packet));
        idx
    }

    /// Слоты, готовые к отправке.
    pub fn ready(&self) -> &[Vec<u8>] {
        &self.packets[..self.next]
    }

    /// Сбрасывает батч, освобождая слоты.
    pub fn flush(&mut self) {
        self.next = 0;
    }

    /// Сколько слотов занято.
    pub fn len(&self) -> usize {
        self.next
    }

    pub fn is_empty(&self) -> bool {
        self.next == 0
    }
}

/// Шифрует один пакет: `index || counter || salt` остаётся открытым,
/// `payload` шифруется, тег дописывается в конец.
///
/// **Заголовок намеренно не шифруется.** Nonce восстанавливается из
/// открытых `counter || salt` (байты 4..16); индекс сессии в байтах 0..4
/// нужен принимающей стороне ДО расшифровки — по нему выбирается сессия,
/// а не по адресу отправителя (роуминг).
///
/// Открытый заголовок не создаёт дыры: подмена `counter`, `salt` или
/// `index` ломает проверку тега — счётчик и соль входят в nonce, индекс
/// покрывается тегом как associated data. Именно так работает WireGuard,
/// только там индекс лежит в байтах 4..8 после типа сообщения.
pub fn seal_packet(
    aead: &impl Aead,
    index: u32,
    salt: [u8; 8],
    counter: u32,
    payload: &[u8],
    buf: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> Result<(), SealError> {
    buf.clear();

    // Открытый заголовок: индекс принимающего + счётчик + соль.
    buf.extend_from_slice(&index.to_le_bytes());
    buf.extend_from_slice(&counter.to_le_bytes());
    buf.extend_from_slice(&salt);
    debug_assert_eq!(buf.len(), TRANSPORT_HEADER_LEN);

    // Nonce = counter || salt, байты 4..16. Индекс в nonce НЕ входит:
    // он адресный, а не случайный, и его место — в AAD.
    let nonce = Nonce::from_bytes(&buf[SESSION_IDX_LEN..TRANSPORT_HEADER_LEN]);
    let aad = &buf[..SESSION_IDX_LEN];

    // Шифруем payload отдельно: тег должен оказаться сразу за ним,
    // а не в конце всего пакета. Поэтому тело — отдельный буфер,
    // который сразу же переносится в `buf`.
    let mut body = std::mem::take(scratch);
    body.clear();
    body.extend_from_slice(payload);
    aead.encrypt_in_place(&nonce, aad, &mut body);
    buf.extend_from_slice(&body);
    *scratch = body;

    Ok(())
}

/// Расшифровывает один пакет in-place.
///
/// Возвращает индекс сессии, счётчик и открытый пейлоад. При ошибке
/// аутентификации содержимое буфера **не определено** и не должно
/// использоваться.
pub fn open_packet<'a>(
    aead: &impl Aead,
    buf: &'a mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> Result<(u32, u32, &'a [u8]), SealError> {
    if buf.len() < TRANSPORT_HEADER_LEN + TAG_LEN {
        return Err(SealError::TooShort);
    }

    let mut index_bytes = [0u8; SESSION_IDX_LEN];
    index_bytes.copy_from_slice(&buf[..SESSION_IDX_LEN]);
    let index = u32::from_le_bytes(index_bytes);

    let mut counter_bytes = [0u8; 4];
    counter_bytes.copy_from_slice(&buf[SESSION_IDX_LEN..SESSION_IDX_LEN + 4]);
    let counter = u32::from_le_bytes(counter_bytes);

    // Nonce и AAD лежат в открытом заголовке — так и было задумано
    // в seal_packet.
    let nonce = Nonce::from_bytes(&buf[SESSION_IDX_LEN..TRANSPORT_HEADER_LEN]);
    let aad = &buf[..SESSION_IDX_LEN];

    let mut body = std::mem::take(scratch);
    body.clear();
    body.extend_from_slice(&buf[TRANSPORT_HEADER_LEN..]);
    let result = aead
        .decrypt_in_place(&nonce, aad, &mut body)
        .map_err(|_| SealError::AuthFailed);

    if result.is_ok() {
        buf.truncate(TRANSPORT_HEADER_LEN);
        buf.extend_from_slice(&body);
    } else {
        // При неудачной проверке тега `body` содержит НЕАУТЕНТИФИЦИРОВАННЫЙ
        // открытый текст: это выходные данные дешифратора, полученные под
        // чужим или испорченным ключом. Оставлять их в буфере нельзя —
        // буфер возвращается в `scratch` и переиспользуется под следующий
        // пакет, то есть непроверенные данные переживают проверку и живут
        // в памяти дальше. Затираем.
        body.zeroize();
    }
    *scratch = body;

    result?;
    Ok((index, counter, &buf[TRANSPORT_HEADER_LEN..]))
}

/// Ошибка упаковки/распаковки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    TooShort,
    AuthFailed,
    /// Пакет длиннее, чем влезает в один AEAD-пакет.
    ///
    /// Отдельный вариант, а не `AuthFailed`: это ошибка вызывающего, и
    /// молча обрезать пакет нельзя — потеряется его хвост.
    PayloadTooLarge {
        /// Длина входного пакета.
        len: usize,
        /// Что влезает.
        max: usize,
    },
    /// Счётчик отправки исчерпан: без rekey продолжение даст повтор nonce.
    CounterExhausted,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::TooShort => write!(f, "packet too short"),
            SealError::AuthFailed => write!(f, "AEAD authentication failed"),
            SealError::PayloadTooLarge { len, max } => {
                write!(f, "payload {len} bytes exceeds AEAD limit {max}")
            }
            SealError::CounterExhausted => write!(f, "send counter exhausted, rekey required"),
        }
    }
}

impl std::error::Error for SealError {}

/// Индексы сессии для демультиплексирования и роуминга (этап 3).
///
/// `local` — наш индекс: именно его пир кладёт в заголовок СВОИХ
/// пакетов, и по нему мы находим сессию в [`PeerTable`] без доверия
/// к адресу отправителя. `peer` — индекс пира: его мы кладём в заголовок
/// своих пакетов.
///
/// В WireGuard то же самое: Init/Response обмениваются `sender_idx`,
/// и транспортные пакеты несут receiver-индекс принимающей стороны.
/// Разница одна: у нас индекс назначается без handshake — заранее или
/// случайно, а handshake (этап 4) проверит коллизии и подменит значения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIds {
    /// Наш индекс: адресует НАС у пира.
    pub local: u32,
    /// Индекс пира: адресует пира у нас.
    pub peer: u32,
}

impl SessionIds {
    /// Пара случайных индексов.
    ///
    /// Коллизия двух сессий на одном сокете даёт мусорный demux (пакет
    /// уйдёт не той сессии и отвергнется тегом), а не дыру, поэтому
    /// 32 случайных бит достаточно. WireGuard генерирует так же.
    pub fn random() -> Self {
        let mut local = [0u8; 4];
        let mut peer = [0u8; 4];
        wirelite_crypto::OsRng::fill(&mut local);
        wirelite_crypto::OsRng::fill(&mut peer);
        Self {
            local: u32::from_le_bytes(local),
            peer: u32::from_le_bytes(peer),
        }
    }
}

/// Сессия: ключи, счётчики, маскировка.
///
/// Соответствует одной паре endpoint↔peer. Держится без блокировок:
/// поля плоские, доступ последовательный из одного потока.
pub struct Session {
    /// Ключ отправки.
    sending: Key,
    /// Ключ получения.
    receiving: Key,
    /// Какой AEAD использовать. Выбирается по железу (`default_aead`),
    /// а не зашивается в код: иначе бенчмарк из DESIGN §4 врёт.
    aead: AeadKind,
    /// Соль для наших nonce.
    salt: [u8; 8],
    /// Скользящее окно принятых счётчиков.
    recv_window: u64,
    /// Максимальный принятый счётчик.
    recv_max: u32,
    /// Принят ли хотя бы один пакет.
    ///
    /// Без этого флага первый же пакет со счётчиком 0 проходит ветку
    /// «счётчик не меньше максимума», и его повтор проходит снова:
    /// формально счётчик всё ещё равен максимуму. Флаг закрывает эту
    /// дыру в самом первом окне.
    recv_started: bool,
    /// Счётчик для отправки.
    send_counter: u32,
    /// Переиспользуемый буфер под шифротекст + тег.
    ///
    /// Нужен, потому что тег должен оказаться сразу за payload, а
    /// `encrypt_in_place` дописывает его в конец всего `Vec`. Отдельный
    /// буфер позволяет не аллоцировать на каждый пакет.
    ///
    /// Затирается при drop. Буфер регулярно содержит то, что не прошло
    /// проверку тега, то есть данные, полученные под чужим ключом;
    /// оставлять их в куче до следующего выделения незачем.
    scratch: Vec<u8>,
    /// Буфер под паддинг, переиспользуется между пакетами.
    ///
    /// Отдельный от `scratch`: `scratch` занят шифротекстом в момент
    /// вызова `seal_packet`, и переиспользовать его для паддинга значило
    /// бы затереть то, что шифруется прямо сейчас.
    pad_buf: Vec<u8>,
    /// Индексы сессии: чьим именем шифруем и как нас находят.
    ids: SessionIds,
    camo: Camouflage,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Открытый текст последнего пакета и результат неудачной
        // проверки тега не должны переживать сессию в памяти.
        self.scratch.zeroize();
        self.pad_buf.zeroize();
    }
}

impl Session {
    /// Создаёт сессию из directional-ключей и per-session seed.
    ///
    /// AEAD выбирается по железу через `default_aead()`. Для тестов
    /// с фиксированным примитивом — `with_aead`.
    ///
    /// Согласование примитива между пирами выполняет хендшейк
    /// (`wirelite-handshake`, байт в Init); без него обе стороны
    /// обязаны вызвать `with_aead` с одним значением. Вариант
    /// `handshake_relay` строит сессии из `TransportKeys` обмена.
    pub fn new(
        sending: &[u8; KEY_LEN],
        receiving: &[u8; KEY_LEN],
        salt: [u8; 8],
        session_seed: [u8; 32],
        padding: bool,
        max_size: u16,
        ids: SessionIds,
    ) -> Self {
        Self::with_aead(
            sending,
            receiving,
            salt,
            session_seed,
            padding,
            max_size,
            default_aead(),
            ids,
        )
    }

    /// То же, но с явным AEAD. Нужен тестам и бенчам, чтобы гонять
    /// оба примитива на одной машине независимо от CPUID.
    ///
    /// Восемь аргументов — сознательно: это конструктор криптосессии,
    /// и каждый параметр самостоятелен. Свёртка в конфиг-структуру
    /// спрятала бы порядок вывода ключей и солей, который здесь виден
    /// явно — см. пример `relay` и его комментарий о разведении ключей.
    #[allow(clippy::too_many_arguments)]
    pub fn with_aead(
        sending: &[u8; KEY_LEN],
        receiving: &[u8; KEY_LEN],
        salt: [u8; 8],
        session_seed: [u8; 32],
        padding: bool,
        max_size: u16,
        aead: AeadKind,
        ids: SessionIds,
    ) -> Self {
        Self {
            sending: Key::from_bytes(sending),
            receiving: Key::from_bytes(receiving),
            aead,
            salt,
            recv_window: 0,
            recv_max: 0,
            recv_started: false,
            send_counter: 0,
            scratch: Vec::with_capacity(max_size as usize + TAG_LEN),
            pad_buf: Vec::with_capacity(MAX_AEAD_PAYLOAD.max(max_size as usize)),
            ids,
            camo: Camouflage::new(&session_seed, padding, max_size),
        }
    }

    /// Какой AEAD выбрала сессия.
    pub fn aead(&self) -> AeadKind {
        self.aead
    }

    /// Индексы сессии.
    pub fn ids(&self) -> SessionIds {
        self.ids
    }

    /// Наш локальный индекс: по нему пир адресует пакеты нам.
    pub fn local_idx(&self) -> u32 {
        self.ids.local
    }

    /// Шифрует исходящий пакет в батч-буфер.
    ///
    /// # Ошибки
    ///
    /// - [`SealError::PayloadTooLarge`] — пакет не помещается в
    ///   [`MAX_AEAD_PAYLOAD`]. Раньше такой пакет молча уходил в сеть
    ///   длиннее MTU и разваливался на фрагменты: 12 + 1490 + 16 = 1518
    ///   при потолке 1500. Проверка обязана быть здесь, а не у вызывающего.
    /// - [`SealError::CounterExhausted`] — счётчик исчерпан, нужен rekey.
    pub fn seal_into(
        &mut self,
        payload: &[u8],
        batch: &mut BatchBuffer,
    ) -> Result<usize, SealError> {
        if payload.len() > MAX_AEAD_PAYLOAD {
            return Err(SealError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_AEAD_PAYLOAD,
            });
        }
        // Счётчик входит в nonce. Переход через границу означал бы
        // повтор nonce под тем же ключом, поэтому останавливаемся.
        if self.send_counter >= MAX_SEND_COUNTER {
            return Err(SealError::CounterExhausted);
        }

        let counter = self.send_counter;
        let idx = batch.take_slot(TRANSPORT_HEADER_LEN + payload.len());

        let class: SizeClass = self.camo.size_class(payload.len());
        let payload_len = match class.target_wire_size() {
            // Целевой размер на проводе включает тег, поэтому под AEAD
            // уходит на 16 байт меньше.
            Some(target) => target
                .saturating_sub(TAG_LEN + TRANSPORT_HEADER_LEN)
                .max(payload.len())
                .min(self.camo_max_size()),
            None => payload.len(),
        };

        // Паддинг пишем в переиспользуемый буфер сессии, а не в новый Vec:
        // иначе на каждом пакете была бы аллокация, что прямо противоречит
        // заявленному отсутствию аллокаций в горячем пути.
        //
        // Ёмкость `pad_buf` — `MAX_AEAD_PAYLOAD`, а не `max_size`: при
        // выключенном паддинге `payload_len` равен длине payload и может
        // превышать `max_size`. Буфер меньшего размера дал бы либо
        // срабатывание debug_assert, либо тихую аллокацию в release.
        pad_to(payload, payload_len, &mut self.pad_buf);
        let padded: &[u8] = &self.pad_buf;
        let slot = &mut batch.packets[idx];
        // Диспетчеризация без dyn: ветка выбирается раз на пакет,
        // а не раз на байт. Цена — один match, а не виртуальный вызов.
        match self.aead {
            AeadKind::ChaCha20Poly1305 => {
                use wirelite_crypto::aead::ChaCha20Poly1305;
                seal_packet(
                    &ChaCha20Poly1305::new(&self.sending),
                    self.ids.peer,
                    self.salt,
                    counter,
                    padded,
                    slot,
                    &mut self.scratch,
                )?;
            }
            AeadKind::Aes256Gcm => {
                use wirelite_crypto::aead::Aes256Gcm;
                seal_packet(
                    &Aes256Gcm::new(&self.sending),
                    self.ids.peer,
                    self.salt,
                    counter,
                    padded,
                    slot,
                    &mut self.scratch,
                )?;
            }
        }

        self.send_counter = self.send_counter.wrapping_add(1);
        Ok(idx)
    }

    fn camo_max_size(&self) -> usize {
        self.camo.max_size() as usize
    }

    /// Проверяет скользящее окно replay для входящего счётчика.
    ///
    /// Возвращает `false`, если счётчик уже был принят или слишком старый.
    /// Окно на 64 счётчика — как в WireGuard.
    fn check_replay(&mut self, counter: u32) -> bool {
        const WINDOW: u64 = 64;

        // Первый пакет сессии: окна ещё нет, любой счётчик подходит.
        //
        // Раньше стояло «принять только счётчик 0», якобы против DoS: якобы
        // атакующий шлёт первым u32::MAX и настоящие пакеты выпадают из окна.
        // Защиты от этого нет никакой: счётчик входит в nonce, поэтому пакет с
        // чужим счётчиком не проходит проверку тега и до этой строки не
        // доходит — AEAD проверяется раньше. Вред был реальный: потеря одного
        // первого пакета (UDP доставку не гарантирует) навсегда убивала
        // сессию, потому что все следующие счётчики больше нуля.
        if !self.recv_started {
            self.recv_started = true;
            self.recv_max = counter;
            self.recv_window = 1;
            return true;
        }

        // Ветки разведены именно на `>` и `>=`. Если обе шли бы на
        // «счётчик не меньше максимума», то повтор пакета с тем же
        // счётчиком, что и recv_max, каждый раз сдвигал бы окно на 0
        // и проходил как новый. Равенство — это уже replay.
        if counter > self.recv_max {
            let diff = (counter - self.recv_max) as u64;
            if diff >= WINDOW {
                self.recv_window = 0;
            } else {
                self.recv_window <<= diff;
            }
            self.recv_window |= 1;
            self.recv_max = counter;
            true
        } else {
            let diff = (self.recv_max - counter) as u64;
            if diff >= WINDOW {
                return false;
            }
            let bit = 1u64 << diff;
            if self.recv_window & bit != 0 {
                return false;
            }
            self.recv_window |= bit;
            true
        }
    }

    /// Расшифровывает входящий пакет.
    ///
    /// Возвращает счётчик и открытый пейлоад. Пейлоад ссылается на `buf`,
    /// поэтому его нельзя использовать, пока `buf` изменяется.
    ///
    /// # Буфер сжимается
    ///
    /// По завершении `buf` содержит `TRANSPORT_HEADER_LEN` байт заголовка
    /// плюс открытый пейлоад, то есть **короче входных данных**. Длина
    /// `Vec` уменьшается навсегда, а не только на время вызова.
    ///
    /// Это ловушка для любого вызывающего, который переиспользует буфер
    /// для следующей датаграммы: `recv_from` берёт размер буфера из
    /// `len`, а не из `capacity`, поэтому вторая датаграмма читается в
    /// остаток от первой и обрезается. Ошибки не будет — будет тихо
    /// испорченный пакет. Восстанавливайте длину перед каждым чтением:
    ///
    /// ```
    /// # use wirelite_session::Session;
    /// # use wirelite_crypto::KEY_LEN;
    /// # fn demo(s: &mut Session, buf: &mut Vec<u8>) {
    /// const MAX_PACKET: usize = 4096;
    /// buf.resize(MAX_PACKET, 0); // обязательно ДО recv_from
    /// let n = 57; // сколько пришло на самом деле
    /// buf.truncate(n);           // иначе AEAD увидит хвост буфера
    /// let _ = s.open(buf);
    /// # }
    /// ```
    pub fn open<'a>(&mut self, buf: &'a mut Vec<u8>) -> Result<(u32, &'a [u8]), SealError> {
        let result = match self.aead {
            AeadKind::ChaCha20Poly1305 => {
                use wirelite_crypto::aead::ChaCha20Poly1305;
                open_packet(
                    &ChaCha20Poly1305::new(&self.receiving),
                    buf,
                    &mut self.scratch,
                )
            }
            AeadKind::Aes256Gcm => {
                use wirelite_crypto::aead::Aes256Gcm;
                open_packet(&Aes256Gcm::new(&self.receiving), buf, &mut self.scratch)
            }
        };
        let (index, counter, _) = result?;
        // Пакет адресован нашему индексу. Тег уже покрыл индекс как AAD,
        // поэтому чужой индекс сюда физически не попадёт, но сверка
        // дешёвая (одно сравнение), а защита оказывается двойной: даже
        // если вызывающий прислал буфер не той сессии, мы не примем
        // пакет и не сдвинем чужое replay-окно.
        if index != self.ids.local {
            return Err(SealError::AuthFailed);
        }
        let payload = &buf[TRANSPORT_HEADER_LEN..];
        if !self.check_replay(counter) {
            return Err(SealError::AuthFailed);
        }
        Ok((counter, payload))
    }

    pub fn camouflage(&self) -> &Camouflage {
        &self.camo
    }

    pub fn send_counter(&self) -> u32 {
        self.send_counter
    }

    pub fn recv_max(&self) -> u32 {
        self.recv_max
    }
}

/// Таблица пиров: демультиплексирование по индексу + роуминг адреса.
///
/// Это и есть этап 3 роадмапа. Идентичность сессии — её индекс в
/// заголовке пакета, а не адрес отправителя: мобильный клиент меняет
/// IP, пакет приходит с нового адреса, и сессия обязана пережить это.
/// Так работает WireGuard (`device.indexTable.Lookup` +
/// `peer.SetEndpointFromPacket` в `wireguard-go/receive.go`).
///
/// Смена адреса происходит **только** после успешной расшифровки:
/// `open_authenticate` обновляет endpoint лишь когда тег сошёлся.
/// Иначе любой мог бы перехватить чужой трафик подменой source-адреса
/// в UDP-заголовке — а так подмена отбрасывается тегом, не долетев
/// до таблицы.
///
/// Таблица — не сеть: она не открывает сокетов и не знает, откуда
/// взялся `SocketAddr`. Ей адрес приносит вызывающий.
pub struct PeerTable {
    peers: Vec<PeerEntry>,
}

struct PeerEntry {
    /// Локальный индекс сессии: ключ демультиплексирования.
    local_idx: u32,
    session: Session,
    /// Куда отправлять пакеты этой сессии. Обновляется только
    /// аутентифицированным трафиком.
    endpoint: SocketAddr,
}

/// Ошибка таблицы пиров.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerError {
    /// Индекс из пакета не принадлежит ни одной сессии.
    ///
    /// Это не ошибка, а фон: UDP-порт открыт в интернет, и мусор
    /// с чужими индексами — норма. Отличать от [`SealError`] нужно,
    /// чтобы счётчик мусора не смешивался со счётчиком подделок.
    UnknownIndex(u32),
    /// Расшифровка не прошла. Endpoint при этом НЕ обновляется.
    Seal(SealError),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerError::UnknownIndex(idx) => {
                write!(f, "no session for index {idx:#x}")
            }
            PeerError::Seal(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PeerError {}

impl PeerTable {
    pub fn new() -> Self {
        Self { peers: Vec::new() }
    }

    /// Добавляет сессию с начальным адресом пира.
    pub fn insert(&mut self, session: Session, endpoint: SocketAddr) {
        self.peers.push(PeerEntry {
            local_idx: session.local_idx(),
            session,
            endpoint,
        });
    }

    /// Расшифровывает датаграмму и, при успехе, обновляет адрес пира.
    ///
    /// Возвращает счётчик и открытый пейлоад. Три исхода:
    /// - индекс неизвестен → `UnknownIndex`, таблица не тронута;
    /// - тег не сошёлся → `Seal(AuthFailed)`, адрес не обновлён;
    /// - успех → адрес пира теперь `from` (даже если совпадает).
    pub fn open_authenticate<'a>(
        &mut self,
        buf: &'a mut Vec<u8>,
        from: SocketAddr,
    ) -> Result<(u32, &'a [u8]), PeerError> {
        let index = peek_index(buf).ok_or(PeerError::Seal(SealError::TooShort))?;
        let entry = self
            .peers
            .iter_mut()
            .find(|e| e.local_idx == index)
            .ok_or(PeerError::UnknownIndex(index))?;
        let result = entry.session.open(buf);
        if result.is_ok() {
            // Роуминг: адрес доверяет только аутентифицированный пакет.
            entry.endpoint = from;
        }
        let (counter, payload) = result.map_err(PeerError::Seal)?;
        Ok((counter, payload))
    }

    /// Текущий адрес пира по локальному индексу сессии.
    ///
    /// Отправлять надо всегда сюда, а не по адресу из конфига:
    /// иначе ответы уйдут по старому адресу после роуминга.
    pub fn endpoint(&self, local_idx: u32) -> Option<SocketAddr> {
        self.peers
            .iter()
            .find(|e| e.local_idx == local_idx)
            .map(|e| e.endpoint)
    }

    /// Сколько пиров в таблице.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Читает индекс сессии из первых байт датаграммы без расшифровки.
///
/// `None` — датаграмма короче поля индекса: мусор из интернета.
fn peek_index(buf: &[u8]) -> Option<u32> {
    if buf.len() < SESSION_IDX_LEN {
        return None;
    }
    Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

/// Добивает payload нулями до `len`, переиспользуя буфер `out`.
///
/// Раньше здесь возвращался новый `Vec` на каждый пакет, что прямо
/// противоречило собственному комментарию модуля «нет аллокаций в горячем
/// пути»: на слабом сервере, ради которого всё затевалось, аллокация и
/// копирование на каждом пакете дороже самой шифрации.
///
/// Вызывающий обязан передать буфер, который больше `len`: длина
/// `Vec::resize` может выйти за текущую ёмкость и вызвать перевыделение.
fn pad_to(payload: &[u8], len: usize, out: &mut Vec<u8>) {
    debug_assert!(
        out.capacity() >= len,
        "буфер меньше целевого размера: {} < {len}",
        out.capacity()
    );
    out.clear();
    out.extend_from_slice(payload);
    out.resize(len, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_pair(seed: u8) -> (Session, Session) {
        let a = [seed; KEY_LEN];
        let b = [seed + 1; KEY_LEN];
        let sa = [seed; 8];
        let sb = [seed + 1; 8];
        // Индексы зеркальны: local одной стороны — peer другой.
        let ids1 = SessionIds {
            local: 0x1111_0000 | seed as u32,
            peer: 0x2222_0000 | seed as u32,
        };
        let ids2 = SessionIds {
            local: ids1.peer,
            peer: ids1.local,
        };
        let s1 = Session::new(&a, &b, sa, [seed; 32], true, 1440, ids1);
        let s2 = Session::new(&b, &a, sb, [seed; 32], true, 1440, ids2);
        (s1, s2)
    }

    #[test]
    fn seal_open_roundtrip() {
        let (mut tx, mut rx) = session_pair(1);
        let payload = b"payload for the weak server";

        // Session-путь ближе к боевому: с padding, счётчиком и replay-окном.
        let mut batch = BatchBuffer::default();
        tx.seal_into(payload, &mut batch).unwrap();
        let mut wire = batch.ready()[0].clone();

        let (_counter, opened) = rx.open(&mut wire).unwrap();
        // Padding добивает пейлоад нулями — это ожидаемо, поэтому
        // сравниваем осмысленную часть, а не весь буфер.
        assert!(opened.starts_with(payload), "payload must survive intact");
        assert!(
            opened[payload.len()..].iter().all(|&b| b == 0),
            "padding must be zeros, not garbage"
        );
    }

    #[test]
    fn batch_buffer_reuses_slots() {
        let mut batch = BatchBuffer::default();
        assert!(batch.is_empty());
        assert_eq!(batch.take_slot(100), 0);
        assert_eq!(batch.take_slot(100), 1);
        assert_eq!(batch.len(), 2);
        batch.flush();
        assert!(batch.is_empty());
        assert_eq!(batch.take_slot(50), 0, "slots must be reusable after flush");
    }

    #[test]
    #[should_panic(expected = "batch is full")]
    fn batch_overflow_panics() {
        let mut batch = BatchBuffer::default();
        for _ in 0..MAX_BATCH {
            batch.take_slot(64);
        }
        batch.take_slot(64); // <- переполнение
    }

    #[test]
    fn replayed_packet_is_rejected() {
        let (mut tx, mut rx) = session_pair(2);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"secret", &mut batch).unwrap();
        let wire = batch.ready()[0].clone();

        let mut first = wire.clone();
        assert!(rx.open(&mut first).is_ok(), "first delivery must succeed");
        // Второй раз тот же счётчик — replay. Отказ приходит из
        // проверки окна, а не из AEAD: пакет-то тот же и подлинный.
        let mut second = wire.clone();
        assert_eq!(rx.open(&mut second).unwrap_err(), SealError::AuthFailed);
    }

    #[test]
    fn out_of_order_packet_within_window_is_accepted() {
        let (mut tx, mut rx) = session_pair(3);
        let mut packets = Vec::new();
        for i in 0..5 {
            let mut batch = BatchBuffer::default();
            tx.seal_into(format!("packet {i}").as_bytes(), &mut batch)
                .unwrap();
            packets.push(batch.ready()[0].clone());
        }
        // Порядок произвольный: сессия поднимается с первого принятого
        // счётчика, дальше окно переживает переупорядочивание в сети.
        for i in (0..5).rev() {
            let mut p = packets[i].clone();
            assert!(rx.open(&mut p).is_ok(), "packet {i} should be accepted");
        }
    }

    #[test]
    fn wrong_key_is_rejected() {
        let (mut tx, _) = session_pair(4);
        let (mut impostor, _) = session_pair(9);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"secret", &mut batch).unwrap();
        let mut wire = batch.ready()[0].clone();
        assert_eq!(impostor.open(&mut wire).unwrap_err(), SealError::AuthFailed);
    }

    #[test]
    fn padding_reaches_size_class() {
        let (mut tx, mut rx) = session_pair(5);
        let payload = vec![7u8; 100];
        let mut batch = BatchBuffer::default();
        tx.seal_into(&payload, &mut batch).unwrap();
        let wire = &batch.ready()[0];
        // Заголовок вырос до 16 байт (индекс сессии), поэтому класс 128
        // вмещает только 128 − 16 − 16 = 96 байт payload. Для 100 байт
        // класс уже не хватает, и padding отключается — пакет уходит
        // ровно 16 + 100 + 16 = 132 байта.
        //
        // Это известный дрейф: окно payload'ов, не попадающих в класс,
        // выросло на 4 байта (96..128 вместо 100..128). Пересчёт границ
        // классов с учётом накладных расходов — этап 8 (SPEC §4.3),
        // вместе с вероятностным padding.
        assert_eq!(wire.len(), TRANSPORT_HEADER_LEN + 100 + TAG_LEN);

        let mut copy = wire.clone();
        let (_c, opened) = rx.open(&mut copy).unwrap();
        assert_eq!(&opened[..100], &payload[..]);
    }

    #[test]
    fn payload_above_size_class_skips_padding_but_still_fits_the_wire() {
        let (mut tx, mut rx) = session_pair(6);
        // Больше max_size (1440) — паддинга быть не должно, иначе пакет
        // ушёл бы за MTU и сломал PMTUD. Но он всё равно обязан влезать
        // в `MAX_AEAD_PAYLOAD`, иначе на проводе получится 1518 байт.
        let payload = vec![1u8; 1450];
        let mut batch = BatchBuffer::default();
        tx.seal_into(&payload, &mut batch).unwrap();
        let wire = batch.ready()[0].clone();
        // Без паддинга: ровно заголовок + payload + тег.
        assert_eq!(wire.len(), TRANSPORT_HEADER_LEN + payload.len() + TAG_LEN);
        assert_eq!(wire.len(), 1482);

        // И пакет обязан дойти: получатель не знает про max_size.
        let mut copy = wire;
        let (_c, opened) = rx.open(&mut copy).unwrap();
        assert_eq!(opened, &payload[..]);
    }

    #[test]
    fn counter_increments_per_packet() {
        let (mut tx, _) = session_pair(7);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"a", &mut batch).unwrap();
        tx.seal_into(b"b", &mut batch).unwrap();
        tx.seal_into(b"c", &mut batch).unwrap();
        assert_eq!(tx.send_counter(), 3);
        assert_eq!(batch.len(), 3);
    }

    #[test]
    fn packets_in_batch_have_distinct_nonces() {
        let (mut tx, _) = session_pair(8);
        let mut batch = BatchBuffer::default();
        for _ in 0..3 {
            tx.seal_into(b"same payload", &mut batch).unwrap();
        }
        let ready = batch.ready();
        // Nonce — байты 4..16 заголовка (counter||salt). Счётчик растёт,
        // поэтому nonce обязаны различаться: повтор nonce под одним
        // ключом — катастрофическая потеря стойкости AEAD.
        assert_ne!(&ready[0][4..16], &ready[1][4..16]);
        assert_ne!(&ready[1][4..16], &ready[2][4..16]);
    }

    fn session_pair_with(kind: AeadKind, seed: u8) -> (Session, Session) {
        let a = [seed; KEY_LEN];
        let b = [seed + 1; KEY_LEN];
        let sa = [seed; 8];
        let sb = [seed + 1; 8];
        let ids1 = SessionIds {
            local: 0x1111_0000 | seed as u32,
            peer: 0x2222_0000 | seed as u32,
        };
        let ids2 = SessionIds {
            local: ids1.peer,
            peer: ids1.local,
        };
        let s1 = Session::with_aead(&a, &b, sa, [seed; 32], true, 1440, kind, ids1);
        let s2 = Session::with_aead(&b, &a, sb, [seed; 32], true, 1440, kind, ids2);
        (s1, s2)
    }

    #[test]
    fn both_aeads_roundtrip() {
        // Регрессия на захардкоженный ChaCha: сессия обязана работать
        // с любым примитивом, который выбрало железо.
        for kind in [AeadKind::ChaCha20Poly1305, AeadKind::Aes256Gcm] {
            let (mut tx, mut rx) = session_pair_with(kind, 11);
            assert_eq!(tx.aead(), kind);
            let mut batch = BatchBuffer::default();
            tx.seal_into(b"aead agility", &mut batch).unwrap();
            let mut wire = batch.ready()[0].clone();
            let (_, opened) = rx.open(&mut wire).unwrap();
            assert!(opened.starts_with(b"aead agility"));
        }
    }

    #[test]
    fn mismatched_aead_is_rejected() {
        // Разные примитивы на концах — не «тихий» мусор, а AuthFailed.
        // В проде это закроет handshake согласованием (ROADMAP §4).
        let (mut tx, _) = session_pair_with(AeadKind::ChaCha20Poly1305, 12);
        let (_, mut rx) = session_pair_with(AeadKind::Aes256Gcm, 12);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"hello", &mut batch).unwrap();
        let mut wire = batch.ready()[0].clone();
        assert_eq!(rx.open(&mut wire).unwrap_err(), SealError::AuthFailed);
    }

    #[test]
    fn oversized_payload_is_rejected_not_truncated() {
        // Раньше пакет длиннее max_size шёл без паддинга и на проводе
        // становился 12 + 1490 + 16 = 1518 байт при потолке 1500, то
        // есть уходил за MTU и разваливался на фрагменты.
        let (mut tx, _) = session_pair(13);
        let mut batch = BatchBuffer::default();
        let payload = vec![1u8; MAX_AEAD_PAYLOAD + 1];
        assert_eq!(
            tx.seal_into(&payload, &mut batch).unwrap_err(),
            SealError::PayloadTooLarge {
                len: MAX_AEAD_PAYLOAD + 1,
                max: MAX_AEAD_PAYLOAD
            }
        );
        // Граница проходит: ровно MAX_AEAD_PAYLOAD ещё допустимо.
        let payload = vec![1u8; MAX_AEAD_PAYLOAD];
        assert!(tx.seal_into(&payload, &mut batch).is_ok());
        assert_eq!(batch.ready()[0].len(), MAX_PACKET_SIZE);
    }

    #[test]
    fn counter_exhaustion_stops_instead_of_wrapping() {
        // wrapping_add вернул бы счётчик к нулю с той же солью, то есть
        // повтор nonce под тем же ключом. Лучше отказ.
        let (mut tx, _) = session_pair(14);
        tx.send_counter = MAX_SEND_COUNTER;
        let mut batch = BatchBuffer::default();
        assert_eq!(
            tx.seal_into(b"last", &mut batch).unwrap_err(),
            SealError::CounterExhausted
        );
        assert_eq!(tx.send_counter(), MAX_SEND_COUNTER);
    }

    #[test]
    fn forged_counter_is_rejected_by_the_tag() {
        // Раньше здесь стояло правило «первый счётчик обязан быть 0»,
        // якобы против DoS: якобы атакующий первым шлёт u32::MAX и
        // настоящие пакеты выпадают из окна.
        //
        // Защиты от этого нет: счётчик входит в nonce, поэтому правка
        // счётчика ломает тег и пакет отвергается ДО проверки окна.
        // А вот вред был реальный: потеря одного первого пакета (UDP
        // доставку не гарантирует) навсегда убивала сессию.
        //
        // Здесь проверяем настоящую причину отказа: тег.
        let (mut tx, mut rx) = session_pair(15);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"first", &mut batch).unwrap();
        let wire = batch.ready()[0].clone();

        let mut forged = wire.clone();
        // Счётчик лежит в байтах 4..8, за индексом сессии.
        forged[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            rx.open(&mut forged).unwrap_err(),
            SealError::AuthFailed,
            "пакет с подменённым счётчиком обязан отвергнуться тегом"
        );

        // Подделка не должна была сдвинуть окно: настоящий первый пакет
        // проходит следом.
        let mut good = wire.clone();
        assert!(
            rx.open(&mut good).is_ok(),
            "настоящий пакет обязан пройти после отказа подделки"
        );
        assert_eq!(
            rx.recv_max(),
            0,
            "окно не должно было сдвинуться на подделке"
        );
    }

    #[test]
    fn session_starts_with_any_counter_from_the_peer() {
        // Первая принятая датаграмма задаёт начало отсчёта. Раньше здесь
        // требовался строго нулевой счётчик, из-за чего потеря первого
        // пакета убивала сессию навсегда: UDP не гарантирует доставку.
        let (mut tx, mut rx) = session_pair(16);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"a", &mut batch).unwrap();
        tx.seal_into(b"b", &mut batch).unwrap();
        tx.seal_into(b"c", &mut batch).unwrap();
        let third = batch.ready()[2].clone();
        // Счётчик — байты 4..8 заголовка, за индексом сессии.
        assert_eq!(
            u32::from_le_bytes([third[4], third[5], third[6], third[7]]),
            2
        );

        // Первым приходит пакет со счётчиком 2 — он и задаёт recv_max.
        let mut p = third.clone();
        assert!(
            rx.open(&mut p).is_ok(),
            "сессия обязана подняться с первого принятого счётчика"
        );
        assert_eq!(rx.recv_max(), 2);

        // Повтор уже принятого счётчика 2 — настоящий реплей, окно
        // обязано его отбросить.
        let mut replay = third.clone();
        assert_eq!(
            rx.open(&mut replay).unwrap_err(),
            SealError::AuthFailed,
            "повтор принятого счётчика обязан отвергаться"
        );

        // А невиданный счётчик 0 — не реплей, а переупорядоченный пакет:
        // он внутри окна и ещё не принимался. Отбрасывать его нельзя,
        // иначе UDP-переупорядочивание рвёт сессию так же, как потеря
        // первого пакета.
        let mut early = batch.ready()[0].clone();
        assert!(
            rx.open(&mut early).is_ok(),
            "переупорядоченный пакет внутри окна обязан приниматься"
        );
    }

    #[test]
    fn failed_auth_leaves_no_plaintext_in_scratch() {
        // При неудачной проверке тега дешифратор выдаёт
        // неаутентифицированные данные. Если они останутся в буфере,
        // который возвращается в пул, то переживут проверку.
        let (mut tx, mut rx) = session_pair(17);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"super secret payload that must not survive", &mut batch)
            .unwrap();
        let mut wire = batch.ready()[0].clone();
        let n = wire.len();
        wire[n - 20] ^= 0xff; // портим шифротекст, тег не сойдётся
        assert_eq!(rx.open(&mut wire).unwrap_err(), SealError::AuthFailed);
        assert!(
            rx.scratch.iter().all(|&b| b == 0),
            "в scratch остались неаутентифицированные данные"
        );
    }

    #[test]
    fn batch_slots_reserve_room_for_padding() {
        // take_slot резервирует по размеру входа, а пакет растёт до
        // размера класса. Без запаса это перевыделение в горячем пути.
        let mut batch = BatchBuffer::default();
        let idx = batch.take_slot(TRANSPORT_HEADER_LEN + 100);
        assert!(
            batch.packets[idx].capacity() >= MAX_PACKET_SIZE,
            "слот зарезервирован всего на {} байт, пакет вырастет до класса",
            batch.packets[idx].capacity()
        );
    }

    #[test]
    fn header_layout_is_index_counter_salt() {
        // Спецификация §2: индекс (4) || счётчик (4) || соль (8).
        // Проверяем побайтово, потому что разбор заголовка ведут
        // обе стороны независимо, и расхождение в одно поле выглядит
        // на проводе как «AEAD не работает».
        let (mut tx, _) = session_pair(18);
        let ids = tx.ids();
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"layout", &mut batch).unwrap();
        let wire = &batch.ready()[0];

        assert_eq!(
            u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]),
            ids.peer,
            "байты 0..4 — индекс принимающей стороны"
        );
        assert_eq!(
            u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]),
            0,
            "байты 4..8 — счётчик, первый пакет"
        );
        assert_eq!(&wire[8..16], &tx.salt, "байты 8..16 — соль");
    }

    #[test]
    fn tampered_index_is_rejected_by_the_tag() {
        // Индекс покрывается тегом как AAD: перехваченный пакет нельзя
        // переадресовать другой сессии, не зная ключа.
        let (mut tx, mut rx) = session_pair(19);
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"redirect me", &mut batch).unwrap();
        let wire = batch.ready()[0].clone();

        let mut redirected = wire.clone();
        redirected[..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(rx.open(&mut redirected).unwrap_err(), SealError::AuthFailed);

        // И подмена не сломала сессию: оригинал всё ещё принимается.
        let mut good = wire;
        assert!(rx.open(&mut good).is_ok());
    }

    #[test]
    fn open_rejects_packet_addressed_to_another_session() {
        // Даже с одинаковыми ключами: пакет с чужим индексом не принимается.
        // Сверка индекса в `Session::open` — двойной контур после AAD.
        let ids = SessionIds {
            local: 100,
            peer: 200,
        };
        let key = [42u8; KEY_LEN];
        let salt = [7u8; 8];
        let mut tx = Session::new(&key, &key, salt, [7u8; 32], false, 1440, ids);
        // Ключи и соль одинаковые — отличается только индекс.
        let mut stranger = Session::new(
            &key,
            &key,
            salt,
            [7u8; 32],
            false,
            1440,
            SessionIds {
                local: 300,
                peer: 400,
            },
        );

        let mut batch = BatchBuffer::default();
        tx.seal_into(b"who is this", &mut batch).unwrap();
        let mut wire = batch.ready()[0].clone();
        // Пакет адресован индексу 100, а сессия stranger ждёт 300.
        assert_eq!(stranger.open(&mut wire).unwrap_err(), SealError::AuthFailed);
    }

    #[test]
    fn peer_table_routes_by_index_not_by_address() {
        // Ядро роуминга: демультиплексирование по индексу, смена адреса
        // только после успешной аутентификации.
        let (mut tx, rx) = session_pair(20);
        // Ключ таблицы — локальный индекс ПРИНИМАЮЩЕЙ стороны:
        // именно его tx кладёт в заголовок как индекс получателя.
        let rx_idx = rx.local_idx();
        assert_eq!(rx_idx, tx.ids().peer);
        let addr1: SocketAddr = "10.0.0.1:1111".parse().unwrap();
        let addr2: SocketAddr = "10.0.0.2:2222".parse().unwrap();
        let attacker: SocketAddr = "10.6.6.6:6666".parse().unwrap();

        let mut table = PeerTable::new();
        table.insert(rx, addr1);
        assert_eq!(table.endpoint(rx_idx), Some(addr1));

        // Настоящий пакет с нового адреса — роуминг.
        let mut batch = BatchBuffer::default();
        tx.seal_into(b"from new address", &mut batch).unwrap();
        let mut wire = batch.ready()[0].clone();
        let (_c, payload) = table.open_authenticate(&mut wire, addr2).unwrap();
        assert!(payload.starts_with(b"from new address"));
        assert_eq!(
            table.endpoint(rx_idx),
            Some(addr2),
            "адрес обязан переехать за аутентифицированным пакетом"
        );

        // Подделка от атакующего не двигает адрес: тег не сойдётся.
        let mut forged = batch.ready()[0].clone();
        forged[TRANSPORT_HEADER_LEN] ^= 0xff;
        assert_eq!(
            table.open_authenticate(&mut forged, attacker),
            Err(PeerError::Seal(SealError::AuthFailed))
        );
        assert_eq!(
            table.endpoint(rx_idx),
            Some(addr2),
            "подделка не имеет права менять адрес пира"
        );
    }

    #[test]
    fn peer_table_drops_unknown_index_without_touching_sessions() {
        // UDP-порт открыт в интернет: мусор с неизвестными индексами —
        // норма, и он обязан отличаться от подделки под известную сессию.
        let (_tx, rx) = session_pair(21);
        let ids = rx.ids();
        let mut table = PeerTable::new();
        table.insert(rx, "10.0.0.1:1111".parse().unwrap());

        // Датаграмма с неизвестным индексом.
        let mut junk = vec![0u8; TRANSPORT_HEADER_LEN + TAG_LEN + 10];
        junk[..4].copy_from_slice(&0xFEED_FACEu32.to_le_bytes());
        assert_eq!(
            table.open_authenticate(&mut junk, "10.9.9.9:9999".parse().unwrap()),
            Err(PeerError::UnknownIndex(0xFEED_FACE))
        );

        // Датаграмма короче поля индекса — тоже фон, не подделка.
        let mut tiny = vec![0u8; 3];
        assert_eq!(
            table.open_authenticate(&mut tiny, "10.9.9.9:9999".parse().unwrap()),
            Err(PeerError::Seal(SealError::TooShort))
        );

        assert_eq!(table.len(), 1);
        assert_eq!(
            table.endpoint(ids.local),
            Some("10.0.0.1:1111".parse().unwrap())
        );
    }

    #[test]
    fn session_ids_random_are_distinct() {
        // Случайные индексы обязаны отличаться: совпадение local у двух
        // сессий на одном сокете — коллизия демультиплексирования.
        let a = SessionIds::random();
        let b = SessionIds::random();
        assert_ne!(a.local, b.local, "коллизия 32-битных индексов в тесте");
    }
}
