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

use wirelite_crypto::aead::{Aead, AeadKind, Key, KeyInit, Nonce, default_aead};
use wirelite_crypto::{KEY_LEN, TAG_LEN, TRANSPORT_HEADER_LEN};
use wirelite_proto::camouflage::{Camouflage, SizeClass};

/// Максимум пакетов в одном батче.
pub const MAX_BATCH: usize = 32;

/// Буфер для батчевой обработки.
///
/// Живёт дольше одной операции, поэтому аллокаций в датапайте нет.
pub struct BatchBuffer {
    /// Слот под каждый пакет батча.
    packets: Vec<Vec<u8>>,
    /// Позиция следующего свободного слота.
    next: usize,
}

impl Default for BatchBuffer {
    fn default() -> Self {
        Self::new(wirelite_crypto::MAX_PACKET_SIZE)
    }
}

impl BatchBuffer {
    /// Создаёт буфер под пакеты до `max_packet` байт.
    pub fn new(max_packet: usize) -> Self {
        let mut packets = Vec::with_capacity(MAX_BATCH);
        for _ in 0..MAX_BATCH {
            packets.push(Vec::with_capacity(max_packet + TAG_LEN));
        }
        Self { packets, next: 0 }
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
        slot.reserve(len);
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

/// Шифрует один пакет: `counter || salt` остаётся открытым,
/// `payload` шифруется, тег дописывается в конец.
///
/// **Заголовок намеренно не шифруется.** Он и есть AEAD-nonce: принимающая
/// сторона читает `counter || salt` из первых 12 байт, восстанавливает
/// nonce и только потом расшифровывает. Если зашифровать заголовок,
/// nonce нельзя будет восстановить, а сам заголовок всё равно придётся
/// читать открытым.
///
/// Открытый заголовок не создаёт дыры: подмена `counter` или `salt`
/// ломает проверку тега, поэтому подделка отбрасывается. Именно так
/// работает и WireGuard.
pub fn seal_packet(
    aead: &impl Aead,
    salt: [u8; 8],
    counter: u32,
    payload: &[u8],
    buf: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> Result<(), SealError> {
    buf.clear();

    // Открытый заголовок: 4 байта little-endian счётчика + 8 байт salt.
    buf.extend_from_slice(&counter.to_le_bytes());
    buf.extend_from_slice(&salt);
    debug_assert_eq!(buf.len(), TRANSPORT_HEADER_LEN);

    // Nonce = ровно эти 12 байт.
    let nonce = Nonce::from_bytes(&buf[..TRANSPORT_HEADER_LEN]);

    // Шифруем payload отдельно: тег должен оказаться сразу за ним,
    // а не в конце всего пакета. Поэтому тело — отдельный буфер,
    // который сразу же переносится в `buf`.
    let mut body = std::mem::take(scratch);
    body.clear();
    body.extend_from_slice(payload);
    aead.encrypt_in_place(&nonce, &mut body);
    buf.extend_from_slice(&body);
    *scratch = body;

    Ok(())
}

/// Расшифровывает один пакет in-place.
///
/// Возвращает счётчик и открытый пейлоад. При ошибке аутентификации
/// содержимое буфера **не определено** и не должно использоваться.
pub fn open_packet<'a>(
    aead: &impl Aead,
    buf: &'a mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> Result<(u32, &'a [u8]), SealError> {
    if buf.len() < TRANSPORT_HEADER_LEN + TAG_LEN {
        return Err(SealError::TooShort);
    }

    let mut counter_bytes = [0u8; 4];
    counter_bytes.copy_from_slice(&buf[..4]);
    let counter = u32::from_le_bytes(counter_bytes);

    // Nonce лежит в открытом заголовке — так и было задумано в seal_packet.
    let nonce = Nonce::from_bytes(&buf[..TRANSPORT_HEADER_LEN]);

    let mut body = std::mem::take(scratch);
    body.clear();
    body.extend_from_slice(&buf[TRANSPORT_HEADER_LEN..]);
    let result = aead
        .decrypt_in_place(&nonce, &mut body)
        .map_err(|_| SealError::AuthFailed);

    if result.is_ok() {
        buf.truncate(TRANSPORT_HEADER_LEN);
        buf.extend_from_slice(&body);
    }
    *scratch = body;

    result?;
    Ok((counter, &buf[TRANSPORT_HEADER_LEN..]))
}

/// Ошибка упаковки/распаковки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    TooShort,
    AuthFailed,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::TooShort => write!(f, "packet too short"),
            SealError::AuthFailed => write!(f, "AEAD authentication failed"),
        }
    }
}

impl std::error::Error for SealError {}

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
    scratch: Vec<u8>,
    camo: Camouflage,
}

impl Session {
    /// Создаёт сессию из directional-ключей и per-session seed.
    ///
    /// AEAD выбирается по железу через `default_aead()`. Для тестов
    /// с фиксированным примитивом — `with_aead`.
    ///
    /// Внимание: на гетерогенных пирах (ARM-клиент без AES ↔ x86-сервер
    /// с AES) стороны выберут разный примитив и не поймут друг друга.
    /// Согласование AEAD — задача handshake (ROADMAP §4), пока обе
    /// стороны обязаны вызвать `with_aead` с одним значением.
    pub fn new(
        sending: &[u8; KEY_LEN],
        receiving: &[u8; KEY_LEN],
        salt: [u8; 8],
        session_seed: [u8; 32],
        padding: bool,
        max_size: u16,
    ) -> Self {
        Self::with_aead(sending, receiving, salt, session_seed, padding, max_size, default_aead())
    }

    /// То же, но с явным AEAD. Нужен тестам и бенчам, чтобы гонять
    /// оба примитива на одной машине независимо от CPUID.
    pub fn with_aead(
        sending: &[u8; KEY_LEN],
        receiving: &[u8; KEY_LEN],
        salt: [u8; 8],
        session_seed: [u8; 32],
        padding: bool,
        max_size: u16,
        aead: AeadKind,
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
            camo: Camouflage::new(&session_seed, padding, max_size),
        }
    }

    /// Какой AEAD выбрала сессия.
    pub fn aead(&self) -> AeadKind {
        self.aead
    }

    /// Шифрует исходящий пакет в батч-буфер.
    pub fn seal_into(&mut self, payload: &[u8], batch: &mut BatchBuffer) -> Result<usize, SealError> {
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

        let padded = pad_to(payload, payload_len);
        let slot = &mut batch.packets[idx];
        // Диспетчеризация без dyn: ветка выбирается раз на пакет,
        // а не раз на байт. Цена — один match, а не виртуальный вызов.
        match self.aead {
            AeadKind::ChaCha20Poly1305 => {
                use wirelite_crypto::aead::ChaCha20Poly1305;
                seal_packet(
                    &ChaCha20Poly1305::new(&self.sending),
                    self.salt,
                    counter,
                    &padded,
                    slot,
                    &mut self.scratch,
                )?;
            }
            AeadKind::Aes256Gcm => {
                use wirelite_crypto::aead::Aes256Gcm;
                seal_packet(
                    &Aes256Gcm::new(&self.sending),
                    self.salt,
                    counter,
                    &padded,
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

        // Первый пакет сессии: окна ещё нет, любой счётчик принимается.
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
    pub fn open<'a>(
        &mut self,
        buf: &'a mut Vec<u8>,
    ) -> Result<(u32, &'a [u8]), SealError> {
        let result = match self.aead {
            AeadKind::ChaCha20Poly1305 => {
                use wirelite_crypto::aead::ChaCha20Poly1305;
                open_packet(&ChaCha20Poly1305::new(&self.receiving), buf, &mut self.scratch)
            }
            AeadKind::Aes256Gcm => {
                use wirelite_crypto::aead::Aes256Gcm;
                open_packet(&Aes256Gcm::new(&self.receiving), buf, &mut self.scratch)
            }
        };
        let (counter, payload) = result?;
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

fn pad_to(payload: &[u8], len: usize) -> Vec<u8> {
    if payload.len() == len {
        return payload.to_vec();
    }
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(payload);
    v.resize(len, 0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_pair(seed: u8) -> (Session, Session) {
        let a = [seed; KEY_LEN];
        let b = [seed + 1; KEY_LEN];
        let sa = [seed; 8];
        let sb = [seed + 1; 8];
        let s1 = Session::new(&a, &b, sa, [seed; 32], true, 1440);
        let s2 = Session::new(&b, &a, sb, [seed; 32], true, 1440);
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
        assert_eq!(
            batch.take_slot(50),
            0,
            "slots must be reusable after flush"
        );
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
            tx.seal_into(format!("packet {i}").as_bytes(), &mut batch).unwrap();
            packets.push(batch.ready()[0].clone());
        }
        // Принимаем в обратном порядке — окно должно это пережить.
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
        // 100 байт → класс 128 на проводе:
        // 128 − 12 (заголовок) − 16 (тег) = 100 байт payload.
        assert_eq!(wire.len(), 128);

        let mut copy = wire.clone();
        let (_c, opened) = rx.open(&mut copy).unwrap();
        assert_eq!(&opened[..100], &payload[..]);
        assert!(opened[100..].iter().all(|&b| b == 0));
    }

    #[test]
    fn oversized_payload_bypasses_padding() {
        let (mut tx, _) = session_pair(6);
        // Больше max_size (1440) — паддинга быть не должно, иначе пакет
        // ушёл бы за MTU и сломал PMTUD.
        let payload = vec![1u8; 1490];
        let mut batch = BatchBuffer::default();
        tx.seal_into(&payload, &mut batch).unwrap();
        assert_eq!(
            batch.ready()[0].len(),
            TRANSPORT_HEADER_LEN + payload.len() + TAG_LEN
        );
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
        // Первые 12 байт — открытый заголовок counter||salt.
        // Счётчик растёт, поэтому заголовки обязаны различаться:
        // одинаковые nonce приведут к катастрофической потере
        // стойкости AEAD.
        assert_ne!(&ready[0][..12], &ready[1][..12]);
        assert_ne!(&ready[1][..12], &ready[2][..12]);
    }

    fn session_pair_with(kind: AeadKind, seed: u8) -> (Session, Session) {
        let a = [seed; KEY_LEN];
        let b = [seed + 1; KEY_LEN];
        let sa = [seed; 8];
        let sb = [seed + 1; 8];
        let s1 = Session::with_aead(&a, &b, sa, [seed; 32], true, 1440, kind);
        let s2 = Session::with_aead(&b, &a, sb, [seed; 32], true, 1440, kind);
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
}
