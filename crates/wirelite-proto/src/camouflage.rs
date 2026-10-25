//! Маскировка трафика: junk-пакеты, подмена заголовков, padding.
//!
//! Здесь закрываются дыры AmneziaWG, перечисленные в `docs/DESIGN.md` §3.4.
//! Главное отличие от AWG: **всё выводится из per-session seed**, а не из
//! долговременного ключа. В AWG junk-размеры и magic header детерминированы
//! конфигурацией, поэтому DPI, увидев один трафик с данным пиром, может
//! обучиться на его длинах и заголовках и узнать все последующие сессии.
//! Здесь каждая сессия даёт новый рисунок.

//! Per-session мусор и подмена заголовков.
//!
//! Ранний анализ в `docs/DESIGN.md` утверждал, что эти механизмы
//! отличают WireLite от AmneziaWG. **Это было неверно**: аудит в
//! `docs/AWG-AUDIT.md` показал, что AWG 2.0/3.x закрыл то же самое,
//! причём сильнее — диапазон на каждый пакет вместо per-session.
//!
//! Что остаётся за этим модулем после аудита:
//!
//! - junk-рисунок уникален для каждой сессии (AWG 3.0 делает то же);
//! - заголовок выводится из session key (AWG 2.0 делает лучше —
//!   случайный из диапазона на пакет, см. [`crate::ranges`]);
//! - padding по size-классам (AWG 3.0 добавил `ContentPaddingAddition`).
//!
//! То есть это **не отличия от AWG, а паритет**. Настоящие преимущества
//! лежат в другом: скорость на слабом сервере.

use wirelite_crypto::hash::blake2s;

/// Отбирает значение из `0..bound` равномерно, отбрасывая остаток.
///
/// Обычный `b % bound` смещает результат: если `bound` не делит 256,
/// то первым `256 % bound` значениям достаётся на один байт материала
/// больше. Для 9 это 29 против 28 шансов, для 244 — 2 против 1, то есть
/// двенадцать самых малых junk-размеров выпадали вдвое чаще прочих.
///
/// Здесь важна именно частота: DPI обучается на распределении длин, и
/// перекос в двенадцати значениях виден после нескольких сессий.
///
/// Тот же приём, что в [`crate::ranges::ValueRange::pick`], но без
/// сдвига границ: возвращается значение из `0..bound`, а нужное
/// смещение прибавляет вызывающий.
fn uniform_below(digest: [u8; 32], bound: u32) -> u32 {
    debug_assert!(bound > 0);
    if bound == 1 {
        return 0;
    }
    // Материал — 32 байта, то есть 8 кандидатов по 4 байта. Каждый
    // кандидат отбирается из своего окна длиной 256, поэтому отбор с
    // отбрасыванием даёт равномерность, а не «почти равномерность».
    let count = bound as u64;
    let space = 256u64;
    let limit = space - (space % count);
    for chunk in digest.chunks_exact(4) {
        let x = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let v = (x % 256) as u64;
        if v < limit {
            // Именно `% count`, а не само `v`: принятые значения
            // лежат в [0, limit), а limit кратно count, поэтому
            // остаток даёт равномерное покрытие 0..count.
            return (v % count) as u32;
        }
    }
    // Все восемь кандидатов попали в отбрасываемый хвост. Вероятность
    // этого ничтожна (для bound=244 хвост занимает 12/256, то есть
    // примерно 5e-15), но «ничтожна» — не «невозможно». Возвращаем
    // 0: исход детерминирован, а не случайный выбор из оставшихся,
    // поэтому результат воспроизводим для того же seed.
    0
}

/// Классы размера для padding.
///
/// Подобраны так, чтобы диапазон размеров WireLite-пакетов перекрывался
/// с диапазоном размеров обычного HTTPS/QUIC-трафика: 128 — мелкий ACK,
/// 256/512 — типичный веб, 1280 — WebRTC/видео, 1440 — верхняя граница.
pub const SIZE_CLASSES: [u16; 6] = [128, 256, 512, 1024, 1280, 1440];

/// Класс размера, к которому приводится пакет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeClass {
    /// Не паддить: полезная нагрузка уже близка к границе MTU.
    None,
    /// Привести к конкретному размеру.
    Fixed(u16),
}

impl SizeClass {
    /// Выбирает класс по длине данных и явному профилю.
    ///
    /// Логика: если пакет уже больше `max_size`, паддинг невозможен —
    /// вернём `None`, чтобы не выйти за MTU. Иначе берём наименьший класс,
    /// который вмещает пакет.
    pub fn for_payload(len: usize, max_size: u16, enabled: bool) -> Self {
        // Сравниваем в usize: `len as u16` обрезал бы пакет длиннее
        // 65535 по модулю 2^16, и пакет размера 65536+3 выглядел бы
        // как маленький — класс подбирался бы неверно.
        if !enabled || len >= max_size as usize {
            return SizeClass::None;
        }
        for &class in &SIZE_CLASSES {
            if len <= class as usize {
                return SizeClass::Fixed(class);
            }
        }
        SizeClass::Fixed(max_size)
    }

    /// Целевой размер с учётом AEAD-тега.
    ///
    /// Целевой размер снаружи — это `payload + tag`. То есть если мы
    /// хотим, чтобы пакет на проводе был 512 байт, AEAD должен
    /// зашифровать 512 − 16 байт.
    pub fn target_wire_size(self) -> Option<usize> {
        match self {
            SizeClass::None => None,
            SizeClass::Fixed(n) => Some(n as usize),
        }
    }
}

/// Junk-пакеты: мусор перед началом сессии.
///
/// В AWG их количество и размеры выводятся из долговременного ключа,
/// поэтому одинаковы для всех сессий с одним пиром. Здесь рисунок
/// зависит от `session_seed`, который уникален для каждой сессии.
#[derive(Debug, Clone)]
pub struct JunkPattern {
    /// Сколько junk-пакетов отправить перед handshake.
    pub count: u8,
    /// Размеры пакетов, по одному на каждый.
    pub sizes: [u16; Self::MAX_JUNK],
    /// Содержимое заголовков — по одному блоку на пакет.
    pub headers: [[u8; Self::MAX_HEADER]; Self::MAX_JUNK],
    /// Хвост пакета, выведенный из seed.
    ///
    /// Хранится здесь, а не константой: константа была статическим
    /// отпечатком, узнаваемым с одного сравнения.
    pub trailer: [u8; TRAILER_LEN],
}

/// Максимум junk-пакетов за одну сессию.
///
/// 8 — верхняя граница. Больше DPI всё равно отличает «залп» от
/// нормального трафика по синхронности, а трафик стоит реальных денег
/// в узком канале.
impl JunkPattern {
    pub const MAX_JUNK: usize = 8;
    /// Максимальный размер junk-пакета.
    pub const MAX_HEADER: usize = 64;
    /// Диапазон количества: 0..=MAX_JUNK.
    pub const MAX_COUNT: u8 = Self::MAX_JUNK as u8;

    /// Выводит рисунок из per-session seed.
    ///
    /// `session_seed` обязан быть уникален для каждой сессии. Если
    /// передать сюда долговременный ключ, вернётся ровно та уязвимость,
    /// что есть в AWG.
    pub fn from_session_seed(session_seed: &[u8; 32]) -> Self {
        // Равномерное распределение по 0..=MAX_COUNT.
        //
        // Наивный `raw % 9` даёт смещение: 256 не делится на 9, остаток 4,
        // поэтому значения 0..=3 выпадают на 4 байта чаще остальных. Для
        // количества junk-пакетов это почти безобидно, но «равномерное» в
        // комментарии было неправдой, а распределение размеров ниже
        // считалось всерьёз. Отбираем с отбрасыванием.
        let count = uniform_below(
            blake2s(b"wirelite-junk-seed-v1", session_seed),
            Self::MAX_COUNT as u32 + 1,
        ) as u8;

        let mut sizes = [0u16; Self::MAX_JUNK];
        let mut headers = [[0u8; Self::MAX_HEADER]; Self::MAX_JUNK];

        for i in 0..Self::MAX_JUNK {
            // Размер в диапазоне 12..=255 байт. Маленькие размеры
            // выглядят как ICMP/ACK-мусор, большие — как часть HTTPS.
            //
            // 256 % 244 = 12, поэтому `% 244` отдавал бы значениям 0..=11
            // вдвое больше шансов, чем остальным: двенадцать самых малых
            // размеров были бы заметно чаще прочих. Отбор с отбрасыванием.
            let size_seed = [session_seed.as_slice(), &[i as u8]].concat();
            let b = blake2s(b"wirelite-junk-size-v1", &size_seed);
            sizes[i] = 12 + uniform_below(b, 244) as u16;

            // Заголовок: случайные байты на всю длину заголовка.
            //
            // Раньше здесь был `material[j % material.len()]` с
            // `material.len() == 32`, то есть 64-байтовый заголовок
            // собирался из двух ОДИНАКОВЫХ копий 32-байтного хэша, и тело
            // пакета повторяло этот 32-байтовый блок. Периодичность
            // видна тривиально: достаточно посчитать автокорреляцию на
            // смещении 32.
            //
            // Теперь материала генерируется ровно столько, сколько нужно,
            // и каждый блок хэша используется один раз.
            let header_seed = [session_seed.as_slice(), &[i as u8], b"\xff"].concat();
            // Число БЛОКОВ, а не число байт: блок хэша — 32 байта, и на
            // 64 байта заголовка их два. Перебор `0..MAX_HEADER` на третьем
            // блоке дал бы `MAX_HEADER - chunk * 32` ниже нуля, то есть
            // underflow в debug-сборке.
            let blocks = Self::MAX_HEADER.div_ceil(32);
            for chunk in 0..blocks {
                let block = blake2s(
                    b"wirelite-junk-header-v1",
                    &[header_seed.as_slice(), &[chunk as u8]].concat(),
                );
                let start = chunk * 32;
                // Последний блок короче 32 байт, если длина заголовка
                // не кратна размеру хэша.
                let take = (Self::MAX_HEADER - start).min(32);
                headers[i][start..start + take].copy_from_slice(&block[..take]);
            }
        }

        Self {
            count,
            sizes,
            headers,
            trailer: trailer_from(session_seed),
        }
    }

    /// Возвращает junk-пакеты в порядке отправки.
    ///
    /// Длина каждого пакета **в точности** равна `sizes[i]`: иначе
    /// размерный отпечаток, ради которого всё затевалось, не совпадёт
    /// с тем, что видит DPI.
    pub fn packets(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        let count = self.count as usize;
        (0..count).map(move |i| {
            let size = self.sizes[i] as usize;
            let mut pkt = Vec::with_capacity(size);

            // Случайное тело. Материал используется по кругу, только если размер
            // пакета больше заголовка из `MAX_HEADER` байт.
            let material = &self.headers[i];
            for n in 0..size.saturating_sub(TRAILER_LEN) {
                pkt.push(material[n % material.len()]);
            }

            // Хвост: имитируем заголовок транспортного протокола.
            // Случайные байты целиком не подходят — у настоящего
            // QUIC/ICMP первые биты имеют структуру, и DPI на это
            // смотрит. Поэтому хвост сочетает верные первые биты и
            // случайные остальные, и меняется от сессии к сессии.
            for &b in self.trailer.iter().take(size) {
                pkt.push(b);
            }
            debug_assert_eq!(pkt.len(), size);
            pkt
        })
    }
}

/// Длина хвоста junk-пакета: имитация заголовка транспортного протокола.
pub const TRAILER_LEN: usize = 12;

/// Хвост junk-пакета, **выводимый из session seed**.
///
/// Раньше здесь стояла константа `[0xC0, 0x00, 0x00, ...]`, и это был
/// ровно тот статический отпечаток, в котором мы обвиняли AmneziaWG в
/// раннем анализе. Собственный комментарий в коде это даже признавал, но
/// оставлял константу — то есть дыра была задокументирована и не закрыта.
///
/// Что не так с константой по существу:
///
/// - при `size == 12` пакет был **побайтово равен** `TRAILER` у всех
///   сессий, поэтому DPI определял WireLite по одному сравнению;
/// - при `size < 12` пакет был префиксом `TRAILER` — то есть
///   `0xC0`, `0xC0 0x00`, `0xC0 0x00 0x00`, ... тоже узнаваемо.
///
/// Теперь хвост выводится из seed. Структура (первый байт с высоким битом,
/// как у QUIC long header) сохраняется — она нужна, чтобы пакет проходил
/// проверки по полям, — но содержимое между сессиями разное.
fn trailer_from(session_seed: &[u8; 32]) -> [u8; TRAILER_LEN] {
    let mut t = [0u8; TRAILER_LEN];
    // Хэш даёт 32 байта, хвост короче — берём начало. `copy_from_slice`
    // здесь упал бы: он требует точного совпадения длин.
    let material = blake2s(b"wirelite-junk-trailer-v1", session_seed);
    t.copy_from_slice(&material[..TRAILER_LEN]);
    // Первые два байта задаём явно: у настоящего QUIC Initial это
    // 0b1100.... — long header с типом Initial. Остальные десять байт
    // остаются случайными, поэтому хвост перестаёт быть константой,
    // но всё ещё похож на настоящий заголовок по полю.
    t[0] = 0xC0 | (t[0] & 0x0F);
    t[1] &= 0x3F;
    t
}

/// Per-session маскировка.
///
/// Экземпляр создаётся один раз на сессию и потом только читается,
/// поэтому он `Sync` без дополнительной синхронизации.
#[derive(Debug, Clone)]
pub struct Camouflage {
    junk: JunkPattern,
    /// Соль для перезаписи заголовков transport-пакетов.
    header_salt: [u8; 32],
    /// Размер профиля заголовка: сколько байт добавляем/переписываем.
    header_len: usize,
    padding_enabled: bool,
    max_size: u16,
}

impl Camouflage {
    /// Создаёт маскировку из per-session seed.
    pub fn new(session_seed: &[u8; 32], padding_enabled: bool, max_size: u16) -> Self {
        let junk = JunkPattern::from_session_seed(session_seed);

        let mut header_salt = [0u8; 32];
        header_salt.copy_from_slice(&blake2s(b"wirelite-header-salt-v1", session_seed));

        // Длина профиля 1..=8 байт: достаточно, чтобы сломать
        // сигнатурный анализ, но не увеличивать оверхед заметно.
        let raw = blake2s(b"wirelite-header-len-v1", session_seed)[0];
        let header_len = 1 + (raw % 8) as usize;

        Self {
            junk,
            header_salt,
            header_len,
            padding_enabled,
            max_size,
        }
    }

    pub fn junk(&self) -> &JunkPattern {
        &self.junk
    }

    pub fn header_len(&self) -> usize {
        self.header_len
    }

    /// Определяет padding-класс для пакета полезной нагрузки.
    pub fn size_class(&self, payload_len: usize) -> SizeClass {
        SizeClass::for_payload(payload_len, self.max_size, self.padding_enabled)
    }

    /// Максимальный размер пакета на проводе, заданный профилем.
    pub fn max_size(&self) -> u16 {
        self.max_size
    }

    /// Переписывает заголовок transport-пакета, зависящий от session seed.
    ///
    /// Закрывает дыру AWG: там `H1..H4` — фиксированные байты из конфига,
    /// которые детектируются как «магическое число». Здесь содержимое
    /// выводится из session key и меняется каждую сессию.
    ///
    /// # Почему один хэш, а не по одному на байт
    ///
    /// Наивная версия считала `blake2s` отдельно для каждого байта
    /// заголовка — до 8 хэшей на пакет. Это ровно тот случай, когда
    /// маскировка съедает бюджет: на слабом сервере, ради которого всё
    /// затевалось, лишние хэши на каждом пакете дороже самой шифрации.
    ///
    /// Здесь считается **один** BLAKE2s на пакет, а нужные байты берутся
    /// из его вывода по кругу. Свойства те же: вывод зависит от счётчика
    /// и от session salt, поэтому заголовок меняется и между пакетами, и
    /// между сессиями. Разница — в стоимости: один хэш вместо восьми.
    pub fn rewrite_header(&self, counter: u32, out: &mut [u8]) {
        let n = out.len().min(self.header_len);
        if n == 0 {
            return;
        }
        let mut seed = [0u8; 36];
        seed[..4].copy_from_slice(&counter.to_le_bytes());
        seed[4..].copy_from_slice(&self.header_salt);
        let stream = blake2s(b"wirelite-header-v1", &seed);

        for (i, slot) in out.iter_mut().take(n).enumerate() {
            *slot = stream[i % stream.len()];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn uniform_below_stays_in_range() {
        // Регрессия: функция возвращала принятое значение окна
        // отбрасывания как есть, без `% count`. Для bound = 9 это
        // давало числа до 251, и `count` в JunkPattern вылезал за
        // пределы массива sizes — паника на первом же пакете.
        for bound in [1u32, 2, 3, 9, 12, 244, 255, 256] {
            for n in 0..64u8 {
                let d = blake2s(b"t", &[n]);
                let v = uniform_below(d, bound);
                assert!(
                    v < bound,
                    "bound={bound}: получено {v}, обязано быть меньше bound"
                );
            }
        }
    }

    #[test]
    fn uniform_below_covers_whole_range() {
        // Каждое значение диапазона должно быть достижимо, иначе
        // «равномерное распределение» — фикция.
        for bound in [9u32, 244] {
            let mut seen = std::collections::HashSet::new();
            for n in 0..2000u32 {
                let d = blake2s(b"t", &n.to_le_bytes());
                seen.insert(uniform_below(d, bound));
            }
            assert_eq!(
                seen.len(),
                bound as usize,
                "bound={bound}: достижимо только {} значений из {bound}",
                seen.len()
            );
        }
    }

    #[test]
    fn junk_sizes_are_not_biased_to_small_values() {
        // 256 % 244 = 12, поэтому наивный `% 244` отдавал бы значениям
        // 0..=11 вдвое больше шансов. Проверяем, что нижняя и верхняя
        // половины диапазона встречаются сопоставимо.
        let (mut low, mut high) = (0u32, 0u32);
        for n in 0..2000u32 {
            let seed = blake2s(b"wirelite-junk-seed-v1", &n.to_le_bytes());
            let v = 12 + uniform_below(seed, 244);
            if v < 12 + 122 {
                low += 1;
            } else {
                high += 1;
            }
        }
        let diff = (low as i64 - high as i64).abs();
        let total = (low + high) as i64;
        assert!(
            diff * 10 < total,
            "перекос размеров junk-пакетов: low={low} high={high}"
        );
    }

    #[test]
    fn junk_trailer_is_not_a_constant() {
        // Раньше хвост был константой [0xC0, 0, 0, ...], и пакет
        // размера ровно 12 байт был у всех сессий побайтово одинаков:
        // DPI определял протокол одним сравнением.
        let a = JunkPattern::from_session_seed(&seed(1));
        let b = JunkPattern::from_session_seed(&seed(2));
        assert_ne!(
            a.trailer, b.trailer,
            "хвост обязан различаться между сессиями"
        );
        // Структура настоящего заголовка при этом сохранена.
        assert_eq!(a.trailer[0] & 0xF0, 0xC0, "старшие биты как у long header");
    }

    #[test]
    fn junk_trailer_varies_with_seed() {
        // Свойство, ради которого константа заменена на вывод из seed.
        // Раньше TRAILER был один на все сессии, и пакет длиной ровно
        // TRAILER_LEN совпадал побайтово у всех.
        let mut seen = std::collections::HashSet::new();
        for n in 0..256u32 {
            let s = blake2s(b"seed", &n.to_le_bytes());
            seen.insert(trailer_from(&s));
        }
        assert!(
            seen.len() >= 250,
            "из 256 seed получилось только {} разных хвостов",
            seen.len()
        );
    }

    #[test]
    fn junk_trailer_is_deterministic_for_same_seed() {
        // Хвост обязан быть детерминированным: иначе junk-пакеты были бы
        // разными при одном seed, а это ломает воспроизводимость сессии.
        let s = blake2s(b"seed", b"fixed");
        assert_eq!(trailer_from(&s), trailer_from(&s));
    }
    #[test]
    fn junk_header_has_no_short_period() {
        // Регрессия: заголовок собирался как `material[j % 32]` из
        // 32-байтного хэша, то есть 64 байта из двух одинаковых копий.
        // Тело пакета повторяло 32-байтовый блок, и это определялось
        // автокорреляцией на смещении 32.
        for n in 0..16u32 {
            let s = blake2s(b"seed", &n.to_le_bytes());
            let p = JunkPattern::from_session_seed(&s);
            for (i, h) in p.headers.iter().enumerate() {
                // Смещение 32: при старой сборке h[0..32] == h[32..64]
                // байт в байт.
                assert_ne!(
                    &h[..32],
                    &h[32..64],
                    "заголовок {i} при seed {n}: первые и вторые 32 байта совпали"
                );
                // Смещение 16 — не требовалось, но и не должно быть.
                assert_ne!(&h[..16], &h[16..32]);
            }
        }
    }

    #[test]
    fn junk_packet_body_has_no_period_32() {
        // То же на реальном пакете: если пакет длиннее 32 байт, его тело
        // не должно повторяться с шагом 32.
        for n in 0..64u32 {
            let s = blake2s(b"seed", &n.to_le_bytes());
            let p = JunkPattern::from_session_seed(&s);
            for pkt in p.packets() {
                let body = pkt.len().saturating_sub(TRAILER_LEN);
                if body > 64 {
                    let head = &pkt[..body];
                    assert_ne!(
                        &head[..32],
                        &head[32..64],
                        "seed {n}: тело повторяется с шагом 32"
                    );
                }
            }
        }
    }

    #[test]
    fn junk_differs_between_sessions() {
        // Ключевая защита от обучения DPI: рисунок обязан отличаться.
        let a = JunkPattern::from_session_seed(&seed(1));
        let b = JunkPattern::from_session_seed(&seed(2));
        let same: usize = (0..JunkPattern::MAX_JUNK)
            .filter(|&i| a.sizes[i] == b.sizes[i])
            .count();
        // Случайное совпадение 1/244 на элемент — 8 совпадений
        // практически невозможно, но тест не должен быть хрупким.
        assert!(same < 3, "junk sizes must not repeat across sessions");
    }

    #[test]
    fn junk_is_deterministic_for_same_seed() {
        let a = JunkPattern::from_session_seed(&seed(7));
        let b = JunkPattern::from_session_seed(&seed(7));
        assert_eq!(a.count, b.count);
        assert_eq!(a.sizes, b.sizes);
    }

    #[test]
    fn junk_packet_sizes_match_declared_sizes() {
        let pattern = JunkPattern::from_session_seed(&seed(3));
        let packets: Vec<_> = pattern.packets().collect();
        assert_eq!(packets.len(), pattern.count as usize);
        for (i, pkt) in packets.iter().enumerate() {
            assert_eq!(pkt.len(), pattern.sizes[i] as usize);
        }
    }

    #[test]
    fn header_rewrite_differs_per_session() {
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        Camouflage::new(&seed(1), false, 1440).rewrite_header(5, &mut a);
        Camouflage::new(&seed(2), false, 1440).rewrite_header(5, &mut b);
        assert_ne!(a, b, "header must not be reproducible across sessions");
    }

    #[test]
    fn header_rewrite_depends_on_counter() {
        let camo = Camouflage::new(&seed(4), false, 1440);
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        camo.rewrite_header(1, &mut a);
        camo.rewrite_header(2, &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn padding_never_exceeds_max_size() {
        for len in [0usize, 100, 127, 128, 1439, 1440, 1500] {
            let class = SizeClass::for_payload(len, 1440, true);
            if let SizeClass::Fixed(n) = class {
                assert!(n as usize >= len, "padding must not truncate payload");
                assert!(n <= 1440, "padding must not exceed MTU");
            }
        }
    }

    #[test]
    fn padding_disabled_returns_none() {
        assert_eq!(SizeClass::for_payload(100, 1440, false), SizeClass::None);
    }

    #[test]
    fn oversized_payload_is_not_padded() {
        // 1500 байт не влезают ни в один класс — паддинг отключается,
        // иначе пакет ушёл бы за MTU и сломал PMTUD.
        assert_eq!(SizeClass::for_payload(1500, 1440, true), SizeClass::None);
    }

    #[test]
    fn padding_preserves_payload_through_aead() {
        // Интеграционная проверка: payload шифруется с паддингом,
        // дешифруется — и восстанавливается точно.
        use wirelite_crypto::aead::{Aead, Key, KeyInit, Nonce};
        use wirelite_crypto::{KEY_LEN, NONCE_LEN, TAG_LEN};

        let camo = Camouflage::new(&seed(9), true, 1440);
        let payload = b"hello wirelite, padding should not leak content";
        let class = camo.size_class(payload.len());
        let target = class.target_wire_size().unwrap();
        let plain_len = target - TAG_LEN;

        let key = Key::from_bytes(&[1u8; KEY_LEN]);
        let nonce = Nonce::from_bytes(&[2u8; NONCE_LEN]);
        let aead = wirelite_crypto::aead::ChaCha20Poly1305::new(&key);

        let mut buf = payload.to_vec();
        buf.resize(plain_len, 0); // паддинг нулями
        aead.encrypt_in_place(&nonce, &[], &mut buf);
        assert_eq!(buf.len(), target);

        let mut out = buf.clone();
        aead.decrypt_in_place(&nonce, &[], &mut out).unwrap();
        assert_eq!(&out[..payload.len()], payload);
        assert!(out[payload.len()..].iter().all(|&b| b == 0));
    }
}
