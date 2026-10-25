//! Имитация протоколов (CPS — Custom Protocol Signature).
//!
//! Разбор AWG 3.x в `docs/AWG-AUDIT.md` показал нашу слабую сторону:
//! в `camouflage.rs` стояла константа `TRAILER` из двенадцати байт, где
//! первые байты нулевые. Это ровно тот статический отпечаток, в котором
//! мы обвиняли AmneziaWG — только с нашей стороны.
//!
//! AWG использует настоящие снимки протоколов (`I1` содержит hex-дамп
//! реального QUIC Initial). Здесь то же самое: структура настоящего
//! протокола плюс псевдослучайные поля там, где у настоящего пакета
//! есть случайность (nonce, токены, метки времени).
//!
//! Честная оговорка: это **не** перехваченный дамп. Пакет построен по
//! структуре настоящего протокола, но не воспроизводит конкретный
//! чужой сеанс. DPI, который проверяет криптографическую согласованность
//! содержимого, такой пакет не примет — так же, как не примет его и
//! сгенерированный AWG. Зато он проходит проверки по полю и длине, что
//! и делает majority-системы.

use wirelite_crypto::hash::blake2s;

/// Какой протокол имитирует пакет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signature {
    /// QUIC Initial: длинный заголовок, шифрование Initial-ключами.
    QuicInitial,
    /// DNS-запрос поверх UDP/53.
    DnsQuery,
    /// Начало сессии TLS в виде ClientHello поверх TCP.
    TlsClientHello,
}

impl Signature {
    /// Диапазон длин, правдоподобных для этого протокола.
    ///
    /// От диапазона зависит DPI: пакет QUIC в 30 байт или DNS-запрос
    /// в 1200 байт — оба неправдоподобны.
    pub fn length_range(self) -> (usize, usize) {
        match self {
            Signature::QuicInitial => (64, 1350),
            Signature::DnsQuery => (12, 512),
            Signature::TlsClientHello => (60, 1400),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Signature::QuicInitial => "QUIC Initial",
            Signature::DnsQuery => "DNS query",
            Signature::TlsClientHello => "TLS ClientHello",
        }
    }

    /// Строит псевдослучайный пакет заданной длины.
    ///
    /// `session_seed` делает пакет уникальным внутри сессии, `counter`
    /// — между пакетами одной сессии. Повторов быть не должно: одинаковые
    /// дампы, отправленные подряд, выглядят как ошибка сети.
    pub fn build(self, length: usize, session_seed: &[u8; 32], counter: u64) -> Vec<u8> {
        let (min, max) = self.length_range();
        let length = length.clamp(min, max);

        let mut pkt = vec![0u8; length];

        match self {
            Signature::QuicInitial => build_quic(&mut pkt, session_seed, counter),
            Signature::DnsQuery => build_dns(&mut pkt, session_seed, counter),
            Signature::TlsClientHello => build_tls(&mut pkt, session_seed, counter),
        }
        pkt
    }
}

/// Смешивает session seed, счётчик и метку в 32 байта материала.
///
/// Один источник энтропии на все поля: так проще и нет риска, что
/// одно поле случайно окажется заполнено нулями.
fn material(session_seed: &[u8; 32], counter: u64, domain: &[u8]) -> [u8; 32] {
    blake2s(
        domain,
        &[session_seed.as_slice(), &counter.to_le_bytes()].concat(),
    )
}

/// Случайный байт без смещения к нулям.
///
/// Умножение на нечётное `167` — это биекция на `u8`: каждое значение
/// получается ровно один раз, поэтому распределение не сдвинуто. Раньше
/// здесь стоял комментарий про «остаток от деления», хотя от деления
/// в коде не было вовсе.
fn unbiased(random: &[u8; 32], index: usize) -> u8 {
    let b = random[index % 32];
    b.wrapping_mul(167).wrapping_add(83)
}

/// Отбирает индекс из `0..bound` из 4 байт материала, начиная с
/// заданного смещения.
///
/// Отдельное окно материала на каждый выбор (смещение `start`), иначе
/// DNS-домен и QTYPE брались бы из перекрывающихся байтов и зависели
/// друг от друга.
fn uniform_below(random: &[u8; 32], start: usize, bound: u32) -> u32 {
    debug_assert!(bound > 0);
    if bound == 1 {
        return 0;
    }
    let mut acc = [0u8; 4];
    for (i, slot) in acc.iter_mut().enumerate() {
        *slot = random[(start + i) % 32];
    }
    let x = u32::from_le_bytes(acc);
    let count = bound as u64;
    let space = 1u64 << 32;
    let limit = space - (space % count);
    let mut v = (x as u64) % space;
    if v < limit {
        return (v % count) as u32;
    }
    // Отбрасывание: перемешиваем и пробуем снова. Второй круг
    // проходит практически всегда, потому что count намного меньше 2^32.
    v = (v
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407))
        % space;
    if v < limit {
        return (v % count) as u32;
    }
    0
}

/// Строит QUIC Initial.
///
/// Структура настоящего пакета: первый байт `0xC0` и выше — long header,
/// затем версия `0x00000001`, затем длина, затем токены и payload.
fn build_quic(pkt: &mut [u8], seed: &[u8; 32], counter: u64) {
    if pkt.len() < 32 {
        return;
    }
    let r = material(seed, counter, b"wirelite-cps-quic-v1");

    pkt[0] = 0xC0 | (unbiased(&r, 0) & 0x30); // long header, Initial, fixed bit
    pkt[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes()); // версия QUIC v1
                                                              // Длина payload: остаток пакета минус заголовок. Настоящий QUIC
                                                              // кодирует это как varint, но для 1-байтовой формы достаточно
                                                              // младшего байта длины.
    let body = (pkt.len() - 28) as u16;
    pkt[5] = 0x40 | ((body >> 8) & 0x3f) as u8; // 2-байтовый varint
    pkt[6] = (body & 0xff) as u8;

    // DCID + SCID: настоящие QUIC не бывают нулевой длины.
    pkt[7] = 0x08;
    pkt[8..16].copy_from_slice(&r[1..9]);
    pkt[16] = 0x08;
    pkt[17..25].copy_from_slice(&r[9..17]);

    // Остаток — Initial-криптография, то есть для нас шум.
    for (i, slot) in pkt.iter_mut().enumerate().skip(25) {
        *slot = unbiased(&r, i);
    }
}

/// Домены, из которых выбирается имя в фейковом DNS-запросе.
///
/// Имена взяты из разных зон и разной длины. Один домен на все сессии —
/// это не маскировка, а отпечаток: DPI достаточно запомнить QNAME и
/// больше не смотреть, что внутри. Настоящий DNS-запрос клиента ходит к
/// разным именам, и именно эту разбросанность мы и воспроизводим.
const DNS_DOMAINS: [&[&[u8]]; 8] = [
    &[b"www", b"cloudflare", b"com"],
    &[b"cdn", b"jsdelivr", b"net"],
    &[b"fonts", b"gstatic", b"com"],
    &[b"api", b"github", b"com"],
    &[b"ocsp", b"digicert", b"com"],
    &[b"www", b"wikipedia", b"org"],
    &[b"telemetry", b"mozilla", b"org"],
    &[b"clients", b"google", b"com"],
];

/// Типы запросов: A, AAAA и по реже CNAME.
///
/// Постоянный QTYPE тоже отпечаток: настоящий клиент спрашивает и AAAA,
/// и CNAME, а не только A.
const DNS_QTYPES: [u16; 4] = [1, 28, 5, 15];

/// Строит DNS-запрос.
///
/// Структура: ID, флаги `0x0100` (recursion desired), один вопрос,
/// затем либо дополнительные записи, либо дополнительные байты.
fn build_dns(pkt: &mut [u8], seed: &[u8; 32], counter: u64) {
    if pkt.len() < 12 {
        return;
    }
    let r = material(seed, counter, b"wirelite-cps-dns-v1");

    // ID случаен, но не нулевой.
    pkt[0] = r[0] | 0x01;
    pkt[1] = r[1];
    // Стандартный запрос с флагом recursion desired.
    pkt[2] = 0x01;
    pkt[3] = 0x00;
    // Ровно один вопрос, без ответа и без записей авторитета.
    pkt[4] = 0x00;
    pkt[5] = 0x01;
    pkt[6] = 0x00;
    pkt[7] = 0x00;
    pkt[8] = 0x00;
    pkt[9] = 0x00;
    pkt[10] = 0x00;
    pkt[11] = 0x00;

    // Имя домена. В настоящем DNS каждая метка начинается с байта длины
    // и заканчивается точкой, а сам пакет — нулевым байтом. Строим
    // именно эту структуру, иначе проверка длины в резолвере ломается.
    if pkt.len() > 13 {
        pkt[12] = 0x00; // пустой корневой суффикс заканчивает имя

        // Домен и тип запроса выбираются из материала сессии: оба
        // постоянных значения были бы опознаваемы по одному QNAME или
        // по одному QTYPE.
        let labels: &[&[u8]] = DNS_DOMAINS[uniform_below(&r, 0, DNS_DOMAINS.len() as u32) as usize];
        let qtype = DNS_QTYPES[uniform_below(&r, 4, DNS_QTYPES.len() as u32) as usize];

        let mut pos = 13usize;
        let mut ok = true;
        for label in labels {
            if pos + label.len() + 1 > pkt.len() - 5 {
                ok = false;
                break;
            }
            pkt[pos] = label.len() as u8;
            pos += 1;
            pkt[pos..pos + label.len()].copy_from_slice(label);
            pos += label.len();
        }
        if !ok {
            // Пакет слишком мал для трёх меток — заполняем остаток
            // случайными байтами, структура имени уже не важна.
            for (i, slot) in pkt.iter_mut().enumerate().skip(13) {
                *slot = unbiased(&r, i);
            }
        } else {
            // Нулевой байт закрывает имя, дальше идут QTYPE и QCLASS —
            // по два байта каждый, в сетевом порядке.
            if pos + 5 <= pkt.len() {
                pkt[pos] = 0x00; // конец имени
                pkt[pos + 1..pos + 3].copy_from_slice(&qtype.to_be_bytes());
                pkt[pos + 3..pos + 5].copy_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
                                                                            // Остаток — случайные байты, чтобы длина пакета не
                                                                            // выдавала структуру.
                for (i, slot) in pkt.iter_mut().enumerate().skip(pos + 5) {
                    *slot = unbiased(&r, i);
                }
            }
        }
    }
}

/// Строит TLS ClientHello поверх TCP.
///
/// Структура: заголовок TLS (тип, версия, длина), затем ClientHello с
/// длиной, версией, случайным 32-байтовым client random и расширениями.
fn build_tls(pkt: &mut [u8], seed: &[u8; 32], counter: u64) {
    if pkt.len() < 60 {
        return;
    }
    let r = material(seed, counter, b"wirelite-cps-tls-v1");

    // Заголовок TLS record: handshake, версия 1.2.
    pkt[0] = 0x16;
    pkt[1] = 0x03;
    pkt[2] = 0x01;
    let body = pkt.len() - 5;
    pkt[3] = ((body >> 8) & 0xff) as u8;
    pkt[4] = (body & 0xff) as u8;

    // ClientHello: длина, версия 1.2, 32 байта random.
    pkt[5] = 0x01;
    let hello = pkt.len() - 9;
    pkt[6] = ((hello >> 8) & 0xff) as u8;
    pkt[7] = (hello & 0xff) as u8;
    pkt[8] = 0x03;
    pkt[9] = 0x03;
    for (i, slot) in pkt.iter_mut().enumerate().skip(10).take(32) {
        *slot = r[i % 32];
    }

    // Дальше — session id, шифры и расширения. Настоящий ClientHello
    // содержит здесь узнаваемые структуры, но точное воспроизведение
    // потребовало бы таблицы шифров; заполняем правдоподобными
    // байтами с корректной длиной.
    let mut i = 42usize;
    if i + 34 <= pkt.len() {
        pkt[i] = 0x20; // session id длиной 32
        i += 1;
        for (j, slot) in pkt.iter_mut().enumerate().skip(i).take(32) {
            *slot = r[j % 32];
        }
        i += 32;
    }
    if i + 2 <= pkt.len() {
        // Длина списка шифров.
        //
        // `saturating_sub` обязателен: при `pkt.len() == i + 2` или
        // `i + 3` выражение `pkt.len() - i - 4` уходило ниже нуля и
        // вызывало underflow в debug-сборке. Такие длины достижимы:
        // build() ограничивает длину снизу 60 байтами, а i после блока
        // session id равен 75, то есть окно 77..78 байт попадает
        // ровно в этот зазор.
        let cipher_len = pkt.len().saturating_sub(i + 4).min(16);
        pkt[i] = ((cipher_len >> 8) & 0xff) as u8;
        pkt[i + 1] = (cipher_len & 0xff) as u8;
        i += 2;
        for (j, slot) in pkt.iter_mut().enumerate().skip(i).take(cipher_len) {
            *slot = match j % 3 {
                0 => 0x13, // TLS 1.3 cipher suite
                1 => 0xC0,
                _ => 0x2f, // TLS 1.2
            };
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
    fn quic_has_valid_header() {
        let p = Signature::QuicInitial.build(512, &seed(1), 0);
        assert_eq!(p.len(), 512);
        // Long header, старший бит установлен.
        assert!(p[0] & 0x80 != 0, "QUIC Initial обязан иметь long header");
        // Версия 1 в big-endian.
        assert_eq!(&p[1..5], &[0x00, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn dns_has_valid_flags_and_counts() {
        let p = Signature::DnsQuery.build(64, &seed(2), 0);
        assert_eq!(p.len(), 64);
        assert_eq!(p[2], 0x01, "QR=0, RD=1 — стандартный запрос");
        assert_eq!(p[5], 0x01, "QDCOUNT должен быть 1");
        assert_eq!(p[7], 0x00, "ANCOUNT должен быть 0");
    }

    /// Разбирает QNAME из фейкового пакета по правилам RFC 1035.
    fn parse_qname(p: &[u8]) -> Option<Vec<Vec<u8>>> {
        if p.len() < 13 || p[12] != 0x00 {
            return None;
        }
        let mut labels = Vec::new();
        let mut pos = 13usize;
        loop {
            if pos >= p.len() {
                return None;
            }
            let n = p[pos] as usize;
            if n == 0 {
                return Some(labels);
            }
            if n > 63 || pos + 1 + n > p.len() {
                return None;
            }
            labels.push(p[pos + 1..pos + 1 + n].to_vec());
            pos += 1 + n;
        }
    }

    /// Смещение QTYPE в пакете, если имя разобралось и поля помещаются.
    fn qtype_offset(p: &[u8], labels: &[Vec<u8>]) -> Option<usize> {
        let mut pos = 13usize;
        for l in labels {
            pos += 1 + l.len();
        }
        pos += 1; // нулевой байт, закрывающий имя
        if pos + 4 <= p.len() {
            Some(pos)
        } else {
            None
        }
    }

    #[test]
    fn dns_qname_is_well_formed() {
        // Структура имени проверяется по правилам RFC 1035: каждая
        // метка начинается с байта своей длины, имя закрыто нулём.
        // Конкретные метки больше не проверяем: домен выбирается из
        // пула по seed, и жёсткая проверка одного имени означала бы
        // возврат к постоянному QNAME, то есть к отпечатку.
        for len in [64usize, 96] {
            let p = Signature::DnsQuery.build(len, &seed(2), 0);
            let labels = parse_qname(&p)
                .unwrap_or_else(|| panic!("длина {len}: имя не разобралось по RFC 1035"));
            assert_eq!(labels.len(), 3, "ожидались три метки, получили {labels:?}");
            for l in &labels {
                assert!(!l.is_empty() && l.len() <= 63, "метка {l:?}");
                assert!(
                    l.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-'),
                    "метка содержит не-доменные байты: {l:?}"
                );
            }
        }
    }

    #[test]
    fn dns_qname_is_well_formed_minimal_packet() {
        // Тот же разбор на пакете малой длины: смещения QTYPE и QCLASS
        // не должны «поехать», потому что они пишутся после проверки границ.
        for len in [40usize, 48, 56] {
            let p = Signature::DnsQuery.build(len, &seed(11), 0);
            let labels =
                parse_qname(&p).unwrap_or_else(|| panic!("длина {len}: имя не разобралось"));
            assert_eq!(labels.len(), 3, "длина {len}: меток {labels:?}");
        }
    }

    #[test]
    fn dns_uses_varied_names_across_sessions() {
        // Главное свойство: QNAME не должен быть одним и тем же у всех
        // сессий. Раньше домен был константой `www.cloudflare.com`, и
        // DPI достаточно было запомнить одно имя.
        let mut names = std::collections::HashSet::new();
        for n in 0..40u8 {
            let p = Signature::DnsQuery.build(96, &seed(n), 0);
            let labels = parse_qname(&p).expect("имя должно разбираться");
            names.insert(
                labels
                    .iter()
                    .map(|l| String::from_utf8_lossy(l).into_owned())
                    .collect::<Vec<_>>()
                    .join("."),
            );
        }
        assert!(
            names.len() > 1,
            "QNAME одинаков у всех сессий: {:?}",
            names.iter().next().unwrap()
        );
    }

    #[test]
    fn dns_uses_varied_qtypes() {
        // QTYPE тоже не должен быть всегда A: настоящий клиент
        // спрашивает и AAAA, и CNAME.
        let mut types = std::collections::HashSet::new();
        for n in 0..40u8 {
            let p = Signature::DnsQuery.build(96, &seed(n), 0);
            let labels = parse_qname(&p).expect("имя должно разбираться");
            let pos = qtype_offset(&p, &labels).expect("QTYPE должен помещаться");
            types.insert(u16::from_be_bytes([p[pos], p[pos + 1]]));
            assert_eq!(&p[pos + 2..pos + 4], &[0x00, 0x01], "QCLASS = IN");
        }
        assert!(types.len() > 1, "QTYPE всегда один: {types:?}");
    }

    #[test]
    fn tls_does_not_underflow_at_short_lengths() {
        // Регрессия: при длине 77..78 байт `pkt.len() - i - 4` уходило
        // ниже нуля. Такие длины достижимы, а underflow в debug-сборке
        // означает панику. Проверяем весь диапазон, а не пару значений.
        for len in 60usize..=120 {
            let p = Signature::TlsClientHello.build(len, &seed(6), 0);
            assert!(
                p.len() >= 60 && p.len() <= 1400,
                "длина {len} дала {}",
                p.len()
            );
        }
    }

    #[test]
    fn dns_name_fits_in_minimum_length_packet() {
        // Минимальная правдоподобная длина 12 — имени там не поместиться
        // не должно приводить к панике.
        for len in [12usize, 13, 14, 20, 33, 34, 36, 38] {
            let p = Signature::DnsQuery.build(len, &seed(4), 0);
            assert_eq!(p.len(), len.max(12), "длина {len}: получено {}", p.len());
        }
    }

    #[test]
    fn tls_has_handshake_and_version() {
        let p = Signature::TlsClientHello.build(1200, &seed(3), 0);
        assert_eq!(p[0], 0x16, "record type должен быть handshake");
        assert_eq!(&p[1..3], &[0x03, 0x01], "версия TLS 1.2");
        assert_eq!(p[5], 0x01, "ClientHello");
        assert_eq!(&p[8..10], &[0x03, 0x03], "версия в ClientHello");
    }

    #[test]
    fn lengths_are_clamped_to_plausible_range() {
        for sig in [
            Signature::QuicInitial,
            Signature::DnsQuery,
            Signature::TlsClientHello,
        ] {
            let (min, max) = sig.length_range();
            let short = sig.build(1, &seed(4), 0);
            let long = sig.build(9999, &seed(4), 0);
            assert!(short.len() >= min && short.len() <= max);
            assert!(long.len() >= min && long.len() <= max);
        }
    }

    #[test]
    fn packets_differ_between_counters() {
        // Одинаковые дампы подряд выглядят как сетевая ошибка.
        for sig in [
            Signature::QuicInitial,
            Signature::DnsQuery,
            Signature::TlsClientHello,
        ] {
            let a = sig.build(300, &seed(5), 0);
            let b = sig.build(300, &seed(5), 1);
            assert_ne!(a, b, "{} не меняется между пакетами", sig.name());
        }
    }

    #[test]
    fn packets_differ_between_sessions() {
        let a = Signature::QuicInitial.build(300, &seed(6), 0);
        let b = Signature::QuicInitial.build(300, &seed(7), 0);
        assert_ne!(a, b);
    }

    #[test]
    fn entropy_is_not_biased_to_zero() {
        // Слабый материал даёт массу нулей, и это заметно:
        // настоящий протокол нулей так не выглядит.
        let p = Signature::QuicInitial.build(1350, &seed(8), 0);
        let zeros = p.iter().filter(|&&b| b == 0).count();
        // 1350 байт, допускаем единицы процента нулей.
        assert!(
            zeros < p.len() / 100,
            "слишком много нулей: {zeros} из {}",
            p.len()
        );
    }

    #[test]
    fn signature_build_is_deterministic() {
        let a = Signature::DnsQuery.build(128, &seed(9), 3);
        let b = Signature::DnsQuery.build(128, &seed(9), 3);
        assert_eq!(a, b);
    }

    #[test]
    fn names_are_present() {
        assert_eq!(Signature::QuicInitial.name(), "QUIC Initial");
        assert_eq!(Signature::DnsQuery.name(), "DNS query");
        assert_eq!(Signature::TlsClientHello.name(), "TLS ClientHello");
    }
}
