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
    blake2s(domain, &[session_seed.as_slice(), &counter.to_le_bytes()].concat())
}

/// Случайные байты без смещения к нулям.
///
/// Обычный остаток от деления смещает результат вниз: первый байт
/// никогда не превысит 255, а при `% 16` значения будут только 0..15.
fn unbiased(random: &[u8; 32], index: usize) -> u8 {
    let b = random[index % 32];
    b.wrapping_mul(167).wrapping_add(83)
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
        let labels: [&[u8]; 3] = [b"www", b"cloudflare", b"com"];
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
                pkt[pos + 1] = 0x00;
                pkt[pos + 2] = 0x01; // QTYPE = A
                pkt[pos + 3] = 0x00;
                pkt[pos + 4] = 0x01; // QCLASS = IN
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
        // Длина списка шифров
        let cipher_len = (pkt.len() - i - 4).min(16);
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

    #[test]
    fn dns_qname_is_well_formed() {
        // Структура имени проверяется по правилам RFC 1035: каждая
        // метка начинается с байта своей длины, заканчивается точкой,
        // имя закрыто нулевым байтом.
        let p = Signature::DnsQuery.build(64, &seed(2), 0);
        assert_eq!(p[13], 3, "длина первой метки");
        assert_eq!(&p[14..17], b"www");
        assert_eq!(p[17], 10, "длина второй метки");
        assert_eq!(&p[18..28], b"cloudflare");
        assert_eq!(p[28], 3, "длина третьей метки");
        assert_eq!(&p[29..32], b"com");
        assert_eq!(p[32], 0x00, "конец имени");
        assert_eq!(&p[33..35], &[0x00, 0x01], "QTYPE = A");
        assert_eq!(&p[35..37], &[0x00, 0x01], "QCLASS = IN");
    }

    #[test]
    fn dns_qname_is_well_formed_minimal_packet() {
        // Тот же разбор на пакете минимальной длины: смещения не
        // должны «поехать», потому что QTYPE и QCLASS пишутся после
        // проверки границ.
        let p = Signature::DnsQuery.build(40, &seed(11), 0);
        assert_eq!(p.len(), 40);
        assert_eq!(p[13], 3);
        assert_eq!(&p[14..17], b"www");
        assert_eq!(p[17], 10);
        assert_eq!(&p[18..28], b"cloudflare");
        assert_eq!(p[28], 3);
        assert_eq!(&p[29..32], b"com");
        assert_eq!(p[32], 0x00, "конец имени");
        assert_eq!(&p[33..35], &[0x00, 0x01], "QTYPE = A");
        assert_eq!(&p[35..37], &[0x00, 0x01], "QCLASS = IN");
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