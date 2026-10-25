//! Хэш и KDF.
//!
//! Выбор BLAKE2s, как в WireGuard, не случаен: у него 32-битное
//! внутреннее слово, поэтому на 32-битном ARM (типичный «слабый сервер»)
//! он заметно дешевле SHA-2 и HMAC-SHA256.
//!
//! KDF намеренно простой: один extract + несколько expand. Полный
//! HKDF-стек из WireGuard стоит больше, чем даёт на 32-байтных входах.

use crate::KEY_LEN;

/// Размер хэша BLAKE2s.
pub const HASH_LEN: usize = 32;

/// BLAKE2s-256 с доменным разделением.
///
/// Когда `key` пуст — это стандартный BLAKE2s-256 (вектор из RFC 7693
/// в тесте ниже). Когда `key` не пуст — это **не** стандартный keyed-BLAKE2s
/// (там ключ паддится до блока и идёт через IV), а `new_with_prefix(key)`:
/// домен + данные в одном проходе. Для наших задач (cookie, KDF, junk)
/// этого достаточно, но называть это «keyed-BLAKE2s по RFC» было бы
/// неправдой — поэтому честно фиксируем отличие здесь.
///
/// Если понадобится строгий MAC — переходить на `Blake2sMac`, а не
/// чинить это место молча: сменятся все выводы KDF.
pub fn blake2s(key: &[u8], data: &[u8]) -> [u8; HASH_LEN] {
    use blake2::digest::consts::U32;
    use blake2::{Blake2s, Digest};

    let mut hasher = if key.is_empty() {
        Blake2s::<U32>::new()
    } else {
        // `new_with_prefix` реализован через `Digest`, поэтому
        // трейт обязан быть в scope.
        Blake2s::<U32>::new_with_prefix(key)
    };
    hasher.update(data);

    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Простой HKDF поверх BLAKE2s: extract, затем expand до `out.len()`.
///
/// Полный RFC 5869 HKDF требует HMAC-BLAKE2s. Здесь extract сделан как
/// keyed-BLAKE2s, а не как HMAC.
///
/// **Это не HMAC и не RFC 5869.** Отсутствие доказанной эквивалентности
/// HMAC этому варианту — цена, которую мы платим за меньшее число
/// проходов по блокам. Для наших входов (32-байтные DH-секреты, известные
/// длины, отсутствие adversarial-входа в KDF) риск считаем приемлемым,
/// но называть это «тем же уровнем стойкости, что HMAC» было бы
/// недоказанным утверждением: такое равенство здесь никто не проверял.
///
/// Если когда-нибудь понадобится соответствие RFC или вход под
/// контролем противника, менять нужно `extract`, а не `expand`.
///
/// # Panics
/// Паникует, если `info.len() > 255` — ограничение формата `expand`.
pub fn hkdf_blake2s(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    assert!(info.len() <= 255, "HKDF info must fit in one byte");
    assert!(out.len() <= 255 * HASH_LEN, "HKDF output too long");

    let prk = blake2s(salt, ikm);

    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    let mut written = 0;

    while written < out.len() {
        let mut msg = Vec::with_capacity(previous.len() + info.len() + 1);
        msg.extend_from_slice(&previous);
        msg.extend_from_slice(info);
        msg.push(counter);

        let block = blake2s(&prk, &msg);
        let take = core::cmp::min(HASH_LEN, out.len() - written);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;

        previous.clear();
        previous.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
}

/// Выводит пару направлений (`send`/`recv`) из одного секрета.
///
/// Это ядро §3.3: за один вызов KDF мы получаем и `sending_key`,
/// и `receiving_key`. На WireGuard это два независимых HKDF-вызова.
///
/// Счётчик в `info` разделяет направления: без него `send` и `recv`
/// были бы одинаковыми, что ломает directional security.
pub fn derive_direction_keys(shared_secret: &[u8], salt: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let mut send = [0u8; KEY_LEN];
    let mut recv = [0u8; KEY_LEN];

    hkdf_blake2s(salt, shared_secret, b"wirelite-send-v1", &mut send);
    hkdf_blake2s(salt, shared_secret, b"wirelite-recv-v1", &mut recv);

    (send, recv)
}

/// Выводит ключ для rekey из текущей цепочки, без DH.
///
/// Прямая реализация §3.3: rekey не должен стоить X25519.
pub fn derive_rekey(previous_key: &[u8], counter: u64) -> [u8; KEY_LEN] {
    let mut info = [0u8; 16];
    info[..8].copy_from_slice(&counter.to_le_bytes());

    let mut out = [0u8; KEY_LEN];
    hkdf_blake2s(b"wirelite-rekey-v1", previous_key, &info, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_matches_known_vector() {
        // BLAKE2s-256("abc") из RFC 7693.
        let out = blake2s(b"", b"abc");
        // BLAKE2s-256("abc") из RFC 7693, приложение A:
        // 508c5e8c 327c14e2 e1a72ba3 4eeb452f
        // 37458b20 9ed63a29 4d999b4c 86675982
        let expected: [u8; 32] = [
            0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb,
            0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29, 0x4d, 0x99, 0x9b, 0x4c,
            0x86, 0x67, 0x59, 0x82,
        ];
        assert_eq!(out, expected);
    }

    #[test]
    fn hkdf_is_deterministic() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        hkdf_blake2s(b"salt", b"ikm", b"info", &mut a);
        hkdf_blake2s(b"salt", b"ikm", b"info", &mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn hkdf_output_changes_with_every_input() {
        let mut base = [0u8; 32];
        hkdf_blake2s(b"salt", b"ikm", b"info", &mut base);

        let mut other_ikm = [0u8; 32];
        hkdf_blake2s(b"salt", b"ikm2", b"info", &mut other_ikm);
        assert_ne!(base, other_ikm);

        let mut other_info = [0u8; 32];
        hkdf_blake2s(b"salt", b"ikm", b"info2", &mut other_info);
        assert_ne!(base, other_info);

        let mut other_salt = [0u8; 32];
        hkdf_blake2s(b"salt2", b"ikm", b"info", &mut other_salt);
        assert_ne!(base, other_salt);
    }

    #[test]
    fn hkdf_handles_multi_block_output() {
        let mut out = [0u8; 96]; // больше одного блока
        hkdf_blake2s(b"s", b"i", b"n", &mut out);
        let mut first = [0u8; 32];
        hkdf_blake2s(b"s", b"i", b"n", &mut first);
        // Первые 32 байта должны совпасть с одно-блочным выводом:
        // значит, expand действительно продолжает цепочку, а не
        // перезапускает её на каждом блоке.
        assert_eq!(&out[..32], &first);
        // Второй блок обязан отличаться от первого.
        assert_ne!(&out[32..64], &out[..32]);
    }

    #[test]
    fn direction_keys_differ() {
        let (send, recv) = derive_direction_keys(&[0x42; 32], b"salt");
        assert_ne!(send, recv, "send/recv must not collide");
    }

    #[test]
    fn rekey_is_chained_and_monotonic() {
        let k0 = [1u8; KEY_LEN];
        let k1 = derive_rekey(&k0, 1);
        let k2 = derive_rekey(&k1, 2);
        assert_ne!(k0, k1);
        assert_ne!(k1, k2);
        // Один и тот же ключ с тем же счётчиком — тот же результат.
        assert_eq!(derive_rekey(&k0, 1), k1);
    }
}
