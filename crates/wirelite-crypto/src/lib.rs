//! Крипто-примитивы WireLite.
//!
//! Выбор примитивов определяется бенчмарками, а не предположениями —
//! см. `docs/DESIGN.md` §4. Этот модуль намеренно тонкий: он даёт
//! абстракцию AEAD, которую может переключить `#[cfg]`, и хэш/KDF,
//! потому что протокол не должен зависеть от конкретного AEAD.

pub mod aead;
pub mod hash;
pub mod dh;

pub use aead::{Aead, AeadError, AeadKind, KeyInit, Nonce, default_aead};
pub use hash::{blake2s, derive_direction_keys, derive_rekey, hkdf_blake2s};
pub use dh::{SHARED_KEY_LEN, StaticDhCache, StaticSecret, x25519, public_key, OsRng};
/// Длина публичного ключа X25519 — единый источник истины в `dh`.
pub use dh::PUBLIC_KEY_LEN;

/// Максимальный размер пакета, который мы готовы принять/отправить.
///
/// 1500 байт — потолок для Ethernet без jumbo frames. Держим его и в
/// коде, и в конфиге, чтобы padding никогда не вылез за MTU.
pub const MAX_PACKET_SIZE: usize = 1500;

/// Максимальный размер пейлоада, помещающийся в `MAX_PACKET_SIZE`.
///
/// Место для AEAD-тега вычитается, потому что тег отправляется на
/// провод вместе с пейлоадом: пакет длиной `MAX_PACKET_SIZE` нельзя
/// собрать, не урезав пейлоад.
pub const MAX_AEAD_PAYLOAD: usize = MAX_PACKET_SIZE - TRANSPORT_HEADER_LEN - TAG_LEN;

/// Заголовок транспортного пакета в WireLite: 4 байта little-endian
/// счётчика + 8 байт `salt` = 12 байт.
///
/// Из них 12 байт — это ровно AEAD-nonce (счётчик || salt), поэтому
/// overhead совпадает с nonce, а не тратится дважды. У WireGuard
/// здесь 16 байт: там заголовок шифруется отдельно от nonce.
pub const TRANSPORT_HEADER_LEN: usize = 12;

/// AEAD-тег. ChaCha20-Poly1305 и AES-GCM оба дают 16 байт, Ascon-128 — 16.
pub const TAG_LEN: usize = 16;

/// 12-байтный nonce: счётчик 4 байта + 8 байт под salt/pepper.
///
/// 12 байт — стандартный размер nonce для ChaCha20 и GCM, что позволяет
/// использовать hardware-инструкции на серверах, где они есть.
pub const NONCE_LEN: usize = 12;

/// Длина симметричного ключа. Выбрано 32 байта, потому что ChaCha20
/// требует 256 бит, а AES-256-GCM стоит лишь ~10% дороже AES-128 на
/// серверах с AES-NI. Один размер на оба примитива — меньше кода
/// в протоколе и в KDF.
pub const KEY_LEN: usize = 32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_header_is_exactly_nonce_len() {
        // Заголовок совпадает с nonce и не тратится дважды — в этом
        // и состоит экономия 4 байт против WireGuard.
        assert_eq!(TRANSPORT_HEADER_LEN, NONCE_LEN);
    }

    #[test]
    fn max_payload_fits_in_max_packet() {
        assert_eq!(MAX_AEAD_PAYLOAD + TRANSPORT_HEADER_LEN + TAG_LEN, MAX_PACKET_SIZE);
    }

    #[test]
    fn constants_are_the_documented_sizes() {
        assert_eq!(KEY_LEN, 32, "ChaCha20 требует 256 бит");
        assert_eq!(PUBLIC_KEY_LEN, 32, "X25519");
        assert_eq!(TAG_LEN, 16, "у обоих примитивов");
        assert_eq!(NONCE_LEN, 12, "стандарт для ChaCha20 и GCM");
    }
}