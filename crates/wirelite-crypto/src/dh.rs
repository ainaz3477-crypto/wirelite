//! Diffie-Hellman на X25519.
//!
//! Это единственное по-настоящему дорогое место на сервере без AES-NI:
//! одна операция занимает десятки-сотни микросекунд, тогда как AEAD
//! обрабатывает мегабайт за то же время. Отсюда и главная оптимизация
//! протокола — кэширование статического DH (см. `docs/DESIGN.md` §3.2).

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// 32-байтный приватный ключ.
pub use x25519_dalek::StaticSecret;

/// 32-байтный публичный ключ.
pub use x25519_dalek::PublicKey;

/// Длина публичного ключа X25519.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Длина общего секрета X25519.
pub const SHARED_KEY_LEN: usize = 32;

/// Вычисляет публичный ключ для приватного.
///
/// В x25519-dalek 2.x это `PublicKey::from(&secret)`, а не метод
/// `secret.public_key()` — тот был удалён вместе с частью старого API.
pub fn public_key(secret: &StaticSecret) -> [u8; PUBLIC_KEY_LEN] {
    PublicKey::from(secret).to_bytes()
}

/// Генерирует новую пару ключей из энтропии ОС.
pub fn generate_keypair() -> (StaticSecret, [u8; PUBLIC_KEY_LEN]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = public_key(&secret);
    (secret, public)
}

/// Вычисляет общий секрет X25519.
///
/// Результат — 32 байта, но для использования в KDF их нужно
/// прогнать через hash: «голый» DH-вывод содержит слабые биты
/// в старших байтах при известном публичном ключе одной из сторон.
pub fn x25519(secret: &StaticSecret, peer_public: &[u8; PUBLIC_KEY_LEN]) -> [u8; SHARED_KEY_LEN] {
    secret
        .diffie_hellman(&PublicKey::from(*peer_public))
        .to_bytes()
}

/// X25519 с отбраковкой low-order точек.
///
/// `x25519` доверяет входу: для ключей из конфига это верно. Публичный
/// ключ из СЕТИ (эфемерка хендшейка) может быть low-order точкой:
/// DH с ней даёт нулевой секрет — предсказуемое значение, из которого
/// атакующий выведет те же ключи. Поэтому сетевые DH обязаны идти
/// через эту функцию: `None` — точка low-order или нулевой вывод.
pub fn x25519_checked(
    secret: &StaticSecret,
    peer_public: &[u8; PUBLIC_KEY_LEN],
) -> Option<[u8; SHARED_KEY_LEN]> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_public));
    if !shared.was_contributory() {
        return None;
    }
    Some(shared.to_bytes())
}

/// Кэшированный статический DH — ключевая оптимизация `docs/DESIGN.md` §3.2.
///
/// На WireGuard сервер при каждом хендшейке делает две операции X25519.
/// Здесь вместо этого один раз (при добавлении пира) считается
/// `X25519(self_static, peer_static)`, и дальше сервер тратит на DH
/// только одну операцию вместо двух.
///
/// Цена одного X25519 на слабом CPU — десятки микросекунд, поэтому
/// выигрыш здесь больше, чем от любой оптимизации AEAD. Проверить
/// величину: `cargo bench --bench bench_dh`.
#[derive(Clone)]
pub struct StaticDhCache {
    /// Что считать не нужно: операция уже выполнена.
    cached: [u8; SHARED_KEY_LEN],
    /// Публичный ключ пира, для которого посчитан кэш.
    peer: [u8; PUBLIC_KEY_LEN],
}

impl StaticDhCache {
    /// Посчитать кэш. Вызывается один раз на пира.
    pub fn new(self_static: &StaticSecret, peer_public: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self {
            cached: x25519(self_static, &peer_public),
            peer: peer_public,
        }
    }

    /// Кэшированный общий секрет.
    pub fn cached(&self) -> &[u8; SHARED_KEY_LEN] {
        &self.cached
    }

    /// Кэш действителен для этого пира?
    pub fn matches(&self, peer_public: &[u8; PUBLIC_KEY_LEN]) -> bool {
        &self.peer == peer_public
    }
}

impl Drop for StaticDhCache {
    fn drop(&mut self) {
        self.cached.zeroize();
        self.peer.zeroize();
    }
}

/// CSPRNG операционной системы.
///
/// Читаем напрямую через `getrandom`, чтобы не тащить `rand` целиком:
/// на слабой машине меньше кода в бинарнике — меньше холодных страниц.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl OsRng {
    /// Заполняет буфер случайными байтами ОС.
    ///
    /// Отдельный метод, а не только `RngCore`: трейт живёт в `rand_core`,
    /// и крейты без этой зависимости (например, `wirelite-session`)
    /// не смогли бы звать генератор без нового графа зависимостей.
    pub fn fill(dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS CSPRNG must not fail; failure is unrecoverable");
    }
}

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS CSPRNG must not fail; failure is unrecoverable");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        // `rand_core::Error` — это newtype над `NonZeroU32`, поэтому
        // ненулевой код обязан быть вычислен. Константа вынесена, чтобы
        // не создавать `NonZeroU32` в рантайме и не тянуть `unwrap`.
        const CODE: core::num::NonZeroU32 = match core::num::NonZeroU32::new(1) {
            Some(v) => v,
            // `None` невозможен для 1: значение ненулевое.
            None => unreachable!(),
        };
        getrandom::getrandom(dest).map_err(|_| rand_core::Error::from(CODE))
    }
}

impl CryptoRng for OsRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diffie_hellman_is_symmetric() {
        let (sk_a, pk_a) = generate_keypair();
        let (sk_b, pk_b) = generate_keypair();

        let ab = x25519(&sk_a, &pk_b);
        let ba = x25519(&sk_b, &pk_a);
        assert_eq!(ab, ba, "both sides must derive the same secret");
    }

    #[test]
    fn different_keys_give_different_secrets() {
        let (sk_a, pk_a) = generate_keypair();
        let (_, pk_b) = generate_keypair();
        assert_ne!(x25519(&sk_a, &pk_b), x25519(&sk_a, &pk_a));
    }

    #[test]
    fn public_key_is_deterministic_for_secret() {
        // Кэширование статического DH в §3.2 опирается на это:
        // сервер переиспользует pk, посчитанный один раз.
        let (sk, pk) = generate_keypair();
        assert_eq!(public_key(&sk), pk);
        assert_eq!(public_key(&sk), public_key(&sk));
    }

    #[test]
    fn static_dh_cache_matches_direct_computation() {
        let (sk_a, _) = generate_keypair();
        let (_, pk_b) = generate_keypair();

        let cache = StaticDhCache::new(&sk_a, pk_b);
        assert!(cache.matches(&pk_b));
        assert_eq!(cache.cached(), &x25519(&sk_a, &pk_b));
    }

    #[test]
    fn static_dh_cache_rejects_other_peer() {
        let (sk_a, _) = generate_keypair();
        let (_, pk_b) = generate_keypair();
        let (_, pk_c) = generate_keypair();

        let cache = StaticDhCache::new(&sk_a, pk_b);
        assert!(
            !cache.matches(&pk_c),
            "cache must not serve a different peer"
        );
    }

    #[test]
    fn os_rng_fills_buffer() {
        let mut rng = OsRng;
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        rng.fill_bytes(&mut a);
        rng.fill_bytes(&mut b);
        assert_ne!(a, b, "two reads must not produce identical bytes");
        assert!(a.iter().any(|&x| x != 0));
    }
}
