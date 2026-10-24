//! Абстракция AEAD.
//!
//! Протокол не должен быть привязан к одному примитиву: бенчмарк на
//! целевой платформе решает, будет ли это ChaCha20-Poly1305, Ascon-128a
//! или AES-GCM. Здесь — общий интерфейс поверх двух реализаций.
//!
//! Почему не выбрать сразу ChaCha20-Poly1305, как в WireGuard:
//! на слабом x86 без AES-NI/AVX2 скорости сопоставимы, но на очень
//! бюджетном ARMv7/MIPS Ascon выигрывает в разы из-за меньшего числа
//! 64-битных операций. Решать это надо на цифрах.

use crate::{KEY_LEN, NONCE_LEN, TAG_LEN};
use core::fmt;

/// Ошибка AEAD: аутентификация не прошла или входные данные неверны.
///
/// Мы не различаем эти случаи — различение создаёт oracle для атакующего.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// Полиномиальный тег не совпал: подделка, повтор или неверный ключ.
    AuthFailed,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeadError::AuthFailed => write!(f, "AEAD authentication failed"),
        }
    }
}

impl std::error::Error for AeadError {}

/// Симметричный ключ. Заворачиваем в структуру, чтобы ключ нельзя было
/// случайно вывести в лог через `{:?}`.
///
/// Ключ затирается при drop. Без этого байты ключа остаются в куче до
/// следующего выделения, и их можно найти дампом памяти — в том числе
/// в core-дамп после падения. Стоимость нулевая: 32 байта.
///
/// Затирание ручное, через volatile, а не выводом `#[derive(Zeroize)]`:
/// у крейта `zeroize` отключены умолчания, а включать фичу `derive`
/// ради тридцати строк — значит тянуть в граф proc-макрос.
#[derive(Clone)]
pub struct Key([u8; KEY_LEN]);

impl Drop for Key {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.0);
    }
}

/// Затирает буфер через volatile: компилятор не имеет права удалить
/// запись, даже если переменная больше не читается.
fn volatile_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` — валидная ссылка на элемент `buf`, поэтому
        // запись не выходит за границы и не вызывает кода.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    // Компилятор не может переставить обычные записи через volatile
    // и не может выбросить их как мёртвые.
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl Key {
    /// Создаёт ключ из массива байт.
    ///
    /// # Panics
    /// Паникует, если `bytes.len() != KEY_LEN`. Это ошибка программиста,
    /// а не рантайм-условие, поэтому паника уместна.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), KEY_LEN, "key must be {KEY_LEN} bytes");
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(bytes);
        Self(k)
    }

    /// Ссылка на внутренний массив.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for Key {
    /// Намеренно не печатаем содержимое ключа.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key([REDACTED; {KEY_LEN}])")
    }
}

/// 12-байтный nonce. Как и ключ — с redacted-отладкой.
#[derive(Clone, Copy)]
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), NONCE_LEN, "nonce must be {NONCE_LEN} bytes");
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(bytes);
        Self(n)
    }

    pub fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce([REDACTED; {NONCE_LEN}])")
    }
}

/// Инициализатор примитива: позволяет создать ключ из произвольных
/// 32 байт, полученных, например, из HKDF.
pub trait KeyInit: Sized {
    fn new(key: &Key) -> Self;
}

/// Общий интерфейс AEAD-примитива.
///
/// Обе операции работают **in-place** над буфером. Для нашего датапайса
/// это важно: копирование каждого пакета — это лишние байты на слабом
/// процессоре, а не «оптимизация, которую сделают потом».
///
/// `aad` — associated data: байты, которые покрываются тегом, но не
/// шифруются. В WireLite это индекс сессии из открытого заголовка.
pub trait Aead: KeyInit + Sized {
    /// Шифрует `buf` на месте, дописывая тег в конец.
    ///
    /// Результат: `buf.len() += TAG_LEN`.
    fn encrypt_in_place(&self, nonce: &Nonce, aad: &[u8], buf: &mut Vec<u8>);

    /// Расшифровывает `buf` на месте, убирая тег.
    ///
    /// `buf` содержит шифротекст с тегом. При успехе из буфера удаляются
    /// последние `TAG_LEN` байт.
    ///
    /// При `Err` содержимое буфера **не определено** — нельзя ни
    /// использовать, ни сравнивать. Так требует symcrypt-подход.
    fn decrypt_in_place(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(), AeadError>;
}

/// ChaCha20-Poly1305 (RFC 8439) — базовый выбор, как в WireGuard.
///
/// 96-битный nonce позволяет использовать ChaCha20 в его
/// оптимизированной 64-битной форме, что важно на 32-битных ARM,
/// где 128-битный вариант заметно медленнее.
#[derive(Clone)]
pub struct ChaCha20Poly1305(chacha20poly1305::ChaCha20Poly1305);

impl KeyInit for ChaCha20Poly1305 {
    fn new(key: &Key) -> Self {
        use chacha20poly1305::aead::KeyInit as _;
        Self(
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_bytes())
                .expect("ChaCha20-Poly1305 accepts 32-byte keys"),
        )
    }
}

impl Aead for ChaCha20Poly1305 {
    fn encrypt_in_place(&self, nonce: &Nonce, aad: &[u8], buf: &mut Vec<u8>) {
        use chacha20poly1305::aead::AeadInPlace as _;
        let tag = self
            .0
            .encrypt_in_place_detached(nonce.as_bytes().into(), aad, buf)
            .expect("in-place encrypt cannot fail on a valid buffer");
        buf.extend_from_slice(&tag);
    }

    fn decrypt_in_place(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(), AeadError> {
        use chacha20poly1305::aead::AeadInPlace as _;
        if buf.len() < TAG_LEN {
            return Err(AeadError::AuthFailed);
        }
        let split = buf.len() - TAG_LEN;
        // `Tag` — это `GenericArray<u8, U16>`; он конструируется из
        // массива, а не из среза, поэтому нужен промежуточный шаг.
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&buf[split..]);
        let tag = chacha20poly1305::Tag::from(tag);
        self.0
            .decrypt_in_place_detached(
                nonce.as_bytes().into(),
                aad,
                &mut buf[..split],
                &tag,
            )
            .map_err(|_| AeadError::AuthFailed)?;
        // `*_detached` не трогает хвост буфера: тег остаётся в нём.
        // Отрезаем, иначе вызывающий получит мусор после пейлоада.
        buf.truncate(split);
        Ok(())
    }
}

/// AES-256-GCM — для серверов с AES-NI.
///
/// На таком железе он быстрее ChaCha20 в 3–5 раз. Но на сервере без
/// AES-NI он проваливается, поэтому это опция, а не значение по умолчанию.
#[derive(Clone)]
pub struct Aes256Gcm(aes_gcm::Aes256Gcm);

impl KeyInit for Aes256Gcm {
    fn new(key: &Key) -> Self {
        use aes_gcm::aead::KeyInit as _;
        Self(
            aes_gcm::Aes256Gcm::new_from_slice(key.as_bytes())
                .expect("AES-256-GCM accepts 32-byte keys"),
        )
    }
}

impl Aead for Aes256Gcm {
    fn encrypt_in_place(&self, nonce: &Nonce, aad: &[u8], buf: &mut Vec<u8>) {
        use aes_gcm::aead::AeadInPlace as _;
        let tag = self
            .0
            .encrypt_in_place_detached(nonce.as_bytes().into(), aad, buf)
            .expect("in-place encrypt cannot fail on a valid buffer");
        buf.extend_from_slice(&tag);
    }

    fn decrypt_in_place(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(), AeadError> {
        use aes_gcm::aead::AeadInPlace as _;
        if buf.len() < TAG_LEN {
            return Err(AeadError::AuthFailed);
        }
        let split = buf.len() - TAG_LEN;
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&buf[split..]);
        let tag = aes_gcm::Tag::from(tag);
        self.0
            .decrypt_in_place_detached(nonce.as_bytes().into(), aad, &mut buf[..split], &tag)
            .map_err(|_| AeadError::AuthFailed)?;
        // `*_detached` не трогает хвост буфера: тег остаётся в нём.
        // Отрезаем, иначе вызывающий получит мусор после пейлоада.
        buf.truncate(split);
        Ok(())
    }
}

/// Выбирает примитив по наличию аппаратного ускорения.
///
/// Нас интересует только AES-NI: ChaCha20 и Ascon не имеют
/// аппаратного пути ни на одной архитектуре, а SSE-харнесс ChaCha20
/// встречается лишь на свежих серверных CPU.
pub fn default_aead() -> AeadKind {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") {
            return AeadKind::Aes256Gcm;
        }
    }
    AeadKind::ChaCha20Poly1305
}

/// Перечисление для диспетчеризации без dyn-вызова.
///
/// На слабом сервере непрямой вызов через trait-объект стоит
/// заметного в каждом пакете, поэтому в датапайше примитивы
/// разводятся на ветки компилятора, а не вызываются динамически.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadKind {
    ChaCha20Poly1305,
    Aes256Gcm,
}

impl AeadKind {
    pub fn name(self) -> &'static str {
        match self {
            AeadKind::ChaCha20Poly1305 => "ChaCha20-Poly1305",
            AeadKind::Aes256Gcm => "AES-256-GCM",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<A: Aead>() {
        let key = Key::from_bytes(&[7u8; KEY_LEN]);
        let aead = A::new(&key);
        let nonce = Nonce::from_bytes(&[9u8; NONCE_LEN]);
        // AAD непустой: именно с ним работает транспортный заголовок
        // (индекс сессии), и проверять надо рабочий путь, а не пустышку.
        let aad = 0x0700_0000u32.to_le_bytes();

        let original = b"wirelite payload that must survive the roundtrip";
        let mut buf = original.to_vec();

        aead.encrypt_in_place(&nonce, &aad, &mut buf);
        assert_eq!(buf.len(), original.len() + TAG_LEN);
        assert_ne!(&buf[..original.len()], original, "ciphertext must differ");

        aead.decrypt_in_place(&nonce, &aad, &mut buf).unwrap();
        assert_eq!(&buf, original);
    }

    #[test]
    fn chacha20poly1305_roundtrip() {
        roundtrip::<ChaCha20Poly1305>();
    }

    #[test]
    fn aes256gcm_roundtrip() {
        roundtrip::<Aes256Gcm>();
    }

    #[test]
    fn wrong_aad_fails_auth() {
        // Индекс сессии ходит в AAD: подмена индекса у перехваченного
        // пакета обязана ломать тег — иначе пакет можно было бы
        // «перенаправить» другой сессии, не зная ключа.
        let key = Key::from_bytes(&[5u8; KEY_LEN]);
        let aead = ChaCha20Poly1305::new(&key);
        let nonce = Nonce::from_bytes(&[1u8; NONCE_LEN]);

        let mut buf = b"secret".to_vec();
        aead.encrypt_in_place(&nonce, &7u32.to_le_bytes(), &mut buf);
        assert_eq!(
            aead.decrypt_in_place(&nonce, &8u32.to_le_bytes(), &mut buf),
            Err(AeadError::AuthFailed)
        );
    }

    #[test]
    fn wrong_key_fails_auth() {
        let nonce = Nonce::from_bytes(&[1u8; NONCE_LEN]);
        let good = ChaCha20Poly1305::new(&Key::from_bytes(&[1u8; KEY_LEN]));
        let bad = ChaCha20Poly1305::new(&Key::from_bytes(&[2u8; KEY_LEN]));

        let mut buf = b"secret".to_vec();
        good.encrypt_in_place(&nonce, &[], &mut buf);
        assert_eq!(
            bad.decrypt_in_place(&nonce, &[], &mut buf),
            Err(AeadError::AuthFailed)
        );
    }

    #[test]
    fn wrong_nonce_fails_auth() {
        let key = Key::from_bytes(&[3u8; KEY_LEN]);
        let aead = ChaCha20Poly1305::new(&key);
        let mut buf = b"secret".to_vec();
        aead.encrypt_in_place(&Nonce::from_bytes(&[1u8; NONCE_LEN]), &[], &mut buf);
        assert_eq!(
            aead.decrypt_in_place(&Nonce::from_bytes(&[2u8; NONCE_LEN]), &[], &mut buf),
            Err(AeadError::AuthFailed)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_auth() {
        let key = Key::from_bytes(&[4u8; KEY_LEN]);
        let aead = ChaCha20Poly1305::new(&key);
        let nonce = Nonce::from_bytes(&[5u8; NONCE_LEN]);

        let mut buf = b"secret".to_vec();
        aead.encrypt_in_place(&nonce, &[], &mut buf);
        buf[0] ^= 1;
        assert_eq!(
            aead.decrypt_in_place(&nonce, &[], &mut buf),
            Err(AeadError::AuthFailed)
        );
    }

    #[test]
    fn truncated_buffer_fails_auth() {
        let key = Key::from_bytes(&[6u8; KEY_LEN]);
        let aead = ChaCha20Poly1305::new(&key);
        let nonce = Nonce::from_bytes(&[8u8; NONCE_LEN]);
        // Короче тега — не даже кандидат на проверку.
        let mut buf = vec![0u8; TAG_LEN - 1];
        assert_eq!(
            aead.decrypt_in_place(&nonce, &[], &mut buf),
            Err(AeadError::AuthFailed)
        );
    }

    #[test]
    fn key_is_redacted_in_debug() {
        let k = Key::from_bytes(&[0xAB; KEY_LEN]);
        let dbg = format!("{k:?}");
        assert!(!dbg.contains("171"), "key bytes must not leak into Debug");
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn empty_payload_is_valid() {
        let key = Key::from_bytes(&[0x11; KEY_LEN]);
        let aead = ChaCha20Poly1305::new(&key);
        let nonce = Nonce::from_bytes(&[0x12; NONCE_LEN]);
        let mut buf: Vec<u8> = Vec::new();
        aead.encrypt_in_place(&nonce, &[], &mut buf);
        assert_eq!(buf.len(), TAG_LEN);
        aead.decrypt_in_place(&nonce, &[], &mut buf).unwrap();
        assert!(buf.is_empty());
    }

    #[test]
    fn default_aead_matches_hardware() {
        let kind = default_aead();
        #[cfg(target_arch = "x86_64")]
        {
            let hw = std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq");
            assert_eq!(
                kind == AeadKind::Aes256Gcm,
                hw,
                "AES-NI detection disagrees with the choice"
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        assert_eq!(kind, AeadKind::ChaCha20Poly1305);
    }
}