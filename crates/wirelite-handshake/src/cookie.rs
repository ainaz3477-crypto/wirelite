//! Cookie reply и mac2: работа под нагрузкой (HANDSHAKE.md §2, §5).
//!
//! Механика повторяет `device/cookie.go` из wireguard-go, переведённая
//! на наши примитивы. Зачем: UDP-порт открыт в интернет, и атакующий
//! может заставить ответчика считать X25519 на каждый мусорный Init.
//! mac1 уже отсекает подделку «не под наш ключ», но mac1 могут
//! повторять — при нагрузке ответчик требует mac2, доказывающий, что
//! источник REALLY получает датаграммы с этого адреса.
//!
//! # Как это работает
//!
//! 1. У ответчика есть секрет [`CookieChecker`], ротация — политика
//!    демона (у WG — раз в 120 с; ротацию вызывающий делает сам).
//!    Cookie = MAC(secret, src-адрес), 16 байт. Ключ секрета не
//!    публичен, поэтому cookie нельзя вычислить со стороны.
//! 2. Под нагрузкой ответчик на сообщение без mac2 отвечает
//!    [`CookieReply`]: cookie, зашифрованный XChaCha20Poly1305 ключом
//!    из ПУБЛИЧНЫХ данных (ключ шифрования не секрет — секретен сам
//!    cookie) с AAD = mac1 исходного сообщения, чтобы ответ нельзя
//!    было переиграть под другое сообщение.
//! 3. Инициатор расшифровывает ответ (у него есть тот же публичный
//!    ключ и свой mac1), запоминает cookie и повторяет Init уже с
//!    mac2 = MAC(cookie, msg[..]).
//! 4. Ответчик проверяет mac2: подделать его, не получив cookie от
//!    ответа, отправленного ИМЕННО на этот src-адрес, нельзя.
//!
//! # Чего здесь нет
//!
//! Политики «когда считать себя под нагрузкой» — это решение демона
//! (этап 5). Здесь только механика: построить ответ, проверить mac2.

use std::net::SocketAddr;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};

use wirelite_crypto::hash::blake2s;
use wirelite_crypto::OsRng;

use super::{HandshakeError, INIT_LEN, INIT_MAC1_OFFSET, MAC2_LEN};

/// Домен для ключа шифрования cookie. Публичный: секрет — сам cookie.
pub const LABEL_MAC2: &[u8] = b"wirelite-mac2-v1";

/// Полный размер CookieReply: тип+резерв+индекс (8) + nonce (24) +
/// зашифрованный cookie (16 открытых + 16 тег = 32).
pub const COOKIE_REPLY_LEN: usize = 8 + 24 + 32;

/// Байты адреса для вычисления cookie: ip-октеты + порт BE.
///
/// V4: 6 байт, V6: 18. Формат фиксирован — обе стороны считают cookie
/// по одному правилу, расхождение выглядело бы как «mac2 не сходится».
pub fn addr_bytes(a: &SocketAddr) -> Vec<u8> {
    let mut v = Vec::with_capacity(18);
    match a.ip() {
        std::net::IpAddr::V4(ip) => v.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(ip) => v.extend_from_slice(&ip.octets()),
    }
    v.extend_from_slice(&a.port().to_be_bytes());
    v
}

/// Ключ шифрования cookie-ответа. Из публичных данных: секретен не
/// ключ, а сам cookie, и связка по AAD (mac1) мешает переигрыванию.
fn cookie_encryption_key(responder_public: &[u8; 32]) -> [u8; 32] {
    blake2s(b"", &[responder_public.as_slice(), LABEL_MAC2].concat())
}

/// mac2: MAC(cookie, msg[..offset]).
fn mac2(cookie: &[u8; MAC2_LEN], msg: &[u8]) -> [u8; MAC2_LEN] {
    let full = blake2s(cookie, msg);
    let mut out = [0u8; MAC2_LEN];
    out.copy_from_slice(&full[..MAC2_LEN]);
    out
}

/// Проверяющая сторона (ответчик).
pub struct CookieChecker {
    /// Секрет для вычисления cookie. Ротация — вызов [`rotate`].
    secret: [u8; 32],
    /// Наш публичный статический ключ: им же адресован mac1, им же
    /// выводится ключ шифрования cookie-ответа.
    responder_public: [u8; 32],
}

impl CookieChecker {
    /// Новый чекер: публичный ключ — наш статический.
    pub fn new(responder_public: [u8; 32]) -> Self {
        let mut secret = [0u8; 32];
        OsRng::fill(&mut secret);
        Self {
            secret,
            responder_public,
        }
    }

    /// Ротация секрета. Политика частоты — за демоном (у WG 120 с).
    pub fn rotate(&mut self) {
        OsRng::fill(&mut self.secret);
    }

    /// Cookie для адреса источника.
    pub fn cookie_for(&self, src: &SocketAddr) -> [u8; MAC2_LEN] {
        let full = blake2s(&self.secret, &addr_bytes(src));
        let mut cookie = [0u8; MAC2_LEN];
        cookie.copy_from_slice(&full[..MAC2_LEN]);
        cookie
    }

    /// Проверяет mac2 в конце сообщения против cookie для `src`.
    pub fn verify_mac2(&self, msg: &[u8], src: &SocketAddr) -> bool {
        if msg.len() < MAC2_LEN {
            return false;
        }
        let smac2 = msg.len() - MAC2_LEN;
        let cookie = self.cookie_for(src);
        let expected = mac2(&cookie, &msg[..smac2]);
        // Константное время: mac2 — дверь в криптографию.
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(&msg[smac2..]) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Строит CookieReply на сообщение-нарушитель.
    ///
    /// `msg` — Init с mac1 (129 байт с mac1, mac2 не обязателен);
    /// `recv_idx` — sender_idx из этого сообщения; `src` — адрес, с
    /// которого оно пришло. AAD шифрования — mac1 этого сообщения,
    /// поэтому ответ привязан к конкретной попытке.
    pub fn create_reply(
        &self,
        msg: &[u8],
        recv_idx: u32,
        src: &SocketAddr,
    ) -> Result<Vec<u8>, HandshakeError> {
        if msg.len() != INIT_LEN {
            return Err(HandshakeError::BadFormat);
        }
        let cookie = self.cookie_for(src);
        let aad = &msg[INIT_MAC1_OFFSET..INIT_MAC1_OFFSET + MAC2_LEN];

        let mut reply = Vec::with_capacity(COOKIE_REPLY_LEN);
        reply.push(3); // тип CookieReply
        reply.extend_from_slice(&[0u8; 3]);
        reply.extend_from_slice(&recv_idx.to_le_bytes());
        let mut nonce = [0u8; 24];
        OsRng::fill(&mut nonce);
        reply.extend_from_slice(&nonce);

        let cipher =
            XChaCha20Poly1305::new_from_slice(&cookie_encryption_key(&self.responder_public))
                .expect("XChaCha20Poly1305 accepts 32-byte keys");
        let sealed = cipher
            .encrypt((&nonce).into(), Payload { msg: &cookie, aad })
            .expect("XChaCha20Poly1305 seal cannot fail on valid input");
        reply.extend_from_slice(&sealed);
        debug_assert_eq!(reply.len(), COOKIE_REPLY_LEN);
        Ok(reply)
    }
}

/// Генерирующая сторона (инициатор): хранит полученный cookie.
pub struct CookieGenerator {
    encryption_key: [u8; 32],
    cookie: Option<[u8; MAC2_LEN]>,
    /// mac1 последнего отправленного нами сообщения: AAD для
    /// расшифровки CookieReply.
    last_mac1: Option<[u8; MAC2_LEN]>,
}

impl CookieGenerator {
    pub fn new(responder_public: &[u8; 32]) -> Self {
        Self {
            encryption_key: cookie_encryption_key(responder_public),
            cookie: None,
            last_mac1: None,
        }
    }

    /// Запоминает mac1 только что отправленного сообщения.
    pub fn note_mac1(&mut self, mac1: [u8; MAC2_LEN]) {
        self.last_mac1 = Some(mac1);
    }

    /// Расшифровывает CookieReply, запоминает cookie.
    ///
    /// `expected_receiver_idx` — наш `sender_idx` из последнего Init:
    /// ответ обязан адресоваться нам. Чужой CookieReply не расшифруется
    /// и так (ключ другой), но сверка индекса отсекает его до
    /// криптографии.
    pub fn consume_reply(
        &mut self,
        reply: &[u8],
        expected_receiver_idx: u32,
    ) -> Result<(), HandshakeError> {
        if reply.len() != COOKIE_REPLY_LEN || reply.first() != Some(&3) {
            return Err(HandshakeError::BadFormat);
        }
        let receiver_idx = u32::from_le_bytes([reply[4], reply[5], reply[6], reply[7]]);
        if receiver_idx != expected_receiver_idx {
            return Err(HandshakeError::AuthFailed);
        }
        let last_mac1 = self.last_mac1.ok_or(HandshakeError::WrongState)?;
        let nonce: &[u8; 24] = &reply[8..32].try_into().unwrap();
        let sealed = &reply[32..];

        let cipher = XChaCha20Poly1305::new_from_slice(&self.encryption_key)
            .expect("XChaCha20Poly1305 accepts 32-byte keys");
        let cookie = cipher
            .decrypt(
                nonce.into(),
                Payload {
                    msg: sealed,
                    aad: &last_mac1,
                },
            )
            .map_err(|_| HandshakeError::AuthFailed)?;
        self.cookie = Some(cookie.try_into().expect("cookie is 16 bytes"));
        Ok(())
    }

    /// Есть ли cookie для mac2.
    pub fn has_cookie(&self) -> bool {
        self.cookie.is_some()
    }

    /// mac2 для сообщения: MAC(cookie, msg[..mac2]).
    ///
    /// Вызывать после сборки сообщения с mac1: mac2 закрывает всё до
    /// себя, включая mac1. Буфер не меняется — дописывает mac2 вызывающий.
    pub fn mac2_for(&self, msg_with_mac1: &[u8]) -> Result<[u8; MAC2_LEN], HandshakeError> {
        let cookie = self.cookie.ok_or(HandshakeError::WrongState)?;
        Ok(mac2(&cookie, msg_with_mac1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        format!("10.1.2.3:{port}").parse().unwrap()
    }

    /// Init-подобное сообщение: длина важна, содержание — нет.
    fn fake_init() -> Vec<u8> {
        vec![1u8; INIT_LEN]
    }

    #[test]
    fn cookie_roundtrip_via_reply() {
        // Полный цикл без сети: reply от checker расшифровывается
        // генератором той же стороны, mac2 сходится у проверяющего.
        let (_r_static, r_public) = wirelite_crypto::dh::generate_keypair();
        let checker = CookieChecker::new(r_public);
        let mut generator = CookieGenerator::new(&r_public);

        let msg = fake_init();
        let reply = checker.create_reply(&msg, 42, &addr(1000)).unwrap();

        // mac1 сообщения — AAD; генератор обязан его знать.
        let mut mac1 = [0u8; MAC2_LEN];
        mac1.copy_from_slice(&msg[INIT_MAC1_OFFSET..INIT_MAC1_OFFSET + MAC2_LEN]);
        generator.note_mac1(mac1);

        assert!(!generator.has_cookie());
        generator.consume_reply(&reply, 42).unwrap();
        assert!(generator.has_cookie());

        // mac2 по этому cookie сходится у проверяющего для того же src.
        let mut with_mac2 = msg.clone();
        let m2 = generator.mac2_for(&with_mac2).unwrap();
        with_mac2.extend_from_slice(&m2);
        assert!(
            checker.verify_mac2(&with_mac2, &addr(1000)),
            "mac2 обязан сходиться для адреса, на который выдан cookie"
        );
    }

    #[test]
    fn cookie_is_bound_to_source_address() {
        // Cookie выдан на адрес A: mac2 для сообщения «с адреса B»
        // обязан провалиться — иначе атакующий с чужого IP подделал бы
        // доказательство получения.
        let (_r_static, r_public) = wirelite_crypto::dh::generate_keypair();
        let checker = CookieChecker::new(r_public);
        let mut generator = CookieGenerator::new(&r_public);

        let msg = fake_init();
        let reply = checker.create_reply(&msg, 1, &addr(1000)).unwrap();
        let mut mac1 = [0u8; MAC2_LEN];
        mac1.copy_from_slice(&msg[INIT_MAC1_OFFSET..INIT_MAC1_OFFSET + MAC2_LEN]);
        generator.note_mac1(mac1);
        generator.consume_reply(&reply, 1).unwrap();

        let mut with_mac2 = msg;
        let m2 = generator.mac2_for(&with_mac2).unwrap();
        with_mac2.extend_from_slice(&m2);
        assert!(
            !checker.verify_mac2(&with_mac2, &addr(2000)),
            "cookie с адреса :1000 не имеет права подходить адресу :2000"
        );
    }

    #[test]
    fn reply_cannot_be_replayed_for_another_message() {
        // AAD = mac1 исходного сообщения: тот же reply, но нота mac1
        // другой попытки — расшифровка обязана провалиться.
        let (_r_static, r_public) = wirelite_crypto::dh::generate_keypair();
        let checker = CookieChecker::new(r_public);
        let mut generator = CookieGenerator::new(&r_public);

        let msg = fake_init();
        let reply = checker.create_reply(&msg, 1, &addr(1000)).unwrap();
        generator.note_mac1([9u8; MAC2_LEN]); // mac1 ДРУГОЙ попытки
        assert_eq!(
            generator.consume_reply(&reply, 1),
            Err(HandshakeError::AuthFailed),
            "reply привязан к mac1 и не переигрывается под другую попытку"
        );
    }

    #[test]
    fn rotation_invalidates_old_cookies() {
        let (_r_static, r_public) = wirelite_crypto::dh::generate_keypair();
        let mut checker = CookieChecker::new(r_public);
        let mut generator = CookieGenerator::new(&r_public);

        let msg = fake_init();
        let reply = checker.create_reply(&msg, 1, &addr(1000)).unwrap();
        let mut mac1 = [0u8; MAC2_LEN];
        mac1.copy_from_slice(&msg[INIT_MAC1_OFFSET..INIT_MAC1_OFFSET + MAC2_LEN]);
        generator.note_mac1(mac1);
        generator.consume_reply(&reply, 1).unwrap();

        let mut with_mac2 = msg;
        let m2 = generator.mac2_for(&with_mac2).unwrap();
        with_mac2.extend_from_slice(&m2);
        assert!(checker.verify_mac2(&with_mac2, &addr(1000)));

        checker.rotate();
        assert!(
            !checker.verify_mac2(&with_mac2, &addr(1000)),
            "после ротации секрета старый cookie обязан умереть"
        );
    }

    #[test]
    fn reply_size_matches_spec() {
        let (_r_static, r_public) = wirelite_crypto::dh::generate_keypair();
        let checker = CookieChecker::new(r_public);
        let reply = checker.create_reply(&fake_init(), 1, &addr(1)).unwrap();
        assert_eq!(reply.len(), COOKIE_REPLY_LEN);
        assert_eq!(reply[0], 3, "тип CookieReply");
    }

    #[test]
    fn mac2_without_cookie_is_wrong_state() {
        let (_r_static, r_public) = wirelite_crypto::dh::generate_keypair();
        let generator = CookieGenerator::new(&r_public);
        assert_eq!(
            generator.mac2_for(&fake_init()),
            Err(HandshakeError::WrongState)
        );
    }
}
