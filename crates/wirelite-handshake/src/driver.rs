//! Драйвер хендшейка: состояния и таймеры (HANDSHAKE.md §3).
//!
//! Обёртка над [`Initiator`], превращающая разовые функции в машину
//! состояний с политикой повторов: Idle → InitSent → Established →
//! Expired, повторная отправка Init по [`SessionTimers`].
//!
//! # Часы
//!
//! Крейт не читает часы: `now_ms` передаётся в каждый метод. Это
//! делает драйвер чистым и тестируемым — тест двигает время руками.
//! В проде вызывающий подставляет монотонные миллисекунды.
//!
//! # Timestamp
//!
//! Внутренний счётчик наносекунд растёт на 1 мс за попытку и
//! монотонен независимо от стены. Начальное значение задаётся при
//! старте; ответчику важен только строгий рост.
//!
//! # Чего здесь нет
//!
//! Сети и потоков: драйвер возвращает байты для отправки и принимает
//! байты. Keepalive — тоже не здесь: это пустой transport-пакет
//! поверх `Session`, интервал даёт `SessionTimers.keepalive_ms`,
//! решение отправлять — за демоном (этап 5).

use wirelite_proto::timers::SessionTimers;

use wirelite_crypto::aead::AeadKind;
use wirelite_crypto::dh::StaticSecret;

use crate::cookie::CookieGenerator;
use crate::{HandshakeError, Initiator, TransportKeys, MAC2_LEN};

/// Сколько наносекунд добавляется к timestamp за каждую попытку.
const TS_STEP_NANOS: u64 = 1_000_000;

/// Состояние драйвера инициатора.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverState {
    /// Обмен не начинался.
    Idle,
    /// Init отправлен, ответ ждётся.
    InitSent,
    /// Ответ получен, транспортные ключи выданы.
    Established,
    /// Бюджет попыток исчерпан: нужен новый `start`.
    Expired,
}

/// Драйвер инициатора.
pub struct InitiatorDriver {
    static_secret: StaticSecret,
    responder_public: [u8; 32],
    local_idx: u32,
    aead: AeadKind,
    timers: SessionTimers,
    max_attempts: u32,

    state: DriverState,
    /// Текущий Initiator: живёт от start до ответа.
    current: Option<Initiator>,
    /// mac1 последнего отправленного Init — AAD для CookieReply.
    last_mac1: Option<[u8; MAC2_LEN]>,
    cookie: CookieGenerator,
    last_ts_nanos: u64,

    first_ms: u64,
    last_ms: u64,
    attempts: u32,
    established_ms: u64,
    transport: Option<TransportKeys>,
}

impl InitiatorDriver {
    /// Создаёт драйвер.
    ///
    /// `initial_ts_nanos` — база внутреннего timestamp; дальше он
    /// монотонно растёт сам.
    pub fn new(
        static_secret: StaticSecret,
        responder_public: [u8; 32],
        local_idx: u32,
        aead: AeadKind,
        timers: SessionTimers,
        initial_ts_nanos: u64,
    ) -> Self {
        Self {
            cookie: CookieGenerator::new(&responder_public),
            static_secret,
            responder_public,
            local_idx,
            aead,
            timers,
            max_attempts: 25,
            state: DriverState::Idle,
            current: None,
            last_mac1: None,
            last_ts_nanos: initial_ts_nanos,
            first_ms: 0,
            last_ms: 0,
            attempts: 0,
            established_ms: 0,
            transport: None,
        }
    }

    /// Состояние.
    pub fn state(&self) -> DriverState {
        self.state
    }

    /// Транспортные ключи после установления.
    pub fn transport(&self) -> Option<&TransportKeys> {
        self.transport.as_ref()
    }

    /// Бюджет попыток. По умолчанию 25 (как в WG); переставляется
    /// до `start`.
    pub fn set_max_attempts(&mut self, n: u32) {
        self.max_attempts = n;
    }

    /// Начинает обмен: свежий Init со свежей эфемерной парой.
    pub fn start(&mut self, now_ms: u64) -> Result<Vec<u8>, HandshakeError> {
        self.begin_attempt(now_ms)
    }

    /// Обрабатывает таймаут: повтор Init или сдача.
    ///
    /// Вызывать периодически (например, раз в 100 мс из event loop).
    /// Возвращает `Some(Init)` для повторной отправки, `None` если
    /// делать нечего. Истощение бюджета — [`DriverState::Expired`].
    pub fn on_timeout(&mut self, now_ms: u64) -> Result<Option<Vec<u8>>, HandshakeError> {
        if self.state != DriverState::InitSent {
            return Ok(None);
        }
        // Бюджет: попытки и суммарное время. Кто из них кончится
        // первым — без разницы, результат один: Expired.
        if self.attempts >= self.max_attempts
            || now_ms.saturating_sub(self.first_ms) >= self.timers.handshake_timeout_ms as u64
        {
            self.state = DriverState::Expired;
            return Ok(None);
        }
        if now_ms.saturating_sub(self.last_ms) < self.timers.handshake_retry_ms as u64 {
            return Ok(None);
        }
        Ok(Some(self.begin_attempt(now_ms)?))
    }

    /// Принимает Response, переводит в Established.
    pub fn handle_response(
        &mut self,
        msg: &[u8],
        now_ms: u64,
    ) -> Result<TransportKeys, HandshakeError> {
        if self.state != DriverState::InitSent {
            return Err(HandshakeError::WrongState);
        }
        let mut initiator = self.current.take().ok_or(HandshakeError::WrongState)?;
        let keys = initiator.consume_response(msg)?;
        self.state = DriverState::Established;
        self.established_ms = now_ms;
        self.transport = Some(keys);
        Ok(keys)
    }

    /// Принимает CookieReply: расшифровывает cookie для следующей
    /// попытки. Вызывать ДО `on_timeout`. Сверяет receiver_idx с нашим
    /// `sender_idx` — чужой ответ отсекается до криптографии.
    pub fn on_cookie_reply(&mut self, reply: &[u8]) -> Result<(), HandshakeError> {
        self.cookie.consume_reply(reply, self.local_idx)
    }

    /// Пора перезапускать обмен (rekey): сессия старше `rekey_ms`.
    ///
    /// Решение о переключении сессий — за демоном: новый обмен идёт
    /// параллельно старому, переключение атомарное по индексу сессии.
    pub fn needs_rekey(&self, now_ms: u64) -> bool {
        self.state == DriverState::Established
            && now_ms.saturating_sub(self.established_ms) >= self.timers.rekey_ms as u64
    }

    /// mac1 последнего отправленного Init.
    pub fn last_mac1(&self) -> Option<[u8; MAC2_LEN]> {
        self.last_mac1
    }

    /// Одна попытка: новый Initiator, новый Init (с mac2, если cookie
    /// получен), новый timestamp.
    fn begin_attempt(&mut self, now_ms: u64) -> Result<Vec<u8>, HandshakeError> {
        self.last_ts_nanos = self.last_ts_nanos.saturating_add(TS_STEP_NANOS);
        let mut initiator = Initiator::new(
            // Статический ключ не клонируется безопасно для zeroize,
            // поэтому пересоздаём из байт: to_bytes не затирает
            // источник, dalek затирает сам себя при drop.
            StaticSecret::from(self.static_secret.to_bytes()),
            self.responder_public,
            self.local_idx,
            self.aead,
        );
        let mut msg = initiator.create_init(self.last_ts_nanos)?;

        // mac1 запоминаем как AAD для возможного CookieReply.
        let mut mac1 = [0u8; MAC2_LEN];
        mac1.copy_from_slice(&msg[crate::INIT_MAC1_OFFSET..crate::INIT_MAC1_OFFSET + MAC2_LEN]);
        self.last_mac1 = Some(mac1);
        self.cookie.note_mac1(mac1);

        // Повтор с полученным cookie уходит с mac2.
        if self.cookie.has_cookie() {
            let mac2 = self.cookie.mac2_for(&msg)?;
            msg.extend_from_slice(&mac2);
        }

        self.current = Some(initiator);
        if self.state == DriverState::Idle || self.attempts == 0 {
            self.first_ms = now_ms;
        }
        self.attempts += 1;
        self.last_ms = now_ms;
        self.state = DriverState::InitSent;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirelite_crypto::dh::generate_keypair;

    /// Фикстура: драйвер + статический секрет ответчика с тем же
    /// публичным ключом, на который адресованы mac1 драйвера.
    fn mk_driver() -> (InitiatorDriver, StaticSecret) {
        let (r_static, r_public) = generate_keypair();
        let (i_static, _) = generate_keypair();
        let timers = SessionTimers::from_seed(&[7u8; 32]);
        (
            InitiatorDriver::new(
                i_static,
                r_public,
                0x1000,
                AeadKind::ChaCha20Poly1305,
                timers,
                100,
            ),
            r_static,
        )
    }

    #[test]
    fn retry_produces_fresh_init_and_eventually_expires() {
        let (mut d, r_static) = mk_driver();
        let mut resp = crate::Responder::new(r_static);

        let init1 = d.start(0).unwrap();
        assert_eq!(d.state(), DriverState::InitSent);

        // Раньше интервала — тишина.
        assert!(d.on_timeout(100).unwrap().is_none());

        // После интервала — повторный Init, другой эпхемерал.
        let retry_ms = SessionTimers::from_seed(&[7u8; 32]).handshake_retry_ms as u64;
        let init2 = d
            .on_timeout(100 + retry_ms)
            .unwrap()
            .expect("повтор обязан прийти");
        assert_ne!(
            &init1[..],
            &init2[..],
            "повтор обязан нести свежую эфемерку"
        );
        assert_eq!(d.state(), DriverState::InitSent);

        // Ответчик принимает повтор: у него свежий timestamp и свежая
        // эфемерка — это новая попытка, а не replay.
        let pending = resp.accept_init(&init2).unwrap();
        let (resp_msg, _) = resp.create_response(pending, 0x2000).unwrap();

        let keys = d.handle_response(&resp_msg, 200).unwrap();
        assert_eq!(d.state(), DriverState::Established);
        assert!(d.transport().is_some());
        assert_eq!(keys.local_idx, 0x1000);
    }

    #[test]
    fn give_up_after_max_attempts() {
        let (mut d, _) = mk_driver();
        d.set_max_attempts(3);
        let retry = SessionTimers::from_seed(&[7u8; 32]).handshake_retry_ms as u64;

        d.start(0).unwrap();
        assert!(d.on_timeout(retry).unwrap().is_some(), "попытка 2");
        assert!(d.on_timeout(2 * retry).unwrap().is_some(), "попытка 3");
        assert_eq!(
            d.on_timeout(3 * retry).unwrap(),
            None,
            "попытка 4 не выйдет за бюджет"
        );
        assert_eq!(d.state(), DriverState::Expired);
    }

    #[test]
    fn give_up_after_timeout_budget() {
        let (mut d, _) = mk_driver();
        let timers = SessionTimers::from_seed(&[7u8; 32]);
        let retry = timers.handshake_retry_ms as u64;
        let budget = timers.handshake_timeout_ms as u64;
        // Максимум попыток велик — кончится время.
        d.set_max_attempts(u32::MAX);

        d.start(0).unwrap();
        let mut t = 0u64;
        while d.state() == DriverState::InitSent {
            t += retry;
            let next = d.on_timeout(t).unwrap();
            if d.state() == DriverState::Expired {
                assert!(t >= budget, "сдача раньше бюджета");
                assert!(next.is_none());
                return;
            }
            assert!(next.is_some(), "инициатива обязана продолжаться до бюджета");
        }
        panic!("драйвер не сдался по бюджету времени");
    }

    #[test]
    fn response_in_idle_state_is_rejected() {
        let (mut d, _) = mk_driver();
        assert_eq!(
            d.handle_response(&[0u8; 76], 0),
            Err(HandshakeError::WrongState)
        );
    }

    #[test]
    fn rekey_flag_appears_after_rekey_ms() {
        let (mut d, r_static) = mk_driver();

        let init = d.start(0).unwrap();
        let mut resp = crate::Responder::new(r_static);
        let pending = resp.accept_init(&init).unwrap();
        let (resp_msg, _) = resp.create_response(pending, 0x2000).unwrap();
        d.handle_response(&resp_msg, 1000).unwrap();

        let rekey_ms = SessionTimers::from_seed(&[7u8; 32]).rekey_ms as u64;
        assert!(!d.needs_rekey(1000 + rekey_ms - 1));
        assert!(d.needs_rekey(1000 + rekey_ms));
    }
}
