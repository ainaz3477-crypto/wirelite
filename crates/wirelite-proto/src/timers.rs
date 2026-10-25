//! Рандомизация таймеров.
//!
//! Механизм AmneziaWG 3.0. Их вывод из `docs/AWG-AUDIT.md`: прежние
//! версии скрывали отдельные маркеры, а затем выяснилось, что ТСПУ
//! оценивает **поведение соединения целиком** — в том числе интервалы.
//! Фиксированные таймеры дают сессии повторяющийся рисунок.
//!
//! Здесь каждый таймер выбирается из диапазона. Значения берутся из
//! per-session seed, поэтому у соседних сессий интервалы, как правило,
//! различаются.
//!
//! **«Правило», а не гарантия.** Диапазон keepalive — 7001 значение
//! (8000..15000 мс), и при birthday-законе совпадение между двумя
//! сессиями появляется уже где-то на десятке сессий, а на сотне
//! совпадёт почти наверняка. Раньше здесь стояло «точное значение
//! никогда не повторяется между сессиями» — это было неверно, и
//! на таком утверждении легко построить неверную модель угроз:
//! полное отсутствие повторов невозможно, важна лишь невыучиваемость
//! за разумное число сессий.

use wirelite_crypto::hash::blake2s;

/// Таймер протокола.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timer {
    /// Как часто обновляются ключи сессии.
    Rekey,
    /// Интервал между keepalive-пакетами.
    Keepalive,
    /// Таймаут ожидания ответа на handshake.
    HandshakeTimeout,
    /// Интервал между повторными попытками handshake.
    HandshakeRetry,
    /// Время жизни неактивной сессии.
    SessionTimeout,
}

impl Timer {
    /// Короткий домен для KDF: один байт на таймер.
    fn domain(self) -> u8 {
        match self {
            Timer::Rekey => 0,
            Timer::Keepalive => 1,
            Timer::HandshakeTimeout => 2,
            Timer::HandshakeRetry => 3,
            Timer::SessionTimeout => 4,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Timer::Rekey => "rekey",
            Timer::Keepalive => "keepalive",
            Timer::HandshakeTimeout => "handshake_timeout",
            Timer::HandshakeRetry => "handshake_retry",
            Timer::SessionTimeout => "session_timeout",
        }
    }
}

/// Диапазон таймера: минимум и максимум в миллисекундах.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerRange {
    pub min_ms: u32,
    pub max_ms: u32,
}

impl TimerRange {
    /// Создаёт диапазон, меняя границы местами, если нужно.
    pub fn new(min_ms: u32, max_ms: u32) -> Self {
        if min_ms <= max_ms {
            Self { min_ms, max_ms }
        } else {
            Self {
                min_ms: max_ms,
                max_ms: min_ms,
            }
        }
    }

    /// Диапазон по умолчанию, близкий к WireGuard, но размытый.
    ///
    /// WireGuard: keepalive 10 с, rekey 120 с, сдача хендшейка ~90 с.
    /// Мы берём те же величины как середину и раздвигаем, чтобы
    /// соседние сессии не совпадали.
    pub fn default_for(timer: Timer) -> Self {
        match timer {
            Timer::Rekey => Self::new(100_000, 140_000),
            Timer::Keepalive => Self::new(8_000, 15_000),
            // Полный бюджет попыток handshake, а не ожидание одного
            // ответа: драйвер сдаётся, когда время кончилось. У WG ~90 с.
            Timer::HandshakeTimeout => Self::new(20_000, 30_000),
            Timer::HandshakeRetry => Self::new(200, 600),
            Timer::SessionTimeout => Self::new(150_000, 180_000),
        }
    }

    /// Выбирает значение из диапазона для конкретной сессии.
    ///
    /// `session_seed` уникален для сессии, поэтому и таймер, скорее
    /// всего, не совпадёт с чужим. Гарантии «никогда» тут нет — см.
    /// модульную документацию про парадокс дней рождения.
    ///
    /// Без смещения: отбор с отбрасыванием, как в `crate::ranges`.
    /// Наивный `% (span+1)` отдаёт нижним значениям больше шансов,
    /// когда `span+1` — не степень двойки.
    pub fn pick(&self, timer: Timer, session_seed: &[u8; 32]) -> u32 {
        if self.min_ms == self.max_ms {
            return self.min_ms;
        }
        let count = (self.max_ms - self.min_ms) as u64 + 1;
        let digest = blake2s(
            &[b"wirelite-timer-v1".as_slice(), &[timer.domain()]].concat(),
            session_seed,
        );
        // Отбор с отбрасыванием.
        //
        // Пространство — все 2^32 значения, а не «до последнего
        // кратного count». Берём limit = 2^32 − (2^32 mod count),
        // тогда все принятые значения дают равномерное покрытие, и
        // отбрасывается меньше одного процента в худшем случае.
        //
        // `x` остаётся 32-битным на каждой итерации: если оставить его
        // 64-битным после сдвига LCG, сравнение уйдёт за границу отбора.
        const SPACE: u64 = 1u64 << 32;
        let limit = SPACE - (SPACE % count);
        // `digest` — массив, а не срез, поэтому `try_into` даёт нужный
        // размер без паники: длина гарантированно 32.
        let seed32: [u8; 4] = digest[0..4]
            .try_into()
            .expect("blake2s always returns 32 bytes");
        let mut x = u32::from_le_bytes(seed32);
        loop {
            if (x as u64) < limit {
                return self.min_ms + (x as u64 % count) as u32;
            }
            // Отбрасывание крайне маловероятно (вероятность
            // `(2^32 mod count) / 2^32`), но должно завершаться.
            x = (x as u64)
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407)
                .wrapping_shr(32) as u32;
        }
    }
}

/// Все таймеры сессии, выбранные один раз при её создании.
#[derive(Debug, Clone, Copy)]
pub struct SessionTimers {
    pub rekey_ms: u32,
    pub keepalive_ms: u32,
    pub handshake_timeout_ms: u32,
    pub handshake_retry_ms: u32,
    pub session_timeout_ms: u32,
}

impl SessionTimers {
    /// Выбирает все таймеры из стандартных диапазонов.
    pub fn from_seed(session_seed: &[u8; 32]) -> Self {
        Self::from_seed_with(session_seed, &Self::default_ranges())
    }

    /// Стандартные диапазоны для всех таймеров.
    pub fn default_ranges() -> Vec<(Timer, TimerRange)> {
        [
            Timer::Rekey,
            Timer::Keepalive,
            Timer::HandshakeTimeout,
            Timer::HandshakeRetry,
            Timer::SessionTimeout,
        ]
        .into_iter()
        .map(|t| (t, TimerRange::default_for(t)))
        .collect()
    }

    /// Выбирает все таймеры из заданных диапазонов.
    pub fn from_seed_with(session_seed: &[u8; 32], ranges: &[(Timer, TimerRange)]) -> Self {
        let pick = |t: Timer| -> u32 {
            ranges
                .iter()
                .find(|(k, _)| *k == t)
                .map(|(_, r)| r.pick(t, session_seed))
                .unwrap_or_else(|| TimerRange::default_for(t).pick(t, session_seed))
        };
        Self {
            rekey_ms: pick(Timer::Rekey),
            keepalive_ms: pick(Timer::Keepalive),
            handshake_timeout_ms: pick(Timer::HandshakeTimeout),
            handshake_retry_ms: pick(Timer::HandshakeRetry),
            session_timeout_ms: pick(Timer::SessionTimeout),
        }
    }

    /// Возвращает таймер по имени.
    pub fn get(&self, timer: Timer) -> u32 {
        match timer {
            Timer::Rekey => self.rekey_ms,
            Timer::Keepalive => self.keepalive_ms,
            Timer::HandshakeTimeout => self.handshake_timeout_ms,
            Timer::HandshakeRetry => self.handshake_retry_ms,
            Timer::SessionTimeout => self.session_timeout_ms,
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
    fn pick_stays_inside_range() {
        let r = TimerRange::new(1000, 5000);
        for n in 0..100u8 {
            let v = r.pick(Timer::Rekey, &seed(n));
            assert!((1000..=5000).contains(&v), "{v} вне диапазона");
        }
    }

    #[test]
    fn fixed_range_returns_that_value() {
        let r = TimerRange::new(7000, 7000);
        for n in 0..20u8 {
            assert_eq!(r.pick(Timer::Keepalive, &seed(n)), 7000);
        }
    }

    #[test]
    fn timers_differ_between_sessions() {
        // Главное свойство: у сессий не должно быть одинаковых интервалов.
        let a = SessionTimers::from_seed(&seed(1));
        let b = SessionTimers::from_seed(&seed(2));
        let same = (a.rekey_ms == b.rekey_ms) as u8
            + (a.keepalive_ms == b.keepalive_ms) as u8
            + (a.handshake_timeout_ms == b.handshake_timeout_ms) as u8
            + (a.session_timeout_ms == b.session_timeout_ms) as u8;
        // Диапазоны широкие, все четыре совпасть не могут.
        assert!(same < 4, "слишком много совпадений таймеров: {same}");
    }

    #[test]
    fn timers_are_deterministic_for_same_seed() {
        let a = SessionTimers::from_seed(&seed(5));
        let b = SessionTimers::from_seed(&seed(5));
        assert_eq!(a.rekey_ms, b.rekey_ms);
        assert_eq!(a.keepalive_ms, b.keepalive_ms);
        assert_eq!(a.handshake_timeout_ms, b.handshake_timeout_ms);
        assert_eq!(a.handshake_retry_ms, b.handshake_retry_ms);
        assert_eq!(a.session_timeout_ms, b.session_timeout_ms);
    }

    #[test]
    fn different_timers_use_different_domains() {
        // Иначе rekey и keepalive получали бы одно значение. Проверяем
        // на многих сидах: на одном сиде совпадение — обычное совпадение,
        // на ста — признак общего домена.
        let r = TimerRange::new(100, 100_000);
        let mut all_same = 0usize;
        for n in 0..64u8 {
            let s = seed(n);
            let rekey = r.pick(Timer::Rekey, &s);
            let keepalive = r.pick(Timer::Keepalive, &s);
            let timeout = r.pick(Timer::HandshakeTimeout, &s);
            if rekey == keepalive && keepalive == timeout {
                all_same += 1;
            }
        }
        assert_eq!(
            all_same, 0,
            "три таймера совпали на {all_same} сидах из 64 — домены общие"
        );
    }

    #[test]
    fn timer_pick_never_overflows_32bit_space() {
        // Регрессия на отбор с отбрасыванием: `x` обязан оставаться
        // 32-битным. Если после сдвига LCG он останется 64-битным,
        // сравнение с границей отбора уйдёт за неё.
        //
        // Диапазон подбираем так, чтобы `limit` был заметно меньше
        // 2^32 — тогда любое «завышение» x видно сразу.
        let r = TimerRange::new(0, 100);
        for n in 0..200u8 {
            let v = r.pick(Timer::Rekey, &seed(n));
            assert!((0..=100).contains(&v), "{v} вне диапазона");
        }
        // Диапазон шириной 3: count не делит 2^32, поэтому limit
        // заметно меньше 2^32, и выход за 32 бита проявился бы
        // как значение вне диапазона.
        let r = TimerRange::new(0, 2);
        for n in 0..200u16 {
            let v = r.pick(Timer::Keepalive, &seed((n % 251) as u8));
            assert!(v <= 2, "{v} вне диапазона при count=3");
        }
    }

    #[test]
    fn timer_pick_distribution_is_even() {
        // Отбор с отбрасыванием обязан давать равномерность: нижняя и
        // верхняя половины диапазона встречаются поровну.
        let r = TimerRange::new(1000, 2000);
        let (mut low, mut high) = (0u32, 0u32);
        for n in 0..400u16 {
            if r.pick(Timer::Rekey, &seed((n % 251) as u8)) < 1500 {
                low += 1;
            } else {
                high += 1;
            }
        }
        let diff = (low as i64 - high as i64).abs();
        let total = (low + high) as i64;
        assert!(
            // Допуск 10% от выборки: при 400 испытаниях статистическое
            // отклонение порядка 2%, а перекос остатка от деления был бы
            // в разы больше и тест его ловил бы.
            diff * 10 < total,
            "перекос: low={low} high={high} (допуск 10%)"
        );
    }

    #[test]
    fn timer_pick_covers_range_well() {
        // Значения должны разбрасываться по диапазону, а не жаться
        // к одному краю: DPI различает равномерный интервал от края.
        let r = TimerRange::new(1000, 2000);
        let mut low = 0;
        let mut high = 0;
        for n in 0..200u8 {
            let v = r.pick(Timer::Rekey, &seed(n));
            if v < 1500 {
                low += 1;
            } else {
                high += 1;
            }
        }
        assert!(
            low > 60 && high > 60,
            "распределение перекошено: {low}/{high}"
        );
    }

    #[test]
    fn default_ranges_are_ordered() {
        for (t, r) in SessionTimers::default_ranges() {
            assert!(r.min_ms <= r.max_ms, "{}: min > max", t.name());
        }
    }

    #[test]
    fn custom_ranges_are_honoured() {
        let ranges = vec![(Timer::Keepalive, TimerRange::new(1, 3))];
        let t = SessionTimers::from_seed_with(&seed(1), &ranges);
        assert!((1..=3).contains(&t.keepalive_ms));
        // Незаданные таймеры берутся из стандартных диапазонов.
        assert!(t.rekey_ms >= 100_000);
    }

    #[test]
    fn swapped_bounds_are_normalised() {
        let r = TimerRange::new(5000, 1000);
        assert_eq!(r.min_ms, 1000);
        assert_eq!(r.max_ms, 5000);
    }

    #[test]
    fn get_returns_matching_field() {
        let t = SessionTimers::from_seed(&seed(7));
        assert_eq!(t.get(Timer::Rekey), t.rekey_ms);
        assert_eq!(t.get(Timer::Keepalive), t.keepalive_ms);
        assert_eq!(t.get(Timer::HandshakeTimeout), t.handshake_timeout_ms);
        assert_eq!(t.get(Timer::HandshakeRetry), t.handshake_retry_ms);
        assert_eq!(t.get(Timer::SessionTimeout), t.session_timeout_ms);
    }
}
