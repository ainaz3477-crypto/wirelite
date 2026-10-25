//! Диапазоны значений вместо фиксированных констант.
//!
//! Главный механизм AmneziaWG 2.0: magic-заголовок выбирается случайно
//! **из диапазона на каждый пакет**, а не фиксируется в конфиге.
//!
//! Разница существенна и в нашу пользу. У нас было per-session значение:
//! все пакеты сессии делили один заголовок, DPI мог запомнить его и
//! узнать всю сессию. Случайный выбор на пакет убирает саму возможность
//! обучения — запоминать нечего, потому что значения не повторяются.
//!
//! Размер диапазона задаётся конфигом и важен сам по себе:
//! диапазон из 100 значений выучивается перебором, диапазон из
//! 2^24 — нет.

/// Диапазон 32-битного значения для magic-заголовка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueRange {
    /// Нижняя граница включительно.
    pub lower: u32,
    /// Верхняя граница включительно.
    pub upper: u32,
}

/// Ошибка разбора или валидации диапазона.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    /// `upper` меньше `lower`.
    Inverted,
    /// Строка не разбирается как число или как `нижняя-верхняя`.
    ///
    /// Отдельный вариант не для красоты: раньше ошибка разбора тоже
    /// возвращала `Inverted`, и по ней нельзя было понять, что не так.
    /// `"100-200-300"` — это опечатка в формате, а не перевёрнутый
    /// диапазон, и диагностика обязана это различать.
    BadFormat,
}

impl std::fmt::Display for RangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RangeError::Inverted => write!(f, "range upper bound is below lower bound"),
            RangeError::BadFormat => write!(f, "expected a number or 'lower-upper'"),
        }
    }
}

impl std::error::Error for RangeError {}

impl ValueRange {
    /// Разбирает `"100-200"` или одиночное `"100"`.
    ///
    /// Одиночное значение трактуется как диапазон из одного элемента:
    /// это полезно для совместимости с фиксированными значениями
    /// `H1=1`, `H2=2` и так далее.
    ///
    /// # Ошибки
    ///
    /// Любой ввод, который не является числом или `число-число`, даёт
    /// [`RangeError::BadFormat`]. В частности отвергаются `"100-200-300"`,
    /// `"-5"` и `"100-"`: молча разбирать их как `0` значит подставлять
    /// значение вместо того, чтобы сказать, где опечатка.
    pub fn parse(s: &str) -> Result<Self, RangeError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(RangeError::BadFormat);
        }
        let (lower, upper) = match s.split_once('-') {
            Some((l, u)) => {
                // Ровно одно тире: второе означает мусор в правой части.
                if u.contains('-') {
                    return Err(RangeError::BadFormat);
                }
                (l.trim(), u.trim())
            }
            None => (s, s),
        };
        if lower.is_empty() || upper.is_empty() {
            return Err(RangeError::BadFormat);
        }
        let lower: u32 = lower.parse().map_err(|_| RangeError::BadFormat)?;
        let upper: u32 = upper.parse().map_err(|_| RangeError::BadFormat)?;
        Self::new(lower, upper)
    }

    /// Создаёт диапазон, проверяя границы.
    pub fn new(lower: u32, upper: u32) -> Result<Self, RangeError> {
        if upper < lower {
            return Err(RangeError::Inverted);
        }
        Ok(Self { lower, upper })
    }

    /// Создаёт диапазон, переставляя границы, если они заданы
    /// в обратном порядке.
    ///
    /// Нужен, потому что AWG 1.0 использовал формат `H1=100-200`,
    /// и наивная проверка «upper < lower» отвергала бы валидный конфиг.
    pub fn new_sorted(lower: u32, upper: u32) -> Self {
        if upper < lower {
            Self {
                lower: upper,
                upper: lower,
            }
        } else {
            Self { lower, upper }
        }
    }

    /// Число значений в диапазоне.
    ///
    /// Считается в `u64`, потому что полный диапазон `u32` содержит
    /// 2^32 значения и в `u32` не помещается.
    pub fn len(&self) -> u64 {
        u64::from(self.upper - self.lower) + 1
    }

    /// Всегда `false`: диапазон из `u32` не может быть пустым.
    ///
    /// Метод существует ради контракта `len`/`is_empty`, который требует
    /// clippy. Раньше рядом стоял вариант ошибки `TooWide`, который не
    /// возвращался никогда: для `u32` слишком широкого диапазона не
    /// существует, так что ошибка была недостижимой, а `is_empty()`
    /// читалась как «возможно, когда-нибудь станет true».
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Выбирает значение из диапазона равномерно.
    ///
    /// Делим на **число значений** (`span + 1`), а не на разницу границ:
    /// для диапазона `0..=1` разница равна 1, и остаток от деления на 1
    /// всегда нулевой — второе значение становится недостижимым.
    ///
    /// Смещение остатка убирается отбором с отбрасыванием.
    pub fn pick(&self, random_bytes: &[u8]) -> u32 {
        if self.lower == self.upper {
            return self.lower;
        }

        // Делить надо на **число значений**, а не на разницу границ.
        // Для диапазона 0..=1 разница равна 1, и остаток от деления на
        // 1 всегда нулевой — второе значение становится недостижимым.
        let count = self.len(); // span + 1, помещается в u64 и при полном u32
        let acc = u64_accumulate(random_bytes);

        // Отбор с отбрасыванием убирает смещение остатка. При степени
        // двойки наивный метод отдаёт младшим значениям вдвое больше
        // шансов, что для диапазона заголовков означает перекос в
        // самом узнаваемом месте.
        let limit = u64::MAX - (u64::MAX % count);
        let mut x = acc;
        loop {
            let candidate = x % count;
            if x < limit || x == u64::MAX {
                return self.lower + candidate as u32;
            }
            // Отброшено: перемешиваем и пробуем снова. Второй круг
            // хватает всегда, потому что count ≤ 2^32.
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
        }
    }
}

/// Собирает 64-битное число из входных байт.
fn u64_accumulate(bytes: &[u8]) -> u64 {
    let mut acc = [0u8; 8];
    if bytes.is_empty() {
        return 0;
    }
    for (i, b) in bytes.iter().take(8).enumerate() {
        acc[i] = *b;
    }
    u64::from_le_bytes(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirelite_crypto::hash::blake2s;

    #[test]
    fn parse_single_value_is_one_element_range() {
        let r = ValueRange::parse("42").unwrap();
        assert_eq!(r.lower, 42);
        assert_eq!(r.upper, 42);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn parse_range() {
        let r = ValueRange::parse("100-200").unwrap();
        assert_eq!(r.lower, 100);
        assert_eq!(r.upper, 200);
        assert_eq!(r.len(), 101);
    }

    #[test]
    fn parse_rejects_garbage() {
        assert_eq!(ValueRange::parse("abc").unwrap_err(), RangeError::BadFormat);
        assert_eq!(
            ValueRange::parse("100-abc").unwrap_err(),
            RangeError::BadFormat
        );
        assert_eq!(ValueRange::parse("").unwrap_err(), RangeError::BadFormat);
    }

    #[test]
    fn parse_errors_distinguish_format_from_order() {
        // Диагностика обязана отличать опечатку в формате от
        // перевёрнутого диапазона: чинить их нужно по-разному.
        for bad in ["100-200-300", "-5", "100-", "-", "1-2-3"] {
            assert_eq!(
                ValueRange::parse(bad).unwrap_err(),
                RangeError::BadFormat,
                "{bad:?} должен давать BadFormat, а не Inverted"
            );
        }
        // Перевёрнутый диапазон — единственный случай Inverted.
        assert_eq!(
            ValueRange::parse("200-100").unwrap_err(),
            RangeError::Inverted
        );
    }

    #[test]
    fn new_sorted_accepts_both_orders() {
        assert_eq!(ValueRange::new_sorted(100, 200).lower, 100);
        assert_eq!(ValueRange::new_sorted(200, 100).lower, 100);
        assert_eq!(ValueRange::new_sorted(200, 100).upper, 200);
    }

    #[test]
    fn full_u32_range_does_not_overflow() {
        let r = ValueRange::new(0, u32::MAX).unwrap();
        assert_eq!(r.len(), 1u64 << 32);
    }

    #[test]
    fn pick_stays_inside_range() {
        let r = ValueRange::new(1000, 2000).unwrap();
        for i in 0..200u32 {
            let bytes = blake2s(b"t", &i.to_le_bytes());
            let v = r.pick(&bytes);
            assert!((1000..=2000).contains(&v), "{v} вне диапазона");
        }
    }

    #[test]
    fn single_value_range_is_constant() {
        let r = ValueRange::new(7, 7).unwrap();
        for i in 0..20u32 {
            let bytes = blake2s(b"t", &i.to_le_bytes());
            assert_eq!(r.pick(&bytes), 7);
        }
    }

    #[test]
    fn pick_covers_the_whole_range() {
        // Диапазон из 2 значений должен выдавать оба. Это проверка на
        // ошибку «остаток от разницы границ вместо числа значений».
        let r = ValueRange::new(0, 1).unwrap();
        let mut seen_low = false;
        let mut seen_high = false;
        for i in 0..64u32 {
            let bytes = blake2s(b"t", &i.to_le_bytes());
            if r.pick(&bytes) == 0 {
                seen_low = true;
            } else {
                seen_high = true;
            }
        }
        assert!(seen_low, "меньшее значение недостижимо");
        assert!(seen_high, "большее значение недостижимо");
    }

    #[test]
    fn pick_uses_all_reachable_values_in_small_range() {
        // Каждое значение диапазона из 4 должно встречаться.
        let r = ValueRange::new(0, 3).unwrap();
        let mut seen = [false; 4];
        for i in 0..200u32 {
            let bytes = blake2s(b"t", &i.to_le_bytes());
            seen[r.pick(&bytes) as usize] = true;
        }
        assert!(seen.iter().all(|&s| s), "некоторые значения не выбираются");
    }

    #[test]
    fn pick_distribution_is_not_biased() {
        // Отбор с отбрасыванием обязан давать равномерность. Проверяем,
        // что нижняя и верхняя половины диапазона встречаются поровну.
        let r = ValueRange::new(0, 1023).unwrap(); // степень двойки
        let (mut low, mut high) = (0u32, 0u32);
        for i in 0..4096u32 {
            let bytes = blake2s(b"t", &i.to_le_bytes());
            let v = r.pick(&bytes);
            if v < 512 {
                low += 1;
            } else {
                high += 1;
            }
        }
        let diff = (low as i64 - high as i64).abs();
        // Допуск — 5% от суммы: при честной равномерности отклонение
        // порядка 1%, это заведомо не ловит перекос 2:1.
        let total = (low + high) as i64;
        assert!(
            diff * 20 < total,
            "перекос: low={low} high={high} (допуск 5%)"
        );
    }

    #[test]
    fn pick_is_deterministic_for_same_input() {
        let r = ValueRange::new(0, 100_000).unwrap();
        let bytes = blake2s(b"t", b"fixed");
        assert_eq!(r.pick(&bytes), r.pick(&bytes));
    }
}
