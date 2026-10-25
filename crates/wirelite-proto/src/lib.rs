//! Протокол WireLite.
//!
//! Слои, как в [`docs/DESIGN.md`](../docs/DESIGN.md) §3.1:
//! маскировка поверх AEAD-транспорта.
//!
//! ## Что покрыто маскировкой
//!
//! Механизмы AmneziaWG 3.x, найденные при аудите в
//! [`AWG-AUDIT.md`](../docs/AWG-AUDIT.md):
//!
//! | Механизм | Где |
//! |---|---|
//! | Случайный заголовок из диапазона **на каждый пакет** | [`ranges`] |
//! | Псевдопротокольные дампы вместо константы | [`signature`] |
//! | Рандомизация таймеров из диапазонов | [`timers`] |
//! | Per-session junk и header rewrite | [`camouflage`] |
//! | Padding по size-классам | [`camouflage`] |
//!
//! ## Чего пока нет
//!
//! - Header Protection (ChaCha20 поверх открытых служебных байт).
//! - `DisableCookies` — выбор настроен в конфиге, но обработчик ещё
//!   не написан, потому что нет state machine хендшейка.
//! - Probabilistic padding: пока размер выбирается детерминированно.

pub mod camouflage;
pub mod ranges;
pub mod signature;
pub mod timers;

pub use camouflage::{Camouflage, JunkPattern, SizeClass};
pub use ranges::{RangeError, ValueRange};
pub use signature::Signature;
pub use timers::{SessionTimers, Timer, TimerRange};
