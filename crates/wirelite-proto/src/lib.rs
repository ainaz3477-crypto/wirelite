//! Формат пакетов и маскировка WireLite.
//!
//! Слои, как в `docs/DESIGN.md` §3.1:
//! маскировка (junk + header rewrite + padding) поверх AEAD-транспорта.

pub mod camouflage;

pub use camouflage::{Camouflage, JunkPattern, SizeClass};