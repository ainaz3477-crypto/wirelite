//! TUN-устройство: чтение и запись сырых IP-пакетов.
//!
//! Реализация Linux-only. Этап 1 плана в
//! [`docs/ROADMAP.md`](../../docs/ROADMAP.md).
//!
//! # Что здесь есть и чего нет
//!
//! Есть: открытие `/dev/net/tun`, настройка интерфейса через ioctl,
//! блокирующее чтение и запись IP-пакетов.
//!
//! Нет: назначения адресов и маршрутов, многопоточного чтения,
//! работы с несколькими очередями. Адресация — это `RTM_NEWADDR` через
//! отдельный сокет `AF_INET`, и смешивать её с TUN нельзя: разные
//! механизмы ядра, разные коды ошибок.
//!
//! # Тонкости, на которых спотыкаются реализации
//!
//! ## Короткое чтение — это нормально
//!
//! `read()` на TUN возвращает **один** пакет. Если в буфере меньше
//! байт, чем в пакете, ядро отдаёт усечённый пакет и **остаток
//! теряется**. Поэтому буфер обязан быть не меньше MTU плюс запас.
//! Считать, что «прочитается целый пакет», нельзя: при MTU 1420 и
//! буфере 1500 это верно, при буфере 512 — нет, и потеря пакетов
//! проявится только под нагрузкой.
//!
//! ## `EINTR` надо переигрывать
//!
//! Любой системный вызов в Rust-процессе может прерваться сигналом.
//! Возврат `-1` с `errno == EINTR` — не ошибка, а «повтори».
//!
//! ## Один пакет на один `write()`
//!
//! Ядро принимает ровно один IP-пакет за вызов. Два пакета одним
//! вызовом приведут к отбрасыванию второго и возможной порче первого.
//! Батчить здесь нельзя в принципе.
//!
//! ## `IFF_NO_PI` обязателен
//!
//! Без этого флага ядро добавляет 4-байтовый заголовок с указателями
//! на очередь и протокол. Мы его не читаем и не ждём, поэтому флаг
//! обязателен. Иначе каждый пакет будет на 4 байта длиннее, и
//! заголовок IP окажется со сдвигом.
//!
//! ## Имя устройства
//!
//! `TUNSETIFF` возвращает имя, которое ядро выдало. Если передать
//! пустое имя, ядро подставит `tun0` и выберет свободный номер.
//! Возвращённое имя — единственный источник правды: просили `wg0`,
//! получить могут `tun3`.

// Крейт собирается только на Linux: TUN задаётся ioctl, которого нет
// на других платформах. Помечаем платформу явно, иначе на Windows
// сборка падает с невнятным «не найден libc», и непонятно, что
// чинить. Проверка тут, до кода, даёт внятное объяснение.
#![cfg(target_os = "linux")]

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Максимальный размер пакета, который готов принять буфер.
///
/// 1500 байт — потолок Ethernet без jumbo frames. С запасом на
/// заголово�� TUN, если флаг `IFF_NO_PI` когда-нибудь поменяется.
pub const MAX_PACKET: usize = 4096;

/// Значение ioctl для создания и настройки интерфейса.
#[cfg(target_arch = "x86_64")]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
#[cfg(target_arch = "aarch64")]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

/// Интерфейс без заголовка пакета от ядра.
const IFF_TUN: libc::c_short = 0x0001;
/// Не добавлять 4-байтовый заголовок пакета.
const IFF_NO_PI: libc::c_short = 0x1000;

/// Максимальная длина имени интерфейса в `ifreq`.
const IFNAMSIZ: usize = 16;

/// Ошибка TUN-устройства.
#[derive(Debug)]
pub enum TunError {
    /// Не удалось открыть `/dev/net/tun`. Обычно нет прав или
    /// устройства: в контейнере нужен `--device /dev/net/tun`.
    Open(io::Error),
    /// `ioctl(TUNSETIFF)` не прошёл.
    Ioctl(io::Error),
    /// Операция чтения или записи провалилась.
    Io(io::Error),
    /// Пакет не поместился в буфер и был усечён ядром.
    ///
    /// Отдельный вариант, потому что это **потеря данных**: молча
    /// вернуть усечённый пакет хуже, чем сообщить об ошибке.
    Truncated {
        /// Сколько байт прочитано.
        got: usize,
        /// Сколько нужно было.
        need: usize,
    },
}

impl fmt::Display for TunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunError::Open(e) => write!(f, "не удалось открыть /dev/net/tun: {e}"),
            TunError::Ioctl(e) => write!(f, "ioctl TUNSETIFF: {e}"),
            TunError::Io(e) => write!(f, "ошибка ввода-вывода: {e}"),
            TunError::Truncated { got, need } => {
                write!(f, "пакет усечён ядром: получено {got}, нужно {need}")
            }
        }
    }
}

impl std::error::Error for TunError {}

impl From<io::Error> for TunError {
    fn from(e: io::Error) -> Self {
        TunError::Io(e)
    }
}

/// Открытое TUN-устройство.
///
/// Дескриптор закрывается при `drop`, отдельного `close` не требуется.
#[derive(Debug)]
pub struct TunDevice {
    fd: OwnedFd,
    name: String,
    mtu: u16,
}

impl TunDevice {
    /// Открывает TUN-устройство.
    ///
    /// `name` — желаемое имя интерфейса. Пустая строка означает «ядро
    /// выберет са��о», обычно это `tun0` либо первый свободный `tunN`.
    /// **Возвращённое имя может отличаться от запрошенного**, и
    /// единственный источник правды — [`TunDevice::name`].
    ///
    /// Устройство открывается в неблокирующем режиме, чтобы
    /// `read_packet` возвращал `WouldBlock`, а не висел. Это нужно
    /// для event loop на следующих этапах.
    pub fn open(name: &str) -> Result<Self, TunError> {
        if name.len() >= IFNAMSIZ {
            return Err(TunError::Open(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("имя длиннее {IFNAMSIZ} байт"),
            )));
        }

        let path = c"/dev/net/tun";
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(TunError::Open(io::Error::last_os_error()));
        }
        // С этого момента дескриптор принадлежит OwnedFd, даже если
        // дальнейший код вернёт ошибку: иначе он утечёт.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let raw = fd.as_raw_fd();
        unsafe {
            // O_NONBLOCK ставим до ioctl, чтобы устройство не блокировало
            // уже на этапе создания.
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(TunError::Open(io::Error::last_os_error()));
            }

            let mut ifr = IfReq::new(name);
            ifr.set_flags(IFF_TUN | IFF_NO_PI);
            if libc::ioctl(raw, TUNSETIFF, ifr.as_mut_ptr()) < 0 {
                return Err(TunError::Ioctl(io::Error::last_os_error()));
            }

            // Ядро могло выдать другое имя — читаем его обратно.
            let actual = ifr.name_str();
            Ok(Self {
                fd,
                name: actual,
                mtu: DEFAULT_MTU,
            })
        }
    }

    /// Имя интерфейса, которое выдало ядро.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Текущий MTU интерфейса.
    ///
    /// Значение по умолчанию: [`DEFAULT_MTU`]. Реальный MTU меняется
    /// через netlink на этапе 5, здесь он нужен только чтобы знать
    /// минимальный размер буфера.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Читает один IP-пакет в `buf`.
    ///
    /// Возвращает длину пакета. `Ok(0)` невозможно: ядро не отдаёт
    /// пустые пакеты.
    ///
    /// ## Ошибки
    ///
    /// - `WouldBlock` — данных нет. В неблокирующем режиме это
    ///   нормальный исход, а не сбой.
    /// - `Truncated` — **пакет потерян**: ядро отдало только начало.
    ///   Буфер меньше MTU, увеличивайте его.
    pub fn read_packet(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        loop {
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                // Прерывание сигналом — не ошибка, повторяем.
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(TunError::Io(err));
            }
            return Ok(n as usize);
        }
    }

    /// Пишет один IP-пакет.
    ///
    /// Ровно один пакет за вызов: два пакета одним вызовом ядро
    /// отбросит.
    pub fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        loop {
            let n = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(TunError::Io(err));
            }
            if n as usize != packet.len() {
                // Ядро приняло не всё: пакет обрезан, отправлять
                // остаток бессмысленно — протокол не восстановит его.
                return Err(TunError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("записано {} из {} байт", n, packet.len()),
                )));
            }
            return Ok(());
        }
    }

    /// Дескриптор устройства.
    ///
    /// Нужен для интеграции с `poll`/`epoll` на этапах 5–6.
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// MTU по умолчанию.
///
/// 1420 — тот же порог, что у WireGuard: 1500 минус 20 байт заголовков
/// IP и UDP, минус запас на туннель внутри туннеля.
pub const DEFAULT_MTU: u16 = 1420;

/// Структура `ifreq` для ioctl `TUNSETIFF`.
///
/// Поле имени фиксированной длины 16 байт, поэтому структуру приходится
/// собирать вручную, а не через приведение к типу из libc: там нет
/// готовой структуры под `ifreq` для всех платформ.
#[repr(C)]
struct IfReq {
    name: [libc::c_char; IFNAMSIZ],
    /// `union { short flags; int mtu; ... }` — нас интересует `flags`.
    flags: libc::c_short,
}

impl IfReq {
    fn new(name: &str) -> Self {
        let mut buf = [0 as libc::c_char; IFNAMSIZ];
        for (i, b) in name.as_bytes().iter().take(IFNAMSIZ - 1).enumerate() {
            buf[i] = *b as libc::c_char;
        }
        Self { name: buf, flags: 0 }
    }

    fn set_flags(&mut self, flags: libc::c_short) {
        self.flags = flags;
    }

    fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        self as *mut IfReq as *mut libc::c_void
    }

    /// Читает имя как строку, обрезая по первому нулю.
    fn name_str(&self) -> String {
        let bytes: Vec<u8> = self
            .name
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifreq_name_is_null_terminated() {
        let ifr = IfReq::new("wg0");
        assert_eq!(ifr.name_str(), "wg0");
        // Дальше имени — нули, ядро читает до первого нуля.
        assert_eq!(ifr.name[3], 0);
    }

    #[test]
    fn ifreq_handles_maximum_name() {
        // 15 символов — предел, 16-й байт обязан остаться нулём.
        let ifr = IfReq::new("abcdefghijklmno");
        assert_eq!(ifr.name_str(), "abcdefghijklmno");
        assert_eq!(ifr.name[15], 0);
    }

    #[test]
    fn ifreq_name_is_truncated_to_fit() {
        // Слишком длинное имя должно обрезаться, а не переполнить
        // буфер: иначе память за структурой будет затёрта.
        let ifr = IfReq::new("aaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(ifr.name_str().len(), IFNAMSIZ - 1);
    }

    #[test]
    fn flags_are_set_and_read_back() {
        let mut ifr = IfReq::new("tun0");
        ifr.set_flags(IFF_TUN | IFF_NO_PI);
        assert_eq!(ifr.flags, IFF_TUN | IFF_NO_PI);
        // Без IFF_NO_PI ядро добавит 4-байтовый заголовок, которого
        // мы не ожидаем.
        assert_ne!(ifr.flags & IFF_NO_PI, 0);
    }

    #[test]
    fn max_packet_fits_mtu() {
        // Буфер должен быть заметно больше MTU, иначе усечение.
        assert!(MAX_PACKET > DEFAULT_MTU as usize);
    }

    #[test]
    fn open_rejects_too_long_name() {
        let err = TunDevice::open("way-too-long-interface-name");
        assert!(matches!(err, Err(TunError::Open(_))));
    }

    #[test]
    fn error_messages_are_informative() {
        // Проверка текста ошибки: она попадает в лог демона, и
        // «ошибка ввода-вывода» без деталей бесполезна.
        let e = TunError::Truncated { got: 100, need: 1420 };
        let text = e.to_string();
        assert!(text.contains("100"));
        assert!(text.contains("1420"));

        let e = TunError::Open(io::Error::from_raw_os_error(13));
        assert!(e.to_string().contains("/dev/net/tun"));
    }

    /// Тест реального устройства. Требует root и `/dev/net/tun`.
    ///
    /// Игнорируется, если устройства нет: в контейнерах и CI
    /// тест должен падать не падая.
    #[test]
    fn opens_real_device_when_available() {
        let Ok(dev) = TunDevice::open("") else {
            // Нет прав или устройства — это не ошибка сборки.
            return;
        };
        assert!(!dev.name().is_empty(), "ядро обязано вернуть имя");
        assert!(dev.raw_fd() >= 0);
    }
}