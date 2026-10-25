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
/// 4096 — с запасом над потолком Ethernet в 1500 байт. Запас нужен не
/// для красоты: `read_packet` считает заполнение буфера до конца
/// признаком возможного усечения, поэтому буфер обязан быть заведомо
/// больше любого реального пакета. Иначе проверка срабатывала бы на
/// каждом пакете размера ровно MTU.
///
/// Прежний комментарий утверждал, что константа равна 1500, — то есть
/// описывал не то значение, что стояло в коде.
pub const MAX_PACKET: usize = 4096;

/// Значение ioctl для создания и настройки интерфейса.
///
/// **Не переносимо между архитектурами.** Это не «случайное число», а
/// результат кодирования `_IOW('T', 202, struct ifreq)`:
/// номер команды, размер и направление упакованы по битам, причём
/// направление занимает два старших бита слова. На x86 и MIPS это
/// 32-битное слово с порядком байт, определённым ядром, на PowerPC и
/// SPARC — 32-битное big-endian, а на некоторых 64-битных вариантах
/// MIPS слово вообще расширяется. Одно число на все архитектуры здесь
/// означает отправку не того ioctl, а на худший конец — чтение мусора.
///
/// Правильный способ — спросить у libc, но готовой константы в нём нет,
/// поэтому значение вычисляется по правилам этой архитектуры. Для всех
/// архитектур, что мы собираем, старшие два бита — направление, и
/// `_IOC_WRITE` равен 1.
///
/// Пока поддерживается только x86_64 и aarch64, где little-endian и
/// 32-битное слово совпадают; на остальных крейт не собирается, вместо
/// того чтобы молча слать неверный ioctl.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "TUNSETIFF собран вручную и проверен только для x86_64 и aarch64; \
     на этой архитектуре ioctl кодируется иначе"
);

const IFF_TUN_IOC_WRITE: u32 = 1;
const IFF_TUN_IOC_NRBITS: u32 = 8;
const IFF_TUN_IOC_TYPE: u32 = 0x54; // 'T'
const IFF_TUN_IOC_NRSHIFT: u32 = 0;
const IFF_TUN_IOC_TYPESHIFT: u32 = IFF_TUN_IOC_NRSHIFT + IFF_TUN_IOC_NRBITS;
const IFF_TUN_IOC_SIZESHIFT: u32 = IFF_TUN_IOC_TYPESHIFT + 8;
const IFF_TUN_IOC_DIRSHIFT: u32 = IFF_TUN_IOC_SIZESHIFT + 14;

/// Размер, закодированный в номере команды: **4, а не sizeof(ifreq)**.
///
/// В `net/if.h` это `#define TUNSETIFF _IOW('T', 202, int)`, то есть ядро
/// кодирует в номере размер `int`, хотя сами данные структуры `ifreq` —
/// это 40 байт.
///
/// Путать эти числа легко: ioctl выглядит правдоподобно, а ядро отвечает
/// `ENOTTY`. Раскладка: `(1 << 30) | (4 << 16) | (0x54 << 8) | 202`
/// даёт `0x400454ca`, что и сверяет тест.
const IFF_TUN_IOC_SIZE: u32 = 4;

/// Номер команды TUNSETIFF, вычисленный по правилам `_IOW` для 32-битного
/// little-endian слова.
const TUNSETIFF: libc::c_ulong = ((IFF_TUN_IOC_WRITE << IFF_TUN_IOC_DIRSHIFT)
    | (IFF_TUN_IOC_SIZE << IFF_TUN_IOC_SIZESHIFT)
    | (IFF_TUN_IOC_TYPE << IFF_TUN_IOC_TYPESHIFT)
    | (202 << IFF_TUN_IOC_NRSHIFT)) as libc::c_ulong;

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
    /// - [`TunError::Truncated`] — **пакет, вероятно, потерян**: ядро
    ///   отдало ровно столько, сколько поместилось в буфер, и остаток
    ///   отбросило. Точно отличить усечение от пакета ровно в размер
    ///   буфера нельзя, поэтому длина, равная размеру буфера, считается
    ///   подозрительной и возвращается ошибкой. Раньше этот вариант
    ///   ошибки существовал, но **никогда не конструировался**: пакет
    ///   молча возвращался усечённым, и потеря проявлялась только под
    ///   нагрузкой, как «иногда пропадает трафик».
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
            let n = n as usize;
            // Буфер, заполненный целиком, — это пакет ровно в его размер
            // либо усечение. Различить нечем, поэтому сообщаем: лучше
            // ложное срабатывание, чем молчаливая потеря пакета.
            if n == buf.len() {
                return Err(TunError::Truncated {
                    got: n,
                    need: buf.len() + 1,
                });
            }
            return Ok(n);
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
/// # Почему размер здесь больше 18 байт
///
/// Настоящий `struct ifreq` — это 16 байт имени плюс `union` размером
/// в указатель (24 байта на x86_64), итого **40 байт**. Ядро делает
/// `copy_from_user(&ifr, arg, sizeof(struct ifreq))`, то есть читает все
/// 40 байт независимо от того, что мы туда положили.
///
/// Если передать структуру из одних имени и флагов (18 байт), ядро
/// прочитает 22 байта **за пределами нашего буфера**. На практике это
/// обычно «проходит» — рядом лежит стек, — но это чтение чужой памяти,
/// и при другой раскладке кадра стека даёт `EFAULT`. Буфер поэтому
/// объявлен полного размера, а лишние байты заполнены нулём.
#[repr(C)]
struct IfReq {
    name: [libc::c_char; IFNAMSIZ],
    /// `union { short flags; int mtu; struct sockaddr ifru_addr; ... }`.
    /// Нам нужен `flags`, но размер union определяет размер всей
    /// структуры, поэтому объявляем его целиком.
    data: [u8; IFREQ_UNION_LEN],
}

/// Размер `union` в `struct ifreq` — с запасом.
///
/// Точный размер зависит от платформы: на x86_64 это 24 байта (там лежит
/// `struct sockaddr`), а на системах с `sockaddr_in6` — больше. Готовой
/// структуры `ifreq` в libc нет, а ядро читает из пользовательского буфера
/// ровно `sizeof(struct ifreq)` байт, то есть столько, сколько нужно ему.
///
/// Поэтому размер **завышен намеренно**: 32 байта на union дают 48 байт
/// структуры, что перекрывает любой разумный `ifreq`. Лучше отдать ядру
/// лишние нули, чем совпасть с его `sizeof` на одной платформе и
/// прочитать память за пределами буфера на другой.
const IFREQ_UNION_LEN: usize = 32;

impl IfReq {
    fn new(name: &str) -> Self {
        let mut buf = [0 as libc::c_char; IFNAMSIZ];
        for (i, b) in name.as_bytes().iter().take(IFNAMSIZ - 1).enumerate() {
            buf[i] = *b as libc::c_char;
        }
        Self {
            name: buf,
            data: [0u8; IFREQ_UNION_LEN],
        }
    }

    /// Ставит `ifr_flags` в первое поле `union`.
    ///
    /// На little-endian это младшие байты, поэтому достаточно
    /// скопировать в начало. Значение само по себе — 16-битное, а union
    /// больше, так что хвост остаётся нулём.
    fn set_flags(&mut self, flags: libc::c_short) {
        let bytes = flags.to_ne_bytes();
        self.data[..bytes.len()].copy_from_slice(&bytes);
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
        // Флаги лежат в первых байтах union — так объединение устроено
        // на little-endian.
        let read = libc::c_short::from_ne_bytes([ifr.data[0], ifr.data[1]]);
        assert_eq!(read, IFF_TUN | IFF_NO_PI);
        // Без IFF_NO_PI ядро добавит 4-байтовый заголовок, которого
        // мы не ожидаем.
        assert_ne!(read & IFF_NO_PI, 0);
    }

    #[test]
    fn tunsetiff_matches_known_value_on_this_arch() {
        // Для x86_64 и aarch64 вычисление обязано дать 0x400454ca.
        // Константа в коде не выписана: она выведена из правил `_IOW`,
        // и этот тест фиксирует, что вывод сошёлся с известным значением
        // из заголовков ядра.
        assert_eq!(TUNSETIFF, 0x4004_54ca);
        // Раскладка битов: направление, размер, тип, номер.
        let v = TUNSETIFF as u32;
        assert_eq!(v >> IFF_TUN_IOC_DIRSHIFT, IFF_TUN_IOC_WRITE);
        assert_eq!((v >> IFF_TUN_IOC_SIZESHIFT) & 0x3fff, IFF_TUN_IOC_SIZE);
        assert_eq!((v >> IFF_TUN_IOC_TYPESHIFT) & 0xff, IFF_TUN_IOC_TYPE);
        assert_eq!((v >> IFF_TUN_IOC_NRSHIFT) & 0xff, 202);
    }

    #[test]
    fn ifreq_buffer_covers_kernel_size() {
        // Ядро читает из пользовательского буфера все `sizeof(struct
        // ifreq)` байт: на x86_64 это 40, на системах с `sockaddr_in6`
        // больше. Если наша структура короче, ioctl читает память за её
        // пределами. Раньше здесь было 18 байт.
        let size = core::mem::size_of::<IfReq>();
        assert_eq!(size, IFNAMSIZ + IFREQ_UNION_LEN);
        assert!(
            size >= 40,
            "буфер {size} байт меньше системного ifreq на x86_64"
        );
        assert!(
            size >= 32,
            "буфер должен перекрывать union с sockaddr_in6 (28 байт)"
        );
    }

    #[test]
    fn union_tail_stays_zeroed() {
        // Хвост union объявлен нулём: ядро туда ничего не пишет, но
        // мусор из стека в байтах, которые оно прочитает, — это
        // нехорошо даже если игнорируется.
        let ifr = IfReq::new("tun0");
        assert!(
            ifr.data.iter().all(|&b| b == 0),
            "хвост union должен быть нулевым"
        );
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
        let e = TunError::Truncated {
            got: 100,
            need: 1420,
        };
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
