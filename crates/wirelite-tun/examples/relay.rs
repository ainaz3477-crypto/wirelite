//! Зашифрованный датапайн: TUN → AEAD → UDP → AEAD → TUN.
//!
//! Этап 2 плана [`docs/ROADMAP.md`](../../docs/ROADMAP.md). Этап 1
//! доказал, что пакет доходит; здесь он проходит тот же путь, но под
//! AEAD. Ключи общие для обеих сторон: handshake ещё нет (этап 4), и
//! общий секрет задаётся из командной строки.
//!
//! # Что здесь НЕ настоящий WireLite
//!
//! - Ключ передаётся в аргументах. В бою его даёт handshake, а не
//!   оператор.
//! - Обе стороны доверяют друг другу: любой, кто знает PSK, может
//!   подключиться. Реальный протокол проверяет идентичность.
//! - Соли для nonce фиксированы и не выводятся из рукопожатия.
//!
//! То есть это проверка пути «TUN → шифрование → сеть → расшифровка →
//! TUN», а не проверка криптографии. Криптография проверяется тестами
//! `wirelite-crypto`.
//!
//! # Разведение ключей
//!
//! `derive_direction_keys` возвращает `(send, recv)`, и **обе стороны
//! вычисляют одну и ту же пару**. Значит сторона `b` обязана
//! использовать их наоборот, иначе она будет шифровать тем же ключом,
//! что и `a`, и расшифровывать не тем: ошибка выглядит как «AEAD не
//! работает», хотя примитив исправен. Поменять местами нужно и соль
//! для nonce — иначе обе стороны сгенерируют одинаковый nonce на
//! первом же пакете.
//!
//! # Запуск
//!
//! ```text
//! # сторона a
//! cargo run --release --example relay -- \
//!     51821 10.90.0.2:51820 <psk-hex> a
//!
//! # сторона b
//! cargo run --release --example relay -- \
//!     51820 10.90.0.1:51821 <psk-hex> b
//! ```

use std::io::Write;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wirelite_crypto::hash::derive_direction_keys;
use wirelite_crypto::{KEY_LEN, TAG_LEN, TRANSPORT_HEADER_LEN};
use wirelite_session::{BatchBuffer, SealError, Session};
use wirelite_tun::{TunDevice, TunError, MAX_PACKET};

/// Максимальный размер туннельного пакета.
///
/// 1420 — тот же порог, что у WireGuard: 1500 минус 20 байт заголовков
/// IP и UDP, минус запас на вложенный туннель. Важно для MTU: после
/// AEAD пакет вырастет на `TRANSPORT_HEADER_LEN + TAG_LEN` = 28 байт,
/// и 1420 + 28 = 1448 всё ещё помещается в 1500. Если взять MTU 1500,
/// пакет развалится на фрагменты.
const TUNNEL_MTU: u16 = 1420;

/// Сколько ждать данных в TUN перед повторной проверкой флагов остановки.
const TUN_POLL: Duration = Duration::from_millis(100);
/// Сколько ждать UDP-датаграммы.
const UDP_READ_TIMEOUT: Duration = Duration::from_millis(500);
/// Сколько ждать места в сокете на отправку.
const UDP_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Разбирает hex-строку в массив байт.
fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(format!("hex должен быть чётной длины, получили {}", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| format!("не hex: {:?}", &s[i..i + 2]))
        })
        .collect()
}

/// Сторона туннеля.
///
/// Определяет, как разводятся направленные ключи. Ошибка здесь
/// необратимо ломает связь, поэтому вариант единственный и проверяется
/// на старте.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    /// Первая сторона: отправляет первым результатом KDF.
    A,
    /// Вторая сторона: результаты KDF меняются местами.
    B,
}

impl Side {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "a" => Ok(Side::A),
            "b" => Ok(Side::B),
            other => Err(format!("сторона должна быть a или b, получили {other:?}")),
        }
    }
}

/// Ключи и соли для одной стороны.
///
/// Возвращает `(отправка, приём)`. На стороне `b` пары меняются
/// местами — см. модульную документацию.
struct Keys {
    send: [u8; KEY_LEN],
    recv: [u8; KEY_LEN],
    send_salt: [u8; 8],
    recv_salt: [u8; 8],
}

impl Keys {
    /// Выводит ключи из общего секрета.
    ///
    /// Соль KDF на обеих сторонах **одна и та же** — иначе стороны
    /// выведут разные пары ключей, и обмен разведёнными ключами
    /// ничего не исправит. Ровно как в WireGuard: обе стороны
    /// вычисляют одну пару, и каждая использует один ключ на отправку,
    /// другой на приём.
    ///
    /// # Соль для nonce берётся извне, а не из ключа
    ///
    /// Раньше соль вычислялась как `key[..8]`. Это давало **повтор
    /// nonce**: ключ и соль выводятся из PSK детерминированно, поэтому
    /// второй запуск с тем же PSK воспроизводил ту же пару ключей, ту
    /// же соль и тот же счётчик с нуля. Соль для nonce обязана быть
    /// уникальна на сессию — именно это и написано в SPEC.md, а не
    /// «уникальна на ключ».
    ///
    /// Теперь соль приходит аргументом. По-настоящему её приносит
    /// handshake (этап 4); на этом этапе оператор задаёт её руками,
    /// что честнее, чем молча переиспользовать одну и ту же.
    fn derive(psk: &[u8], side: Side, salt_a: [u8; 8], salt_b: [u8; 8]) -> Self {
        let (k1, k2) = derive_direction_keys(psk, KDF_SALT);

        // Сторона b использует ключи наоборот. Ошибка здесь выглядит
        // как «AEAD не работает», хотя примитив исправен.
        let (send, recv) = match side {
            Side::A => (k1, k2),
            Side::B => (k2, k1),
        };

        let (send_salt, recv_salt) = match side {
            Side::A => (salt_a, salt_b),
            Side::B => (salt_b, salt_a),
        };

        Keys {
            send,
            recv,
            send_salt,
            recv_salt,
        }
    }
}

/// Соль KDF. Публичная и одинаковая на обеих сторонах: HKDF-соль
/// не секрет, она определяет, что стороны выведут одну и ту же пару.
const KDF_SALT: &[u8] = b"wirelite-session-v1";

/// Генерирует 8 байт соли для nonce.
fn random_salt() -> [u8; 8] {
    use rand_core::RngCore;
    let mut s = [0u8; 8];
    // `fill_bytes` у OS-источника паникует сам, если система не смогла
    // дать энтропию. Молча подставлять нули здесь нельзя: все нули —
    // это тоже «соль», и повтор nonce станет систематическим.
    wirelite_crypto::OsRng.fill_bytes(&mut s);
    s
}

/// Счётчики для лога.
#[derive(Default)]
struct Counters {
    encrypted: AtomicU64,
    decrypted: AtomicU64,
    rejected: AtomicU64,
    bytes: AtomicU64,
}

/// Читает TUN, шифрует, отправляет по UDP.
fn pump_out(
    tun: &TunDevice,
    socket: &UdpSocket,
    peer: SocketAddr,
    session: &mut Session,
    stop: &AtomicBool,
    counters: &Counters,
) -> Result<(), String> {
    let mut batch = BatchBuffer::default();
    let mut plain = vec![0u8; MAX_PACKET];
    let mut on_wire: Vec<u8> = Vec::with_capacity(TUNNEL_MTU as usize + TAG_LEN + TRANSPORT_HEADER_LEN);

    while !stop.load(Ordering::Relaxed) {
        let n = match tun.read_packet(&mut plain) {
            Ok(n) => n,
            Err(TunError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(TUN_POLL);
                continue;
            }
            Err(e) => return Err(format!("чтение из TUN: {e}")),
        };

        // Пакет больше туннельного MTU зашифровать нельзя: он выйдет
        // за пределы MTU внешней сети и развалится на фрагменты.
        // Молча обрезать нельзя — потеряется хвост пакета.
        if n > TUNNEL_MTU as usize {
            counters.rejected.fetch_add(1, Ordering::Relaxed);
            eprintln!("[out] пакет {n} байт больше MTU {TUNNEL_MTU}, отброшен");
            continue;
        }

        // seal_into пишет в батч-буфер: там же, где переиспользуется
        // память, — в горячем пути не должно быть аллокаций.
        batch.flush();
        match session.seal_into(&plain[..n], &mut batch) {
            Ok(_) => {}
            Err(e) => return Err(format!("seal: {e}")),
        }
        on_wire.clear();
        on_wire.extend_from_slice(&batch.ready()[0]);

        match socket.send_to(&on_wire, peer) {
            Ok(_) => {
                let c = counters.encrypted.fetch_add(1, Ordering::Relaxed) + 1;
                counters.bytes.fetch_add(n as u64, Ordering::Relaxed);
                if c <= 3 || c % 100 == 0 {
                    let wire = on_wire.len();
                    println!(
                        "[out] {n} байт -> {wire} байт на проводе -> {peer} (всего {c})"
                    );
                }
            }
            Err(e) => return Err(format!("UDP send: {e}")),
        }
    }
    Ok(())
}

/// Принимает UDP, расшифровывает, пишет в TUN.
fn pump_in(
    tun: &TunDevice,
    socket: &UdpSocket,
    session: &mut Session,
    stop: &AtomicBool,
    counters: &Counters,
) -> Result<(), String> {
    let mut buf = vec![0u8; MAX_PACKET];
    while !stop.load(Ordering::Relaxed) {
        // `Session::open` по завершении оставляет буфер длиной
        // «заголовок + открытый текст», то есть СОКРАЩАЕТ его. Длина
        // `Vec` при этом уменьшается навсегда, а `recv_from` берёт
        // размер буфера из `len`, а не из `capacity`.
        //
        // Без этой строки вторая датаграмма читалась бы в остаток от
        // первой: пакет 57 байт оставлял буфер длиной 41, и датаграмма
        // на 1356 байт приходила как 41 байт — тихо, без ошибки, и
        // выглядело как «AEAD не работает».
        if buf.len() < MAX_PACKET {
            buf.resize(MAX_PACKET, 0);
        }

        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(format!("UDP recv: {e}")),
        };

        // Диагностика: датаграмма длиннее буфера обрезается ядром
        // МОЛЧА — `recv_from` вернёт длину буфера, а не датаграммы, и
        // пакет уйдёт дальше битым. Поэтому печатаем и размер
        // датаграммы, и начало её байтов: если длина упирается в
        // размер буфера, это обрезание, а не подделка.
        let head: Vec<String> = buf[..n.min(8)].iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "[in] RAW n={n} (буфер {cap}), первые байты {} от {from}",
            head.join(" "),
            cap = MAX_PACKET
        );

        // Отсекаем хвост буфера: иначе AEAD увидит мусор от прошлого
        // пакета и проверка тега провалится на хорошем пакете.
        buf.truncate(n);

        // Счётчик лежит в открытом заголовке, поэтому виден до
        // расшифровки. `open` возвращает один и тот же `AuthFailed` и на
        // подделку, и на повтор, а это разные события: повтор означает
        // проблему с порядком пакетов, подделка — с ключом. Без
        // счётчика в логе их не различить.
        let wire_counter = if n >= 4 {
            Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
        } else {
            None
        };

        let opened = match session.open(&mut buf) {
            Ok((counter, payload)) => {
                let c = counters.decrypted.fetch_add(1, Ordering::Relaxed) + 1;
                println!(
                    "[in] OK {n} байт от {from}: счётчик {counter}, в TUN {} байт, всего {c}",
                    payload.len()
                );
                payload
            }
            Err(SealError::AuthFailed) => {
                // Подделка, повтор или чужой ключ. Отбрасываем молча:
                // отвечать на неверный пакет значит подтвердить, что
                // ключ найден.
                let c = counters.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                println!(
                    "[in] REJECT {n} байт от {from}: счётчик {wire_counter:?}, \
                     принят до {max}, всего REJECT {c}",
                    max = session.recv_max(),
                );
                continue;
            }
            Err(e) => return Err(format!("open: {e}")),
        };

        // Пейлоад может содержать паддинг: реальная длина пакета
        // определяется заголовком IP, поэтому лишние нули ядро
        // отбросит само по tot_len.
        if let Err(e) = tun.write_packet(opened) {
            return Err(format!("запись в TUN: {e}"));
        }
    }
    Ok(())
}

/// Параметры релея, собранные в структуру.
///
/// Восемь отдельных аргументов у `run` давали предупреждение clippy, но
/// дело не в числе: соли и примитив — это свойства сессии, а не
/// разрозненные параметры вызова.
struct Config {
    bind_port: u16,
    peer: SocketAddr,
    side: Side,
    padding: bool,
    salt_a: [u8; 8],
    salt_b: [u8; 8],
    aead: wirelite_crypto::aead::AeadKind,
}

fn run(psk: &[u8], cfg: Config) -> Result<(), String> {
    let Config {
        bind_port,
        peer,
        side,
        padding,
        salt_a,
        salt_b,
        aead,
    } = cfg;
    let keys = Keys::derive(psk, side, salt_a, salt_b);

    let tun = Arc::new(TunDevice::open("").map_err(|e| format!("TUN: {e}"))?);
    let socket = Arc::new(
        UdpSocket::bind(("0.0.0.0", bind_port)).map_err(|e| format!("bind: {e}"))?,
    );
    socket
        .set_read_timeout(Some(UDP_READ_TIMEOUT))
        .map_err(|e| format!("read timeout: {e}"))?;
    socket
        .set_write_timeout(Some(UDP_WRITE_TIMEOUT))
        .map_err(|e| format!("write timeout: {e}"))?;

    // Две сессии, а не одна: у каждой направления свой счётчик отправки
    // и своё replay-окно. Одна общая сессия потребовала бы блокировки
    // на каждом пакете — то есть на каждом байте трафика.
    let seed = {
        // session_seed нужен маскировке: по нему строится JunkPattern.
        // На этом этапе маскировка ещё не попадает на провод, поэтому
        // берём хеш ключа — лишь бы значения различались.
        let mut s = [0u8; 32];
        s.copy_from_slice(&keys.send[..32]);
        s
    };
    // Ключи в `with_aead(sending, receiving, salt, ...)` — это ключи
    // СВОИХ направлений, а не «свой и соседский». Поэтому:
    //
    //   сессия отправки шифрует ключом отправки, соль для nonce из него же;
    //   сессия приёма расшифровывает ключом ПРИЁМА — тем самым, которым
    //   шифрует сосед, — и соль берёт из него же.
    //
    // Раньше здесь стояло `with_aead(&keys.recv, &keys.send, ...)`, то
    // есть расшифровка своим же ключом отправки. Ошибка не выглядит
    // как ошибка: AEAD исправен, пакеты просто не подходили ни к одному
    // ключу, и всё отбрасывалось с «AuthFailed».
    let mut tx = Session::with_aead(
        &keys.send,
        &keys.send,
        keys.send_salt,
        seed,
        padding,
        TUNNEL_MTU,
        aead,
    );
    let mut rx = Session::with_aead(
        &keys.recv,
        &keys.recv,
        keys.recv_salt,
        seed,
        padding,
        TUNNEL_MTU,
        aead,
    );

    println!(
        "[relay] сторона {side:?}, AEAD {}, MTU {}, паддинг {}",
        tx.aead().name(),
        TUNNEL_MTU,
        if padding { "вкл" } else { "выкл" }
    );
    println!("[relay] соль a {}, соль b {}", hex(&salt_a), hex(&salt_b));
    println!("[relay] TUN {}, UDP :{bind_port} -> {peer}", tun.name());

    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(Counters::default());

    let (t1, s1, stop1, c1) = (
        Arc::clone(&tun),
        Arc::clone(&socket),
        Arc::clone(&stop),
        Arc::clone(&counters),
    );
    let out_handle = std::thread::spawn(move || {
        let r = pump_out(&t1, &s1, peer, &mut tx, &stop1, &c1);
        stop1.store(true, Ordering::Relaxed);
        r
    });

    let (t2, s2, stop2, c2) = (
        Arc::clone(&tun),
        Arc::clone(&socket),
        Arc::clone(&stop),
        Arc::clone(&counters),
    );
    let in_handle = std::thread::spawn(move || {
        let r = pump_in(&t2, &s2, &mut rx, &stop2, &c2);
        stop2.store(true, Ordering::Relaxed);
        r
    });

    let mut failure = None;
    for (name, h) in [("out", out_handle), ("in", in_handle)] {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => failure = Some(format!("{name}: {e}")),
            Err(_) => failure = Some(format!("{name}: поток упал")),
        }
    }

    stop.store(true, Ordering::Relaxed);
    println!(
        "[relay] итог: зашифровано {}, расшифровано {}, отброшено {}, байт {}",
        counters.encrypted.load(Ordering::Relaxed),
        counters.decrypted.load(Ordering::Relaxed),
        counters.rejected.load(Ordering::Relaxed),
        counters.bytes.load(Ordering::Relaxed)
    );

    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Тип возврата `!` обязателен: иначе замыкание выводится как `()`
    // и не годится в позиции значения внутри match.
    let usage = || -> ! {
        eprintln!("использование:");
        eprintln!("  relay <bind-port> <peer:port> <psk-hex> <a|b> [флаги]");
        eprintln!();
        eprintln!("флаги:");
        eprintln!("  --pad               включить padding по size-классам");
        eprintln!("  --aead chacha|gcm   примитив (по умолчанию по железу)");
        eprintln!("  --salt-a <hex16>    соль для nonce стороны a");
        eprintln!("  --salt-b <hex16>    соль для nonce стороны b");
        eprintln!();
        eprintln!("Без --salt-* соли случайны и печатаются. Второй запуск с");
        eprintln!("тем же PSK обязан использовать НОВУЮ соль, иначе ключ,");
        eprintln!("соль и счётчик совпадут и nonce повторится.");
        std::process::exit(2);
    };

    if args.len() < 5 {
        usage();
    }

    let bind_port: u16 = match args[1].parse() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("порт не число: {}", args[1]);
            usage();
        }
    };
    let peer: SocketAddr = match args[2].parse() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("адрес узла не разобран: {}", args[2]);
            usage();
        }
    };
    let psk = match from_hex(&args[3]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("PSK: {e}");
            usage();
        }
    };
    if psk.len() < 32 {
        eprintln!(
            "PSK должен быть не короче 32 байт, получили {}. Короткий секрет не даёт стойкости.",
            psk.len()
        );
        std::process::exit(2);
    }
    let side = match Side::parse(&args[4]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            usage();
        }
    };
    let padding = args.iter().any(|a| a == "--pad");

    // AEAD по умолчанию выбирается по железу каждой стороны. На
    // гетерогенных пирах (ARM без AES ↔ x86 с AES) стороны выберут
    // разное и не поймут друг друга, поэтому примитив задаётся явно.
    // Согласование примитива — задача handshake (этап 4).
    let aead = match flag_value(&args, "--aead") {
        None => wirelite_crypto::aead::default_aead(),
        Some("chacha") => wirelite_crypto::aead::AeadKind::ChaCha20Poly1305,
        Some("gcm") => wirelite_crypto::aead::AeadKind::Aes256Gcm,
        Some(v) => {
            eprintln!("--aead: ожидается chacha или gcm, получили {v:?}");
            usage();
        }
    };

    let salt_a = match flag_value(&args, "--salt-a") {
        Some(v) => match parse_salt(v) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("--salt-a: {e}");
                std::process::exit(2);
            }
        },
        None => random_salt(),
    };
    let salt_b = match flag_value(&args, "--salt-b") {
        Some(v) => match parse_salt(v) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("--salt-b: {e}");
                std::process::exit(2);
            }
        },
        None => random_salt(),
    };

    match run(
        &psk,
        Config {
            bind_port,
            peer,
            side,
            padding,
            salt_a,
            salt_b,
            aead,
        },
    ) {
        Ok(()) => println!("[relay] остановлен"),
        Err(e) => {
            eprintln!("[relay] ошибка: {e}");
            std::process::exit(1);
        }
    }
    let _ = std::io::stdout().flush();
}

/// Значение флага вида `--имя значение`.
fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).map(|s| s.as_str())
}

/// Разбирает соль: ровно 8 байт в hex.
fn parse_salt(s: &str) -> Result<[u8; 8], String> {
    let v = from_hex(s)?;
    if v.len() != 8 {
        return Err(format!(
            "соль должна быть 8 байт (16 hex-символов), получили {}",
            v.len()
        ));
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Печатает байты как hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
