//! Зашифрованный датапайн: TUN → AEAD → UDP → AEAD → TUN.
//!
//! Этап 2 плана [`docs/ROADMAP.md`](../../docs/ROADMAP.md). Этап 1
//! доказал, что пакет доходит; здесь он проходит тот же путь, но под
//! AEAD. Ключи общие для обеих сторон: handshake ещё нет (этап 4), и
//! общий секрет задаётся из командной строки.
//!
//! Этап 3 добавил роуминг: сессия адресуется индексом в заголовке
//! пакета, а не адресом отправителя. Ответы уходят на адрес последнего
//! аутентифицированного пакета — смена адреса пира (мобильный клиент,
//! NAT-ребут) не рвёт туннель. Механика проверена тестом
//! `wirelite-session/tests/roaming.rs` на живых сокетах.
//!
//! # Что здесь НЕ настоящий WireLite
//!
//! - Ключ передаётся в аргументах. В бою его даёт handshake, а не
//!   оператор.
//! - Обе стороны доверяют друг другу: любой, кто знает PSK, может
//!   подключиться. Реальный протокол проверяет идентичность.
//! - Соли для nonce и индексы сессий фиксированы и не выводятся
//!   из рукопожатия.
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
//! что и `a`, и расшифровывать не тем: ошибка выглядит как «AEAD
//! не работает», хотя примитив исправен. Поменять местами нужно и соль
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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wirelite_crypto::hash::derive_direction_keys;
use wirelite_crypto::{KEY_LEN, TAG_LEN, TRANSPORT_HEADER_LEN};
use wirelite_session::{BatchBuffer, SealError, Session, SessionIds};
use wirelite_tun::{TunDevice, TunError, MAX_PACKET};

/// Максимальный размер туннельного пакета.
///
/// 1420 — тот же порог, что у WireGuard: 1500 минус 20 байт заголовков
/// IP и UDP, минус запас на вложенный туннель. Важно для MTU: после
/// AEAD пакет вырастет на `TRANSPORT_HEADER_LEN + TAG_LEN` = 32 байт,
/// и 1420 + 32 = 1452 всё ещё помещается в 1500. Если взять MTU 1500,
/// пакет развалится на фрагменты.
const TUNNEL_MTU: u16 = 1420;

/// Сколько ждать данные в TUN перед повторной проверкой флагов остановки.
///
/// Это КОМПРОМИСС, а не решение. Настоящее чтение должно блокироваться в ядре
/// через poll/epoll по un.raw_fd(), но тогда остановка релея потребует
/// события в отдельном сокете либо сигнала: пока этого нет, поток спит.
///
/// Цена компромисса измерима: пакет, пришедший в момент простоя, ждёт до
/// TUN_POLL. Прежние 100 мс выбраны как «дёшево по CPU», а не как «быстро
/// по задержке», и на практике второй критерий важнее: в простое находится
/// релей почти всегда.
const TUN_POLL: Duration = Duration::from_millis(20);
/// Сколько ждать UDP-датаграммы.
const UDP_READ_TIMEOUT: Duration = Duration::from_millis(500);
/// Сколько ждать места в сокете на отправку.
const UDP_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Разбирает hex-строку в массив байт.
fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(format!(
            "hex должен быть чётной длины, получили {}",
            s.len()
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("не hex: {:?}", &s[i..i + 2]))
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
    /// Короткие или иначе негодные датаграммы, отброшенные без попытки
    /// расшифровки. Отдельно от `rejected`, потому что это не подделка,
    /// а просто чужой мусор из интернета: по этой величине видно, как
    /// много сканирования прилетает на порт.
    junk: AtomicU64,
    /// Датаграммы длиной ровно в буфер: признак молчаливого усечения.
    truncated: AtomicU64,
    /// Сколько раз адрес пира переезжал за аутентифицированным трафиком.
    /// Первый пакет счётчиком не считается: старт — не роуминг.
    roamed: AtomicU64,
    bytes: AtomicU64,
}

/// Читает TUN, шифрует, отправляет по UDP.
///
/// Адрес назначения берётся из `peer` ПЕРЕД каждым пакетом, а не один
/// раз на старте: поток приёма двигает этот адрес за роумингом пира,
/// и ответы обязаны уходить туда, где пир сейчас, а не где он был
/// при конфигурации.
///
/// Блокировка на каждый пакет — компромисс примера, а не решение:
/// неоспоримого входа у mutex нет, две горячего пути спорят редко
/// (по одному пакету за отправку/приём). Демон этапа 5 уберёт её,
/// сведя отправку и приём в один event loop.
fn pump_out(
    tun: &TunDevice,
    socket: &UdpSocket,
    peer: &Mutex<SocketAddr>,
    session: &mut Session,
    stop: &AtomicBool,
    counters: &Counters,
    verbose: bool,
) -> Result<(), String> {
    let mut batch = BatchBuffer::default();
    let mut plain = vec![0u8; MAX_PACKET];
    let mut on_wire: Vec<u8> =
        Vec::with_capacity(TUNNEL_MTU as usize + TAG_LEN + TRANSPORT_HEADER_LEN);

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
            if verbose {
                eprintln!("[out] пакет {n} байт больше MTU {TUNNEL_MTU}, отброшен");
            }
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

        let dst = {
            // Короткая блокировка: только чтение адреса, отправка — снаружи.
            let dst = *peer.lock().map_err(|_| "lock отравлен")?;
            dst
        };
        match socket.send_to(&on_wire, dst) {
            Ok(_) => {
                counters.encrypted.fetch_add(1, Ordering::Relaxed);
                counters.bytes.fetch_add(n as u64, Ordering::Relaxed);
                if verbose {
                    let wire = on_wire.len();
                    println!("[out] {n} байт -> {wire} байт на проводе -> {dst}");
                }
            }
            Err(e) => return Err(format!("UDP send: {e}")),
        }
    }
    Ok(())
}

/// Принимает UDP, расшифровывает, пишет в TUN.
///
/// Роуминг (этап 3): адрес отправителя аутентифицированного пакета
/// становится адресом пира. Неаутентифицированный мусор адрес двигать
/// не может — тег не сойдётся, и обновления не будет.
fn pump_in(
    tun: &TunDevice,
    socket: &UdpSocket,
    session: &mut Session,
    peer: &Mutex<SocketAddr>,
    stop: &AtomicBool,
    counters: &Counters,
    verbose: bool,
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

        // Датаграмма длиннее буфера обрезается ядром МОЛЧА: `recv_from`
        // вернёт длину буфера, и битый пакет уйдёт дальше. Длина, равная
        // размеру буфера, — признак обрезания.
        //
        // Печатать каждый пакет здесь нельзя: это горячий путь, и
        // форматирование строки плюс запись в stdout на каждом пакете
        // делают бессмысленным любой замер задержки и расхода CPU.
        if n >= MAX_PACKET {
            counters.truncated.fetch_add(1, Ordering::Relaxed);
            if verbose {
                eprintln!("[in] датаграмма не меньше буфера ({n} байт) — возможно усечение");
            }
        }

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
                counters.decrypted.fetch_add(1, Ordering::Relaxed);
                // Роуминг: пакет аутентифицирован, его источник — новый
                // адрес пира. Обновляем до записи в TUN, чтобы ответ
                // из TUN-очереди уже ушёл по новому адресу.
                {
                    let mut dst = peer.lock().map_err(|_| "lock отравлен")?;
                    if *dst != from {
                        counters.roamed.fetch_add(1, Ordering::Relaxed);
                        if verbose {
                            println!("[in] роуминг пира: {} -> {from}", *dst);
                        }
                        *dst = from;
                    }
                }
                // Лог по пакету только при --verbose: в обычном режиме
                // форматирование строки и запись в stdout на каждом пакете
                // делают любой замер задержки бессмысленным.
                if verbose {
                    println!(
                        "[in] OK {n} байт от {from}: счётчик {counter}, в TUN {} байт",
                        payload.len()
                    );
                }
                payload
            }
            Err(SealError::AuthFailed) => {
                // Подделка, повтор или чужой ключ. Отбрасываем молча:
                // отвечать на неверный пакет значит подтвердить, что
                // ключ найден.
                counters.rejected.fetch_add(1, Ordering::Relaxed);
                if verbose {
                    println!(
                        "[in] REJECT {n} байт от {from}: счётчик {wire_counter:?}, принят до {}",
                        session.recv_max()
                    );
                }
                continue;
            }
            Err(SealError::TooShort) => {
                // Порт UDP открыт в интернет, поэтому в него прилетает чужой
                // мусор: пятибайтовая датаграмма, пакет от сканера, обрывок
                // чужого протокола. Это НЕ ошибка релея.
                //
                // Раньше здесь стоял `return Err`, а `Err` в любом потоке
                // останавливал оба, то есть пятибайтовая посылка из интернета
                // роняла туннель. Отбрасываем молча, как подделку: отвечать на
                // мусор нельзя, а счётчик и так покажет масштаб.
                counters.junk.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Оба варианта возвращает только seal (отправка); на приёмном
            // пути их быть не может. Если оказались — это внутренний баг,
            // а не вражеский трафик, и молча глотать его нельзя.
            Err(e @ (SealError::PayloadTooLarge { .. } | SealError::CounterExhausted)) => {
                return Err(format!("невозможная ошибка приёма: {e}"));
            }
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
/// дело не в числе: соли, индексы и примитив — это свойства сессии,
/// а не разрозненные параметры вызова.
struct Config {
    bind_port: u16,
    peer: SocketAddr,
    side: Side,
    padding: bool,
    salt_a: [u8; 8],
    salt_b: [u8; 8],
    idx_a: u32,
    idx_b: u32,
    aead: wirelite_crypto::aead::AeadKind,
    /// Печатать каждый пакет. По умолчанию выключено.
    verbose: bool,
}

fn run(psk: &[u8], cfg: Config) -> Result<(), String> {
    let Config {
        bind_port,
        peer,
        side,
        padding,
        salt_a,
        salt_b,
        idx_a,
        idx_b,
        aead,
        verbose,
    } = cfg;
    let keys = Keys::derive(psk, side, salt_a, salt_b);

    // Индексы зеркальны, как соли: idx_a — локальный индекс стороны a
    // (пир адресует пакеты стороне a этим числом), idx_b — стороны b.
    // Handshake (этап 4) выдаст их обменом; пока их задают флагами.
    let ids = match side {
        Side::A => SessionIds {
            local: idx_a,
            peer: idx_b,
        },
        Side::B => SessionIds {
            local: idx_b,
            peer: idx_a,
        },
    };

    let tun = Arc::new(TunDevice::open("").map_err(|e| format!("TUN: {e}"))?);
    let socket =
        Arc::new(UdpSocket::bind(("0.0.0.0", bind_port)).map_err(|e| format!("bind: {e}"))?);
    socket
        .set_read_timeout(Some(UDP_READ_TIMEOUT))
        .map_err(|e| format!("read timeout: {e}"))?;
    socket
        .set_write_timeout(Some(UDP_WRITE_TIMEOUT))
        .map_err(|e| format!("write timeout: {e}"))?;

    // Адрес пира — общий для обоих потоков: приём двигает его за
    // роумингом, отправка читает перед каждым пакетом.
    let peer_addr = Arc::new(Mutex::new(peer));

    // Две сессии, а не одна: у каждой направления свой счётчик отправки
    // и своё replay-окно. Одна общая сессия потребовала бы блокировки
    // на каждом пакете — то есть на каждом байте трафика.
    // session_seed строит всю маскировку сессии: JunkPattern, хвост,
    // профиль заголовка, таймеры.
    //
    // Seed обязан быть СЛУЧАЙНЫМ, а не производным от ключа. Ключ
    // детерминированно выведен из PSK, поэтому seed из ключа давал один
    // и тот же рисунок мусора у всех сессий с одинаковым секретом — то
    // ровно та уязвимость, в которой мы обвиняем AmneziaWG за
    // долговременные ключи конфигурации.
    let seed = random_seed();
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
        ids,
    );
    let mut rx = Session::with_aead(
        &keys.recv,
        &keys.recv,
        keys.recv_salt,
        seed,
        padding,
        TUNNEL_MTU,
        aead,
        ids,
    );

    println!(
        "[relay] сторона {side:?}, AEAD {}, MTU {}, паддинг {}",
        tx.aead().name(),
        TUNNEL_MTU,
        if padding { "вкл" } else { "выкл" }
    );
    println!("[relay] соль a {}, соль b {}", hex(&salt_a), hex(&salt_b));
    println!("[relay] индексы: a {idx_a:#x}, b {idx_b:#x}");
    println!("[relay] TUN {}, UDP :{bind_port} -> {peer}", tun.name());

    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(Counters::default());

    let (t1, s1, a1, stop1, c1) = (
        Arc::clone(&tun),
        Arc::clone(&socket),
        Arc::clone(&peer_addr),
        Arc::clone(&stop),
        Arc::clone(&counters),
    );
    let out_handle = std::thread::spawn(move || {
        let r = pump_out(&t1, &s1, &a1, &mut tx, &stop1, &c1, verbose);
        stop1.store(true, Ordering::Relaxed);
        r
    });

    let (t2, s2, a2, stop2, c2) = (
        Arc::clone(&tun),
        Arc::clone(&socket),
        Arc::clone(&peer_addr),
        Arc::clone(&stop),
        Arc::clone(&counters),
    );
    let in_handle = std::thread::spawn(move || {
        let r = pump_in(&t2, &s2, &mut rx, &a2, &stop2, &c2, verbose);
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
    // Итог печатается всегда: это единственный вывод в обычном режиме,
    // и по нему видно и мусор из интернета, и усечения.
    println!(
        "[relay] итог: зашифровано {}, расшифровано {}, отброшено {}, байт {}",
        counters.encrypted.load(Ordering::Relaxed),
        counters.decrypted.load(Ordering::Relaxed),
        counters.rejected.load(Ordering::Relaxed),
        counters.bytes.load(Ordering::Relaxed)
    );
    println!(
        "[relay] мусор из интернета: {}, возможных усечений: {}, роумингов: {}",
        counters.junk.load(Ordering::Relaxed),
        counters.truncated.load(Ordering::Relaxed),
        counters.roamed.load(Ordering::Relaxed)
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
        eprintln!("  --verbose           печатать каждый пакет (мешает замерам)");
        eprintln!("  --aead chacha|gcm   примитив (по умолчанию по железу)");
        eprintln!("  --salt-a <hex16>    соль для nonce стороны a");
        eprintln!("  --salt-b <hex16>    соль для nonce стороны b");
        eprintln!("  --idx-a <u32>       локальный индекс сессии стороны a");
        eprintln!("  --idx-b <u32>       локальный индекс сессии стороны b");
        eprintln!();
        eprintln!("Без --salt-* и --idx-* значения случайны и печатаются. Второй");
        eprintln!("запуск с тем же PSK обязан использовать НОВУЮ соль, иначе ключ,");
        eprintln!("соль и счётчик совпадут и nonce повторится. Индексы обязаны");
        eprintln!("совпадать на обеих сторонах (idx_a одного = idx_a другого).");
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
    let verbose = args.iter().any(|a| a == "--verbose");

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

    // Индексы сессий: без handshake их задаёт оператор, зеркально на
    // обеих сторонах. По умолчанию случайные — запуски обязаны быть
    // самосогласованы, поэтому печатаются.
    let idx_a = match flag_value(&args, "--idx-a") {
        Some(v) => match v.parse::<u32>() {
            Ok(i) => i,
            Err(_) => {
                eprintln!("--idx-a: ожидается u32, получили {v:?}");
                usage();
            }
        },
        None => random_idx(),
    };
    let idx_b = match flag_value(&args, "--idx-b") {
        Some(v) => match v.parse::<u32>() {
            Ok(i) => i,
            Err(_) => {
                eprintln!("--idx-b: ожидается u32, получили {v:?}");
                usage();
            }
        },
        None => random_idx(),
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
            idx_a,
            idx_b,
            aead,
            verbose,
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

/// Случайный индекс сессии.
fn random_idx() -> u32 {
    use rand_core::RngCore;
    wirelite_crypto::OsRng.next_u32()
}

/// Случайный seed сессии для маскировки.
///
/// Случайный, а не производный от ключа: иначе у всех сессий с одним
/// секретом рисунок мусора, хвост и таймеры совпадают, и DPI, увидевший
/// одну сессию, узнаёт все следующие. Это в точности то, в чём мы
/// обвиняем AmneziaWG за per-session конфигурацию.
fn random_seed() -> [u8; 32] {
    use rand_core::RngCore;
    let mut s = [0u8; 32];
    wirelite_crypto::OsRng.fill_bytes(&mut s);
    s
}
