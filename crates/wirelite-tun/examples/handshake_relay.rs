//! Полный туннель с хендшейком: TUN ↔ UDP ↔ 2-DH ↔ AEAD ↔ TUN.
//!
//! Этап 4 плана [`docs/ROADMAP.md`](../../docs/ROADMAP.md). В отличие от
//! `relay` (этап 2, общий секрет из аргументов), здесь ключи согласуются
//! обменом Init/Response по [`wirelite-handshake`](../../crates/wirelite-handshake):
//! никакой PSK, статические ключи X25519, mac1, ретрансляции с
//! рандомизированными таймерами, при `--under-load` — cookie.
//!
//! # Что здесь НЕ настоящий WireLite
//!
//! - Статический ключ задаётся флагом `--secret` (hex) или создаётся
//!   случайным и печатается. В бою он приходит из конфига (этап 5).
//! - Rekey не выполняется: `needs_rekey` пока не опрашивается, сессия
//!   живёт до исчерпания счётчика или остановки процесса.
//! - Один клиент на сервер: новый хендшейк заменит сессии (мультипир —
//!   задача демона).
//!
//! # Keepalive и роуминг
//!
//! Пустой пакет (32 байта на проводе) уходит каждые `keepalive_ms`
//! простоев TUN. Побочный эффект — этап 3: переехавший клиент своим
//! keepalive обновляет адрес пира на сервере, ответы возвращяются на
//! новый адрес без разрыва.
//!
//! # Запуск (на Linux-стенде, TUN настраивается снаружи)
//!
//! ```text
//! # сервер: печатает свой публичный ключ
//! cargo run --release --example handshake_relay -- server 51820
//!
//! # клиент
//! cargo run --release --example handshake_relay -- \
//!     client 10.90.0.1:51820 --server-key <hex64>
//! ```
//!
//! После поднятия TUN-интерфейсов (addr → up → route, см.
//! notes/roam-test-wire.md о порядке) туннель гоняет трафик.

use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wirelite_crypto::aead::default_aead;
use wirelite_crypto::dh::{generate_keypair, public_key, StaticSecret};
use wirelite_crypto::OsRng;
use wirelite_handshake::cookie::CookieChecker;
use wirelite_handshake::driver::{DriverState, InitiatorDriver};
use wirelite_handshake::{HandshakeError, Responder, TransportKeys};
use wirelite_proto::timers::SessionTimers;
use wirelite_session::{BatchBuffer, SealError, Session, SessionIds};
use wirelite_tun::{TunDevice, TunError, MAX_PACKET};

/// Тот же порог, что у `relay`: 1420 + 16 + 16 = 1452 < 1500.
const TUNNEL_MTU: u16 = 1420;

const TUN_POLL: Duration = Duration::from_millis(20);
const UDP_READ_TIMEOUT: Duration = Duration::from_millis(100);
const UDP_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Пауза приёма в фазе хендшейка: меньше интервала retry, чтобы
/// ретрансляция уходила вовремя.
const HS_POLL: Duration = Duration::from_millis(50);

#[derive(Default)]
struct Counters {
    encrypted: AtomicU64,
    decrypted: AtomicU64,
    rejected: AtomicU64,
    junk: AtomicU64,
    truncated: AtomicU64,
    roamed: AtomicU64,
    keepalives: AtomicU64,
    bytes: AtomicU64,
}

/// Статический ключ из hex. Случайный ключ генерирует вызывающий:
/// путь один — `load_secret(h).unwrap_or_else(|_| generate_keypair().0)`.
fn load_secret(hex: &str) -> Result<StaticSecret, String> {
    let v = from_hex(hex)?;
    if v.len() != 32 {
        return Err(format!("--secret: 32 байта (64 hex), получили {}", v.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&v);
    Ok(StaticSecret::from(arr))
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(format!("hex нечётной длины: {}", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("не hex: {:?}", &s[i..i + 2]))
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Часы хендшейка: монотонные миллисекунды.
fn now_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

/// Timestamp для Init: наносекунды от эпохи Unix.
///
/// Настенные часы растут между запусками, что и требует ответчик;
/// монотонность внутри одного обмена обеспечивает драйвер.
fn wall_ts_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Клиентская фаза хендшейка: Init → (CookieReply)? → Response.
fn client_handshake(
    socket: &UdpSocket,
    server: SocketAddr,
    mut driver: InitiatorDriver,
    verbose: bool,
) -> Result<TransportKeys, String> {
    let start = Instant::now();
    let mut buf = vec![0u8; 1024];

    let init = driver
        .start(now_ms(start))
        .map_err(|e| format!("start: {e}"))?;
    socket
        .send_to(&init, server)
        .map_err(|e| format!("UDP send: {e}"))?;

    loop {
        match socket.recv_from(&mut buf) {
            // Длина до чтения байта типа: пустая датаграмма валидна
            // для UDP и не должна паниковать клиент.
            Ok((n, from)) if n >= 1 && from.ip() == server.ip() => match buf[0] {
                wirelite_handshake::MSG_TYPE_RESPONSE => {
                    let keys = driver
                        .handle_response(&buf[..n], now_ms(start))
                        .map_err(|e| format!("Response отвергнут: {e}"))?;
                    if verbose {
                        println!(
                            "[hs] Established: индексы {:#x}/{:#x}, AEAD {}",
                            keys.local_idx,
                            keys.peer_idx,
                            keys.aead.name()
                        );
                    }
                    return Ok(keys);
                }
                3 => {
                    driver
                        .on_cookie_reply(&buf[..n])
                        .map_err(|e| format!("CookieReply: {e}"))?;
                    if verbose {
                        println!("[hs] CookieReply принят, повтор с mac2");
                    }
                }
                other => {
                    return Err(format!("неожиданный тип сообщения {other} от {from}"));
                }
            },
            Ok((_, _)) => continue, // чужой источник — фон
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // Тишина: возможно, пора ретранслировать.
            }
            Err(e) => return Err(format!("UDP recv: {e}")),
        }

        match driver.on_timeout(now_ms(start)) {
            Ok(Some(reinit)) => {
                socket
                    .send_to(&reinit, server)
                    .map_err(|e| format!("UDP send: {e}"))?;
                if verbose {
                    println!("[hs] ретрансляция Init ({} байт)", reinit.len());
                }
            }
            Ok(None) => {
                if driver.state() == DriverState::Expired {
                    return Err("хендшейк не удался: бюджет попыток исчерпан".into());
                }
            }
            Err(e) => return Err(format!("on_timeout: {e}")),
        }
    }
}

/// Серверная фаза: ждём Init, отвечаем Response, отдаём ключи.
///
/// Ни одна ошибка входа не завершает сервер: короткая датаграмма,
/// плохой mac2, replay — фон, а не сбой. Возвращается только по
/// успешному обмену.
fn server_handshake(
    socket: &UdpSocket,
    static_secret: &StaticSecret,
    under_load: bool,
    allowed_peers: Option<std::collections::HashSet<[u8; 32]>>,
    verbose: bool,
) -> Result<(TransportKeys, SocketAddr), String> {
    let mut responder = Responder::new(StaticSecret::from(static_secret.to_bytes()));
    if let Some(peers) = allowed_peers {
        responder.set_allowed_peers(peers);
    }
    let checker = CookieChecker::new(responder.public_key());
    let mut buf = vec![0u8; 1024];

    loop {
        let (n, from) = socket
            .recv_from(&mut buf)
            .map_err(|e| format!("UDP recv: {e}"))?;
        // Длина ДО чтения байта типа: нулевая датаграмма валидна для
        // UDP, и buf[0] на пустом буфере — паника сервера.
        if n < 1 || buf[0] != wirelite_handshake::MSG_TYPE_INIT {
            counters_note_junk(verbose, n, from);
            continue;
        }

        // Под нагрузкой Init без mac2 не тратит ни одного X25519.
        let pending = if under_load && n == wirelite_handshake::INIT_LEN {
            let sender_idx = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            let reply = checker
                .create_reply(&buf[..n], sender_idx, &from)
                .map_err(|e| format!("cookie reply: {e}"))?;
            socket
                .send_to(&reply, from)
                .map_err(|e| format!("UDP send: {e}"))?;
            if verbose {
                println!("[hs] Init без mac2 от {from}: отправлен CookieReply");
            }
            continue;
        } else if under_load {
            match responder.accept_init_checked(&buf[..n], &checker, &from) {
                Ok(p) => p,
                Err(e) => {
                    // Плохой mac2 — ожидаемое поведение под флудом,
                    // а не повод умирать.
                    if verbose {
                        println!("[hs] Init с mac2 отвергнут ({e}), молчим");
                    }
                    continue;
                }
            }
        } else {
            match responder.accept_init(&buf[..n]) {
                Ok(p) => p,
                Err(HandshakeError::Replay) => {
                    if verbose {
                        println!("[hs] повторный Init от {from} — replay, молчим");
                    }
                    continue;
                }
                Err(e) => {
                    if verbose {
                        println!("[hs] Init отвергнут ({e}), молчим");
                    }
                    continue;
                }
            }
        };

        // Локальный индекс сессии сервера — случайный.
        let mut idx_bytes = [0u8; 4];
        OsRng::fill(&mut idx_bytes);
        let local_idx = u32::from_le_bytes(idx_bytes);

        let (resp_msg, keys) = responder
            .create_response(pending, local_idx)
            .map_err(|e| format!("response: {e}"))?;
        socket
            .send_to(&resp_msg, from)
            .map_err(|e| format!("UDP send: {e}"))?;
        if verbose {
            println!(
                "[hs] Response отправлен {from}: индексы {:#x}/{:#x}",
                keys.local_idx, keys.peer_idx
            );
        }
        return Ok((keys, from));
    }
}

fn counters_note_junk(verbose: bool, n: usize, from: SocketAddr) {
    if verbose {
        println!("[hs] мусор {n} байт от {from}, молчим");
    }
}

/// Читает TUN, шифрует, отправляет; в простое шлёт keepalive.
// Восемь аргументов — потоковая накачка, каждый параметр свой источник
// (устройство, сокет, адрес, сессия, флаги, счётчики); пример, не API.
#[allow(clippy::too_many_arguments)]
fn pump_out(
    tun: &TunDevice,
    socket: &UdpSocket,
    peer: &Mutex<SocketAddr>,
    session: &mut Session,
    stop: &AtomicBool,
    counters: &Counters,
    verbose: bool,
    keepalive_ms: u32,
) -> Result<(), String> {
    let mut batch = BatchBuffer::default();
    let mut plain = vec![0u8; MAX_PACKET];
    let mut last_traffic = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        let n = match tun.read_packet(&mut plain) {
            Ok(n) => n,
            Err(TunError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // Простой: если пора — keepalive. Пустой пейлоад —
                // это и есть keepalive-пакет WireGuard-семантики.
                if last_traffic.elapsed() >= Duration::from_millis(keepalive_ms as u64) {
                    batch.flush();
                    session
                        .seal_into(b"", &mut batch)
                        .map_err(|e| format!("keepalive seal: {e}"))?;
                    let dst = *peer.lock().map_err(|_| "lock отравлен")?;
                    socket
                        .send_to(&batch.ready()[0], dst)
                        .map_err(|e| format!("UDP send: {e}"))?;
                    counters.keepalives.fetch_add(1, Ordering::Relaxed);
                    last_traffic = Instant::now();
                    if verbose {
                        println!("[out] keepalive -> {dst}");
                    }
                } else {
                    std::thread::sleep(TUN_POLL);
                }
                continue;
            }
            Err(e) => return Err(format!("чтение из TUN: {e}")),
        };

        if n > TUNNEL_MTU as usize {
            counters.rejected.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        batch.flush();
        session
            .seal_into(&plain[..n], &mut batch)
            .map_err(|e| format!("seal: {e}"))?;
        let dst = *peer.lock().map_err(|_| "lock отравлен")?;
        socket
            .send_to(&batch.ready()[0], dst)
            .map_err(|e| format!("UDP send: {e}"))?;
        counters.encrypted.fetch_add(1, Ordering::Relaxed);
        counters.bytes.fetch_add(n as u64, Ordering::Relaxed);
        last_traffic = Instant::now();
    }
    Ok(())
}

/// Принимает UDP, расшифровывает, пишет в TUN. Пустой пейлоад — keepalive.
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

        if n >= MAX_PACKET {
            counters.truncated.fetch_add(1, Ordering::Relaxed);
        }
        buf.truncate(n);

        let opened = match session.open(&mut buf) {
            Ok((counter, payload)) => {
                counters.decrypted.fetch_add(1, Ordering::Relaxed);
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
                if verbose {
                    println!("[in] OK {n} байт от {from}: счётчик {counter}");
                }
                payload
            }
            Err(SealError::AuthFailed) => {
                counters.rejected.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(SealError::TooShort) => {
                counters.junk.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(e @ (SealError::PayloadTooLarge { .. } | SealError::CounterExhausted)) => {
                return Err(format!("невозможная ошибка приёма: {e}"));
            }
        };

        // Keepalive: пустой пейлоад в TUN не пишем — запись нуля байт
        // в TUN-дескриптор не имеет смысла и на некоторых ядрах шумит.
        if opened.is_empty() {
            continue;
        }
        if let Err(e) = tun.write_packet(opened) {
            return Err(format!("запись в TUN: {e}"));
        }
    }
    Ok(())
}

/// Общий датапайн после хендшейка: обе роли делают одно и то же.
// Аргументы — полный контекст датапайна; пример, не библиотечный API.
#[allow(clippy::too_many_arguments)]
fn run_data_plane(
    tun: Arc<TunDevice>,
    socket: Arc<UdpSocket>,
    keys: &TransportKeys,
    initial_peer: SocketAddr,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    verbose: bool,
    keepalive_ms: u32,
    padding: bool,
) -> Result<(), String> {
    // Две сессии, как в `relay`: у каждой свой счётчик и окно.
    // tx шифрует своим ключом отправки, rx расшифровывает ключом приёма.
    let seed = {
        let mut s = [0u8; 32];
        OsRng::fill(&mut s);
        s
    };
    let ids = SessionIds {
        local: keys.local_idx,
        peer: keys.peer_idx,
    };
    let mut tx = Session::with_aead(
        &keys.sending,
        &keys.sending,
        keys.sending_salt,
        seed,
        padding,
        TUNNEL_MTU,
        keys.aead,
        ids,
    );
    let mut rx = Session::with_aead(
        &keys.receiving,
        &keys.receiving,
        keys.receiving_salt,
        seed,
        padding,
        TUNNEL_MTU,
        keys.aead,
        ids,
    );

    let peer_addr = Arc::new(Mutex::new(initial_peer));

    let (t1, s1, a1, stop1, c1) = (
        Arc::clone(&tun),
        Arc::clone(&socket),
        Arc::clone(&peer_addr),
        Arc::clone(&stop),
        Arc::clone(&counters),
    );
    let out_handle = std::thread::spawn(move || {
        let r = pump_out(&t1, &s1, &a1, &mut tx, &stop1, &c1, verbose, keepalive_ms);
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

    println!(
        "[итог] зашифровано {}, расшифровано {}, keepalive {}, отброшено {}, мусора {}, роумингов {}",
        counters.encrypted.load(Ordering::Relaxed),
        counters.decrypted.load(Ordering::Relaxed),
        counters.keepalives.load(Ordering::Relaxed),
        counters.rejected.load(Ordering::Relaxed),
        counters.junk.load(Ordering::Relaxed),
        counters.roamed.load(Ordering::Relaxed)
    );

    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = || -> ! {
        eprintln!("использование:");
        eprintln!("  handshake_relay server <bind-port> [флаги]");
        eprintln!("  handshake_relay client <server-addr:port> --server-key <hex64> [флаги]");
        eprintln!();
        eprintln!("флаги:");
        eprintln!(
            "  --secret <hex64>     статический приватный ключ (иначе случайный, печатается)"
        );
        eprintln!("  --server-key <hex64> публичный ключ сервера (только клиент, обязателен)");
        eprintln!("  --under-load         сервер: требовать mac2, без него CookieReply");
        eprintln!("  --pad                padding по size-классам");
        eprintln!("  --verbose            печатать каждый пакет");
        std::process::exit(2);
    };

    if args.len() < 3 {
        usage();
    }
    let role = args[1].as_str();
    let target = args[2].clone();
    let verbose = args.iter().any(|a| a == "--verbose");
    let under_load = args.iter().any(|a| a == "--under-load");
    let padding = args.iter().any(|a| a == "--pad");

    let secret = match flag_value(&args, "--secret") {
        Some(h) => match load_secret(h) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("--secret: {e}");
                usage();
            }
        },
        None => generate_keypair().0,
    };
    let my_public = public_key(&secret);

    let (bind_port, server_addr): (u16, Option<SocketAddr>) = match role {
        "server" => match target.parse::<u16>() {
            Ok(p) => (p, None),
            Err(_) => {
                eprintln!("порт не число: {target}");
                usage();
            }
        },
        "client" => {
            let addr: SocketAddr = match target.parse() {
                Ok(a) => a,
                Err(_) => {
                    eprintln!("адрес сервера не разобран: {target}");
                    usage();
                }
            };
            (0, Some(addr))
        }
        other => {
            eprintln!("роль должна быть server или client, получили {other:?}");
            usage();
        }
    };

    let socket = match UdpSocket::bind(("0.0.0.0", bind_port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bind: {e}");
            std::process::exit(1);
        }
    };
    socket
        .set_read_timeout(Some(HS_POLL))
        .map_err(|e| eprintln!("read timeout: {e}"))
        .unwrap();
    socket
        .set_write_timeout(Some(UDP_WRITE_TIMEOUT))
        .map_err(|e| eprintln!("write timeout: {e}"))
        .unwrap();

    println!("[hs] роль {role}, публичный ключ {}", hex(&my_public));

    let tun = Arc::new(match TunDevice::open("") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("TUN: {e}");
            std::process::exit(1);
        }
    });

    let counters = Arc::new(Counters::default());
    let stop = Arc::new(AtomicBool::new(false));

    let (keys, peer) = match role {
        "server" => {
            println!("[hs] слушаю :{bind_port}, жду Init (under-load: {under_load})");
            socket
                .set_read_timeout(Some(Duration::from_secs(3600)))
                .map_err(|e| eprintln!("{e}"))
                .unwrap();
            // Allowlist пиров: без него любой, кто знает наш публичный
            // ключ, получает Response и расходует X25519.
            let allowed = match flag_value(&args, "--peer-key") {
                Some(h) => match from_hex(h) {
                    Ok(v) if v.len() == 32 => {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&v);
                        let mut set = std::collections::HashSet::new();
                        set.insert(a);
                        Some(set)
                    }
                    Ok(v) => {
                        eprintln!("--peer-key: 32 байта, получили {}", v.len());
                        usage();
                    }
                    Err(e) => {
                        eprintln!("--peer-key: {e}");
                        usage();
                    }
                },
                None => None,
            };
            match server_handshake(&socket, &secret, under_load, allowed, verbose) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[hs] {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            let server_pub = match flag_value(&args, "--server-key") {
                Some(h) => match from_hex(h) {
                    Ok(v) if v.len() == 32 => {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&v);
                        a
                    }
                    Ok(v) => {
                        eprintln!("--server-key: 32 байта, получили {}", v.len());
                        usage();
                    }
                    Err(e) => {
                        eprintln!("--server-key: {e}");
                        usage();
                    }
                },
                None => {
                    eprintln!("клиенту нужен --server-key <hex64>");
                    usage();
                }
            };
            let server = server_addr.expect("client has server addr");
            println!("[hs] подключаюсь к {server}");
            socket
                .set_read_timeout(Some(HS_POLL))
                .map_err(|e| eprintln!("{e}"))
                .unwrap();

            let timers = SessionTimers::from_seed(&{
                let mut s = [0u8; 32];
                OsRng::fill(&mut s);
                s
            });
            let mut idx_bytes = [0u8; 4];
            OsRng::fill(&mut idx_bytes);
            let driver = InitiatorDriver::new(
                StaticSecret::from(secret.to_bytes()),
                server_pub,
                u32::from_le_bytes(idx_bytes),
                default_aead(),
                timers,
                wall_ts_nanos(),
            );
            match client_handshake(&socket, server, driver, verbose) {
                Ok(keys) => (keys, server),
                Err(e) => {
                    eprintln!("[hs] {e}");
                    std::process::exit(1);
                }
            }
        }
    };

    println!(
        "[hs] сессия поднята: AEAD {}, TUN {}",
        keys.aead.name(),
        tun.name()
    );

    // Датапайн: таймаут приёма меняется с хендшейкового на рабочий.
    socket
        .set_read_timeout(Some(UDP_READ_TIMEOUT))
        .map_err(|e| eprintln!("{e}"))
        .unwrap();

    let keepalive_ms = SessionTimers::from_seed(&{
        let mut s = [0u8; 32];
        OsRng::fill(&mut s);
        s
    })
    .keepalive_ms;

    let socket = Arc::new(socket);
    if let Err(e) = run_data_plane(
        Arc::clone(&tun),
        Arc::clone(&socket),
        &keys,
        peer,
        Arc::clone(&counters),
        Arc::clone(&stop),
        verbose,
        keepalive_ms,
        padding,
    ) {
        eprintln!("[ошибка] {e}");
        let _ = std::io::stdout().flush();
        std::process::exit(1);
    }
    let _ = std::io::stdout().flush();
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).map(|s| s.as_str())
}
