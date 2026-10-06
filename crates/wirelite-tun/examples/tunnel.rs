//! Датапайн без шифрования: TUN ↔ UDP.
//!
//! Этап 1 плана [`docs/ROADMAP.md`](../../docs/ROADMAP.md). Здесь
//! **нет криптографии** — намеренно. Смысл этапа: убедиться, что путь
//! «пакет из TUN → UDP → UDP → TUN» работает, прежде чем добавлять
//! слои поверх. Шифрование без работающего транспорта проверять нечем.
//!
//! # Направления потока
//!
//! Здесь легко перепутать направление, поэтому фиксируем явно:
//!
//! - `read` из TUN — пакет, который ядро хочет **отправить в туннель**.
//! - `write` в TUN — пакет, который пришёл **из туннеля** в ядро.
//!
//! Значит датапайн — это ровно два преобразования:
//!
//! ```text
//! tun_read  ->  udp_send
//! udp_recv  ->  tun_write
//! ```
//!
//! # Запуск
//!
//! Нужен root: `/dev/net/tun` и настройка интерфейса. Два экземпляра
//! в разных сетевых пространствах имён, иначе ядро не будет
//! маршрутизировать пакеты между интерфейсами.
//!
//! ```text
//! # сторона B — принимает и пишет в свой TUN
//! cargo run --release --example tunnel -- listen 51820
//!
//! # сторона A — читает свой TUN и шлёт на B
//! cargo run --release --example tunnel -- relay 51821 127.0.0.1:51820
//! ```
//!
//! # Что проверяет этот пример
//!
//! - `TunDevice::write_packet` доставляет пакет в сетевой стек ядра.
//! - `TunDevice::read_packet` возвращает пакет целиком, без усечения
//!   и без лишнего 4-байтового заголовка.
//! - Данные не искажаются по пути.
//!
//! Чего пример **не** делает: не назначает адреса и маршруты. Это
//! делает внешняя настройка через утилиту `ip`: `ip netns add`, `ip addr
//! add`, `ip link set`. Схема проверена на VPS и описана в
//! `notes/wg-data-plane.md`, раздел «Петля маршрутизации в схеме
//! адресации». Отдельного скрипта в репозитории пока нет.

use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wirelite_tun::{TunDevice, TunError, MAX_PACKET};

/// Сколько ждать данных в TUN перед повторной проверкой флагов остановки.
const TUN_POLL: Duration = Duration::from_millis(100);
/// Сколько ждать UDP-датаграммы.
const UDP_READ_TIMEOUT: Duration = Duration::from_millis(500);
/// Сколько ждать места в сокете на отправку.
const UDP_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Счётчик пакетов в одну сторону. Только для вывода в лог.
#[derive(Default)]
struct Counters {
    tun_to_udp: AtomicU64,
    udp_to_tun: AtomicU64,
}

/// Отправляет пакеты из TUN в UDP-сокет, пока не установлен `stop`.
///
/// Отдельная функция, а не тело потока, чтобы ошибки читались
/// однозначно: `Err` означает, что это направление больше работать не
/// может, и релей должен остановиться целиком.
fn pump_tun_to_udp(
    tun: &TunDevice,
    socket: &UdpSocket,
    peer: SocketAddr,
    stop: &AtomicBool,
    counters: &Counters,
) -> Result<(), String> {
    let mut buf = vec![0u8; MAX_PACKET];
    while !stop.load(Ordering::Relaxed) {
        // Дескриптор неблокирующий, поэтому отсутствие данных — это
        // `WouldBlock`, а не ошибка и не таймаут.
        match tun.read_packet(&mut buf) {
            Ok(n) => {
                let packet = &buf[..n];
                match socket.send_to(packet, peer) {
                    Ok(_) => {
                        let c = counters.tun_to_udp.fetch_add(1, Ordering::Relaxed) + 1;
                        println!("[tun->udp] {n} байт в {peer} (всего {c})");
                    }
                    Err(e) => {
                        // Пакет уже прочитан из TUN, поэтому он потерян.
                        // Молчать об этом нельзя: счётчик TUN покажет
                        // расхождение, но не покажет, куда делся пакет.
                        return Err(format!(
                            "UDP не принял пакет ({n} байт), пакет потерян: {e}"
                        ));
                    }
                }
            }
            Err(TunError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(TUN_POLL);
            }
            Err(e) => return Err(format!("чтение из TUN: {e}")),
        }
    }
    Ok(())
}

/// Принимает UDP-датаграммы и кладёт их в TUN.
fn pump_udp_to_tun(
    tun: &TunDevice,
    socket: &UdpSocket,
    stop: &AtomicBool,
    counters: &Counters,
) -> Result<(), String> {
    let mut buf = vec![0u8; MAX_PACKET];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                // Пакет из туннеля: отдаём его сетевому стеку ядра.
                match tun.write_packet(&buf[..n]) {
                    Ok(()) => {
                        let c = counters.udp_to_tun.fetch_add(1, Ordering::Relaxed) + 1;
                        println!(
                            "[udp->tun] {n} байт от {from} в {} (всего {c})",
                            tun.name()
                        );
                    }
                    Err(e) => return Err(format!("запись в TUN: {e}")),
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // Таймаут — обычный повод проверить флаг остановки.
            }
            Err(e) => return Err(format!("UDP recv: {e}")),
        }
    }
    Ok(())
}

/// Запускает релей. `peer` — `None`, если мы только слушаем.
fn run(bind_port: u16, peer: Option<SocketAddr>) -> Result<(), String> {
    let tun = Arc::new(TunDevice::open("").map_err(|e| format!("TUN: {e}"))?);
    println!("[relay] TUN открыт: {}", tun.name());

    let socket = Arc::new(
        UdpSocket::bind(("0.0.0.0", bind_port)).map_err(|e| format!("bind: {e}"))?,
    );
    socket
        .set_read_timeout(Some(UDP_READ_TIMEOUT))
        .map_err(|e| format!("read timeout: {e}"))?;
    // Отправка не должна блокировать: иначе забитый сокет остановит
    // чтение из TUN и пакеты будут теряться в буфере ядра.
    socket
        .set_write_timeout(Some(UDP_WRITE_TIMEOUT))
        .map_err(|e| format!("write timeout: {e}"))?;
    println!(
        "[relay] UDP :{bind_port} -> {}",
        peer.map(|p| p.to_string())
            .unwrap_or_else(|| "(только приём)".to_string())
    );

    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(Counters::default());

    let mut handles = Vec::new();

    // Исходящее направление требует адреса узла; без него работает
    // только приём, и это нормальный режим для клиента.
    if let Some(peer) = peer {
        let (t, s, stop2, c2) = (
            Arc::clone(&tun),
            Arc::clone(&socket),
            Arc::clone(&stop),
            Arc::clone(&counters),
        );
        handles.push((
            "tun->udp".to_string(),
            std::thread::spawn(move || {
                let r = pump_tun_to_udp(&t, &s, peer, &stop2, &c2);
                // Любой исход, включая Ok: это направление закончилось,
                // значит релею пора останавливаться.
                stop2.store(true, Ordering::Relaxed);
                r
            }),
        ));
    }

    let (t, s, stop2, c2) = (
        Arc::clone(&tun),
        Arc::clone(&socket),
        Arc::clone(&stop),
        Arc::clone(&counters),
    );
    handles.push((
        "udp->tun".to_string(),
        std::thread::spawn(move || {
            let r = pump_udp_to_tun(&t, &s, &stop2, &c2);
            stop2.store(true, Ordering::Relaxed);
            r
        }),
    ));

    // Ждём завершения любого направления: первая ошибка останавливает
    // всё, иначе релей может висеть на одной мёртвой половине.
    let mut failure = None;
    for (name, h) in handles {
        match h.join() {
            Ok(Ok(())) => println!("[{name}] направление завершено"),
            Ok(Err(e)) => failure = Some(format!("{name}: {e}")),
            Err(_) => failure = Some(format!("{name}: поток упал")),
        }
    }

    println!(
        "[relay] итог: tun->udp {}, udp->tun {}",
        counters.tun_to_udp.load(Ordering::Relaxed),
        counters.udp_to_tun.load(Ordering::Relaxed)
    );

    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match (args.get(1).map(String::as_str), args.get(2)) {
        // listen <port> — только приём
        (Some("listen"), Some(port)) => match port.parse() {
            Ok(p) => run(p, None),
            Err(_) => Err(format!("порт не число: {port}")),
        },
        // relay <bind-port> <peer:port>
        (Some("relay"), Some(bind)) => {
            let port = match bind.parse() {
                Ok(p) => p,
                Err(_) => fail(format!("порт не число: {bind}")),
            };
            match args.get(3) {
                Some(peer) => match peer.parse() {
                    Ok(p) => run(port, Some(p)),
                    Err(_) => fail(format!("адрес узла не разобран: {peer}")),
                },
                None => fail("relay требует адрес узла: relay <bind-port> <peer:port>".into()),
            }
        }
        _ => {
            eprintln!("использование:");
            eprintln!("  tunnel listen <bind-port>");
            eprintln!("  tunnel relay <bind-port> <peer:port>");
            std::process::exit(2);
        }
    };

    match result {
        Ok(()) => println!("[relay] остановлен"),
        Err(e) => {
            eprintln!("[relay] ошибка: {e}");
            std::process::exit(1);
        }
    }
    let _ = std::io::stdout().flush();
}

/// Печатает ошибку и завершает процесс с кодом 2 (неверный запуск).
fn fail(msg: String) -> ! {
    eprintln!("[relay] {msg}");
    let _ = std::io::stderr().flush();
    std::process::exit(2);
}
