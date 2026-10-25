//! Хендшейк на живых UDP-сокетах (этап 4).
//!
//! Юнит-тесты проверяют математику; здесь — весь путь: Init по UDP,
//! Response обратно, транспортный пакет поверх полученных ключей.
//! Три сценария:
//!
//! 1. **Счастливый путь**: Init → Response → Established → обмен
//!    трафиком через настоящую `Session`.
//! 2. **Потеря Init**: сервер первый Init молча выбрасывает (как
//!    реальная сеть), драйвер ретранслирует по таймеру — обмен
//!    завершается. Часы фальшивые: драйвер чистый, `now_ms` двигает
//!    тест, никаких ожиданий.
//! 3. **Cookie под нагрузкой**: сервер «под нагрузкой» — на Init без
//!    mac2 отвечает CookieReply, и только Init с валидным mac2
//!    доходит до криптографии. Драйвер получает cookie и повторяет.
//!
//! Кросс-платформенный: 127.0.0.1 на Linux и Windows ведёт себя
//! одинаково. Проверка на «настоящем проводе» (два хоста, реальные
//! задержки) — на VPS-стенде.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use wirelite_crypto::aead::AeadKind;
use wirelite_crypto::dh::generate_keypair;
use wirelite_handshake::driver::{DriverState, InitiatorDriver};
use wirelite_handshake::{CookieChecker, Responder};
use wirelite_proto::timers::SessionTimers;
use wirelite_session::{BatchBuffer, Session, SessionIds};

/// Монотонные миллисекунды от старта теста — «часы» драйвера.
struct Clock(Instant);
impl Clock {
    fn new() -> Self {
        Self(Instant::now())
    }
    fn ms(&self) -> u64 {
        self.0.elapsed().as_millis() as u64
    }
}

/// Что делает сервер с первым пришедшим Init.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    /// Обычный ответчик.
    Normal,
    /// Первый Init выбрасывается молча (симуляция потери).
    DropFirstInit,
    /// Под нагрузкой: без mac2 — CookieReply, Init с mac2 — ответ.
    UnderLoad,
}

struct ServerStats {
    inits: AtomicUsize,
    cookie_replies: AtomicUsize,
    responses: AtomicUsize,
}

fn spawn_server(
    sock: UdpSocket,
    r_static: wirelite_crypto::dh::StaticSecret,
    policy: Policy,
    stats: Arc<ServerStats>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut responder = Responder::new(r_static);
        let checker = CookieChecker::new(responder.public_key());
        let mut dropped_first = false;
        let mut buf = [0u8; 2048];
        // Сервер теста живёт не вечно: 2 с без датаграмм — выход,
        // иначе join в тесте зависает навсегда.
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();

        loop {
            let (n, src) = match sock.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(_) => break,
            };
            let msg = &buf[..n];
            match msg.first() {
                Some(&1) => {
                    stats.inits.fetch_add(1, Ordering::Relaxed);
                    if policy == Policy::DropFirstInit && !dropped_first {
                        dropped_first = true;
                        continue; // молча выбрасываем — как потеря в сети
                    }
                    let pending = match policy {
                        Policy::UnderLoad if msg.len() == wirelite_handshake::INIT_LEN => {
                            // Под нагрузкой Init без mac2 не доходит до
                            // криптографии: CookieReply и никакого DH.
                            let sender_idx =
                                u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
                            let reply = checker
                                .create_reply(msg, sender_idx, &src)
                                .expect("cookie reply");
                            stats.cookie_replies.fetch_add(1, Ordering::Relaxed);
                            sock.send_to(&reply, src).expect("send cookie reply");
                            continue;
                        }
                        Policy::UnderLoad => {
                            responder
                                .accept_init_checked(msg, &checker, &src)
                                .expect("Init с mac2 обязан пройти проверку")
                        }
                        _ => responder.accept_init(msg).expect("Init обязан разобраться"),
                    };
                    let local_idx = 0x2000;
                    let (resp_msg, _keys) =
                        responder.create_response(pending, local_idx).expect("response");
                    stats.responses.fetch_add(1, Ordering::Relaxed);
                    sock.send_to(&resp_msg, src).expect("send response");
                }
                _ => break, // транспортный тест здесь не нужен серверу
            }
        }
    })
}

/// Общая часть: клиентский драйвер + сокет, сервер уже слушает.
fn mk_client(r_public: [u8; 32]) -> (InitiatorDriver, UdpSocket) {
    let (i_static, _) = generate_keypair();
    let timers = SessionTimers::from_seed(&[0x77u8; 32]);
    let driver = InitiatorDriver::new(i_static, r_public, 0x1000, AeadKind::ChaCha20Poly1305, timers, 100);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    (driver, sock)
}

fn server_addr(sock: &UdpSocket) -> std::net::SocketAddr {
    sock.local_addr().unwrap()
}

#[test]
fn happy_path_over_udp() {
    let clock = Clock::new();
    let (r_static, r_public) = generate_keypair();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let stats = Arc::new(ServerStats {
        inits: AtomicUsize::new(0),
        cookie_replies: AtomicUsize::new(0),
        responses: AtomicUsize::new(0),
    });
    let handle = spawn_server(server.try_clone().unwrap(), r_static, Policy::Normal, Arc::clone(&stats));

    let (mut driver, client) = mk_client(r_public);
    let addr = server_addr(&server);

    // Init уходит по UDP.
    let init = driver.start(clock.ms()).unwrap();
    client.send_to(&init, addr).unwrap();

    // Response приходит клиенту — слушает клиентский сокет.
    let mut buf = [0u8; 2048];
    let (n, _) = client
        .recv_from(&mut buf)
        .expect("Response обязан прийти на клиентский сокет");
    let keys = driver.handle_response(&buf[..n], clock.ms()).unwrap();
    assert_eq!(driver.state(), DriverState::Established);
    assert_eq!(keys.peer_idx, 0x2000);
    assert_eq!(stats.inits.load(Ordering::Relaxed), 1);
    assert_eq!(stats.responses.load(Ordering::Relaxed), 1);

    // Транспорт поверх ключей хендшейка уходит в тот же сокет.
    // Сквозная проверка Session — в юнит-тесте драйвера и в roaming;
    // здесь достаточно факта: пакет собран и отправлен, сервер его
    // получил и вышел (первый байт не Init — выход по протоколу теста).
    let ids_i = SessionIds {
        local: keys.local_idx,
        peer: keys.peer_idx,
    };
    let mut tx = Session::with_aead(
        &keys.sending,
        &keys.receiving,
        keys.sending_salt,
        [9u8; 32],
        false,
        1440,
        keys.aead,
        ids_i,
    );
    let mut batch = BatchBuffer::default();
    tx.seal_into(b"over the wire", &mut batch).unwrap();
    client.send_to(&batch.ready()[0], addr).unwrap();

    handle.join().unwrap();
}

#[test]
fn lost_init_is_retried_and_handshake_completes() {
    let clock = Clock::new();
    let (r_static, r_public) = generate_keypair();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let stats = Arc::new(ServerStats {
        inits: AtomicUsize::new(0),
        cookie_replies: AtomicUsize::new(0),
        responses: AtomicUsize::new(0),
    });
    let handle = spawn_server(
        server.try_clone().unwrap(),
        r_static,
        Policy::DropFirstInit,
        Arc::clone(&stats),
    );

    let (mut driver, client) = mk_client(r_public);
    let addr = server_addr(&server);

    // Первый Init теряется — сервер его выбрасывает.
    let init = driver.start(clock.ms()).unwrap();
    client.send_to(&init, addr).unwrap();

    // Драйвер по таймеру ретранслирует: фальшивые часы прыгают за
    // интервал повтора, ожидания в тесте нет.
    let timers = SessionTimers::from_seed(&[0x77u8; 32]);
    let retry = timers.handshake_retry_ms as u64;
    let mut buf = [0u8; 2048];
    let mut now = clock.ms();
    let mut keys = None;
    loop {
        now += retry;
        match driver.on_timeout(now).unwrap() {
            Some(reinit) => {
                client.send_to(&reinit, addr).unwrap();
                if let Ok((n, _)) = client.recv_from(&mut buf) {
                    if buf[0] == 2 {
                        keys = Some(driver.handle_response(&buf[..n], now).unwrap());
                        break;
                    }
                }
            }
            None => panic!("драйвер сдался раньше, чем ретрансляция дошла"),
        }
        assert!(driver.state() == DriverState::InitSent);
    }
    let _keys = keys.unwrap();
    assert_eq!(driver.state(), DriverState::Established);
    assert!(
        stats.inits.load(Ordering::Relaxed) >= 2,
        "сервер обязан был увидеть минимум два Init"
    );
    handle.join().unwrap();
}

#[test]
fn under_load_server_demands_cookie() {
    let clock = Clock::new();
    let (r_static, r_public) = generate_keypair();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let stats = Arc::new(ServerStats {
        inits: AtomicUsize::new(0),
        cookie_replies: AtomicUsize::new(0),
        responses: AtomicUsize::new(0),
    });
    let handle = spawn_server(
        server.try_clone().unwrap(),
        r_static,
        Policy::UnderLoad,
        Arc::clone(&stats),
    );

    let (mut driver, client) = mk_client(r_public);
    let addr = server_addr(&server);
    let timers = SessionTimers::from_seed(&[0x77u8; 32]);
    let retry = timers.handshake_retry_ms as u64;
    let mut now = clock.ms();

    // Первый Init без mac2: сервер отвечает CookieReply.
    let init = driver.start(now).unwrap();
    client.send_to(&init, addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = client
        .recv_from(&mut buf)
        .expect("CookieReply обязан прийти на клиентский сокет");
    assert_eq!(buf[0], 3, "под нагрузкой первым приходит CookieReply");
    assert_eq!(stats.cookie_replies.load(Ordering::Relaxed), 1);
    assert!(
        stats.inits.load(Ordering::Relaxed) == 1
            && stats.responses.load(Ordering::Relaxed) == 0,
        "до DH дело не дошло"
    );

    // Драйвер получает cookie и ретранслирует Init уже с mac2 (145 байт).
    driver.on_cookie_reply(&buf[..n]).unwrap();
    now += retry;
    let reinit = driver.on_timeout(now).unwrap().expect("повтор с mac2");
    assert_eq!(
        reinit.len(),
        wirelite_handshake::INIT_LEN_WITH_MAC2,
        "повтор обязан нести mac2"
    );
    client.send_to(&reinit, addr).unwrap();

    let (n, _) = client
        .recv_from(&mut buf)
        .expect("Response обязан прийти на клиентский сокет");
    assert_eq!(buf[0], 2, "Init с mac2 дошёл до криптографии и получил Response");
    let keys = driver.handle_response(&buf[..n], now).unwrap();
    assert_eq!(driver.state(), DriverState::Established);
    assert_eq!(keys.peer_idx, 0x2000);
    handle.join().unwrap();
}

