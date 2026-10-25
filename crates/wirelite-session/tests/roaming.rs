//! Роуминг на настоящих UDP-сокетах (этап 3).
//!
//! Юнит-тесты таблицы пиров проверяют логику; здесь проверяется сама
//! семантика роуминга на живых сокетах: клиент меняет адрес (в пределах
//! localhost это смена порта — для endpoint'а это ровно то же самое,
//! что смена IP у мобильного клиента), и сервер обязан:
//!
//! 1. принять пакет с нового адреса (демультиплексирование по индексу,
//!    а не по адресу);
//! 2. переехать адресом пира на новый источник;
//! 3. слать ответы на новый адрес;
//! 4. НЕ менять адрес от неаутентифицированного мусора и от реплея.
//!
//! Тест кросс-платформенный: `std::net::UdpSocket` на 127.0.0.1 ведёт
//! себя одинаково на Linux и Windows. Проверка на «настоящем» проводу —
//! смена адреса интерфейса в сетевых пространствах имён Linux — делается
//! на стенде примером `relay` (ROADMAP этап 3).

use std::net::UdpSocket;

use wirelite_crypto::hash::derive_direction_keys;
use wirelite_session::{BatchBuffer, PeerError, PeerTable, Session, SessionIds};

/// Соль HKDF, та же, что в примере `relay`: публичная константа,
/// определяет одинаковое разведение ключей на обеих сторонах.
const KDF_SALT: &[u8] = b"wirelite-session-v1";

/// Надёжно читает датаграмму или сообщает, что её нет.
fn try_recv(sock: &UdpSocket, buf: &mut [u8]) -> Option<usize> {
    match sock.recv_from(buf) {
        Ok((n, _)) => Some(n),
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
        {
            None
        }
        Err(e) => panic!("unexpected recv error: {e}"),
    }
}

#[test]
fn session_survives_endpoint_change_on_real_sockets() {
    // --- Стенд: сервер, клиент, атакующий — три сокета на localhost. ---
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_old = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_new = UdpSocket::bind("127.0.0.1:0").unwrap();
    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    for s in [&server, &client_old, &client_new, &attacker] {
        s.set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
    }
    let server_addr = server.local_addr().unwrap();

    // --- Ключи и индексы: как в relay, но без TUN. ---
    let psk = [0x5Au8; 32];
    let (k1, k2) = derive_direction_keys(&psk, KDF_SALT);
    let c_ids = SessionIds {
        local: 0xC1C1_C1C1,
        peer: 0x5E5E_5E5E,
    };
    let s_ids = SessionIds {
        local: c_ids.peer,
        peer: c_ids.local,
    };
    // Соль — только для СВОИХ пакетов; чужая соль приходит в заголовке.
    let mut client = Session::new(&k1, &k2, [1; 8], [2; 32], false, 1440, c_ids);
    let server_rx = Session::new(&k2, &k1, [3; 8], [2; 32], false, 1440, s_ids);
    let mut server_tx = Session::new(&k2, &k1, [3; 8], [2; 32], false, 1440, s_ids);

    let mut table = PeerTable::new();
    table.insert(server_rx, client_old.local_addr().unwrap());

    let mut batch = BatchBuffer::default();
    let mut buf = vec![0u8; 1600];

    // --- Шаг 1: клиент представляется со СТАРОГО адреса. ---
    // flush перед каждой запечаткой: без него второй seal_into уходит в
    // слот 1, а ready()[0] отправляет СТАРЫЙ пакет — реплей самого себя.
    batch.flush();
    client
        .seal_into(b"hello from old addr", &mut batch)
        .unwrap();
    client_old.send_to(&batch.ready()[0], server_addr).unwrap();

    buf.resize(1600, 0);
    let (n, from) = server.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    assert_eq!(from, client_old.local_addr().unwrap());
    let (_c, payload) = table.open_authenticate(&mut buf, from).unwrap();
    assert!(payload.starts_with(b"hello from old addr"));
    assert_eq!(
        table.endpoint(s_ids.local),
        Some(client_old.local_addr().unwrap())
    );

    // --- Шаг 2: клиент «переезжает» — новый сокет, новый порт. ---
    batch.flush();
    client
        .seal_into(b"hello from new addr", &mut batch)
        .unwrap();
    client_new.send_to(&batch.ready()[0], server_addr).unwrap();

    buf.resize(1600, 0);
    let (n, from) = server.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    assert_eq!(
        from,
        client_new.local_addr().unwrap(),
        "пакет пришёл с нового адреса"
    );
    table.open_authenticate(&mut buf, from).unwrap();
    assert_eq!(
        table.endpoint(s_ids.local),
        Some(client_new.local_addr().unwrap()),
        "адрес пира обязан переехать за аутентифицированным пакетом"
    );

    // --- Шаг 3: ответ уходит на НОВЫЙ адрес, старый молчит. ---
    batch.flush();
    server_tx
        .seal_into(b"reply to the new addr", &mut batch)
        .unwrap();
    server
        .send_to(&batch.ready()[0], table.endpoint(s_ids.local).unwrap())
        .unwrap();

    let mut reply = vec![0u8; 1600];
    let n = try_recv(&client_new, &mut reply).expect("ответ обязан прийти на новый адрес");
    reply.truncate(n);
    let (_c, payload) = client.open(&mut reply).unwrap();
    assert!(payload.starts_with(b"reply to the new addr"));

    assert!(
        try_recv(&client_old, &mut vec![0u8; 1600]).is_none(),
        "старый адрес не должен получать ответы после роуминга"
    );

    // --- Шаг 4: реплей настоящего пакета с чужого адреса не двигает endpoint. ---
    // Атакующий копирует пакет клиента и шлёт его от себя: тег сойдётся
    // (пакет настоящий), но счётчик уже принят — окно отвергнет его как
    // реплей, и адрес не переедет к атакующему.
    batch.flush();
    client.seal_into(b"to be replayed", &mut batch).unwrap();
    let packet = batch.ready()[0].clone();
    client_new.send_to(&packet, server_addr).unwrap();

    // Первая доставка — принимается.
    buf.resize(1600, 0);
    let (n, _) = server.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    assert!(table
        .open_authenticate(&mut buf, client_new.local_addr().unwrap())
        .is_ok());

    // Та же датаграмма от атакующего — реплей.
    attacker.send_to(&packet, server_addr).unwrap();
    buf.resize(1600, 0);
    let (n, from) = server.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    assert_eq!(from, attacker.local_addr().unwrap());
    assert_eq!(
        table.open_authenticate(&mut buf, from),
        Err(PeerError::Seal(wirelite_session::SealError::AuthFailed)),
        "реплей обязан отвергаться окном, а не переезжать адресом к атакующему"
    );
    assert_eq!(
        table.endpoint(s_ids.local),
        Some(client_new.local_addr().unwrap()),
        "реплей с чужого адреса не имеет права менять адрес пира"
    );

    // --- Шаг 5: мусор с неизвестным индексом — фон, не событие. ---
    let mut junk = vec![0u8; 64];
    junk[..4].copy_from_slice(&0xFEED_FACEu32.to_le_bytes());
    attacker.send_to(&junk, server_addr).unwrap();
    buf.resize(1600, 0);
    let (n, from) = server.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    assert_eq!(
        table.open_authenticate(&mut buf, from),
        Err(PeerError::UnknownIndex(0xFEED_FACE))
    );
    assert_eq!(
        table.endpoint(s_ids.local),
        Some(client_new.local_addr().unwrap())
    );
}
