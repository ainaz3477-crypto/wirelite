//! Конфигурация WireLite.
//!
//! Формат совместим с привычным WireGuard-конфигом, чтобы Amnezia-клиенты
//! и скрипты генерации ключей работали без изменений. Новые поля —
//! маскировка и профиль производительности.

use wirelite_crypto::dh::{generate_keypair, public_key, StaticSecret};

/// Ключ из 32 байт в base64 — как в WireGuard.
pub type KeyB64 = String;

fn parse_b64_key(s: &str) -> Result<[u8; 32], ConfigError> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s.trim())
        .map_err(|_| ConfigError::BadKey)?;
    if raw.len() != 32 {
        return Err(ConfigError::BadKey);
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(k)
}

/// Конфигурация интерфейса.
#[derive(Debug, Clone)]
pub struct Config {
    /// Приватный ключ интерфейса.
    pub private_key: [u8; 32],
    /// Публичный ключ интерфейса.
    pub public_key: [u8; 32],
    /// Адреса интерфейса в CIDR.
    ///
    /// Поле было нужно давно: без него `to_wireguard_format` писал
    /// фиксированный `Address = 10.0.0.1/24`, а `parse` этот адрес
    /// игнорировал. Roundtrip терял адрес, и конфиг после
    /// «сохранить и перечитать» менял сеть под ногами.
    pub address: Vec<Cidr>,
    /// MTU туннеля.
    pub mtu: u16,
    /// Порт UDP. 0 — клиентский (выбирается эфемерный).
    pub listen_port: u16,
    /// Разрешить ли padding (design §3.4).
    pub padding: bool,
    /// Отправлять junk-пакеты при установлении сессии.
    pub junk_enabled: bool,
    /// Профиль rekey: сколько раз делать дешёвый rekey без DH
    /// перед полным DH-обменом (design §3.3).
    pub rekey_hardness: u32,
}

/// Границы MTU.
///
/// 576 — нижняя граница из RFC 1042 для IPv4, ниже фрагментация не
/// работает и туннель рассыпается. 1500 — потолок Ethernet без jumbo
/// frames, он же `MAX_PACKET_SIZE` в `wirelite-crypto`.
///
/// MTU = 0 тоже отвергается: он не «автоматический», он означает, что
/// интерфейс нельзя поднять, и молча принимать такое — значит потом
/// гадать, почему пакеты не идут.
const MIN_MTU: u16 = 576;
const MAX_MTU: u16 = 1500;

/// Пир (клиент).
#[derive(Debug, Clone)]
pub struct Peer {
    /// Публичный ключ пира.
    pub public_key: [u8; 32],
    /// Разрешённые адреса пира, в CIDR.
    pub allowed_ips: Vec<Cidr>,
    /// Pre-shared key: дополнительный слой, полезен против
    /// квантовых атак на X25519.
    pub preshared_key: Option<[u8; 32]>,
}

/// Адрес в формате CIDR.
#[derive(Debug, Clone, Copy)]
pub struct Cidr {
    pub addr: [u8; 16],
    pub prefix: u8,
    pub is_v6: bool,
}

impl Cidr {
    /// Разбирает `10.0.0.2/32` или `fd00::2/128`.
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        let (ip, prefix) = s.split_once('/').ok_or(ConfigError::BadCidr)?;
        let prefix: u8 = prefix.parse().map_err(|_| ConfigError::BadCidr)?;

        if ip.contains(':') {
            if prefix > 128 {
                return Err(ConfigError::BadCidr);
            }
            let parsed: std::net::Ipv6Addr = ip.parse().map_err(|_| ConfigError::BadCidr)?;
            Ok(Cidr {
                addr: parsed.octets(),
                prefix,
                is_v6: true,
            })
        } else {
            if prefix > 32 {
                return Err(ConfigError::BadCidr);
            }
            let v4: std::net::Ipv4Addr = ip.parse().map_err(|_| ConfigError::BadCidr)?;
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&v4.octets());
            Ok(Cidr {
                addr,
                prefix,
                is_v6: false,
            })
        }
    }

    /// Печатает адрес в виде `ip/prefix`.
    ///
    /// Нужен для сериализации: раньше форматирование дублировалось в
    /// двух местах, и roundtrip Адреса терялся именно из-за того, что
    /// читающая и пишущая стороны делали разное.
    pub fn to_text(&self) -> String {
        if self.is_v6 {
            format!("{}/{}", std::net::Ipv6Addr::from(self.addr), self.prefix)
        } else {
            let o = &self.addr[..4];
            format!("{}.{}.{}.{}/{}", o[0], o[1], o[2], o[3], self.prefix)
        }
    }
}

/// Ошибка разбора конфига.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    BadKey,
    BadCidr,
    MissingField(&'static str),
    BadValue(&'static str),
    /// `PublicKey` в конфиге не совпадает с производным от `PrivateKey`.
    ///
    /// Отдельный вариант, потому что это самая частая ошибка при
    /// ручной правке конфига, и молчаливый выбор одного из двух
    /// ключей означал бы, что человек ищет проблему не там.
    PublicKeyMismatch,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::BadKey => write!(f, "invalid base64 key, expected 32 bytes"),
            ConfigError::BadCidr => write!(f, "invalid CIDR"),
            ConfigError::MissingField(k) => write!(f, "missing field: {k}"),
            ConfigError::BadValue(k) => write!(f, "invalid value for field: {k}"),
            ConfigError::PublicKeyMismatch => write!(
                f,
                "PublicKey does not match the key derived from PrivateKey"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Создаёт конфиг со свежей парой ключей.
    pub fn new_server(port: u16) -> Self {
        let secret = StaticSecret::random_from_rng(wirelite_crypto::OsRng);
        let mut private = [0u8; 32];
        private.copy_from_slice(&secret.to_bytes());
        Self {
            private_key: private,
            public_key: public_key(&secret),
            address: Vec::new(),
            mtu: 1420,
            listen_port: port,
            padding: true,
            junk_enabled: true,
            rekey_hardness: 8,
        }
    }

    /// Создаёт клиентский конфиг.
    pub fn new_client() -> Self {
        let mut c = Self::new_server(0);
        c.mtu = 1420;
        c
    }

    /// Разбирает INI-подобный конфиг в стиле WireGuard.
    ///
    /// Поддерживает поля `[Interface]` и секции `[Peer]`.
    pub fn parse(text: &str) -> Result<(Config, Vec<Peer>), ConfigError> {
        let mut cfg = Config {
            private_key: [0u8; 32],
            public_key: [0u8; 32],
            address: Vec::new(),
            mtu: 1420,
            listen_port: 0,
            padding: true,
            junk_enabled: true,
            rekey_hardness: 8,
        };
        let mut peers = Vec::new();
        let mut in_peer = false;
        let mut have_private = false;
        let mut stated_public: Option<[u8; 32]> = None;
        let mut current: Option<Peer> = None;

        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                if let Some(p) = current.take() {
                    peers.push(p);
                }
                match line {
                    "[Interface]" => in_peer = false,
                    "[Peer]" => {
                        in_peer = true;
                        current = Some(Peer {
                            public_key: [0u8; 32],
                            allowed_ips: Vec::new(),
                            preshared_key: None,
                        });
                    }
                    _ => return Err(ConfigError::BadValue("section")),
                }
                continue;
            }

            let (k, v) = line.split_once('=').ok_or(ConfigError::BadValue("line"))?;
            let k = k.trim();
            let v = v.trim();

            if in_peer {
                let peer = current.as_mut().ok_or(ConfigError::BadValue("peer"))?;
                match k {
                    "PublicKey" => peer.public_key = parse_b64_key(v)?,
                    "PresharedKey" => peer.preshared_key = Some(parse_b64_key(v)?),
                    "AllowedIPs" => {
                        peer.allowed_ips = v
                            .split(',')
                            .map(|s| Cidr::parse(s.trim()))
                            .collect::<Result<Vec<_>, _>>()?
                    }
                    // Молча пропускаем поля AWG/WG (Endpoint, Keepalive
                    // и т.д.): парсер обязан читать чужие конфиги, а не
                    // падать на них. Свои поля — только выше.
                    _ => {}
                }
            } else {
                match k {
                    "PrivateKey" => {
                        cfg.private_key = parse_b64_key(v)?;
                        have_private = true;
                    }
                    "PublicKey" => stated_public = Some(parse_b64_key(v)?),
                    "Address" => {
                        cfg.address = v
                            .split(',')
                            .map(|s| Cidr::parse(s.trim()))
                            .collect::<Result<Vec<_>, _>>()?
                    }
                    "MTU" => {
                        let mtu: u16 = v.parse().map_err(|_| ConfigError::BadValue("MTU"))?;
                        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
                            return Err(ConfigError::BadValue("MTU"));
                        }
                        cfg.mtu = mtu;
                    }
                    "ListenPort" => {
                        cfg.listen_port =
                            v.parse().map_err(|_| ConfigError::BadValue("ListenPort"))?
                    }
                    "Padding" => cfg.padding = parse_bool(v)?,
                    "JunkEnabled" => cfg.junk_enabled = parse_bool(v)?,
                    "RekeyHardness" => {
                        cfg.rekey_hardness = v
                            .parse()
                            .map_err(|_| ConfigError::BadValue("RekeyHardness"))?
                    }
                    // Неизвестные ключи Interface (Address, DNS, Table,
                    // PostUp/Down из ROADMAP §5) пока пропускаем, чтобы
                    // не ломать чтение реальных wg-конфигов. Когда
                    // появится TUN — эти поля станут обязательными,
                    // а не игнорируемыми. TODO(roadmap-5).
                    _ => {}
                }
            }
        }
        if let Some(p) = current.take() {
            peers.push(p);
        }

        if !have_private {
            return Err(ConfigError::MissingField("PrivateKey"));
        }

        // Публичный ключ выводится из приватного — он не независимая
        // величина, а функция от него. Раньше он просто перезаписывался,
        // и указанный в конфиге `PublicKey` молча игнорировался: опечатка
        // в нём давала бы конфиг, который выглядит рабочим, но на
        // handshake не сойдётся ни с кем.
        //
        // Теперь расхождение — ошибка. Если поля нет, ключ просто
        // выводится, как раньше.
        let derived = public_key(&StaticSecret::from(cfg.private_key));
        if let Some(stated) = stated_public {
            if stated != derived {
                return Err(ConfigError::PublicKeyMismatch);
            }
        }
        cfg.public_key = derived;

        // Пир с нулевым публичным ключом — это не «пир без ключа»,
        // это опечатка: base64 из тридцати двух нулей. Такой конфиг
        // принимался и молча не работал.
        for p in &peers {
            if p.public_key == [0u8; 32] {
                return Err(ConfigError::BadValue("Peer.PublicKey"));
            }
        }

        Ok((cfg, peers))
    }

    /// Сериализует конфиг обратно в текст.
    pub fn to_wireguard_format(&self, peers: &[Peer]) -> String {
        use base64::Engine;
        let enc = base64::engine::general_purpose::STANDARD;
        let mut s = String::new();
        s.push_str("[Interface]\n");
        s.push_str(&format!("PrivateKey = {}\n", enc.encode(self.private_key)));
        s.push_str(&format!("PublicKey = {}\n", enc.encode(self.public_key)));
        // Адрес пишется из поля, а не константой. Константа
        // «10.0.0.1/24» была прямой ложью: парсер её игнорировал,
        // поэтому сохранение и перечитывание конфига меняли адрес.
        if !self.address.is_empty() {
            let ips: Vec<String> = self.address.iter().map(|c| c.to_text()).collect();
            s.push_str(&format!("Address = {}\n", ips.join(", ")));
        }
        s.push_str(&format!("MTU = {}\n", self.mtu));
        if self.listen_port != 0 {
            s.push_str(&format!("ListenPort = {}\n", self.listen_port));
        }
        s.push_str(&format!("Padding = {}\n", self.padding));
        s.push_str(&format!("JunkEnabled = {}\n", self.junk_enabled));
        s.push_str(&format!("RekeyHardness = {}\n", self.rekey_hardness));

        for p in peers {
            s.push_str("\n[Peer]\n");
            s.push_str(&format!("PublicKey = {}\n", enc.encode(p.public_key)));
            if let Some(psk) = &p.preshared_key {
                s.push_str(&format!("PresharedKey = {}\n", enc.encode(psk)));
            }
            let ips: Vec<String> = p.allowed_ips.iter().map(|c| c.to_text()).collect();
            s.push_str(&format!("AllowedIPs = {}\n", ips.join(", ")));
        }
        s
    }
}

fn parse_bool(s: &str) -> Result<bool, ConfigError> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(ConfigError::BadValue("bool")),
    }
}

/// Генерирует пару ключей в виде base64-строк, как `wg genkey`.
pub fn generate_keys() -> (KeyB64, KeyB64) {
    use base64::Engine;
    let enc = base64::engine::general_purpose::STANDARD;
    let (secret, public) = generate_keypair();
    (enc.encode(secret.to_bytes()), enc.encode(public))
}

#[cfg(test)]
mod tests {
    use super::*;

    use base64::Engine as _;

    #[test]
    fn generated_keys_roundtrip_through_b64() {
        let (priv_b64, pub_b64) = generate_keys();
        let p = parse_b64_key(&priv_b64).unwrap();
        let q = parse_b64_key(&pub_b64).unwrap();
        assert_eq!(public_key(&StaticSecret::from(p)), q);
    }

    #[test]
    fn cidr_parses_v4_and_v6() {
        let v4 = Cidr::parse("10.0.0.2/32").unwrap();
        assert!(!v4.is_v6);
        assert_eq!(v4.prefix, 32);
        assert_eq!(v4.addr[..4], [10, 0, 0, 2]);

        let v6 = Cidr::parse("fd00::2/128").unwrap();
        assert!(v6.is_v6);
        assert_eq!(v6.prefix, 128);
    }

    #[test]
    fn cidr_rejects_bad_input() {
        for bad in ["10.0.0.2", "10.0.0.2/33", "fd00::2/129", "not-an-ip/24", ""] {
            assert_eq!(
                Cidr::parse(bad).unwrap_err(),
                ConfigError::BadCidr,
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn config_roundtrip() {
        let (sk, _) = generate_keys();
        let text = format!(
            "[Interface]\nPrivateKey = {sk}\nMTU = 1280\nListenPort = 51820\nPadding = false\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.0.0.2/32, fd00::3/128\n",
            generate_keys().1
        );
        let (cfg, peers) = Config::parse(&text).unwrap();
        assert_eq!(cfg.mtu, 1280);
        assert_eq!(cfg.listen_port, 51820);
        assert!(!cfg.padding);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].allowed_ips.len(), 2);

        let out = cfg.to_wireguard_format(&peers);
        let (cfg2, peers2) = Config::parse(&out).unwrap();
        assert_eq!(cfg2.mtu, 1280);
        assert_eq!(cfg2.listen_port, 51820);
        assert_eq!(peers2[0].allowed_ips.len(), 2);
    }

    #[test]
    fn public_key_is_derived_from_private() {
        let (sk, pk) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\n");
        let (cfg, _) = Config::parse(&text).unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(cfg.public_key),
            pk
        );
    }

    #[test]
    fn mismatched_public_key_is_rejected() {
        // Раньше PublicKey просто перезаписывался производным, и опечатка
        // в конфиге оставалась незамеченной: конфиг выглядел рабочим, но
        // не сошёлся бы ни с кем.
        let (sk, _) = generate_keys();
        let (_, other_pk) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\nPublicKey = {other_pk}\n");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::PublicKeyMismatch
        );
    }

    #[test]
    fn matching_public_key_is_accepted() {
        let (sk, pk) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\nPublicKey = {pk}\n");
        let (cfg, _) = Config::parse(&text).unwrap();
        assert_eq!(cfg.public_key, parse_b64_key(&pk).unwrap());
    }

    #[test]
    fn zero_peer_public_key_is_rejected() {
        // Нулевой ключ — это опечатка, а не «пир без ключа».
        let (sk, _) = generate_keys();
        let zero = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        let text = format!("[Interface]\nPrivateKey = {sk}\n\n[Peer]\nPublicKey = {zero}\n");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::BadValue("Peer.PublicKey")
        );
    }

    #[test]
    fn mtu_outside_legal_range_is_rejected() {
        let (sk, _) = generate_keys();
        for bad in ["0", "1", "575", "1501", "65535"] {
            let text = format!("[Interface]\nPrivateKey = {sk}\nMTU = {bad}\n");
            assert_eq!(
                Config::parse(&text).unwrap_err(),
                ConfigError::BadValue("MTU"),
                "MTU = {bad} должен быть отвергнут"
            );
        }
        for good in [576u16, 1420, 1500] {
            let text = format!("[Interface]\nPrivateKey = {sk}\nMTU = {good}\n");
            let (cfg, _) = Config::parse(&text).unwrap();
            assert_eq!(cfg.mtu, good);
        }
    }

    #[test]
    fn address_survives_roundtrip() {
        // Раньше сериализация писала фиксированный `10.0.0.1/24`, а
        // парсер его игнорировал: после «сохранить и перечитать» адрес
        // менялся на другой.
        let (sk, _) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\nAddress = 10.66.66.1/24, fd00::1/64\n");
        let (cfg, _) = Config::parse(&text).unwrap();
        assert_eq!(cfg.address.len(), 2);

        let out = cfg.to_wireguard_format(&[]);
        let (cfg2, _) = Config::parse(&out).unwrap();
        assert_eq!(cfg2.address.len(), 2, "адреса должны пережить roundtrip");
        assert_eq!(cfg2.address[0].to_text(), "10.66.66.1/24");
        assert_eq!(cfg2.address[1].to_text(), "fd00::1/64");
    }

    #[test]
    fn serialized_public_key_matches_private() {
        // Сериализация обязана писать согласованную пару, иначе её же
        // собственный парсер отвергнет собственный вывод.
        let (sk, _) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\nAddress = 10.0.0.1/24\n");
        let (cfg, _) = Config::parse(&text).unwrap();
        let out = cfg.to_wireguard_format(&[]);
        assert!(
            Config::parse(&out).is_ok(),
            "вывод to_wireguard_format обязан быть разбираем:\n{out}"
        );
    }

    #[test]
    fn missing_private_key_is_an_error() {
        assert_eq!(
            Config::parse("[Interface]\nMTU = 1400\n").unwrap_err(),
            ConfigError::MissingField("PrivateKey")
        );
    }

    #[test]
    fn bad_base64_key_is_rejected() {
        let text = "[Interface]\nPrivateKey = not-base64!!\n";
        assert_eq!(Config::parse(text).unwrap_err(), ConfigError::BadKey);
    }

    #[test]
    fn wrong_length_key_is_rejected() {
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        let text = format!("[Interface]\nPrivateKey = {short}\n");
        assert_eq!(Config::parse(&text).unwrap_err(), ConfigError::BadKey);
    }

    #[test]
    fn boolean_fields_parse_both_spellings() {
        let (sk, _) = generate_keys();
        for (text, expected) in [
            ("true", true),
            ("false", false),
            ("yes", true),
            ("no", false),
        ] {
            let cfg_text = format!("[Interface]\nPrivateKey = {sk}\nPadding = {text}\n");
            let (cfg, _) = Config::parse(&cfg_text).unwrap();
            assert_eq!(cfg.padding, expected, "Padding = {text}");
        }
    }

    #[test]
    fn bad_boolean_is_rejected() {
        let (sk, _) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\nPadding = maybe\n");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::BadValue("bool")
        );
    }

    #[test]
    fn invalid_mtu_is_rejected() {
        let (sk, _) = generate_keys();
        let text = format!("[Interface]\nPrivateKey = {sk}\nMTU = notanumber\n");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            ConfigError::BadValue("MTU")
        );
    }

    #[test]
    fn multiple_peers_are_parsed() {
        let (sk, _) = generate_keys();
        let (_, pk1) = generate_keys();
        let (_, pk2) = generate_keys();
        let text = format!(
            "[Interface]\nPrivateKey = {sk}\n\n[Peer]\nPublicKey = {pk1}\nAllowedIPs = 10.0.0.2/32\n\n[Peer]\nPublicKey = {pk2}\nAllowedIPs = 10.0.0.3/32\n"
        );
        let (_, peers) = Config::parse(&text).unwrap();
        assert_eq!(peers.len(), 2);
    }

    #[test]
    fn comments_are_ignored() {
        let (sk, _) = generate_keys();
        let text = format!("# comment\n[Interface] # inline\nPrivateKey = {sk} # key\n");
        assert!(Config::parse(&text).is_ok());
    }
}
