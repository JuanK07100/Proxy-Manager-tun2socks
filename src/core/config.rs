// Modelo, valores predeterminados, parseo, validacion y serializacion de configuracion.
// No lee ni escribe archivos ni accede a estado global del sistema.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

pub const DEFAULT_PROXY_IP: &str = "10.221.171.82";
pub const PROXY_PORT: u16 = 1080;

pub const DEFAULT_TUN: &str = "tun0";
pub const DEFAULT_METRIC: u32 = 1;
pub const DEFAULT_TUN_ADDRESS: &str = "198.18.0.1/15";

pub const DEFAULT_HOTSPOT_CONN: &str = "Proxy-Hotspot";
pub const DEFAULT_HOTSPOT_SSID: &str = "P51-Proxy";
pub const DEFAULT_HOTSPOT_NETWORK: &str = "10.42.0.0/24";

pub const DEFAULT_ETHERNET_CONN: &str = "Proxy-Ethernet";
pub const DEFAULT_ETHERNET_ADDRESS: &str = "192.168.1.2/24";
pub const DEFAULT_ETHERNET_NETWORK: &str = "192.168.1.0/24";
pub const DEFAULT_ETHERNET_DHCP_RANGE: &str = "192.168.1.117,192.168.1.254";

pub const DEFAULT_KILLSWITCH_TABLE: &str = "p51_proxy_guard";
pub const TUN2SOCKS_DEFAULT: &str = "/usr/local/bin/tun2socks";

#[derive(Clone)]
pub struct Config {
    pub proxy_ip: String,
    pub proxy_port: u16,
    pub proxy_user: String,
    pub proxy_pass: String,
    pub tun2socks: String,
    pub socks: String,
    pub ethernet_iface: String,
    pub hotspot_iface: String,
    pub tun: String,
    pub tun_address: String,
    pub metric: u32,
    pub hotspot_ssid: String,
    pub hotspot_network: String,
    pub hotspot_conn: String,
    pub ethernet_conn: String,
    pub ethernet_address: String,
    pub ethernet_network: String,
    pub ethernet_dhcp_range: String,
    pub killswitch_table: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proxy_ip: DEFAULT_PROXY_IP.to_string(),
            proxy_port: PROXY_PORT,
            proxy_user: String::new(),
            proxy_pass: String::new(),
            tun2socks: TUN2SOCKS_DEFAULT.to_string(),
            socks: String::new(),
            ethernet_iface: String::new(),
            hotspot_iface: String::new(),
            tun: DEFAULT_TUN.to_string(),
            tun_address: DEFAULT_TUN_ADDRESS.to_string(),
            metric: DEFAULT_METRIC,
            hotspot_ssid: DEFAULT_HOTSPOT_SSID.to_string(),
            hotspot_network: DEFAULT_HOTSPOT_NETWORK.to_string(),
            hotspot_conn: DEFAULT_HOTSPOT_CONN.to_string(),
            ethernet_conn: DEFAULT_ETHERNET_CONN.to_string(),
            ethernet_address: DEFAULT_ETHERNET_ADDRESS.to_string(),
            ethernet_network: DEFAULT_ETHERNET_NETWORK.to_string(),
            ethernet_dhcp_range: DEFAULT_ETHERNET_DHCP_RANGE.to_string(),
            killswitch_table: DEFAULT_KILLSWITCH_TABLE.to_string(),
        }
    }
}

pub fn validar_ip(s: &str) -> bool {
    Ipv4Addr::from_str(s).is_ok()
}

pub fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

pub fn validar_cidr_v4(s: &str) -> bool {
    let (ip, prefix) = match s.split_once('/') {
        Some(p) => p,
        None => return false,
    };
    if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    match prefix.parse::<u8>() {
        Ok(p) if p <= 32 => {}
        _ => return false,
    }
    validar_ip(ip)
}

pub fn validar_cidr(s: &str) -> bool {
    let (ip_s, prefix_s) = match s.split_once('/') {
        Some(p) => p,
        None => return false,
    };
    if prefix_s.is_empty() || !prefix_s.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let ip = match IpAddr::from_str(ip_s) {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    let prefix: u8 = match prefix_s.parse() {
        Ok(p) => p,
        Err(_) => return false,
    };
    match ip {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

pub fn validar_ssid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 32 && !s.chars().any(|c| c.is_control())
}

pub fn validar_perfil_nm(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(|c| c.is_control())
}

pub fn validar_dhcp_range(s: &str) -> bool {
    let parts: Vec<&str> = s.split(',').collect();
    parts.len() == 2 && validar_ip(parts[0].trim()) && validar_ip(parts[1].trim())
}

pub fn validar_nft_table(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// Aplica el contenido textual sobre `cfg` con la misma semantica que la carga
// historica: claves desconocidas o lineas malformadas se ignoran y los valores
// invalidos conservan el valor previo. Devuelve las claves que deben avisarse.
pub fn aplicar_config_texto(cfg: &mut Config, contenido: &str) -> Vec<&'static str> {
    let mut avisos = Vec::new();
    for line in contenido.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match line.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let v = v.trim();
        match k.trim() {
            "proxy_ip" => {
                if validar_ip(v) {
                    cfg.proxy_ip = v.to_string();
                }
            }
            "proxy_port" => {
                if let Ok(p) = v.parse::<u16>() {
                    if p >= 1 {
                        cfg.proxy_port = p;
                    }
                }
            }
            "proxy_user" => cfg.proxy_user = percent_decode(v),
            "proxy_pass" => cfg.proxy_pass = percent_decode(v),
            "ethernet_iface" => {
                if valid_iface(v) {
                    cfg.ethernet_iface = v.to_string();
                }
            }
            "hotspot_iface" => {
                if valid_iface(v) {
                    cfg.hotspot_iface = v.to_string();
                }
            }
            "tun" => {
                if valid_iface(v) {
                    cfg.tun = v.to_string();
                } else {
                    avisos.push("tun");
                }
            }
            "tun_address" => {
                if validar_cidr(v) {
                    cfg.tun_address = v.to_string();
                } else {
                    avisos.push("tun_address");
                }
            }
            "metric" => {
                if let Ok(m) = v.parse::<u32>() {
                    cfg.metric = m;
                } else {
                    avisos.push("metric");
                }
            }
            "hotspot_ssid" => {
                if validar_ssid(v) {
                    cfg.hotspot_ssid = v.to_string();
                } else {
                    avisos.push("hotspot_ssid");
                }
            }
            "hotspot_network" => {
                if validar_cidr_v4(v) {
                    cfg.hotspot_network = v.to_string();
                } else {
                    avisos.push("hotspot_network");
                }
            }
            "hotspot_conn" => {
                if validar_perfil_nm(v) {
                    cfg.hotspot_conn = v.to_string();
                } else {
                    avisos.push("hotspot_conn");
                }
            }
            "ethernet_conn" => {
                if validar_perfil_nm(v) {
                    cfg.ethernet_conn = v.to_string();
                } else {
                    avisos.push("ethernet_conn");
                }
            }
            "ethernet_address" => {
                if validar_cidr_v4(v) {
                    cfg.ethernet_address = v.to_string();
                } else {
                    avisos.push("ethernet_address");
                }
            }
            "ethernet_network" => {
                if validar_cidr_v4(v) {
                    cfg.ethernet_network = v.to_string();
                } else {
                    avisos.push("ethernet_network");
                }
            }
            "ethernet_dhcp_range" => {
                if validar_dhcp_range(v) {
                    cfg.ethernet_dhcp_range = v.to_string();
                } else {
                    avisos.push("ethernet_dhcp_range");
                }
            }
            "killswitch_table" => {
                if validar_nft_table(v) {
                    cfg.killswitch_table = v.to_string();
                } else {
                    avisos.push("killswitch_table");
                }
            }
            _ => {}
        }
    }
    avisos
}

// El resultado puede contener credenciales SOCKS5 codificadas. No debe
// registrarse ni exponerse fuera de la escritura protegida de configuracion.
pub fn serializar_config(cfg: &Config) -> String {
    format!(
        "proxy_ip={}\nproxy_port={}\nproxy_user={}\nproxy_pass={}\nethernet_iface={}\nhotspot_iface={}\ntun={}\ntun_address={}\nmetric={}\nhotspot_ssid={}\nhotspot_network={}\nhotspot_conn={}\nethernet_conn={}\nethernet_address={}\nethernet_network={}\nethernet_dhcp_range={}\nkillswitch_table={}\n",
        cfg.proxy_ip,
        cfg.proxy_port,
        percent_encode(&cfg.proxy_user),
        percent_encode(&cfg.proxy_pass),
        cfg.ethernet_iface,
        cfg.hotspot_iface,
        cfg.tun,
        cfg.tun_address,
        cfg.metric,
        cfg.hotspot_ssid,
        cfg.hotspot_network,
        cfg.hotspot_conn,
        cfg.ethernet_conn,
        cfg.ethernet_address,
        cfg.ethernet_network,
        cfg.ethernet_dhcp_range,
        cfg.killswitch_table,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_conservan_valores_esperados() {
        let cfg = Config::default();
        assert_eq!(cfg.proxy_ip, "10.221.171.82");
        assert_eq!(cfg.proxy_port, 1080);
        assert_eq!(cfg.proxy_user, "");
        assert_eq!(cfg.proxy_pass, "");
        assert_eq!(cfg.tun2socks, "/usr/local/bin/tun2socks");
        assert_eq!(cfg.socks, "");
        assert_eq!(cfg.ethernet_iface, "");
        assert_eq!(cfg.hotspot_iface, "");
        assert_eq!(cfg.tun, "tun0");
        assert_eq!(cfg.tun_address, "198.18.0.1/15");
        assert_eq!(cfg.metric, 1);
        assert_eq!(cfg.hotspot_ssid, "P51-Proxy");
        assert_eq!(cfg.hotspot_network, "10.42.0.0/24");
        assert_eq!(cfg.hotspot_conn, "Proxy-Hotspot");
        assert_eq!(cfg.ethernet_conn, "Proxy-Ethernet");
        assert_eq!(cfg.ethernet_address, "192.168.1.2/24");
        assert_eq!(cfg.ethernet_network, "192.168.1.0/24");
        assert_eq!(cfg.ethernet_dhcp_range, "192.168.1.117,192.168.1.254");
        assert_eq!(cfg.killswitch_table, "p51_proxy_guard");
    }

    #[test]
    fn config_parsea_completo_parcial_duplicados_y_porcentajes() {
        let completo = "# comentario\n\n\
proxy_ip = 10.0.0.2 \n\
proxy_port=1081\n\
proxy_user=user%20%3A%40\n\
proxy_pass=pass%2F%25\n\
ethernet_iface=eth9\n\
hotspot_iface=wlan9\n\
tun=tun9\n\
tun_address=198.19.0.1/15\n\
metric=7\n\
hotspot_ssid=Mi%20SSID\n\
hotspot_network=10.50.0.0/24\n\
hotspot_conn=Perfil-Hot\n\
ethernet_conn=Perfil-Eth\n\
ethernet_address=192.168.9.2/24\n\
ethernet_network=192.168.9.0/24\n\
ethernet_dhcp_range=192.168.9.10,192.168.9.20\n\
killswitch_table=tabla_propia\n\
clave_desconocida=ignorar\n\
linea_sin_igual\n";
        let mut cfg = Config::default();
        let avisos = aplicar_config_texto(&mut cfg, completo);
        assert!(avisos.is_empty());
        assert_eq!(cfg.proxy_ip, "10.0.0.2");
        assert_eq!(cfg.proxy_port, 1081);
        assert_eq!(cfg.proxy_user, "user :@");
        assert_eq!(cfg.proxy_pass, "pass/%");
        assert_eq!(cfg.ethernet_iface, "eth9");
        assert_eq!(cfg.hotspot_iface, "wlan9");
        assert_eq!(cfg.tun, "tun9");
        assert_eq!(cfg.tun_address, "198.19.0.1/15");
        assert_eq!(cfg.metric, 7);
        assert_eq!(cfg.hotspot_ssid, "Mi%20SSID");
        assert_eq!(cfg.hotspot_network, "10.50.0.0/24");
        assert_eq!(cfg.hotspot_conn, "Perfil-Hot");
        assert_eq!(cfg.ethernet_conn, "Perfil-Eth");
        assert_eq!(cfg.ethernet_address, "192.168.9.2/24");
        assert_eq!(cfg.ethernet_network, "192.168.9.0/24");
        assert_eq!(cfg.ethernet_dhcp_range, "192.168.9.10,192.168.9.20");
        assert_eq!(cfg.killswitch_table, "tabla_propia");

        let mut parcial = Config::default();
        assert!(aplicar_config_texto(&mut parcial, "proxy_port=2080\n").is_empty());
        assert_eq!(parcial.proxy_port, 2080);
        assert_eq!(parcial.proxy_ip, Config::default().proxy_ip);
        assert_eq!(parcial.killswitch_table, "p51_proxy_guard");

        let mut dup = Config::default();
        assert!(aplicar_config_texto(
            &mut dup,
            "proxy_port=2080\nproxy_port=no-num\nproxy_port=3080\nproxy_port=0\n"
        )
        .is_empty());
        assert_eq!(dup.proxy_port, 3080);

        let mut vacios = Config::default();
        vacios.ethernet_iface = "eth9".to_string();
        assert!(aplicar_config_texto(
            &mut vacios,
            "proxy_user=\nproxy_pass=\nethernet_iface=\nhotspot_iface=\n"
        )
        .is_empty());
        assert_eq!(vacios.proxy_user, "");
        assert_eq!(vacios.proxy_pass, "");
        assert_eq!(vacios.ethernet_iface, "eth9");
        assert_eq!(vacios.hotspot_iface, "");
    }

    #[test]
    fn config_valores_invalidos_avisan_y_conservan_valores() {
        let texto = "proxy_ip=no-ip\n\
proxy_port=0\n\
ethernet_iface=eth 0\n\
hotspot_iface=wlan/0\n\
tun=tun/0\n\
tun_address=no-cidr\n\
metric=no-num\n\
hotspot_ssid=bad\tssid\n\
hotspot_network=10.0.0.0/33\n\
hotspot_conn=\n\
ethernet_conn=bad\tconn\n\
ethernet_address=192.168.1.0/99\n\
ethernet_network=no-cidr\n\
ethernet_dhcp_range=192.168.1.10\n\
killswitch_table=1tabla\n";
        let mut cfg = Config::default();
        let avisos = aplicar_config_texto(&mut cfg, texto);
        assert_eq!(
            avisos,
            vec![
                "tun",
                "tun_address",
                "metric",
                "hotspot_ssid",
                "hotspot_network",
                "hotspot_conn",
                "ethernet_conn",
                "ethernet_address",
                "ethernet_network",
                "ethernet_dhcp_range",
                "killswitch_table",
            ]
        );
        let default = Config::default();
        assert_eq!(cfg.proxy_ip, default.proxy_ip);
        assert_eq!(cfg.proxy_port, default.proxy_port);
        assert_eq!(cfg.ethernet_iface, default.ethernet_iface);
        assert_eq!(cfg.hotspot_iface, default.hotspot_iface);
        assert_eq!(cfg.tun, default.tun);
        assert_eq!(cfg.tun_address, default.tun_address);
        assert_eq!(cfg.metric, default.metric);
        assert_eq!(cfg.hotspot_ssid, default.hotspot_ssid);
        assert_eq!(cfg.hotspot_network, default.hotspot_network);
        assert_eq!(cfg.hotspot_conn, default.hotspot_conn);
        assert_eq!(cfg.ethernet_conn, default.ethernet_conn);
        assert_eq!(cfg.ethernet_address, default.ethernet_address);
        assert_eq!(cfg.ethernet_network, default.ethernet_network);
        assert_eq!(cfg.ethernet_dhcp_range, default.ethernet_dhcp_range);
        assert_eq!(cfg.killswitch_table, default.killswitch_table);
    }

    #[test]
    fn config_serializa_formato_exacto_y_roundtrip_sin_perdida() {
        let mut cfg = Config::default();
        cfg.proxy_ip = "203.0.113.5".to_string();
        cfg.proxy_port = 1081;
        cfg.proxy_user = "us er@x".to_string();
        cfg.proxy_pass = "p:a/ss".to_string();
        cfg.ethernet_iface = "eth9".to_string();
        cfg.hotspot_iface = "wlan9".to_string();
        cfg.tun = "tun9".to_string();
        cfg.tun_address = "198.19.0.1/15".to_string();
        cfg.metric = 9;
        cfg.hotspot_ssid = "SSID de prueba".to_string();
        cfg.hotspot_network = "10.50.0.0/24".to_string();
        cfg.hotspot_conn = "Perfil-Hot".to_string();
        cfg.ethernet_conn = "Perfil-Eth".to_string();
        cfg.ethernet_address = "192.168.9.2/24".to_string();
        cfg.ethernet_network = "192.168.9.0/24".to_string();
        cfg.ethernet_dhcp_range = "192.168.9.10,192.168.9.20".to_string();
        cfg.killswitch_table = "tabla_propia".to_string();
        let texto = serializar_config(&cfg);
        assert_eq!(
            texto,
            "proxy_ip=203.0.113.5\n\
proxy_port=1081\n\
proxy_user=us%20er%40x\n\
proxy_pass=p%3Aa%2Fss\n\
ethernet_iface=eth9\n\
hotspot_iface=wlan9\n\
tun=tun9\n\
tun_address=198.19.0.1/15\n\
metric=9\n\
hotspot_ssid=SSID de prueba\n\
hotspot_network=10.50.0.0/24\n\
hotspot_conn=Perfil-Hot\n\
ethernet_conn=Perfil-Eth\n\
ethernet_address=192.168.9.2/24\n\
ethernet_network=192.168.9.0/24\n\
ethernet_dhcp_range=192.168.9.10,192.168.9.20\n\
killswitch_table=tabla_propia\n"
        );
        let claves: Vec<&str> = texto
            .lines()
            .map(|l| l.split_once('=').unwrap().0)
            .collect();
        assert_eq!(
            claves,
            vec![
                "proxy_ip",
                "proxy_port",
                "proxy_user",
                "proxy_pass",
                "ethernet_iface",
                "hotspot_iface",
                "tun",
                "tun_address",
                "metric",
                "hotspot_ssid",
                "hotspot_network",
                "hotspot_conn",
                "ethernet_conn",
                "ethernet_address",
                "ethernet_network",
                "ethernet_dhcp_range",
                "killswitch_table",
            ]
        );
        let mut parseado = Config::default();
        assert!(aplicar_config_texto(&mut parseado, &texto).is_empty());
        assert_eq!(parseado.proxy_ip, cfg.proxy_ip);
        assert_eq!(parseado.proxy_port, cfg.proxy_port);
        assert_eq!(parseado.proxy_user, cfg.proxy_user);
        assert_eq!(parseado.proxy_pass, cfg.proxy_pass);
        assert_eq!(parseado.ethernet_iface, cfg.ethernet_iface);
        assert_eq!(parseado.hotspot_iface, cfg.hotspot_iface);
        assert_eq!(parseado.tun, cfg.tun);
        assert_eq!(parseado.tun_address, cfg.tun_address);
        assert_eq!(parseado.metric, cfg.metric);
        assert_eq!(parseado.hotspot_ssid, cfg.hotspot_ssid);
        assert_eq!(parseado.hotspot_network, cfg.hotspot_network);
        assert_eq!(parseado.hotspot_conn, cfg.hotspot_conn);
        assert_eq!(parseado.ethernet_conn, cfg.ethernet_conn);
        assert_eq!(parseado.ethernet_address, cfg.ethernet_address);
        assert_eq!(parseado.ethernet_network, cfg.ethernet_network);
        assert_eq!(parseado.ethernet_dhcp_range, cfg.ethernet_dhcp_range);
        assert_eq!(parseado.killswitch_table, cfg.killswitch_table);
    }

    #[test]
    fn config_validadores_y_porcentaje_conservan_reglas() {
        assert!(validar_ip("127.0.0.1"));
        assert!(!validar_ip(""));
        assert!(!validar_ip("256.0.0.1"));
        assert!(!validar_ip("::1"));

        assert!(valid_iface("wlp4s0"));
        assert!(valid_iface("a_b.c:d-e"));
        assert!(valid_iface("123456789012345"));
        assert!(!valid_iface("1234567890123456"));
        assert!(!valid_iface(""));
        assert!(!valid_iface("eth 0"));
        assert!(!valid_iface("tun/0"));
        assert!(!valid_iface("ñandu"));

        assert!(validar_cidr_v4("10.42.0.0/24"));
        assert!(!validar_cidr_v4("10.42.0.0/33"));
        assert!(!validar_cidr_v4("10.42.0.0"));
        assert!(!validar_cidr_v4("10.42.0.0/"));
        assert!(!validar_cidr_v4("10.42.0.0/xx"));
        assert!(!validar_cidr_v4("::1/128"));

        assert!(validar_cidr("198.18.0.1/15"));
        assert!(validar_cidr("fd00::1/128"));
        assert!(!validar_cidr("fd00::1/129"));
        assert!(!validar_cidr("198.18.0.1"));

        assert!(validar_ssid("Proxy"));
        assert!(validar_ssid(&"a".repeat(32)));
        assert!(!validar_ssid(""));
        assert!(!validar_ssid("   "));
        assert!(!validar_ssid(&"a".repeat(33)));
        assert!(!validar_ssid("bad\tssid"));

        assert!(validar_perfil_nm("Proxy-Hotspot"));
        assert!(!validar_perfil_nm(""));
        assert!(!validar_perfil_nm("   "));
        assert!(!validar_perfil_nm("perfil\nmalo"));

        assert!(validar_dhcp_range("192.168.1.10,192.168.1.20"));
        assert!(validar_dhcp_range(" 192.168.1.10 , 192.168.1.20 "));
        assert!(!validar_dhcp_range("192.168.1.10"));
        assert!(!validar_dhcp_range("192.168.1.10,192.168.1.20,192.168.1.30"));
        assert!(!validar_dhcp_range("192.168.1.10,no-ip"));

        assert!(validar_nft_table("p51_proxy_guard"));
        assert!(validar_nft_table("_tabla1"));
        assert!(!validar_nft_table(""));
        assert!(!validar_nft_table("1tabla"));
        assert!(!validar_nft_table("tabla-mala"));
        assert!(!validar_nft_table("tabla con espacio"));
        assert!(!validar_nft_table(&"a".repeat(65)));

        assert_eq!(percent_encode("us er@x:p:a/ss"), "us%20er%40x%3Ap%3Aa%2Fss");
        assert_eq!(percent_decode("us%20er%40x%3Ap%3Aa%2Fss"), "us er@x:p:a/ss");
        assert_eq!(percent_decode("sin-porcentaje"), "sin-porcentaje");
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("a%ZZ"), "a%ZZ");
    }
}
