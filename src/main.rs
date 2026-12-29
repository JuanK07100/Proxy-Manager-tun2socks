#!/usr/bin/env rust
// Gestor unificado SOCKS5 + tun2socks + hotspot Wi-Fi / Ethernet para Fedora/Linux.
// Traduccion a Rust de proxy-manager-v2.sh con correcciones.

use sha2::{Digest, Sha256};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::str::FromStr;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zip::ZipArchive;

mod gui;

// ========================= CONFIGURACION =========================
const DEFAULT_PROXY_IP: &str = "10.221.171.82";
const PROXY_PORT: u16 = 1080;

const DEFAULT_TUN: &str = "tun0";
const DEFAULT_METRIC: u32 = 1;
const DEFAULT_TUN_ADDRESS: &str = "198.18.0.1/15";

const DEFAULT_HOTSPOT_CONN: &str = "Proxy-Hotspot";
const HOTSPOT_IFACE: &str = "wlp4s0";
const DEFAULT_HOTSPOT_SSID: &str = "P51-Proxy";
const DEFAULT_HOTSPOT_NETWORK: &str = "10.42.0.0/24";
const DEFAULT_HOTSPOT_GATEWAY_CIDR: &str = "10.42.0.1/24";

const DEFAULT_ETHERNET_CONN: &str = "Proxy-Ethernet";
const ETHERNET_IFACE: &str = "enp0s25";
const DEFAULT_ETHERNET_ADDRESS: &str = "192.168.1.2/24";
const DEFAULT_ETHERNET_NETWORK: &str = "192.168.1.0/24";
const DEFAULT_ETHERNET_DHCP_RANGE: &str = "192.168.1.117,192.168.1.254";

const STATE: &str = "/run/proxy-toggle.state";
const PIDFILE: &str = "/run/proxy-toggle.pid";
const RUNTIME_DIR: &str = "/run/proxy-manager";
const LOG_NAME: &str = "proxy-toggle.log";
const LOG: &str = "/run/proxy-manager/proxy-toggle.log";
const UID_ROOT: u32 = 0;
const SAVED_IP: &str = "/etc/proxy-toggle-ip";
const HOTSPOT_STATE: &str = "/run/proxy-hotspot-toggle.state";
const ETHERNET_STATE: &str = "/run/proxy-ethernet-toggle.state";
const DEFAULT_KILLSWITCH_TABLE: &str = "p51_proxy_guard";
const NFT_OWNER_DIR: &str = "/etc/proxy-manager";
const NFT_OWNER_FILE: &str = "nft-ownership";
const NFT_OWNER_SCHEMA: u32 = 2;
const NFT_OWNER_CHAIN_PREFIX: &str = "pm_owner_";
const LOCKFILE: &str = "/run/lock/proxy-manager.lock";
const TUN2SOCKS_DEFAULT: &str = "/usr/local/bin/tun2socks";
const TUN2SOCKS_YAML_PREFIX: &str = "proxy-manager-";
const TUN2SOCKS_YAML_SUFFIX: &str = ".yaml";
const TUN2SOCKS_YAML_LOGLEVEL: &str = "warn";
const TUN2SOCKS_YAML_UDP_TIMEOUT: &str = "60s";

const TUN2SOCKS_VERSION: &str = "v2.7.0";
const TUN2SOCKS_ASSET: &str = "tun2socks-linux-amd64.zip";
const TUN2SOCKS_SHA256: &str = "a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381";
const TUN2SOCKS_URL: &str =
    "https://github.com/xjasonlyu/tun2socks/releases/download/v2.7.0/tun2socks-linux-amd64.zip";
const CONFIG_FILE: &str = "/etc/proxy-manager.conf";
// =================================================================

// ------------------------- Interfaces de red -------------------------
static ETH_IFACE_RT: RwLock<String> = RwLock::new(String::new());
static HOT_IFACE_RT: RwLock<String> = RwLock::new(String::new());

fn _iface_prio(name: &str) -> u8 {
    let p = Path::new("/sys/class/net").join(name);
    let up = fs::read_to_string(p.join("operstate"))
        .map(|s| s.trim() == "up")
        .unwrap_or(false);
    let carrier = fs::read_to_string(p.join("carrier"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false);

    match (up, carrier) {
        (true, true) => 0,
        (true, false) => 1,
        _ => 2,
    }
}

fn detect_ethernet_iface() -> Option<String> {
    let mut cands: Vec<(String, u8)> = Vec::new();

    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let p = entry.path();

            if !p.join("device").exists() {
                continue;
            }
            if p.join("wireless").exists() || p.join("phy80211").exists() {
                continue;
            }

            let type_ok = fs::read_to_string(p.join("type"))
                .map(|s| s.trim() == "1")
                .unwrap_or(false);

            if !type_ok {
                continue;
            }

            cands.push((name.clone(), _iface_prio(&name)));
        }
    }

    cands.sort_by_key(|(_, p)| *p);
    cands.into_iter().next().map(|(n, _)| n)
}

fn detect_hotspot_iface() -> Option<String> {
    let mut cands: Vec<(String, u8)> = Vec::new();

    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let p = entry.path();

            if !p.join("device").exists() {
                continue;
            }

            if !p.join("wireless").exists() && !p.join("phy80211").exists() {
                continue;
            }

            cands.push((name.clone(), _iface_prio(&name)));
        }
    }

    cands.sort_by_key(|(_, p)| *p);
    cands.into_iter().next().map(|(n, _)| n)
}

fn ethernet_iface() -> String {
    let mut g = ETH_IFACE_RT.write().unwrap();

    if g.is_empty() {
        *g = detect_ethernet_iface().unwrap_or_else(|| ETHERNET_IFACE.to_string());
    }

    g.clone()
}

fn hotspot_iface() -> String {
    let mut g = HOT_IFACE_RT.write().unwrap();

    if g.is_empty() {
        *g = detect_hotspot_iface().unwrap_or_else(|| HOTSPOT_IFACE.to_string());
    }

    g.clone()
}

fn set_ethernet_iface(name: &str) {
    *ETH_IFACE_RT.write().unwrap() = name.to_string();
}

fn set_hotspot_iface(name: &str) {
    *HOT_IFACE_RT.write().unwrap() = name.to_string();
}

fn reset_ethernet_iface() {
    *ETH_IFACE_RT.write().unwrap() = String::new();
}

fn reset_hotspot_iface() {
    *HOT_IFACE_RT.write().unwrap() = String::new();
}

// ------------------------- Parametros de red -------------------------
static TUN_RT: RwLock<String> = RwLock::new(String::new());
static TUN_ADDRESS_RT: RwLock<String> = RwLock::new(String::new());
static METRIC_RT: RwLock<u32> = RwLock::new(DEFAULT_METRIC);
static HOTSPOT_SSID_RT: RwLock<String> = RwLock::new(String::new());
static HOTSPOT_NETWORK_RT: RwLock<String> = RwLock::new(String::new());
static HOTSPOT_CONN_RT: RwLock<String> = RwLock::new(String::new());
static ETHERNET_CONN_RT: RwLock<String> = RwLock::new(String::new());
static ETHERNET_ADDRESS_RT: RwLock<String> = RwLock::new(String::new());
static ETHERNET_NETWORK_RT: RwLock<String> = RwLock::new(String::new());
static ETHERNET_DHCP_RANGE_RT: RwLock<String> = RwLock::new(String::new());
static KILLSWITCH_TABLE_RT: RwLock<String> = RwLock::new(String::new());
static PROXY_PORT_RT: RwLock<u16> = RwLock::new(PROXY_PORT);

fn tun() -> String {
    let g = TUN_RT.read().unwrap();
    if g.is_empty() { DEFAULT_TUN.to_string() } else { g.clone() }
}
fn set_tun(name: &str) {
    *TUN_RT.write().unwrap() = name.to_string();
}
fn reset_tun() {
    *TUN_RT.write().unwrap() = DEFAULT_TUN.to_string();
}

fn tun_address() -> String {
    let g = TUN_ADDRESS_RT.read().unwrap();
    if g.is_empty() { DEFAULT_TUN_ADDRESS.to_string() } else { g.clone() }
}
fn set_tun_address(value: &str) {
    *TUN_ADDRESS_RT.write().unwrap() = value.to_string();
}
fn reset_tun_address() {
    *TUN_ADDRESS_RT.write().unwrap() = DEFAULT_TUN_ADDRESS.to_string();
}

fn metric() -> u32 {
    *METRIC_RT.read().unwrap()
}
fn set_metric(value: u32) {
    *METRIC_RT.write().unwrap() = value;
}
fn reset_metric() {
    *METRIC_RT.write().unwrap() = DEFAULT_METRIC;
}

fn hotspot_ssid() -> String {
    let g = HOTSPOT_SSID_RT.read().unwrap();
    if g.is_empty() { DEFAULT_HOTSPOT_SSID.to_string() } else { g.clone() }
}
fn set_hotspot_ssid(value: &str) {
    *HOTSPOT_SSID_RT.write().unwrap() = value.to_string();
}
fn reset_hotspot_ssid() {
    *HOTSPOT_SSID_RT.write().unwrap() = DEFAULT_HOTSPOT_SSID.to_string();
}

fn hotspot_network() -> String {
    let g = HOTSPOT_NETWORK_RT.read().unwrap();
    if g.is_empty() { DEFAULT_HOTSPOT_NETWORK.to_string() } else { g.clone() }
}
fn set_hotspot_network(value: &str) {
    *HOTSPOT_NETWORK_RT.write().unwrap() = value.to_string();
}
fn reset_hotspot_network() {
    *HOTSPOT_NETWORK_RT.write().unwrap() = DEFAULT_HOTSPOT_NETWORK.to_string();
}

fn hotspot_conn() -> String {
    let g = HOTSPOT_CONN_RT.read().unwrap();
    if g.is_empty() { DEFAULT_HOTSPOT_CONN.to_string() } else { g.clone() }
}
fn set_hotspot_conn(value: &str) {
    *HOTSPOT_CONN_RT.write().unwrap() = value.to_string();
}
fn reset_hotspot_conn() {
    *HOTSPOT_CONN_RT.write().unwrap() = DEFAULT_HOTSPOT_CONN.to_string();
}

fn ethernet_conn() -> String {
    let g = ETHERNET_CONN_RT.read().unwrap();
    if g.is_empty() { DEFAULT_ETHERNET_CONN.to_string() } else { g.clone() }
}
fn set_ethernet_conn(value: &str) {
    *ETHERNET_CONN_RT.write().unwrap() = value.to_string();
}
fn reset_ethernet_conn() {
    *ETHERNET_CONN_RT.write().unwrap() = DEFAULT_ETHERNET_CONN.to_string();
}

fn ethernet_address() -> String {
    let g = ETHERNET_ADDRESS_RT.read().unwrap();
    if g.is_empty() { DEFAULT_ETHERNET_ADDRESS.to_string() } else { g.clone() }
}
fn set_ethernet_address(value: &str) {
    *ETHERNET_ADDRESS_RT.write().unwrap() = value.to_string();
}
fn reset_ethernet_address() {
    *ETHERNET_ADDRESS_RT.write().unwrap() = DEFAULT_ETHERNET_ADDRESS.to_string();
}

fn ethernet_network() -> String {
    let g = ETHERNET_NETWORK_RT.read().unwrap();
    if g.is_empty() { DEFAULT_ETHERNET_NETWORK.to_string() } else { g.clone() }
}
fn set_ethernet_network(value: &str) {
    *ETHERNET_NETWORK_RT.write().unwrap() = value.to_string();
}
fn reset_ethernet_network() {
    *ETHERNET_NETWORK_RT.write().unwrap() = DEFAULT_ETHERNET_NETWORK.to_string();
}

fn ethernet_dhcp_range() -> String {
    let g = ETHERNET_DHCP_RANGE_RT.read().unwrap();
    if g.is_empty() { DEFAULT_ETHERNET_DHCP_RANGE.to_string() } else { g.clone() }
}
fn set_ethernet_dhcp_range(value: &str) {
    *ETHERNET_DHCP_RANGE_RT.write().unwrap() = value.to_string();
}
fn reset_ethernet_dhcp_range() {
    *ETHERNET_DHCP_RANGE_RT.write().unwrap() = DEFAULT_ETHERNET_DHCP_RANGE.to_string();
}

fn killswitch_table() -> String {
    let g = KILLSWITCH_TABLE_RT.read().unwrap();
    if g.is_empty() { DEFAULT_KILLSWITCH_TABLE.to_string() } else { g.clone() }
}
fn set_killswitch_table(value: &str) {
    *KILLSWITCH_TABLE_RT.write().unwrap() = value.to_string();
}
fn reset_killswitch_table() {
    *KILLSWITCH_TABLE_RT.write().unwrap() = DEFAULT_KILLSWITCH_TABLE.to_string();
}

fn proxy_port_runtime() -> u16 {
    *PROXY_PORT_RT.read().unwrap()
}
fn set_proxy_port_runtime(value: u16) {
    if value > 0 {
        *PROXY_PORT_RT.write().unwrap() = value;
    }
}

// Gateway IPv4 (con prefijo) derivado de una red CIDR.
fn gateway_cidr_de_red(net: &str) -> Option<String> {
    let (ip_s, prefix_s) = net.split_once('/')?;
    let prefix: u32 = prefix_s.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let ip = Ipv4Addr::from_str(ip_s).ok()?;
    if prefix == 32 {
        return Some(format!("{}/32", ip));
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let network = u32::from(ip) & mask;
    let gateway = Ipv4Addr::from(network + 1);
    Some(format!("{}/{}", gateway, prefix))
}

// Direccion del gateway del hotspot derivada de su red CIDR.
fn hotspot_gateway_cidr() -> String {
    gateway_cidr_de_red(&hotspot_network())
        .unwrap_or_else(|| DEFAULT_HOTSPOT_GATEWAY_CIDR.to_string())
}

// Direccion IPv4 sin prefijo, para mensajes de gateway/DNS.
fn ipv4_sin_prefijo(cidr: &str) -> String {
    cidr.split('/').next().unwrap_or(cidr).to_string()
}

#[derive(Clone)]
struct Config {
    proxy_ip: String,
    proxy_port: u16,
    proxy_user: String,
    proxy_pass: String,
    tun2socks: String,
    socks: String,
    ethernet_iface: String,
    hotspot_iface: String,
    tun: String,
    tun_address: String,
    metric: u32,
    hotspot_ssid: String,
    hotspot_network: String,
    hotspot_conn: String,
    ethernet_conn: String,
    ethernet_address: String,
    ethernet_network: String,
    ethernet_dhcp_range: String,
    killswitch_table: String,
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

impl Config {
    fn apply_runtime(&self) {
        if self.ethernet_iface.is_empty() {
            reset_ethernet_iface();
        } else {
            set_ethernet_iface(&self.ethernet_iface);
        }

        if self.hotspot_iface.is_empty() {
            reset_hotspot_iface();
        } else {
            set_hotspot_iface(&self.hotspot_iface);
        }

        if valid_iface(&self.tun) {
            set_tun(&self.tun);
        } else {
            reset_tun();
        }
        if validar_cidr(&self.tun_address) {
            set_tun_address(&self.tun_address);
        } else {
            reset_tun_address();
        }
        if self.metric == DEFAULT_METRIC {
            reset_metric();
        } else {
            set_metric(self.metric);
        }
        if validar_ssid(&self.hotspot_ssid) {
            set_hotspot_ssid(&self.hotspot_ssid);
        } else {
            reset_hotspot_ssid();
        }
        if validar_cidr_v4(&self.hotspot_network) {
            set_hotspot_network(&self.hotspot_network);
        } else {
            reset_hotspot_network();
        }
        if validar_perfil_nm(&self.hotspot_conn) {
            set_hotspot_conn(&self.hotspot_conn);
        } else {
            reset_hotspot_conn();
        }
        if validar_perfil_nm(&self.ethernet_conn) {
            set_ethernet_conn(&self.ethernet_conn);
        } else {
            reset_ethernet_conn();
        }
        if validar_cidr_v4(&self.ethernet_address) {
            set_ethernet_address(&self.ethernet_address);
        } else {
            reset_ethernet_address();
        }
        if validar_cidr_v4(&self.ethernet_network) {
            set_ethernet_network(&self.ethernet_network);
        } else {
            reset_ethernet_network();
        }
        if validar_dhcp_range(&self.ethernet_dhcp_range) {
            set_ethernet_dhcp_range(&self.ethernet_dhcp_range);
        } else {
            reset_ethernet_dhcp_range();
        }
        if validar_nft_table(&self.killswitch_table) {
            set_killswitch_table(&self.killswitch_table);
        } else {
            reset_killswitch_table();
        }
        if self.proxy_port > 0 {
            set_proxy_port_runtime(self.proxy_port);
        }
    }
}

struct ProxyState {
    ip: String,
    upstream_iface: String,
    upstream_gw: String,
    ipv6: String,
    route_added: String,
    udp_supported: String,
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ------------------------- Utilidades -------------------------
fn out_text(o: Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn ok_cmd(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn text_cmd(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(out_text)
        .unwrap_or_default()
}

fn is_executable(p: &Path) -> bool {
    fs::metadata(p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return if is_executable(&p) { Some(p) } else { None };
    }
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn command_exists(name: &str) -> bool {
    find_in_path(name).is_some()
}

fn read_line(prompt: &str) -> Option<String> {
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim_end_matches(['\n', '\r']).to_string()),
    }
}

fn pausa() {
    println!();
    let _ = read_line("Presiona Enter para continuar...");
}

fn validar_ip(s: &str) -> bool {
    Ipv4Addr::from_str(s).is_ok()
}

fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

fn validar_cidr_v4(s: &str) -> bool {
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

fn validar_cidr(s: &str) -> bool {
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

fn validar_ssid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 32 && !s.chars().any(|c| c.is_control())
}

fn validar_perfil_nm(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(|c| c.is_control())
}

fn validar_dhcp_range(s: &str) -> bool {
    let parts: Vec<&str> = s.split(',').collect();
    parts.len() == 2 && validar_ip(parts[0].trim()) && validar_ip(parts[1].trim())
}

fn validar_nft_table(s: &str) -> bool {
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

fn percent_encode(s: &str) -> String {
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

fn percent_decode(s: &str) -> String {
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

fn load_config(cfg: &mut Config) {
    let content = match fs::read_to_string(CONFIG_FILE) {
        Ok(c) => c,
        Err(_) => return,
    };
    for line in content.lines() {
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
                    eprintln!("Aviso: valor invalido para 'tun' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "tun_address" => {
                if validar_cidr(v) {
                    cfg.tun_address = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'tun_address' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "metric" => {
                if let Ok(m) = v.parse::<u32>() {
                    cfg.metric = m;
                } else {
                    eprintln!("Aviso: valor invalido para 'metric' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "hotspot_ssid" => {
                if validar_ssid(v) {
                    cfg.hotspot_ssid = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'hotspot_ssid' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "hotspot_network" => {
                if validar_cidr_v4(v) {
                    cfg.hotspot_network = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'hotspot_network' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "hotspot_conn" => {
                if validar_perfil_nm(v) {
                    cfg.hotspot_conn = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'hotspot_conn' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "ethernet_conn" => {
                if validar_perfil_nm(v) {
                    cfg.ethernet_conn = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'ethernet_conn' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "ethernet_address" => {
                if validar_cidr_v4(v) {
                    cfg.ethernet_address = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'ethernet_address' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "ethernet_network" => {
                if validar_cidr_v4(v) {
                    cfg.ethernet_network = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'ethernet_network' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "ethernet_dhcp_range" => {
                if validar_dhcp_range(v) {
                    cfg.ethernet_dhcp_range = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'ethernet_dhcp_range' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            "killswitch_table" => {
                if validar_nft_table(v) {
                    cfg.killswitch_table = v.to_string();
                } else {
                    eprintln!("Aviso: valor invalido para 'killswitch_table' en {}; se conserva el valor por defecto.", CONFIG_FILE);
                }
            }
            _ => {}
        }
    }
}

fn save_config(cfg: &Config) -> io::Result<()> {
    let content = format!(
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
    );
    write_private(CONFIG_FILE, &content)
}

fn construir_proxy_socks5(cfg: &Config) -> String {
    if !cfg.proxy_user.is_empty() {
        format!(
            "socks5://{}:{}@{}:{}",
            percent_encode(&cfg.proxy_user),
            percent_encode(&cfg.proxy_pass),
            cfg.proxy_ip,
            cfg.proxy_port
        )
    } else {
        format!("socks5://{}:{}", cfg.proxy_ip, cfg.proxy_port)
    }
}

fn actualizar_proxy(cfg: &mut Config) {
    cfg.socks = construir_proxy_socks5(cfg);
}

// Configuracion YAML tipada y de lista blanca cerrada para tun2socks v2.7.0.
// Ver engine/key.go (yaml tags) y main.go: los campos desconocidos se rechazan
// en Rust; nunca se serializa texto YAML arbitrario ni se habilitan hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tun2socksYaml {
    device: String,
    proxy: String,
    interface: String,
    loglevel: String,
    udp_timeout: String,
}

fn escalar_yaml(s: &str) -> io::Result<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' | '\r' | '\n' => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Caracter de control no admitido en YAML de tun2socks.",
                ));
            }
            c if c.is_control() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Caracter de control no admitido en YAML de tun2socks.",
                ));
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

impl Tun2socksYaml {
    fn desde_config(cfg: &Config, device: &str, interface: &str) -> io::Result<Self> {
        if !valid_iface(device) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz del tunel no valida para YAML.",
            ));
        }
        if !valid_iface(interface) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz fisica no valida para YAML.",
            ));
        }
        if !validar_ip(&cfg.proxy_ip) || cfg.proxy_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Proxy SOCKS5 no valido para YAML.",
            ));
        }
        Ok(Self {
            device: device.to_string(),
            proxy: construir_proxy_socks5(cfg),
            interface: interface.to_string(),
            loglevel: TUN2SOCKS_YAML_LOGLEVEL.to_string(),
            udp_timeout: TUN2SOCKS_YAML_UDP_TIMEOUT.to_string(),
        })
    }

    fn serializar(&self) -> io::Result<String> {
        if !valid_iface(&self.device) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz del tunel no valida para YAML.",
            ));
        }
        if !valid_iface(&self.interface) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz fisica no valida para YAML.",
            ));
        }
        if !self.proxy.starts_with("socks5://") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Proxy SOCKS5 no valido para YAML.",
            ));
        }
        if self.loglevel != TUN2SOCKS_YAML_LOGLEVEL {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Nivel de log no permitido para YAML.",
            ));
        }
        if self.udp_timeout != TUN2SOCKS_YAML_UDP_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Timeout UDP no permitido para YAML.",
            ));
        }
        let device = escalar_yaml(&self.device)?;
        let proxy = escalar_yaml(&self.proxy)?;
        let interface = escalar_yaml(&self.interface)?;
        let loglevel = escalar_yaml(&self.loglevel)?;
        let udp_timeout = escalar_yaml(&self.udp_timeout)?;
        Ok(format!(
            "device: {}\nproxy: {}\ninterface: {}\nloglevel: {}\nudp-timeout: {}\n",
            device, proxy, interface, loglevel, udp_timeout
        ))
    }
}

fn validar_basename_yaml(nombre: &str) -> bool {
    if nombre.is_empty() || nombre.len() > 255 || nombre.contains("..") {
        return false;
    }
    if !nombre.starts_with(TUN2SOCKS_YAML_PREFIX) || !nombre.ends_with(TUN2SOCKS_YAML_SUFFIX) {
        return false;
    }
    nombre
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn nombre_yaml_sesion(pid: u32, contador: usize, intento: usize) -> String {
    format!(
        "{}{}-{}-{}{}",
        TUN2SOCKS_YAML_PREFIX, pid, contador, intento, TUN2SOCKS_YAML_SUFFIX
    )
}

fn crear_yaml_privado_sesion(contenido: &[u8]) -> io::Result<(String, File)> {
    static CONTADOR_YAML: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    let pid = std::process::id();
    let contador = CONTADOR_YAML.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    for intento in 0..1000usize {
        let nombre = nombre_yaml_sesion(pid, contador, intento);
        match crear_archivo_privado_exclusivo(&nombre, contenido) {
            Ok(archivo) => return Ok((nombre, archivo)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "No se pudo crear un archivo YAML exclusivo para tun2socks.",
    ))
}

fn buscar_tun2socks(cfg: &mut Config) -> bool {
    if is_executable(Path::new(&cfg.tun2socks)) {
        return true;
    }
    if let Some(found) = find_in_path("tun2socks") {
        cfg.tun2socks = found.to_string_lossy().into_owned();
        return true;
    }
    false
}

fn write_private(path: &str, content: &str) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(content.as_bytes())
}

fn read_first_line(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()?
        .lines()
        .next()
        .map(|s| s.trim().to_string())
}

// ------------------------- Archivos privados de /run/proxy-manager -------------------------
fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn validar_directorio_privado_fd(fd: RawFd, uid_esperado: u32) -> io::Result<()> {
    let st = fstat_fd(fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "El directorio runtime no es un directorio real.",
        ));
    }
    if st.st_uid != uid_esperado {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "El directorio runtime tiene un propietario incorrecto.",
        ));
    }
    if (st.st_mode & 0o7777) != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "El directorio runtime debe tener permisos 0700.",
        ));
    }
    Ok(())
}

fn validar_archivo_privado_fd(fd: RawFd, uid_esperado: u32, modo_esperado: u32) -> io::Result<()> {
    let st = fstat_fd(fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "El archivo privado no es un archivo regular.",
        ));
    }
    if st.st_uid != uid_esperado {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "El archivo privado tiene un propietario incorrecto.",
        ));
    }
    if (st.st_mode & 0o7777) != modo_esperado {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "El archivo privado tiene permisos incorrectos.",
        ));
    }
    if st.st_nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "El archivo privado tiene un numero de enlaces no permitido.",
        ));
    }
    Ok(())
}

fn abrir_directorio_privado(ruta: &Path, crear: bool, uid_esperado: u32) -> io::Result<File> {
    let cpath = CString::new(ruta.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "Ruta runtime invalida.")
    })?;
    if crear {
        let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
        if rc != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(e);
            }
        }
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = unsafe { File::from_raw_fd(fd) };
    validar_directorio_privado_fd(dir.as_raw_fd(), uid_esperado)?;
    Ok(dir)
}

fn asegurar_directorio_runtime() -> io::Result<File> {
    abrir_directorio_privado(Path::new(RUNTIME_DIR), true, UID_ROOT)
}

fn abrir_directorio_runtime_existente() -> io::Result<File> {
    abrir_directorio_privado(Path::new(RUNTIME_DIR), false, UID_ROOT)
}

fn validar_nombre_runtime(nombre: &str) -> io::Result<CString> {
    if nombre.is_empty()
        || nombre == "."
        || nombre == ".."
        || nombre.contains('/')
        || nombre.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nombre de archivo runtime invalido.",
        ));
    }
    CString::new(nombre).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "Nombre de archivo runtime invalido.")
    })
}

fn abrir_archivo_en_directorio(
    dir: &File,
    nombre: &str,
    flags: libc::c_int,
    modo: libc::mode_t,
) -> io::Result<File> {
    let cname = validar_nombre_runtime(nombre)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            modo,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn abrir_log_nueva_sesion_en(dir: &File, uid_esperado: u32) -> io::Result<File> {
    let archivo = abrir_archivo_en_directorio(
        dir,
        LOG_NAME,
        libc::O_RDWR | libc::O_CREAT | libc::O_APPEND,
        0o600,
    )?;
    validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)?;
    if unsafe { libc::ftruncate(archivo.as_raw_fd(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(archivo)
}

fn abrir_log_lectura_en(dir: &File, uid_esperado: u32) -> io::Result<File> {
    let archivo = abrir_archivo_en_directorio(
        dir,
        LOG_NAME,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )?;
    validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)?;
    Ok(archivo)
}

fn truncar_log_en(dir: &File, uid_esperado: u32) -> io::Result<()> {
    let _archivo = abrir_log_nueva_sesion_en(dir, uid_esperado)?;
    Ok(())
}

fn abrir_log_sesion_nueva() -> io::Result<File> {
    let dir = asegurar_directorio_runtime()?;
    abrir_log_nueva_sesion_en(&dir, UID_ROOT)
}

fn abrir_log_lectura() -> io::Result<File> {
    let dir = abrir_directorio_runtime_existente()?;
    abrir_log_lectura_en(&dir, UID_ROOT)
}

fn truncar_log_runtime() -> io::Result<()> {
    let dir = asegurar_directorio_runtime()?;
    truncar_log_en(&dir, UID_ROOT)
}

fn leer_log_runtime(limite_bytes: Option<u64>) -> io::Result<String> {
    let mut archivo = abrir_log_lectura()?;
    if let Some(max) = limite_bytes {
        let len = archivo.metadata()?.len();
        let inicio = len.saturating_sub(max);
        if inicio > 0 {
            archivo.seek(SeekFrom::Start(inicio))?;
        }
    }
    let mut buf = Vec::new();
    archivo.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn log_runtime_existe() -> bool {
    abrir_log_lectura().is_ok()
}

fn crear_archivo_privado_exclusivo_en(
    dir: &File,
    nombre: &str,
    contenido: &[u8],
    uid_esperado: u32,
) -> io::Result<File> {
    let cname = validar_nombre_runtime(nombre)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut archivo = unsafe { File::from_raw_fd(fd) };
    let resultado = (|| -> io::Result<()> {
        validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)?;
        archivo.write_all(contenido)?;
        if unsafe { libc::fsync(archivo.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(e) = resultado {
        drop(archivo);
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0);
        }
        return Err(e);
    }
    Ok(archivo)
}

fn crear_archivo_privado_exclusivo(nombre: &str, contenido: &[u8]) -> io::Result<File> {
    let dir = asegurar_directorio_runtime()?;
    crear_archivo_privado_exclusivo_en(&dir, nombre, contenido, UID_ROOT)
}

fn eliminar_archivo_yaml_en(dir: &File, nombre: &str, uid_esperado: u32) -> io::Result<()> {
    if !validar_basename_yaml(nombre) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nombre de YAML de sesion invalido.",
        ));
    }
    let cname = validar_nombre_runtime(nombre)?;
    match abrir_archivo_en_directorio(dir, nombre, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(archivo) => {
            validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    if unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

fn cmdline_usa_config(args: &[String], ruta: &str) -> bool {
    args.windows(2)
        .any(|w| w[0] == "--config" && w[1] == ruta)
        || args.iter().any(|a| a == &format!("--config={}", ruta))
}

fn cmdline_usa_legacy(args: &[String], tun_actual: &str) -> bool {
    args.iter().any(|a| a == "--proxy")
        && args
            .windows(2)
            .any(|w| w[0] == "--device" && w[1] == tun_actual)
}

fn args_config_en_runtime(args: &[String], runtime_dir: &Path) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let ruta = if args[i] == "--config" {
            i += 1;
            match args.get(i) {
                Some(v) => Some(v.as_str()),
                None => return false,
            }
        } else {
            args[i].strip_prefix("--config=")
        };
        if let Some(ruta) = ruta {
            let path = Path::new(ruta);
            if path.parent() == Some(runtime_dir) {
                if let Some(nombre) = path.file_name().and_then(|n| n.to_str()) {
                    if validar_basename_yaml(nombre) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn cmdline_usa_instalacion(args: &[String], runtime_dir: &Path, tun_actual: &str) -> bool {
    cmdline_usa_legacy(args, tun_actual) || args_config_en_runtime(args, runtime_dir)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EstadoUsoYaml {
    Libre,
    EnUso,
    Indeterminado,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EscaneoProcesos {
    Libre,
    Encontrado(Vec<i32>),
    Indeterminado,
}

trait FuenteProcesos {
    fn listar_pids(&self) -> Result<Vec<i32>, String>;
    fn leer_exe(&self, pid: i32) -> io::Result<PathBuf>;
    fn leer_cmdline(&self, pid: i32) -> io::Result<Vec<u8>>;
    fn existe(&self, pid: i32) -> bool;
}

struct ProcFs;

impl FuenteProcesos for ProcFs {
    fn listar_pids(&self) -> Result<Vec<i32>, String> {
        let entries = fs::read_dir("/proc").map_err(|e| e.to_string())?;
        let mut pids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_digit()) {
                if let Ok(pid) = name.parse::<i32>() {
                    if pid > 0 {
                        pids.push(pid);
                    }
                }
            }
        }
        Ok(pids)
    }

    fn leer_exe(&self, pid: i32) -> io::Result<PathBuf> {
        fs::read_link(format!("/proc/{}/exe", pid))
    }

    fn leer_cmdline(&self, pid: i32) -> io::Result<Vec<u8>> {
        fs::read(format!("/proc/{}/cmdline", pid))
    }

    fn existe(&self, pid: i32) -> bool {
        if unsafe { libc::kill(pid, 0) } == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
}

fn error_desaparicion(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOENT) | Some(libc::ESRCH)
    )
}

fn proceso_desaparecido<F: FuenteProcesos>(fuente: &F, pid: i32, err: &io::Error) -> bool {
    error_desaparicion(err) && !fuente.existe(pid)
}

fn parse_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn estado_uso_yaml_con<F: FuenteProcesos>(
    cfg: &Config,
    nombre: &str,
    runtime_dir: &Path,
    fuente: &F,
) -> EstadoUsoYaml {
    if !validar_basename_yaml(nombre) {
        return EstadoUsoYaml::Indeterminado;
    }
    let ruta = runtime_dir.join(nombre).to_string_lossy().into_owned();
    let expected = fs::canonicalize(&cfg.tun2socks).ok();
    let pids = match fuente.listar_pids() {
        Ok(p) => p,
        Err(_) => return EstadoUsoYaml::Indeterminado,
    };
    let mut indeterminado = false;
    for pid in pids {
        match fuente.leer_exe(pid) {
            Ok(exe) => {
                if let Some(expected) = &expected {
                    if &exe != expected {
                        continue;
                    }
                }
                match fuente.leer_cmdline(pid) {
                    Ok(raw) => {
                        let args = parse_cmdline(&raw);
                        if cmdline_usa_config(&args, &ruta) {
                            if expected.is_some() {
                                return EstadoUsoYaml::EnUso;
                            }
                            indeterminado = true;
                        }
                    }
                    Err(e) if proceso_desaparecido(fuente, pid, &e) => continue,
                    Err(_) => indeterminado = true,
                }
            }
            Err(e) if proceso_desaparecido(fuente, pid, &e) => continue,
            Err(_) => match fuente.leer_cmdline(pid) {
                Ok(raw) => {
                    let args = parse_cmdline(&raw);
                    if cmdline_usa_config(&args, &ruta) {
                        indeterminado = true;
                    }
                }
                Err(e) if proceso_desaparecido(fuente, pid, &e) => continue,
                Err(_) => indeterminado = true,
            },
        }
    }
    if indeterminado {
        EstadoUsoYaml::Indeterminado
    } else {
        EstadoUsoYaml::Libre
    }
}

fn estado_uso_yaml_en(cfg: &Config, nombre: &str, runtime_dir: &Path) -> EstadoUsoYaml {
    estado_uso_yaml_con(cfg, nombre, runtime_dir, &ProcFs)
}

fn escanear_procesos_con<F: FuenteProcesos>(
    cfg: &Config,
    runtime_dir: &Path,
    tun_actual: &str,
    fuente: &F,
) -> EscaneoProcesos {
    let expected = fs::canonicalize(&cfg.tun2socks).ok();
    let pids = match fuente.listar_pids() {
        Ok(p) => p,
        Err(_) => return EscaneoProcesos::Indeterminado,
    };
    let mut encontrados = Vec::new();
    let mut indeterminado = false;
    for pid in pids {
        match fuente.leer_exe(pid) {
            Ok(exe) => {
                if let Some(expected) = &expected {
                    if &exe != expected {
                        continue;
                    }
                }
                match fuente.leer_cmdline(pid) {
                    Ok(raw) => {
                        let args = parse_cmdline(&raw);
                        if cmdline_usa_instalacion(&args, runtime_dir, tun_actual) {
                            if expected.is_some() {
                                encontrados.push(pid);
                            } else {
                                indeterminado = true;
                            }
                        }
                    }
                    Err(e) if proceso_desaparecido(fuente, pid, &e) => continue,
                    Err(_) => indeterminado = true,
                }
            }
            Err(e) if proceso_desaparecido(fuente, pid, &e) => continue,
            Err(_) => match fuente.leer_cmdline(pid) {
                Ok(raw) => {
                    let args = parse_cmdline(&raw);
                    if cmdline_usa_instalacion(&args, runtime_dir, tun_actual) {
                        indeterminado = true;
                    }
                }
                Err(e) if proceso_desaparecido(fuente, pid, &e) => continue,
                Err(_) => indeterminado = true,
            },
        }
    }
    if indeterminado {
        EscaneoProcesos::Indeterminado
    } else if !encontrados.is_empty() {
        encontrados.sort_unstable();
        encontrados.dedup();
        EscaneoProcesos::Encontrado(encontrados)
    } else {
        EscaneoProcesos::Libre
    }
}

fn limpiar_yaml_en_con<F>(dir: &File, nombre: &str, uid: u32, estado_uso: F) -> bool
where
    F: FnOnce(&str) -> EstadoUsoYaml,
{
    match estado_uso(nombre) {
        EstadoUsoYaml::Libre => {}
        EstadoUsoYaml::EnUso => {
            println!(
                "El YAML {} sigue asociado a un proceso vivo; se conserva.",
                nombre
            );
            return false;
        }
        EstadoUsoYaml::Indeterminado => {
            println!(
                "No se pudo determinar de forma concluyente si el YAML {} esta en uso; se conserva.",
                nombre
            );
            return false;
        }
    }
    match eliminar_archivo_yaml_en(dir, nombre, uid) {
        Ok(()) => true,
        Err(e) => {
            println!("No se pudo eliminar el YAML {}: {}", nombre, e);
            false
        }
    }
}

fn limpiar_yaml_si_libre(cfg: &Config, nombre: &str) -> bool {
    if !validar_basename_yaml(nombre) {
        println!("Nombre de YAML de sesion invalido; no se elimina.");
        return false;
    }
    let dir = match abrir_directorio_runtime_existente() {
        Ok(d) => d,
        Err(e) => {
            println!(
                "No se pudo abrir el directorio runtime para eliminar {}: {}",
                nombre, e
            );
            return false;
        }
    };
    limpiar_yaml_en_con(&dir, nombre, UID_ROOT, |n| {
        estado_uso_yaml_en(cfg, n, Path::new(RUNTIME_DIR))
    })
}

fn proxy_state_read() -> Option<ProxyState> {
    let content = fs::read_to_string(STATE).ok()?;
    let mut it = content.split_whitespace();
    let ip = it.next()?.to_string();
    let iface = it.next()?.to_string();
    if ip.is_empty() || iface.is_empty() {
        return None;
    }
    let gw_raw = it.next().unwrap_or("-");
    let gw = if gw_raw == "-" { String::new() } else { gw_raw.to_string() };
    let ipv6 = it.next().filter(|s| !s.is_empty()).unwrap_or("0").to_string();
    let route_added = it.next().filter(|s| !s.is_empty()).unwrap_or("1").to_string();
    // Estados antiguos: asumir que UDP no esta soportado.
    let udp_supported = it.next().filter(|s| !s.is_empty()).unwrap_or("0").to_string();
    Some(ProxyState {
        ip,
        upstream_iface: iface,
        upstream_gw: gw,
        ipv6,
        route_added,
        udp_supported,
    })
}

fn proc_start_ticks(pid: i32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let idx = stat.rfind(") ")?;
    let tail = &stat[idx + 2..];
    let fields: Vec<&str> = tail.split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    Some(fields[19].to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PidFileInfo {
    pid: i32,
    start_ticks: String,
    config: Option<String>,
}

fn parse_pidfile(content: &str) -> Option<PidFileInfo> {
    let mut it = content.split_whitespace();
    let pid = it.next()?.parse::<i32>().ok().filter(|p| *p > 0)?;
    let start_ticks = it.next().unwrap_or("").to_string();
    let mut config = None;
    for token in it {
        let value = token.strip_prefix("config=")?;
        if config.is_some() || !validar_basename_yaml(value) {
            return None;
        }
        config = Some(value.to_string());
    }
    Some(PidFileInfo {
        pid,
        start_ticks,
        config,
    })
}

fn leer_pidfile_en(path: &Path) -> Option<PidFileInfo> {
    let content = fs::read_to_string(path).ok()?;
    parse_pidfile(&content)
}

fn pidfile_matches_info_en(
    cfg: &Config,
    info: &PidFileInfo,
    runtime_dir: &Path,
    tun_actual: &str,
) -> bool {
    if info.start_ticks.is_empty() {
        return false;
    }
    if unsafe { libc::kill(info.pid, 0) } != 0 {
        return false;
    }
    let exe = match fs::read_link(format!("/proc/{}/exe", info.pid)) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let expected = match fs::canonicalize(&cfg.tun2socks) {
        Ok(p) => p,
        Err(_) => return false,
    };
    if exe != expected {
        return false;
    }
    let raw_cmdline = match fs::read(format!("/proc/{}/cmdline", info.pid)) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let args = parse_cmdline(&raw_cmdline);
    if let Some(config) = &info.config {
        let ruta = runtime_dir.join(config).to_string_lossy().into_owned();
        if !cmdline_usa_config(&args, &ruta) {
            return false;
        }
    } else if !cmdline_usa_legacy(&args, tun_actual) {
        return false;
    }
    match proc_start_ticks(info.pid) {
        Some(actual) if actual == info.start_ticks => true,
        _ => false,
    }
}

fn pidfile_matches_process_en(
    cfg: &Config,
    pidfile: &Path,
    runtime_dir: &Path,
    tun_actual: &str,
) -> bool {
    let info = match leer_pidfile_en(pidfile) {
        Some(i) => i,
        None => return false,
    };
    pidfile_matches_info_en(cfg, &info, runtime_dir, tun_actual)
}

fn pidfile_matches_process(cfg: &Config) -> bool {
    pidfile_matches_process_en(cfg, Path::new(PIDFILE), Path::new(RUNTIME_DIR), &tun())
}

fn iface_is_up(iface: &str) -> bool {
    let o = match Command::new("ip").args(["link", "show", iface]).output() {
        Ok(o) if o.status.success() => o,
        _ => return false,
    };
    let s = out_text(o);
    let flags = s
        .split_once('<')
        .and_then(|(_, r)| r.split_once('>'))
        .map(|(f, _)| f)
        .unwrap_or("");
    flags.split(',').any(|f| f == "UP")
}

fn proxy_activo(cfg: &Config) -> bool {
    if !Path::new(STATE).is_file() || !Path::new(PIDFILE).is_file() {
        return false;
    }
    pidfile_matches_process(cfg) && iface_is_up(&tun())
}

fn token_after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let mut it = s.split_whitespace();
    while let Some(t) = it.next() {
        if t == key {
            return it.next();
        }
    }
    None
}

fn ruta_por_tunel() -> bool {
    let o = Command::new("ip")
        .args(["-4", "route", "get", "1.1.1.1"])
        .output();
    let s = match o {
        Ok(o) => out_text(o),
        Err(_) => return false,
    };
    let line = s.lines().next().unwrap_or("");
    token_after(line, "dev") == Some(tun().as_str())
}

// ------------------------- Ruta y estado del upstream -------------------------
#[derive(Debug, Clone, PartialEq, Eq)]
struct RutaUpstream {
    iface: String,
    gw: String,
}

fn parse_ruta_upstream(salida: &str, tun_dev: &str) -> Result<RutaUpstream, String> {
    let line = salida
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "la consulta de ruta no devolvio datos".to_string())?;
    let dev = token_after(line, "dev")
        .ok_or_else(|| "la ruta no indica interfaz de salida".to_string())?;
    if !valid_iface(dev) {
        return Err(format!("interfaz de salida no valida: '{}'", dev));
    }
    if dev == tun_dev {
        return Err(format!("la ruta utiliza la interfaz del tunel '{}'", tun_dev));
    }
    let gw = token_after(line, "via").unwrap_or("").to_string();
    Ok(RutaUpstream {
        iface: dev.to_string(),
        gw,
    })
}

fn ruta_upstream_para_ip_con<F>(
    proxy_ip: &str,
    tun_dev: &str,
    mut ejecutar: F,
) -> Result<RutaUpstream, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    if !validar_ip(proxy_ip) {
        return Err(format!("IP SOCKS5 no valida: '{}'", proxy_ip));
    }
    if !valid_iface(tun_dev) {
        return Err("interfaz del tunel no valida".to_string());
    }
    let salida = ejecutar(&["-4", "route", "get", proxy_ip])
        .map_err(|e| format!("no se pudo consultar la ruta hacia {}: {}", proxy_ip, e))?;
    parse_ruta_upstream(&salida, tun_dev)
}

fn ip_output(args: &[&str]) -> Result<String, String> {
    let o = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("no se pudo ejecutar ip: {}", e))?;
    if !o.status.success() {
        return Err(format!("ip {} fallo", args.join(" ")));
    }
    Ok(out_text(o))
}

fn validar_estado_proxy(st: &ProxyState, tun_dev: &str) -> Result<(), String> {
    if !validar_ip(&st.ip) {
        return Err(format!("IP del servidor SOCKS5 invalida en el estado: '{}'", st.ip));
    }
    if !valid_iface(&st.upstream_iface) {
        return Err(format!(
            "interfaz upstream invalida en el estado: '{}'",
            st.upstream_iface
        ));
    }
    if st.upstream_iface == tun_dev {
        return Err(format!(
            "el upstream registrado coincide con la interfaz del tunel '{}'",
            tun_dev
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpstreamComprobacion {
    Coincide,
    Discrepancia { registrado: String, actual: String },
    Indeterminado {
        registrado: Option<String>,
        motivo: String,
    },
}

fn comprobar_upstream_con<F>(
    estado: Option<&ProxyState>,
    tun_dev: &str,
    mut ejecutar: F,
) -> UpstreamComprobacion
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    let st = match estado {
        Some(s) => s,
        None => {
            return UpstreamComprobacion::Indeterminado {
                registrado: None,
                motivo: "estado persistente ausente o incompleto".to_string(),
            }
        }
    };
    if let Err(e) = validar_estado_proxy(st, tun_dev) {
        return UpstreamComprobacion::Indeterminado {
            registrado: Some(st.upstream_iface.clone()),
            motivo: e,
        };
    }
    match ruta_upstream_para_ip_con(&st.ip, tun_dev, &mut ejecutar) {
        Ok(ruta) => {
            if ruta.iface == st.upstream_iface {
                UpstreamComprobacion::Coincide
            } else {
                UpstreamComprobacion::Discrepancia {
                    registrado: st.upstream_iface.clone(),
                    actual: ruta.iface,
                }
            }
        }
        Err(e) => UpstreamComprobacion::Indeterminado {
            registrado: Some(st.upstream_iface.clone()),
            motivo: e,
        },
    }
}

fn comprobar_upstream_para_comparticion_con<F>(
    estado: Option<&ProxyState>,
    iface_comparticion: &str,
    tun_dev: &str,
    mut ejecutar: F,
) -> Result<String, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    if !valid_iface(iface_comparticion) {
        return Err(format!(
            "Interfaz de comparticion no valida: '{}'.",
            iface_comparticion
        ));
    }
    match comprobar_upstream_con(estado, tun_dev, &mut ejecutar) {
        UpstreamComprobacion::Coincide => {}
        UpstreamComprobacion::Discrepancia { registrado, actual } => {
            return Err(format!(
                "No se compartira: el upstream registrado '{}' no coincide con el actual '{}'.",
                registrado, actual
            ));
        }
        UpstreamComprobacion::Indeterminado { registrado, motivo } => {
            return Err(match registrado {
                Some(r) => format!(
                    "No se compartira: upstream indeterminado (registrado '{}'): {}.",
                    r, motivo
                ),
                None => format!("No se compartira: upstream indeterminado: {}.", motivo),
            });
        }
    }
    let registrado = estado
        .map(|s| s.upstream_iface.as_str())
        .unwrap_or("");
    if iface_comparticion == registrado {
        return Err(format!(
            "No se puede compartir por '{}': es la interfaz upstream del proxy.",
            iface_comparticion
        ));
    }
    Ok(registrado.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClienteNft {
    iface: String,
    network: String,
    es_ethernet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NftRoles {
    table: String,
    tun: String,
    proxy_port: u16,
    hotspot_iface: String,
    hotspot_network: String,
    ethernet_iface: String,
    ethernet_network: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KillswitchSpec {
    table: String,
    tun: String,
    upstream: String,
    proxy_ip: String,
    proxy_port: u16,
    clientes: Vec<ClienteNft>,
}

fn construir_clientes_nft(
    upstream: &str,
    hot_iface: &str,
    hot_net: &str,
    eth_iface: &str,
    eth_net: &str,
) -> Result<Vec<ClienteNft>, String> {
    if !valid_iface(upstream) {
        return Err("interfaz upstream no valida".to_string());
    }
    if !valid_iface(hot_iface) {
        return Err(format!("interfaz hotspot no valida: '{}'", hot_iface));
    }
    if !valid_iface(eth_iface) {
        return Err(format!("interfaz Ethernet no valida: '{}'", eth_iface));
    }
    if !validar_cidr_v4(hot_net) {
        return Err(format!("red del hotspot no valida: '{}'", hot_net));
    }
    if !validar_cidr_v4(eth_net) {
        return Err(format!("red Ethernet no valida: '{}'", eth_net));
    }

    let entradas = [
        (hot_iface, hot_net, false),
        (eth_iface, eth_net, true),
    ];
    let mut clientes: Vec<ClienteNft> = Vec::new();
    for (iface, net, es_ethernet) in entradas {
        if iface == upstream {
            continue;
        }
        if let Some(existente) = clientes.iter_mut().find(|c| c.iface == iface) {
            if existente.network != net {
                return Err(format!(
                    "la interfaz '{}' esta configurada con redes incompatibles: {} y {}",
                    iface, existente.network, net
                ));
            }
            existente.es_ethernet = existente.es_ethernet || es_ethernet;
        } else {
            clientes.push(ClienteNft {
                iface: iface.to_string(),
                network: net.to_string(),
                es_ethernet,
            });
        }
    }
    Ok(clientes)
}

fn construir_spec_killswitch(
    roles: &NftRoles,
    upstream: &str,
    proxy_ip: &str,
) -> Result<KillswitchSpec, String> {
    if !validar_nft_table(&roles.table) {
        return Err("tabla nftables no valida para el kill switch".to_string());
    }
    if !valid_iface(&roles.tun) {
        return Err("interfaz del tunel no valida".to_string());
    }
    if !valid_iface(upstream) {
        return Err("interfaz upstream no valida".to_string());
    }
    if !validar_ip(proxy_ip) {
        return Err("IP SOCKS5 no valida para el kill switch".to_string());
    }
    if roles.proxy_port == 0 {
        return Err("puerto SOCKS5 no valido para el kill switch".to_string());
    }
    let clientes = construir_clientes_nft(
        upstream,
        &roles.hotspot_iface,
        &roles.hotspot_network,
        &roles.ethernet_iface,
        &roles.ethernet_network,
    )?;
    Ok(KillswitchSpec {
        table: roles.table.clone(),
        tun: roles.tun.clone(),
        upstream: upstream.to_string(),
        proxy_ip: proxy_ip.to_string(),
        proxy_port: roles.proxy_port,
        clientes,
    })
}

fn generar_reglas_nft(spec: &KillswitchSpec) -> String {
    let mut out = String::new();
    out.push_str(&format!("table inet {} {{\n", spec.table));

    out.push_str("    chain output_guard {\n");
    out.push_str("        type filter hook output priority -5; policy accept;\n");
    out.push_str("        oifname \"lo\" counter accept\n");
    out.push_str("        meta nfproto ipv6 counter drop\n");
    out.push_str(&format!("        oifname \"{}\" counter accept\n", spec.tun));
    for c in &spec.clientes {
        out.push_str(&format!(
            "        # LAN permitida en la interfaz de clientes {}.\n",
            c.iface
        ));
        out.push_str(&format!(
            "        oifname \"{}\" ip daddr {} counter accept\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        oifname \"{}\" udp sport 67 udp dport 68 counter accept\n",
            c.iface
        ));
        if c.es_ethernet {
            out.push_str(&format!(
                "        oifname \"{}\" udp sport 68 udp dport 67 counter accept\n",
                c.iface
            ));
        }
    }
    out.push_str(
        "        # Unico trafico externo permitido al host: SOCKS5 por el upstream y DHCPv4.\n",
    );
    out.push_str(&format!(
        "        oifname \"{}\" ip daddr {} tcp dport {} counter accept\n",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    ));
    out.push_str(&format!(
        "        oifname \"{}\" ip daddr {} udp dport {} counter accept\n",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    ));
    out.push_str(&format!(
        "        oifname \"{}\" udp sport 68 udp dport 67 counter accept\n",
        spec.upstream
    ));
    out.push_str("        counter drop\n");
    out.push_str("    }\n");

    out.push_str("    chain forward_guard {\n");
    out.push_str("        type filter hook forward priority -5; policy accept;\n");
    for c in &spec.clientes {
        out.push_str(&format!(
            "        # Clientes en {}: solo IPv4 de {} hacia el tunel.\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" meta nfproto ipv6 counter drop\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr != {} counter drop\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" counter accept\n",
            c.iface, spec.tun
        ));
        out.push_str(&format!("        iifname \"{}\" counter drop\n", c.iface));
    }
    out.push_str("    }\n");

    out.push_str("    chain input_guard {\n");
    out.push_str("        type filter hook input priority filter - 5; policy accept;\n");
    for c in &spec.clientes {
        out.push_str(&format!(
            "        # Clientes en {}: aislar servicios del host sin romper DHCP/DNS.\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" meta nfproto ipv6 counter drop\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" udp sport 68 udp dport 67 counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" udp sport 67 udp dport 68 counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ct state established,related counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" icmp type echo-request counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr != {} counter drop\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr {} udp dport 53 counter accept\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr {} tcp dport 53 counter accept\n",
            c.iface, c.network
        ));
        out.push_str(&format!("        iifname \"{}\" counter drop\n", c.iface));
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

fn nft_tokens_sin_contadores(line: &str) -> Vec<&str> {
    let raw: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == "counter" {
            out.push("counter");
            i += 1;
            if i + 3 < raw.len() && raw[i] == "packets" && raw[i + 2] == "bytes" {
                i += 4;
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn extraer_cadena<'a>(rules: &'a str, nombre: &str) -> Option<Vec<&'a str>> {
    let mut dentro = false;
    let mut out = Vec::new();
    for line in rules.lines() {
        let t = line.trim();
        if !dentro {
            if let Some(rest) = t.strip_prefix("chain ") {
                let head = rest.split('{').next().unwrap_or("").trim();
                if head == nombre && t.contains('{') {
                    dentro = true;
                }
            }
        } else if t == "}" {
            return Some(out);
        } else if !t.is_empty() {
            out.push(t);
        }
    }
    None
}

fn patron_nft(s: &str) -> Vec<String> {
    s.split_whitespace().map(|t| t.to_string()).collect()
}

fn linea_coincide_patron(line: &str, patron: &[String]) -> bool {
    if patron.is_empty() {
        return false;
    }
    let tokens = nft_tokens_sin_contadores(line);
    tokens.len() >= patron.len()
        && tokens.windows(patron.len()).any(|w| {
            w.iter()
                .zip(patron.iter())
                .all(|(a, b)| *a == b.as_str())
        })
}

fn dev_de_campo(line: &str, campo: &str) -> Option<String> {
    let tokens = nft_tokens_sin_contadores(line);
    tokens.windows(2).find_map(|w| {
        if w[0] == campo {
            Some(w[1].trim_matches('"').to_string())
        } else {
            None
        }
    })
}

fn patrones_input_cliente(c: &ClienteNft) -> Vec<Vec<String>> {
    vec![
        patron_nft(&format!(
            "iifname \"{}\" meta nfproto ipv6 counter drop",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" udp sport 68 udp dport 67 counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" udp sport 67 udp dport 68 counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" ct state established,related counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" icmp type echo-request counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr != {} counter drop",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr {} udp dport 53 counter accept",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr {} tcp dport 53 counter accept",
            c.iface, c.network
        )),
        patron_nft(&format!("iifname \"{}\" counter drop", c.iface)),
    ]
}

fn patrones_forward_cliente(c: &ClienteNft, tun_dev: &str) -> Vec<Vec<String>> {
    vec![
        patron_nft(&format!(
            "iifname \"{}\" meta nfproto ipv6 counter drop",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr != {} counter drop",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "iifname \"{}\" oifname \"{}\" counter accept",
            c.iface, tun_dev
        )),
        patron_nft(&format!("iifname \"{}\" counter drop", c.iface)),
    ]
}

fn validar_cadena_clientes(
    cadena: &[&str],
    spec: &KillswitchSpec,
    es_input: bool,
) -> Result<(), String> {
    let nombre = if es_input { "input_guard" } else { "forward_guard" };
    for line in cadena {
        if let Some(dev) = dev_de_campo(line, "iifname") {
            if !spec.clientes.iter().any(|c| c.iface == dev) {
                return Err(format!(
                    "{} contiene reglas de cliente para la interfaz no cliente '{}'",
                    nombre, dev
                ));
            }
        }
    }
    let reglas: Vec<&str> = cadena
        .iter()
        .copied()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("type ") && !t.starts_with('#')
        })
        .collect();
    let mut patrones_todos: Vec<Vec<String>> = Vec::new();
    for c in &spec.clientes {
        if es_input {
            patrones_todos.extend(patrones_input_cliente(c));
        } else {
            patrones_todos.extend(patrones_forward_cliente(c, &spec.tun));
        }
    }
    if reglas.len() != patrones_todos.len() {
        return Err(format!(
            "{} tiene reglas adicionales, faltantes o duplicadas",
            nombre
        ));
    }
    for (line, patron) in reglas.iter().zip(patrones_todos.iter()) {
        if !linea_coincide_patron(line, patron) {
            return Err(format!(
                "{} no contiene las reglas esperadas en orden: linea inesperada '{}'",
                nombre, line
            ));
        }
    }
    Ok(())
}

fn patrones_output_cliente(c: &ClienteNft) -> Vec<Vec<String>> {
    let mut p = vec![
        patron_nft(&format!(
            "oifname \"{}\" ip daddr {} counter accept",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "oifname \"{}\" udp sport 67 udp dport 68 counter accept",
            c.iface
        )),
    ];
    if c.es_ethernet {
        p.push(patron_nft(&format!(
            "oifname \"{}\" udp sport 68 udp dport 67 counter accept",
            c.iface
        )));
    }
    p
}

fn validar_output_guard(cadena: &[&str], spec: &KillswitchSpec) -> Result<(), String> {
    let mut patrones = vec![
        patron_nft("oifname \"lo\" counter accept"),
        patron_nft("meta nfproto ipv6 counter drop"),
        patron_nft(&format!("oifname \"{}\" counter accept", spec.tun)),
    ];
    for c in &spec.clientes {
        patrones.extend(patrones_output_cliente(c));
    }
    patrones.push(patron_nft(&format!(
        "oifname \"{}\" ip daddr {} tcp dport {} counter accept",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    )));
    patrones.push(patron_nft(&format!(
        "oifname \"{}\" ip daddr {} udp dport {} counter accept",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    )));
    patrones.push(patron_nft(&format!(
        "oifname \"{}\" udp sport 68 udp dport 67 counter accept",
        spec.upstream
    )));
    patrones.push(patron_nft("counter drop"));

    for line in cadena {
        if let Some(dev) = dev_de_campo(line, "oifname") {
            let tokens = nft_tokens_sin_contadores(line);
            if let Some(idx) = tokens.iter().position(|t| *t == "daddr") {
                let addr = tokens.get(idx + 1).copied().unwrap_or("");
                if dev == spec.upstream {
                    if addr != spec.proxy_ip.as_str() {
                        return Err(format!(
                            "output_guard concede al upstream '{}' una excepcion LAN no permitida hacia {}",
                            dev, addr
                        ));
                    }
                } else if !spec
                    .clientes
                    .iter()
                    .any(|c| c.iface == dev && c.network == addr)
                {
                    return Err(format!(
                        "output_guard concede una excepcion LAN inesperada en '{}' hacia {}",
                        dev, addr
                    ));
                }
            }
        }
    }
    let reglas: Vec<&str> = cadena
        .iter()
        .copied()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("type ") && !t.starts_with('#')
        })
        .collect();
    if reglas.len() != patrones.len() {
        return Err("output_guard tiene reglas adicionales, faltantes o duplicadas".to_string());
    }
    for (line, patron) in reglas.iter().zip(patrones.iter()) {
        if !linea_coincide_patron(line, patron) {
            return Err(format!(
                "output_guard no contiene las reglas esperadas en orden: linea inesperada '{}'",
                line
            ));
        }
    }
    Ok(())
}

fn validar_reglas_killswitch(rules: &str, spec: &KillswitchSpec) -> Result<(), String> {
    let output = extraer_cadena(rules, "output_guard")
        .ok_or_else(|| "falta la cadena output_guard".to_string())?;
    let forward = extraer_cadena(rules, "forward_guard")
        .ok_or_else(|| "falta la cadena forward_guard".to_string())?;
    let input = extraer_cadena(rules, "input_guard")
        .ok_or_else(|| "falta la cadena input_guard".to_string())?;
    validar_output_guard(&output, spec)?;
    validar_cadena_clientes(&forward, spec, false)?;
    validar_cadena_clientes(&input, spec, true)?;
    Ok(())
}

// ------------------------- Propiedad verificable de nftables -------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EstadoInstalacionNft {
    Preparing,
    Owned,
}

impl EstadoInstalacionNft {
    fn como_texto(self) -> &'static str {
        match self {
            EstadoInstalacionNft::Preparing => "preparing",
            EstadoInstalacionNft::Owned => "owned",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "preparing" => Ok(EstadoInstalacionNft::Preparing),
            "owned" => Ok(EstadoInstalacionNft::Owned),
            otro => Err(format!("estado de propiedad nftables desconocido: {}", otro)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NftOwnership {
    schema: u32,
    state: EstadoInstalacionNft,
    installation_id: String,
    family: String,
    table: String,
    owner_chain: String,
    tun: String,
    upstream: String,
    proxy_ip: String,
    proxy_port: u16,
    hotspot_iface: String,
    hotspot_network: String,
    ethernet_iface: String,
    ethernet_network: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PropiedadTabla {
    Ausente { registro: Option<NftOwnership> },
    Propia(NftOwnership),
    Ajena { motivo: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExistenciaTabla {
    Existe { reglas: String },
    Ausente,
    Indeterminada { motivo: String },
}

trait NftBackend {
    fn list_tables(&self) -> Result<String, String>;
    fn list_table(&self, table: &str) -> Result<String, String>;
    fn apply_batch(&self, batch: &str) -> Result<(), String>;
    fn delete_table(&self, table: &str) -> Result<(), String>;
}

struct NftReal;

fn nft_ejecutar(args: &[&str]) -> Result<String, String> {
    let o = Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| format!("no se pudo ejecutar nft: {}", e))?;
    if !o.status.success() {
        let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
        let detalle = if stderr.is_empty() {
            format!("codigo {:?}", o.status.code())
        } else {
            stderr
        };
        return Err(format!("nft {} fallo: {}", args.join(" "), detalle));
    }
    String::from_utf8(o.stdout).map_err(|_| "salida de nft no es UTF-8 valida".to_string())
}

impl NftBackend for NftReal {
    fn list_tables(&self) -> Result<String, String> {
        nft_ejecutar(&["list", "tables"])
    }

    fn list_table(&self, table: &str) -> Result<String, String> {
        nft_ejecutar(&["list", "table", "inet", table])
    }

    fn apply_batch(&self, batch: &str) -> Result<(), String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = PathBuf::from(format!(
            "/run/proxy-manager-nft-{}-{}.nft",
            std::process::id(),
            nanos
        ));
        let write_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(batch.as_bytes()));
        if let Err(e) = write_res {
            return Err(format!("no se pudo preparar el batch de nftables: {}", e));
        }
        let res = Command::new("nft")
            .arg("-f")
            .arg(&path)
            .status()
            .map_err(|e| format!("no se pudo ejecutar nft -f: {}", e))
            .and_then(|s| {
                if s.success() {
                    Ok(())
                } else {
                    Err("nft -f termino con error".to_string())
                }
            });
        let _ = fs::remove_file(&path);
        res
    }

    fn delete_table(&self, table: &str) -> Result<(), String> {
        nft_ejecutar(&["delete", "table", "inet", table]).map(|_| ())
    }
}

fn es_hex_minusculas(s: &str, len: usize) -> bool {
    s.len() == len && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn leer_hex_aleatorio(bytes: usize) -> Result<String, String> {
    if bytes == 0 {
        return Err("longitud aleatoria invalida".to_string());
    }
    let mut archivo = File::open("/dev/urandom")
        .map_err(|e| format!("no se pudo abrir /dev/urandom: {}", e))?;
    let mut buf = vec![0u8; bytes];
    archivo
        .read_exact(&mut buf)
        .map_err(|e| format!("no se pudo leer /dev/urandom: {}", e))?;
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

fn cadena_propietario_valida(chain: &str) -> bool {
    match chain.strip_prefix(NFT_OWNER_CHAIN_PREFIX) {
        Some(token) => es_hex_minusculas(token, 32),
        None => false,
    }
}

impl NftOwnership {
    fn spec(&self) -> Result<KillswitchSpec, String> {
        self.validar_campos_basicos()?;
        let roles = NftRoles {
            table: self.table.clone(),
            tun: self.tun.clone(),
            proxy_port: self.proxy_port,
            hotspot_iface: self.hotspot_iface.clone(),
            hotspot_network: self.hotspot_network.clone(),
            ethernet_iface: self.ethernet_iface.clone(),
            ethernet_network: self.ethernet_network.clone(),
        };
        construir_spec_killswitch(&roles, &self.upstream, &self.proxy_ip)
    }

    fn validar_campos_basicos(&self) -> Result<(), String> {
        if self.schema != NFT_OWNER_SCHEMA {
            return Err(format!("schema de propiedad no soportado: {}", self.schema));
        }
        if self.family != "inet" {
            return Err(format!("familia nftables no soportada: {}", self.family));
        }
        if !es_hex_minusculas(&self.installation_id, 32) {
            return Err("installation_id invalido".to_string());
        }
        if !validar_nft_table(&self.table) {
            return Err("nombre de tabla invalido en registro de propiedad".to_string());
        }
        if !cadena_propietario_valida(&self.owner_chain) {
            return Err("cadena de propiedad invalida".to_string());
        }
        if !valid_iface(&self.tun) {
            return Err("interfaz tun invalida en registro de propiedad".to_string());
        }
        if !valid_iface(&self.upstream) {
            return Err("interfaz upstream invalida en registro de propiedad".to_string());
        }
        if self.tun == self.upstream {
            return Err("la interfaz tun y la interfaz upstream no pueden coincidir".to_string());
        }
        if !validar_ip(&self.proxy_ip) {
            return Err("IP SOCKS5 invalida en registro de propiedad".to_string());
        }
        if self.proxy_port == 0 {
            return Err("puerto SOCKS5 invalido en registro de propiedad".to_string());
        }
        if !valid_iface(&self.hotspot_iface) {
            return Err("interfaz hotspot invalida en registro de propiedad".to_string());
        }
        if !validar_cidr_v4(&self.hotspot_network) {
            return Err("red hotspot invalida en registro de propiedad".to_string());
        }
        if !valid_iface(&self.ethernet_iface) {
            return Err("interfaz Ethernet invalida en registro de propiedad".to_string());
        }
        if !validar_cidr_v4(&self.ethernet_network) {
            return Err("red Ethernet invalida en registro de propiedad".to_string());
        }
        Ok(())
    }

    fn con_estado(&self, state: EstadoInstalacionNft) -> Self {
        let mut rec = self.clone();
        rec.state = state;
        rec
    }
}

fn serializar_registro_propietario(rec: &NftOwnership) -> String {
    format!(
        "schema={}\nstate={}\ninstallation_id={}\nfamily={}\ntable={}\nowner_chain={}\ntun={}\nupstream={}\nproxy_ip={}\nproxy_port={}\nhotspot_iface={}\nhotspot_network={}\nethernet_iface={}\nethernet_network={}\n",
        rec.schema,
        rec.state.como_texto(),
        rec.installation_id,
        rec.family,
        rec.table,
        rec.owner_chain,
        rec.tun,
        rec.upstream,
        rec.proxy_ip,
        rec.proxy_port,
        rec.hotspot_iface,
        rec.hotspot_network,
        rec.ethernet_iface,
        rec.ethernet_network
    )
}

fn parse_registro_propietario(content: &str) -> Result<NftOwnership, String> {
    let mut schema: Option<u32> = None;
    let mut state: Option<EstadoInstalacionNft> = None;
    let mut installation_id: Option<String> = None;
    let mut family: Option<String> = None;
    let mut table: Option<String> = None;
    let mut owner_chain: Option<String> = None;
    let mut tun: Option<String> = None;
    let mut upstream: Option<String> = None;
    let mut proxy_ip: Option<String> = None;
    let mut proxy_port: Option<u16> = None;
    let mut hotspot_iface: Option<String> = None;
    let mut hotspot_network: Option<String> = None;
    let mut ethernet_iface: Option<String> = None;
    let mut ethernet_network: Option<String> = None;

    macro_rules! set_campo {
        ($dest:expr, $val:expr, $nombre:expr) => {{
            if $dest.is_some() {
                return Err(format!("campo {} duplicado", $nombre));
            }
            $dest = Some($val);
        }};
    }

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| "linea sin '=' en el registro de propiedad".to_string())?;
        if v.contains('\0') || v.contains('\r') || v.contains('\n') {
            return Err("valor con caracteres no permitidos en el registro de propiedad".to_string());
        }
        match k {
            "schema" => {
                if schema.is_some() {
                    return Err("campo schema duplicado".to_string());
                }
                let parsed = v
                    .parse::<u32>()
                    .map_err(|_| "schema invalido en el registro de propiedad".to_string())?;
                if parsed != NFT_OWNER_SCHEMA {
                    return Err(format!(
                        "schema de propiedad no compatible: {} (se esperaba {}; el registro se conserva)",
                        parsed, NFT_OWNER_SCHEMA
                    ));
                }
                schema = Some(parsed);
            }
            "state" => set_campo!(state, EstadoInstalacionNft::parse(v)?, "state"),
            "installation_id" => {
                if !es_hex_minusculas(v, 32) {
                    return Err("installation_id invalido".to_string());
                }
                set_campo!(installation_id, v.to_string(), "installation_id");
            }
            "family" => {
                if v != "inet" {
                    return Err(format!("familia nftables no soportada: {}", v));
                }
                set_campo!(family, v.to_string(), "family");
            }
            "table" => {
                if !validar_nft_table(v) {
                    return Err("nombre de tabla invalido en el registro de propiedad".to_string());
                }
                set_campo!(table, v.to_string(), "table");
            }
            "owner_chain" => {
                if !cadena_propietario_valida(v) {
                    return Err("cadena de propietario invalida".to_string());
                }
                set_campo!(owner_chain, v.to_string(), "owner_chain");
            }
            "tun" => set_campo!(tun, v.to_string(), "tun"),
            "upstream" => set_campo!(upstream, v.to_string(), "upstream"),
            "proxy_ip" => set_campo!(proxy_ip, v.to_string(), "proxy_ip"),
            "proxy_port" => {
                let parsed = v
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| "proxy_port invalido en el registro de propiedad".to_string())?;
                set_campo!(proxy_port, parsed, "proxy_port");
            }
            "hotspot_iface" => set_campo!(hotspot_iface, v.to_string(), "hotspot_iface"),
            "hotspot_network" => set_campo!(hotspot_network, v.to_string(), "hotspot_network"),
            "ethernet_iface" => set_campo!(ethernet_iface, v.to_string(), "ethernet_iface"),
            "ethernet_network" => set_campo!(ethernet_network, v.to_string(), "ethernet_network"),
            otro => {
                return Err(format!("campo desconocido en el registro de propiedad: {}", otro));
            }
        }
    }
    let rec = NftOwnership {
        schema: schema.ok_or_else(|| "falta schema en el registro de propiedad".to_string())?,
        state: state.ok_or_else(|| "falta state en el registro de propiedad".to_string())?,
        installation_id: installation_id
            .ok_or_else(|| "falta installation_id en el registro de propiedad".to_string())?,
        family: family.ok_or_else(|| "falta family en el registro de propiedad".to_string())?,
        table: table.ok_or_else(|| "falta table en el registro de propiedad".to_string())?,
        owner_chain: owner_chain
            .ok_or_else(|| "falta owner_chain en el registro de propiedad".to_string())?,
        tun: tun.ok_or_else(|| "falta tun en el registro de propiedad".to_string())?,
        upstream: upstream
            .ok_or_else(|| "falta upstream en el registro de propiedad".to_string())?,
        proxy_ip: proxy_ip
            .ok_or_else(|| "falta proxy_ip en el registro de propiedad".to_string())?,
        proxy_port: proxy_port
            .ok_or_else(|| "falta proxy_port en el registro de propiedad".to_string())?,
        hotspot_iface: hotspot_iface
            .ok_or_else(|| "falta hotspot_iface en el registro de propiedad".to_string())?,
        hotspot_network: hotspot_network
            .ok_or_else(|| "falta hotspot_network en el registro de propiedad".to_string())?,
        ethernet_iface: ethernet_iface
            .ok_or_else(|| "falta ethernet_iface en el registro de propiedad".to_string())?,
        ethernet_network: ethernet_network
            .ok_or_else(|| "falta ethernet_network en el registro de propiedad".to_string())?,
    };
    rec.spec()?;
    Ok(rec)
}

fn leer_contenido_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
) -> Result<Option<String>, String> {
    let dir = match abrir_directorio_privado(dir_path, false, uid_esperado) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "directorio de propiedad '{}' no seguro: {}",
                dir_path.display(),
                e
            ))
        }
    };
    let mut archivo = match abrir_archivo_en_directorio(
        &dir,
        NFT_OWNER_FILE,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "no se pudo abrir el registro de propiedad de forma segura: {}",
                e
            ))
        }
    };
    validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)
        .map_err(|e| format!("registro de propiedad no seguro: {}", e))?;
    let mut buf = Vec::new();
    std::io::Read::take(&mut archivo, 4097)
        .read_to_end(&mut buf)
        .map_err(|e| format!("no se pudo leer el registro de propiedad: {}", e))?;
    if buf.len() > 4096 {
        return Err("registro de propiedad demasiado grande".to_string());
    }
    let texto = String::from_utf8(buf)
        .map_err(|_| "registro de propiedad no es UTF-8 valido".to_string())?;
    Ok(Some(texto))
}

fn leer_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
) -> Result<Option<NftOwnership>, String> {
    match leer_contenido_registro_propietario_en(dir_path, uid_esperado)? {
        Some(texto) => parse_registro_propietario(&texto).map(Some),
        None => Ok(None),
    }
}

fn fsync_real_fd(fd: RawFd) -> io::Result<()> {
    if unsafe { libc::fsync(fd) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn escribir_registro_propietario_con<FF, FD>(
    dir_path: &Path,
    uid_esperado: u32,
    rec: &NftOwnership,
    sync_file: &FF,
    sync_dir: &FD,
) -> Result<(), String>
where
    FF: Fn(RawFd) -> io::Result<()>,
    FD: Fn(RawFd) -> io::Result<()>,
{
    rec.spec()?;
    let dir = abrir_directorio_privado(dir_path, true, uid_esperado)
        .map_err(|e| format!("no se pudo preparar el directorio de propiedad: {}", e))?;
    let contenido = serializar_registro_propietario(rec);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_name = format!("{}.tmp-{}-{}", NFT_OWNER_FILE, std::process::id(), nanos);
    let ctemp = validar_nombre_runtime(&temp_name)
        .map_err(|e| format!("nombre temporal de propiedad invalido: {}", e))?;
    let cname = validar_nombre_runtime(NFT_OWNER_FILE)
        .map_err(|e| format!("nombre de registro de propiedad invalido: {}", e))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            ctemp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(format!(
            "no se pudo crear el temporal del registro de propiedad: {}",
            io::Error::last_os_error()
        ));
    }
    let mut archivo = unsafe { File::from_raw_fd(fd) };
    let resultado = (|| -> io::Result<()> {
        validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)?;
        archivo.write_all(contenido.as_bytes())?;
        sync_file(archivo.as_raw_fd())?;
        Ok(())
    })();
    drop(archivo);
    if let Err(e) = resultado {
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), ctemp.as_ptr(), 0);
        }
        return Err(format!(
            "no se pudo escribir o sincronizar el registro de propiedad; no se declara persistencia: {}",
            e
        ));
    }
    let rc = unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            ctemp.as_ptr(),
            dir.as_raw_fd(),
            cname.as_ptr(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), ctemp.as_ptr(), 0);
        }
        return Err(format!("no se pudo actualizar atomicamente el registro de propiedad: {}", err));
    }
    if let Err(e) = sync_dir(dir.as_raw_fd()) {
        return Err(format!(
            "rename completado pero fsync del directorio fallo: estado ambiguo; registro conservado: {}",
            e
        ));
    }
    Ok(())
}

fn escribir_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
    rec: &NftOwnership,
) -> Result<(), String> {
    escribir_registro_propietario_con(
        dir_path,
        uid_esperado,
        rec,
        &fsync_real_fd,
        &fsync_real_fd,
    )
}

fn crear_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
    rec: &NftOwnership,
) -> Result<(), String> {
    if leer_contenido_registro_propietario_en(dir_path, uid_esperado)?.is_some() {
        return Err("ya existe un registro de propiedad; no se sobrescribe silenciosamente".to_string());
    }
    escribir_registro_propietario_en(dir_path, uid_esperado, rec)
}

fn actualizar_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
    esperado: &NftOwnership,
    nuevo: &NftOwnership,
) -> Result<(), String> {
    let actual = leer_registro_propietario_en(dir_path, uid_esperado)?
        .ok_or_else(|| "no existe registro de propiedad para actualizar".to_string())?;
    if actual != *esperado {
        return Err("el registro de propiedad cambio; no se actualiza silenciosamente".to_string());
    }
    escribir_registro_propietario_en(dir_path, uid_esperado, nuevo)
}

fn eliminar_registro_propietario_con<FD>(
    dir_path: &Path,
    uid_esperado: u32,
    esperado: &NftOwnership,
    sync_dir: &FD,
) -> Result<(), String>
where
    FD: Fn(RawFd) -> io::Result<()>,
{
    let actual = leer_registro_propietario_en(dir_path, uid_esperado)?
        .ok_or_else(|| "el registro de propiedad ya no existe".to_string())?;
    if actual != *esperado {
        return Err("el registro de propiedad cambio; no se elimina el registro nuevo".to_string());
    }
    let dir = abrir_directorio_privado(dir_path, false, uid_esperado)
        .map_err(|e| format!("directorio de propiedad no seguro: {}", e))?;
    let cname = validar_nombre_runtime(NFT_OWNER_FILE)
        .map_err(|e| format!("nombre de registro de propiedad invalido: {}", e))?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!("no se pudo eliminar el registro de propiedad: {}", e));
    }
    if let Err(e) = sync_dir(dir.as_raw_fd()) {
        return Err(format!(
            "registro eliminado pero fsync del directorio fallo: estado ambiguo: {}",
            e
        ));
    }
    Ok(())
}

fn eliminar_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
    esperado: &NftOwnership,
) -> Result<(), String> {
    eliminar_registro_propietario_con(dir_path, uid_esperado, esperado, &fsync_real_fd)
}

fn generar_reglas_nft_con_marca(
    spec: &KillswitchSpec,
    owner_chain: Option<&str>,
) -> Result<String, String> {
    let mut out = generar_reglas_nft(spec);
    if let Some(chain) = owner_chain {
        if !cadena_propietario_valida(chain) {
            return Err("cadena de propietario invalida".to_string());
        }
        if !out.ends_with("}\n") {
            return Err("formato interno de reglas nftables inesperado".to_string());
        }
        out.truncate(out.len() - 2);
        out.push_str(&format!("    chain {} {{\n    }}\n}}\n", chain));
    }
    Ok(out)
}

fn parse_list_tables(salida: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for raw in salida.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() != 3 || tokens[0] != "table" || tokens[1].is_empty() || tokens[2].is_empty() {
            return Err(format!("salida inesperada de nft list tables: '{}'", line));
        }
        out.push((tokens[1].to_string(), tokens[2].to_string()));
    }
    Ok(out)
}

fn cabecera_tabla_coincide(reglas: &str, tabla: &str) -> bool {
    let first = match reglas.lines().map(str::trim).find(|l| !l.is_empty()) {
        Some(l) => l,
        None => return false,
    };
    let tokens: Vec<&str> = first.split_whitespace().collect();
    tokens == ["table", "inet", tabla, "{"]
}

fn consultar_existencia_tabla_con<N: NftBackend>(nft: &N, tabla: &str) -> ExistenciaTabla {
    if !validar_nft_table(tabla) {
        return ExistenciaTabla::Indeterminada {
            motivo: format!("nombre de tabla invalido: '{}'", tabla),
        };
    }
    let listado = match nft.list_tables() {
        Ok(s) => s,
        Err(e) => {
            return ExistenciaTabla::Indeterminada {
                motivo: format!("nft list tables fallo: {}", e),
            }
        }
    };
    let tablas = match parse_list_tables(&listado) {
        Ok(t) => t,
        Err(e) => {
            return ExistenciaTabla::Indeterminada { motivo: e };
        }
    };
    if !tablas
        .iter()
        .any(|(familia, nombre)| familia == "inet" && nombre == tabla)
    {
        return ExistenciaTabla::Ausente;
    }
    let reglas = match nft.list_table(tabla) {
        Ok(s) => s,
        Err(e) => {
            return ExistenciaTabla::Indeterminada {
                motivo: format!("tabla presente pero nft list table fallo: {}", e),
            }
        }
    };
    if !cabecera_tabla_coincide(&reglas, tabla) {
        return ExistenciaTabla::Indeterminada {
            motivo: "salida inesperada o incompleta de nft list table".to_string(),
        };
    }
    ExistenciaTabla::Existe { reglas }
}

fn consultar_existencia_tabla(tabla: &str) -> ExistenciaTabla {
    consultar_existencia_tabla_con(&NftReal, tabla)
}

fn nombre_cadena_nft_valido(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn interpretar_tabla_nft(reglas: &str, tabla: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    if !cabecera_tabla_coincide(reglas, tabla) {
        return Err("cabecera de tabla nft inesperada o incompleta".to_string());
    }
    let mut lines = reglas
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let _ = lines.next();
    let mut chains: Vec<(String, Vec<String>)> = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    let mut cerrada = false;
    for line in lines {
        if cerrada {
            return Err("contenido inesperado despues del cierre de la tabla nft".to_string());
        }
        if let Some((name, body)) = current.as_mut() {
            if line == "}" {
                chains.push((name.clone(), std::mem::take(body)));
                current = None;
            } else {
                if line.contains('{') || line.contains('}') {
                    return Err("estructura de cadena nft no interpretable".to_string());
                }
                body.push(line.to_string());
            }
        } else if line == "}" {
            cerrada = true;
        } else if let Some(rest) = line.strip_prefix("chain ") {
            let (name, tail) = rest
                .split_once('{')
                .ok_or_else(|| "declaracion de cadena nft incompleta".to_string())?;
            if !tail.trim().is_empty() {
                return Err("contenido inesperado en declaracion de cadena nft".to_string());
            }
            let name = name.trim();
            if !nombre_cadena_nft_valido(name) {
                return Err(format!("nombre de cadena nft no valido: '{}'", name));
            }
            if chains.iter().any(|(n, _)| n == name) {
                return Err(format!("cadena nft duplicada: '{}'", name));
            }
            current = Some((name.to_string(), Vec::new()));
        } else {
            return Err(format!("contenido nft no interpretable a nivel de tabla: '{}'", line));
        }
    }
    if !cerrada || current.is_some() {
        return Err("tabla nft incompleta o no interpretable".to_string());
    }
    Ok(chains)
}

fn evaluar_propiedad_tabla(
    tabla: &str,
    existencia: &ExistenciaTabla,
    registro: Result<Option<NftOwnership>, String>,
) -> Result<PropiedadTabla, String> {
    if !validar_nft_table(tabla) {
        return Err("nombre de tabla invalido para verificar propiedad".to_string());
    }
    let reglas = match existencia {
        ExistenciaTabla::Indeterminada { motivo } => {
            return Err(format!("existencia de tabla nft indeterminada: {}", motivo))
        }
        ExistenciaTabla::Ausente => {
            let registro = registro?;
            return Ok(PropiedadTabla::Ausente { registro });
        }
        ExistenciaTabla::Existe { reglas } => reglas,
    };
    let rec = match registro? {
        Some(r) => r,
        None => {
            return Ok(PropiedadTabla::Ajena {
                motivo: "no existe registro de propiedad".to_string(),
            })
        }
    };
    rec.validar_campos_basicos()?;
    if rec.table != tabla || rec.family != "inet" {
        return Ok(PropiedadTabla::Ajena {
            motivo: format!(
                "el registro de propiedad no corresponde a table inet {} (registra {} {})",
                tabla, rec.family, rec.table
            ),
        });
    }
    let chains = interpretar_tabla_nft(reglas, tabla)?;
    let esperadas = ["output_guard", "forward_guard", "input_guard"];
    for nombre in esperadas {
        if chains.iter().filter(|(n, _)| n == nombre).count() != 1 {
            return Ok(PropiedadTabla::Ajena {
                motivo: format!("la cadena funcional '{}' falta o esta duplicada", nombre),
            });
        }
    }
    let owner_matches: Vec<&(String, Vec<String>)> = chains
        .iter()
        .filter(|(n, _)| n == &rec.owner_chain)
        .collect();
    if owner_matches.len() != 1 {
        return Ok(PropiedadTabla::Ajena {
            motivo: format!(
                "la cadena de propiedad '{}' falta o esta duplicada",
                rec.owner_chain
            ),
        });
    }
    if !owner_matches[0].1.is_empty() {
        return Ok(PropiedadTabla::Ajena {
            motivo: "la cadena de propiedad contiene reglas".to_string(),
        });
    }
    if chains.len() != 4 {
        let desconocidas: Vec<&str> = chains
            .iter()
            .map(|(n, _)| n.as_str())
            .filter(|n| !esperadas.contains(n) && *n != rec.owner_chain.as_str())
            .collect();
        return Ok(PropiedadTabla::Ajena {
            motivo: format!(
                "la tabla contiene cadenas desconocidas o adicionales: {}",
                desconocidas.join(", ")
            ),
        });
    }
    let spec = rec.spec()?;
    if let Err(e) = validar_reglas_killswitch(reglas, &spec) {
        return Ok(PropiedadTabla::Ajena {
            motivo: format!("las reglas no coinciden con la especificacion registrada: {}", e),
        });
    }
    Ok(PropiedadTabla::Propia(rec))
}

fn verificar_propiedad_tabla_actual_con<N: NftBackend>(
    tabla: &str,
    dir_path: &Path,
    uid_esperado: u32,
    nft: &N,
) -> Result<PropiedadTabla, String> {
    let existencia = consultar_existencia_tabla_con(nft, tabla);
    let registro = leer_registro_propietario_en(dir_path, uid_esperado);
    evaluar_propiedad_tabla(tabla, &existencia, registro)
}

fn preflight_retirada_killswitch_con<N: NftBackend>(
    tabla: &str,
    dir_path: &Path,
    uid_esperado: u32,
    nft: &N,
) -> Result<PropiedadTabla, String> {
    let propiedad = verificar_propiedad_tabla_actual_con(tabla, dir_path, uid_esperado, nft)?;
    if let PropiedadTabla::Ausente {
        registro: Some(rec),
    } = &propiedad
    {
        if rec.table != tabla {
            return Err(format!(
                "el registro de propiedad pertenece a la tabla '{}', no a '{}'; no se continua",
                rec.table, tabla
            ));
        }
    }
    Ok(propiedad)
}

fn preflight_retirada_killswitch() -> Result<PropiedadTabla, String> {
    preflight_retirada_killswitch_con(
        &killswitch_table(),
        Path::new(NFT_OWNER_DIR),
        UID_ROOT,
        &NftReal,
    )
}

fn preflight_activacion_killswitch_con<N: NftBackend>(
    tabla: &str,
    dir_path: &Path,
    uid_esperado: u32,
    nft: &N,
) -> Result<PropiedadTabla, String> {
    let propiedad = verificar_propiedad_tabla_actual_con(tabla, dir_path, uid_esperado, nft)?;
    match &propiedad {
        PropiedadTabla::Ausente {
            registro: Some(rec),
        } if rec.table != tabla => Err(format!(
            "existe un registro de propiedad de la tabla '{}' mientras se activa '{}'; no se continua",
            rec.table, tabla
        )),
        PropiedadTabla::Ajena { motivo } => Err(format!(
            "la tabla inet {} existe pero no es verificable como propiedad de Proxy Manager ({}); no se modifica ni reemplaza",
            tabla, motivo
        )),
        _ => Ok(propiedad),
    }
}

fn preflight_activacion_killswitch() -> Result<PropiedadTabla, String> {
    preflight_activacion_killswitch_con(
        &killswitch_table(),
        Path::new(NFT_OWNER_DIR),
        UID_ROOT,
        &NftReal,
    )
}

fn quitar_killswitch_con<N: NftBackend>(
    nft: &N,
    tabla: &str,
    dir_path: &Path,
    uid_esperado: u32,
) -> Result<(), String> {
    let propiedad = preflight_retirada_killswitch_con(tabla, dir_path, uid_esperado, nft)?;
    match propiedad {
        PropiedadTabla::Ausente { registro } => match registro {
            Some(rec) => {
                if rec.table != tabla {
                    return Err(format!(
                        "registro de propiedad ajeno a la tabla '{}'; no se elimina",
                        tabla
                    ));
                }
                eliminar_registro_propietario_en(dir_path, uid_esperado, &rec)
            }
            None => Ok(()),
        },
        PropiedadTabla::Ajena { motivo } => Err(format!(
            "la tabla inet {} existe pero no se puede demostrar que sea de Proxy Manager ({}); no se elimina",
            tabla, motivo
        )),
        PropiedadTabla::Propia(autorizado) => {
            nft.delete_table(tabla).map_err(|e| {
                format!(
                    "no se pudo eliminar la tabla inet {}: {}; se conserva el registro de propiedad",
                    tabla, e
                )
            })?;
            match consultar_existencia_tabla_con(nft, tabla) {
                ExistenciaTabla::Ausente => {}
                ExistenciaTabla::Existe { .. } => {
                    return Err(format!(
                        "la tabla inet {} sigue presente tras nft delete; se conserva el registro",
                        tabla
                    ))
                }
                ExistenciaTabla::Indeterminada { motivo } => {
                    return Err(format!(
                        "no se pudo confirmar la ausencia de la tabla inet {} tras nft delete: {}; se conserva el registro",
                        tabla, motivo
                    ))
                }
            }
            match leer_registro_propietario_en(dir_path, uid_esperado) {
                Ok(Some(actual)) if actual == autorizado => {}
                Ok(Some(_)) => {
                    return Err(
                        "el registro de propiedad cambio antes de eliminarlo; se conserva el registro nuevo"
                            .to_string(),
                    )
                }
                Ok(None) => {
                    return Err(
                        "el registro de propiedad desaparecio antes de eliminarlo; no se completa la limpieza"
                            .to_string(),
                    )
                }
                Err(e) => {
                    return Err(format!(
                        "no se pudo releer el registro de propiedad tras eliminar la tabla: {}; se conserva para recuperacion",
                        e
                    ))
                }
            }
            eliminar_registro_propietario_en(dir_path, uid_esperado, &autorizado)?;
            match leer_registro_propietario_en(dir_path, uid_esperado) {
                Ok(None) => Ok(()),
                Ok(Some(_)) => {
                    Err("el registro de propiedad sigue presente tras su eliminacion".to_string())
                }
                Err(e) => Err(format!(
                    "no se pudo confirmar la eliminacion del registro de propiedad: {}",
                    e
                )),
            }
        }
    }
}

fn quitar_killswitch() -> bool {
    match quitar_killswitch_con(
        &NftReal,
        &killswitch_table(),
        Path::new(NFT_OWNER_DIR),
        UID_ROOT,
    ) {
        Ok(()) => true,
        Err(e) => {
            println!("{}", e);
            false
        }
    }
}

fn instalar_killswitch_con<N, FId, FTok>(
    nft: &N,
    spec: &KillswitchSpec,
    roles: &NftRoles,
    dir_path: &Path,
    uid_esperado: u32,
    mut nuevo_installation_id: FId,
    mut nuevo_token: FTok,
) -> Result<NftOwnership, String>
where
    N: NftBackend,
    FId: FnMut() -> Result<String, String>,
    FTok: FnMut() -> Result<String, String>,
{
    match consultar_existencia_tabla_con(nft, &spec.table) {
        ExistenciaTabla::Ausente => {}
        ExistenciaTabla::Existe { .. } => {
            return Err(format!(
                "ya existe la tabla inet {}; no se reemplaza automaticamente",
                spec.table
            ))
        }
        ExistenciaTabla::Indeterminada { motivo } => {
            return Err(format!(
                "no se pudo confirmar la ausencia de la tabla inet {}: {}",
                spec.table, motivo
            ))
        }
    }
    match leer_registro_propietario_en(dir_path, uid_esperado) {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(
                "ya existe un registro de propiedad; no se sobrescribe silenciosamente"
                    .to_string(),
            )
        }
        Err(e) => {
            return Err(format!(
                "registro de propiedad existente corrupto o incompatible ({}); se conserva sin modificar",
                e
            ))
        }
    }
    let installation_id = nuevo_installation_id()?;
    let token = nuevo_token()?;
    let preparando = NftOwnership {
        schema: NFT_OWNER_SCHEMA,
        state: EstadoInstalacionNft::Preparing,
        installation_id,
        family: "inet".to_string(),
        table: spec.table.clone(),
        owner_chain: format!("{}{}", NFT_OWNER_CHAIN_PREFIX, token),
        tun: spec.tun.clone(),
        upstream: spec.upstream.clone(),
        proxy_ip: spec.proxy_ip.clone(),
        proxy_port: spec.proxy_port,
        hotspot_iface: roles.hotspot_iface.clone(),
        hotspot_network: roles.hotspot_network.clone(),
        ethernet_iface: roles.ethernet_iface.clone(),
        ethernet_network: roles.ethernet_network.clone(),
    };
    if preparando.spec()? != *spec {
        return Err("la especificacion de propiedad no coincide con las reglas a instalar".to_string());
    }
    crear_registro_propietario_en(dir_path, uid_esperado, &preparando)?;
    let batch = match generar_reglas_nft_con_marca(spec, Some(&preparando.owner_chain)) {
        Ok(b) => b,
        Err(e) => {
            let rollback = match consultar_existencia_tabla_con(nft, &spec.table) {
                ExistenciaTabla::Ausente => {
                    match eliminar_registro_propietario_en(dir_path, uid_esperado, &preparando) {
                        Ok(()) => "registro preparing revertido".to_string(),
                        Err(re) => format!("no se pudo revertir el registro preparing: {}", re),
                    }
                }
                ExistenciaTabla::Existe { .. } => "tabla presente; registro preparing conservado".to_string(),
                ExistenciaTabla::Indeterminada { motivo } => {
                    format!("existencia indeterminada ({}); registro preparing conservado", motivo)
                }
            };
            return Err(format!("no se genero el batch nft: {}; {}", e, rollback));
        }
    };
    if let Err(e) = nft.apply_batch(&batch) {
        let rollback = match consultar_existencia_tabla_con(nft, &spec.table) {
            ExistenciaTabla::Ausente => {
                match eliminar_registro_propietario_en(dir_path, uid_esperado, &preparando) {
                    Ok(()) => "registro preparing revertido".to_string(),
                    Err(re) => format!("no se pudo revertir el registro preparing: {}", re),
                }
            }
            ExistenciaTabla::Existe { .. } => {
                "tabla presente; registro preparing conservado para recuperacion".to_string()
            }
            ExistenciaTabla::Indeterminada { motivo } => {
                format!("existencia indeterminada ({}); registro preparing conservado", motivo)
            }
        };
        return Err(format!("no se pudo aplicar el batch nft: {}; {}", e, rollback));
    }
    let existencia = consultar_existencia_tabla_con(nft, &spec.table);
    match &existencia {
        ExistenciaTabla::Existe { .. } => {
            match evaluar_propiedad_tabla(
                &spec.table,
                &existencia,
                Ok(Some(preparando.clone())),
            ) {
                Ok(PropiedadTabla::Propia(ref rec)) if *rec == preparando => {}
                Ok(PropiedadTabla::Propia(_)) => {
                    return Err("la tabla instalada no coincide con el registro preparing; se conserva".to_string())
                }
                Ok(PropiedadTabla::Ajena { motivo }) => {
                    return Err(format!(
                        "la tabla instalada no supera la validacion de propiedad ({}); no se modifica ni elimina",
                        motivo
                    ))
                }
                Ok(PropiedadTabla::Ausente { .. }) => unreachable!(),
                Err(e) => {
                    return Err(format!(
                        "no se pudo validar la tabla instalada: {}; se conserva para recuperacion",
                        e
                    ))
                }
            }
        }
        ExistenciaTabla::Ausente => {
            return Err(
                "el batch nft termino sin error pero la tabla no aparece; se conserva el registro preparing"
                    .to_string(),
            )
        }
        ExistenciaTabla::Indeterminada { motivo } => {
            return Err(format!(
                "no se pudo verificar la tabla instalada: {}; se conserva el registro preparing",
                motivo
            ))
        }
    }
    let owned = preparando.con_estado(EstadoInstalacionNft::Owned);
    actualizar_registro_propietario_en(dir_path, uid_esperado, &preparando, &owned).map_err(|e| {
        format!(
            "no se pudo actualizar el registro a owned ({}); se conserva para recuperacion",
            e
        )
    })?;
    let final_leido = leer_registro_propietario_en(dir_path, uid_esperado)
        .map_err(|e| format!("no se pudo releer el registro owned: {}", e))?
        .ok_or_else(|| "el registro owned desaparecio tras actualizarlo".to_string())?;
    if final_leido != owned {
        return Err("el registro final no coincide exactamente con el owned esperado".to_string());
    }
    let existencia_final = consultar_existencia_tabla_con(nft, &spec.table);
    match evaluar_propiedad_tabla(&spec.table, &existencia_final, Ok(Some(owned.clone()))) {
        Ok(PropiedadTabla::Propia(rec)) if rec == owned => Ok(owned),
        Ok(_) => Err("la tabla final no coincide con la propiedad owned verificada".to_string()),
        Err(e) => Err(format!(
            "no se pudo confirmar la propiedad final de la tabla: {}",
            e
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProteccionEstado {
    Valido,
    Ausente,
    Degradado { registrado: String, actual: String },
    Indeterminado { motivo: String },
}

fn describir_proteccion_estado(p: &ProteccionEstado) -> String {
    match p {
        ProteccionEstado::Valido => "proteccion valida".to_string(),
        ProteccionEstado::Ausente => "proteccion ausente".to_string(),
        ProteccionEstado::Degradado { registrado, actual } => format!(
            "estado degradado: upstream registrado '{}' distinto del actual '{}'",
            registrado, actual
        ),
        ProteccionEstado::Indeterminado { motivo } => {
            format!("estado indeterminado: {}", motivo)
        }
    }
}

fn evaluar_proteccion_con(
    estado: Option<&ProxyState>,
    tabla_existe: bool,
    reglas: Option<&str>,
    upstream_actual: Result<String, String>,
    roles: &NftRoles,
) -> ProteccionEstado {
    let st = match estado {
        Some(s) => s,
        None => {
            return if tabla_existe {
                ProteccionEstado::Indeterminado {
                    motivo: "estado persistente ausente o incompleto con tabla existente".to_string(),
                }
            } else {
                ProteccionEstado::Ausente
            }
        }
    };
    if let Err(e) = validar_estado_proxy(st, &roles.tun) {
        return ProteccionEstado::Indeterminado { motivo: e };
    }
    let actual = match upstream_actual {
        Ok(a) => a,
        Err(e) => {
            return ProteccionEstado::Indeterminado {
                motivo: format!(
                    "no se pudo detectar el upstream actual registrado '{}': {}",
                    st.upstream_iface, e
                ),
            }
        }
    };
    if !valid_iface(&actual) {
        return ProteccionEstado::Indeterminado {
            motivo: format!("upstream actual no valido: '{}'", actual),
        };
    }
    if actual != st.upstream_iface {
        return ProteccionEstado::Degradado {
            registrado: st.upstream_iface.clone(),
            actual,
        };
    }
    let spec = match construir_spec_killswitch(roles, &st.upstream_iface, &st.ip) {
        Ok(s) => s,
        Err(e) => return ProteccionEstado::Indeterminado { motivo: e },
    };
    if !tabla_existe {
        return ProteccionEstado::Ausente;
    }
    let rules = match reglas {
        Some(r) => r,
        None => {
            return ProteccionEstado::Indeterminado {
                motivo: "la tabla existe pero no se pudieron leer sus reglas".to_string(),
            }
        }
    };
    match validar_reglas_killswitch(rules, &spec) {
        Ok(()) => ProteccionEstado::Valido,
        Err(e) => ProteccionEstado::Indeterminado {
            motivo: format!("la tabla existe pero su contenido no coincide: {}", e),
        },
    }
}

fn roles_nft_actuales(proxy_port: u16) -> NftRoles {
    NftRoles {
        table: killswitch_table(),
        tun: tun(),
        proxy_port,
        hotspot_iface: hotspot_iface(),
        hotspot_network: hotspot_network(),
        ethernet_iface: ethernet_iface(),
        ethernet_network: ethernet_network(),
    }
}

fn evaluar_proteccion_actual(proxy_port: u16) -> ProteccionEstado {
    let roles = roles_nft_actuales(proxy_port);
    let estado = proxy_state_read();
    let existencia = consultar_existencia_tabla(&roles.table);
    let (tabla_existe, reglas) = match &existencia {
        ExistenciaTabla::Existe { reglas } => (true, Some(reglas.clone())),
        ExistenciaTabla::Ausente => (false, None),
        ExistenciaTabla::Indeterminada { motivo } => {
            return ProteccionEstado::Indeterminado {
                motivo: format!("consulta nft indeterminada: {}", motivo),
            }
        }
    };
    let upstream_actual = match estado.as_ref() {
        Some(st) if validar_estado_proxy(st, &roles.tun).is_ok() => {
            ruta_upstream_para_ip_con(&st.ip, &roles.tun, ip_output).map(|r| r.iface)
        }
        _ => Err("estado persistente ausente o invalido".to_string()),
    };
    let estado = evaluar_proteccion_con(
        estado.as_ref(),
        tabla_existe,
        reglas.as_deref(),
        upstream_actual,
        &roles,
    );
    if !matches!(estado, ProteccionEstado::Valido) {
        return estado;
    }
    let registro = leer_registro_propietario_en(Path::new(NFT_OWNER_DIR), UID_ROOT);
    match evaluar_propiedad_tabla(&roles.table, &existencia, registro) {
        Ok(PropiedadTabla::Propia(rec)) if rec.state == EstadoInstalacionNft::Owned => {
            ProteccionEstado::Valido
        }
        Ok(PropiedadTabla::Propia(_)) => ProteccionEstado::Indeterminado {
            motivo: "el registro de propiedad esta en estado preparing; se requiere recuperacion".to_string(),
        },
        Ok(PropiedadTabla::Ajena { motivo }) => ProteccionEstado::Indeterminado {
            motivo: format!(
                "la tabla existe pero Proxy Manager no puede demostrar su propiedad: {}",
                motivo
            ),
        },
        Ok(PropiedadTabla::Ausente { .. }) => ProteccionEstado::Indeterminado {
            motivo: "la tabla desaparecio durante la verificacion de propiedad".to_string(),
        },
        Err(e) => ProteccionEstado::Indeterminado {
            motivo: format!("no se pudo verificar la propiedad de la tabla: {}", e),
        },
    }
}

fn killswitch_activo() -> bool {
    matches!(
        evaluar_proteccion_actual(proxy_port_runtime()),
        ProteccionEstado::Valido
    )
}

fn aplicar_decision_proteccion<F>(
    estado: &ProteccionEstado,
    mut reinstalar: F,
) -> Result<(), String>
where
    F: FnMut() -> bool,
{
    match estado {
        ProteccionEstado::Valido => Ok(()),
        ProteccionEstado::Ausente => {
            if reinstalar() {
                Ok(())
            } else {
                Err("no se pudo reinstalar la proteccion global ausente".to_string())
            }
        }
        ProteccionEstado::Degradado { .. } => Err(describir_proteccion_estado(estado)),
        ProteccionEstado::Indeterminado { .. } => Err(describir_proteccion_estado(estado)),
    }
}

fn imprimir_aislamiento_clientes() {
    println!("Aislamiento de clientes (input_guard):");
    println!("  Los clientes de hotspot/Ethernet pueden seguir accediendo a Internet; no pueden iniciar conexiones nuevas hacia servicios protegidos del P51.");
    println!("  Permitidos hacia el P51: DHCPv4, DNS local (UDP/TCP 53 desde la subred), ping IPv4 y trafico establecido/relacionado.");
    println!("  Loopback y la interfaz de entrada a Internet no quedan filtrados por esta cadena.");
    println!("  Nota: ct state established,related permite continuar conexiones ya establecidas antes de aplicar las reglas.");
}

fn nmcli_active_connections() -> Vec<(String, String)> {
    let o = match Command::new("nmcli")
        .args(["-t", "-f", "NAME,DEVICE", "connection", "show", "--active"])
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let s = out_text(o);
    let mut list = Vec::new();
    for line in s.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some((name, dev)) = line.split_once(':') {
            list.push((name.to_string(), dev.to_string()));
        } else {
            list.push((line.to_string(), String::new()));
        }
    }
    list
}

fn connection_activa(conn: &str) -> bool {
    nmcli_active_connections().iter().any(|(n, _)| n == conn)
}

fn connection_en_interfaz(conn: &str, iface: &str) -> bool {
    nmcli_active_connections()
        .iter()
        .any(|(n, d)| n == conn && d == iface)
}

fn hotspot_activo() -> bool {
    connection_activa(&hotspot_conn())
}

fn hotspot_en_interfaz_correcta() -> bool {
    connection_en_interfaz(&hotspot_conn(), &hotspot_iface())
}

fn ethernet_activo() -> bool {
    connection_activa(&ethernet_conn())
}

fn ethernet_en_interfaz_correcta() -> bool {
    connection_en_interfaz(&ethernet_conn(), &ethernet_iface())
}

fn probar_proxy_tcp(cfg: &Config) -> bool {
    let ip = match Ipv4Addr::from_str(&cfg.proxy_ip) {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    let addr = SocketAddr::from((ip, cfg.proxy_port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok()
}

fn probar_proxy_udp(cfg: &Config) -> Result<bool, String> {
    let ip = Ipv4Addr::from_str(&cfg.proxy_ip)
        .map_err(|_| format!("IP del proxy no valida: {}", cfg.proxy_ip))?;
    let addr = SocketAddr::from((ip, cfg.proxy_port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("TCP al proxy fallo: {}", e))?;

    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Method negotiation (SOCKS5, RFC 1928).
    let methods: Vec<u8> = if !cfg.proxy_user.is_empty() {
        vec![0x00, 0x02]
    } else {
        vec![0x00]
    };

    let mut req = Vec::with_capacity(2 + methods.len());
    req.push(0x05);
    req.push(methods.len() as u8);
    req.extend_from_slice(&methods);

    stream
        .write_all(&req)
        .map_err(|e| format!("method negotiation write: {}", e))?;

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("method negotiation read: {}", e))?;

    if resp[0] != 0x05 {
        return Err(format!("SOCKS version invalida: 0x{:02x}", resp[0]));
    }

    if resp[1] == 0xFF {
        return Err("El proxy rechazo todos los metodos de autenticacion".to_string());
    }

    let chosen_method = resp[1];
    if !methods.contains(&chosen_method) {
        return Err(format!(
            "El proxy eligio un metodo no ofrecido: 0x{:02x}",
            chosen_method
        ));
    }

    // Autenticacion usuario/password si el proxy la solicita.
    if chosen_method == 0x02 {
        let user = cfg.proxy_user.as_bytes();
        let pass = cfg.proxy_pass.as_bytes();

        if user.len() > 255 || pass.len() > 255 {
            return Err("Credenciales demasiado largas (>255 bytes)".to_string());
        }

        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(0x01);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);

        stream
            .write_all(&auth)
            .map_err(|e| format!("auth write: {}", e))?;

        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .map_err(|e| format!("auth read: {}", e))?;

        if auth_resp[0] != 0x01 {
            return Err(format!(
                "SOCKS auth version invalida: 0x{:02x}",
                auth_resp[0]
            ));
        }

        if auth_resp[1] != 0x00 {
            return Err(format!("Auth rechazada: status=0x{:02x}", auth_resp[1]));
        }
    } else if chosen_method != 0x00 {
        return Err(format!(
            "Metodo de auth inesperado: 0x{:02x}",
            chosen_method
        ));
    }

    // UDP ASSOCIATE con DST.ADDR=0.0.0.0 y DST.PORT=0.
    let udp_req: [u8; 10] = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    stream
        .write_all(&udp_req)
        .map_err(|e| format!("UDP ASSOCIATE write: {}", e))?;

    // Leer VER y REP del reply.
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .map_err(|e| format!("UDP ASSOCIATE read: {}", e))?;

    if reply[0] != 0x05 {
        return Err(format!(
            "SOCKS version invalida en reply: 0x{:02x}",
            reply[0]
        ));
    }

    match reply[1] {
        0x00 => {
            // Validar RSV, ATYP y el resto de BND.ADDR/BND.PORT antes de
            // considerar que el proxy soporta UDP ASSOCIATE.
            let mut hdr = [0u8; 2];
            stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("UDP ASSOCIATE reply header read: {}", e))?;
            if hdr[0] != 0x00 {
                return Err(format!(
                    "UDP ASSOCIATE reply con RSV invalido: 0x{:02x}",
                    hdr[0]
                ));
            }
            match hdr[1] {
                0x01 => {
                    let mut rest = [0u8; 6];
                    stream
                        .read_exact(&mut rest)
                        .map_err(|e| format!("UDP ASSOCIATE reply IPv4 incompleto: {}", e))?;
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream
                        .read_exact(&mut len)
                        .map_err(|e| format!("UDP ASSOCIATE reply dominio incompleto: {}", e))?;
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    stream
                        .read_exact(&mut rest)
                        .map_err(|e| format!("UDP ASSOCIATE reply dominio incompleto: {}", e))?;
                }
                0x04 => {
                    let mut rest = [0u8; 18];
                    stream
                        .read_exact(&mut rest)
                        .map_err(|e| format!("UDP ASSOCIATE reply IPv6 incompleto: {}", e))?;
                }
                atyp => {
                    return Err(format!(
                        "UDP ASSOCIATE reply con ATYP invalido: 0x{:02x}",
                        atyp
                    ));
                }
            }
            Ok(true)
        }
        0x07 => Ok(false),
        rep => Err(format!("UDP ASSOCIATE rechazado: REP=0x{:02x}", rep)),
    }
}

// ------------------------- IP del proxy -------------------------
fn cambiar_ip(cfg: &mut Config) -> bool {
    if proxy_activo(cfg) || hotspot_activo() || ethernet_activo() {
        println!("Desactiva primero el proxy y los modos de comparticion antes de cambiar la IP.");
        return false;
    }
    println!("IP actual del proxy: {}", cfg.proxy_ip);
    let nueva_ip = match read_line("Nueva IP: ") {
        Some(s) => s.trim().to_string(),
        None => return false,
    };
    if !validar_ip(&nueva_ip) {
        println!("Direccion IPv4 no valida.");
        return false;
    }
    cfg.proxy_ip = nueva_ip;
    actualizar_proxy(cfg);
    println!("IP actualizada: {}", cfg.proxy_ip);
    true
}

fn guardar_ip(cfg: &Config) -> bool {
    if !validar_ip(&cfg.proxy_ip) {
        println!("La IP actual no es valida.");
        return false;
    }
    if let Err(e) = write_private(SAVED_IP, &format!("{}\n", cfg.proxy_ip)) {
        println!("No se pudo guardar la IP: {}", e);
        return false;
    }
    if let Err(e) = save_config(cfg) {
        println!("No se pudo guardar la configuracion: {}", e);
        return false;
    }
    println!("IP guardada: {}", cfg.proxy_ip);
    true
}

fn cargar_ip(cfg: &mut Config) -> bool {
    if !Path::new(SAVED_IP).is_file() {
        println!("No hay ninguna IP guardada.");
        return false;
    }
    if proxy_activo(cfg) || hotspot_activo() || ethernet_activo() {
        println!("Desactiva primero el proxy y los modos de comparticion antes de cambiar la IP.");
        return false;
    }
    let nueva_ip = read_first_line(SAVED_IP).unwrap_or_default();
    if !validar_ip(&nueva_ip) {
        println!("La IP guardada no es valida.");
        return false;
    }
    cfg.proxy_ip = nueva_ip;
    actualizar_proxy(cfg);
    if let Err(e) = save_config(cfg) {
        println!("No se pudo guardar la configuracion: {}", e);
        return false;
    }
    println!("IP cargada: {}", cfg.proxy_ip);
    true
}

fn borrar_ip() -> bool {
    if !Path::new(SAVED_IP).is_file() {
        println!("No hay ninguna IP guardada.");
        return false;
    }
    if let Err(e) = fs::remove_file(SAVED_IP) {
        println!("No se pudo eliminar la IP guardada: {}", e);
        return false;
    }
    println!("IP guardada eliminada.");
    true
}

// ------------------------- Kill switch global -------------------------
fn instalar_killswitch(upstream_iface: &str, proxy_ip: &str, proxy_port: u16) -> bool {
    let st = match proxy_state_read() {
        Some(s) => s,
        None => {
            println!("Estado del proxy ausente o incompleto; no se generan reglas nftables.");
            return false;
        }
    };
    if let Err(e) = validar_estado_proxy(&st, &tun()) {
        println!("Estado del proxy invalido: {}", e);
        return false;
    }
    if st.ip != proxy_ip || st.upstream_iface != upstream_iface {
        println!(
            "El estado registrado ({} por {}) no coincide con la instalacion solicitada ({} por {}).",
            st.ip, st.upstream_iface, proxy_ip, upstream_iface
        );
        return false;
    }
    let actual = match ruta_upstream_para_ip_con(&st.ip, &tun(), ip_output) {
        Ok(r) => r.iface,
        Err(e) => {
            println!("No se pudo verificar el upstream actual antes de instalar: {}", e);
            return false;
        }
    };
    if actual != st.upstream_iface {
        println!(
            "Upstream registrado '{}' distinto del actual '{}'; no se generan reglas nuevas.",
            st.upstream_iface, actual
        );
        return false;
    }
    let roles = roles_nft_actuales(proxy_port);
    let spec = match construir_spec_killswitch(&roles, &st.upstream_iface, &st.ip) {
        Ok(s) => s,
        Err(e) => {
            println!("No se pueden generar las reglas nftables: {}", e);
            return false;
        }
    };
    match instalar_killswitch_con(
        &NftReal,
        &spec,
        &roles,
        Path::new(NFT_OWNER_DIR),
        UID_ROOT,
        || leer_hex_aleatorio(16),
        || leer_hex_aleatorio(16),
    ) {
        Ok(_) => true,
        Err(e) => {
            println!("No se pudo instalar el kill switch nftables: {}", e);
            false
        }
    }
}

fn configurar_dns_tunel(udp_supported: bool) -> bool {
    if !command_exists("resolvectl")
        || !ok_cmd("systemctl", &["is-active", "--quiet", "systemd-resolved"])
    {
        println!("systemd-resolved/resolvectl no esta activo; no se puede garantizar la configuracion DNS.");
        return false;
    }
    let tun_dev = tun();
    if !valid_iface(&tun_dev) {
        println!("Interfaz del tunel no valida para DNS.");
        return false;
    }
    if !ok_cmd("resolvectl", &["dns", tun_dev.as_str(), "1.1.1.1", "8.8.8.8"]) {
        return false;
    }
    if !ok_cmd("resolvectl", &["domain", tun_dev.as_str(), "~."]) {
        return false;
    }
    let _ = ok_cmd("resolvectl", &["default-route", tun_dev.as_str(), "yes"]);

    if udp_supported {
        let _ = ok_cmd("resolvectl", &["dnsovertls", tun_dev.as_str(), "no"]);
    } else {
        if !ok_cmd("resolvectl", &["dnsovertls", tun_dev.as_str(), "yes"]) {
            println!("Aviso: no se pudo habilitar DoT. DNS usara TCP/53 como fallback (lento).");
        } else {
            let after = text_cmd("resolvectl", &["status", tun_dev.as_str()]);
            if !after.contains("+DNSOverTLS") {
                println!("Aviso: DoT fue solicitado pero systemd-resolved no lo muestra activo; DNS usara TCP/53 como fallback (lento).");
            }
        }
    }

    let status = text_cmd("resolvectl", &["status", tun_dev.as_str()]);
    status.contains("1.1.1.1")
}

fn restaurar_dns() {
    if command_exists("resolvectl") && ok_cmd("systemctl", &["is-active", "--quiet", "systemd-resolved"]) {
        let tun_dev = tun();
        let _ = ok_cmd("resolvectl", &["dnsovertls", tun_dev.as_str(), "no"]);
        let _ = Command::new("resolvectl")
            .args(["revert", tun_dev.as_str()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

// ------------------------- Proxy tun2socks -------------------------
fn preparar_comando_tun2socks(cfg: &Config, ruta_yaml: &str) -> Command {
    let mut cmd = Command::new(&cfg.tun2socks);
    cmd.args(["--config", ruta_yaml]);
    cmd
}

fn terminar_hijo_confirmado(child: &mut std::process::Child, pid: i32) -> bool {
    match child.try_wait() {
        Ok(Some(_)) => return true,
        Ok(None) => {}
        Err(_) => return false,
    }
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    for _ in 0..20 {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(_) => return false,
        }
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    for _ in 0..20 {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(_) => return false,
        }
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

fn ejecutar_si_preflight_ok<P, F>(contexto: &str, preflight: P, mut continuar: F) -> bool
where
    P: FnOnce() -> Result<PropiedadTabla, String>,
    F: FnMut() -> bool,
{
    match preflight() {
        Ok(_) => continuar(),
        Err(e) => {
            println!(
                "Preflight de propiedad nftables fallido ({}); no se modifica nada: {}",
                contexto, e
            );
            false
        }
    }
}

fn abortar_activacion_sin_pidfile(
    cfg: &mut Config,
    child: &mut std::process::Child,
    pid: i32,
    yaml_nombre: &str,
    mensaje: &str,
) -> bool {
    ejecutar_si_preflight_ok(
        "abortar activacion",
        || preflight_retirada_killswitch(),
        || {
            println!("{}", mensaje);
            if !terminar_hijo_confirmado(child, pid) {
                println!(
                    "No se pudo confirmar la terminacion de tun2socks; se conservan el YAML {} y el estado.",
                    yaml_nombre
                );
                return false;
            }
            if !limpiar_yaml_si_libre(cfg, yaml_nombre) {
                println!(
                    "No se pudo eliminar el YAML {}; se conservan el estado y los recursos.",
                    yaml_nombre
                );
                return false;
            }
            let _ = fs::remove_file(PIDFILE);
            desactivar_proxy(cfg);
            false
        },
    )
}

fn activar_proxy(cfg: &mut Config) -> bool {
    actualizar_proxy(cfg);
    let tun_dev = tun();
    let tun_addr = tun_address();
    let route_metric = metric().to_string();
    if !valid_iface(&tun_dev) {
        println!("Interfaz del tunel no valida.");
        return false;
    }
    if !validar_cidr(&tun_addr) {
        println!("Direccion del tunel no valida.");
        return false;
    }
    let preflight_nft = match preflight_activacion_killswitch() {
        Ok(p) => p,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    if proxy_activo(cfg) {
        println!("El proxy ya esta activo.");
        let udp_ok = proxy_state_read()
            .map(|s| s.udp_supported == "1")
            .unwrap_or(false);
        println!(
            "UDP ASSOCIATE: {}",
            if udp_ok {
                "soportado (DNS UDP/53)"
            } else {
                "no soportado (DNS DoT/TCP853)"
            }
        );
        let proteccion = evaluar_proteccion_actual(cfg.proxy_port);
        let st = match proxy_state_read() {
            Some(s) if validar_estado_proxy(&s, &tun_dev).is_ok() => s,
            _ => {
                println!("Estado de proxy incompleto; no se modifica.");
                return false;
            }
        };
        if let Err(e) = aplicar_decision_proteccion(&proteccion, || {
            println!("Reinstalando la proteccion global que faltaba...");
            instalar_killswitch(&st.upstream_iface, &st.ip, cfg.proxy_port)
        }) {
            println!(
                "No se modifica el kill switch: {}. Se conserva el estado para diagnostico.",
                e
            );
            return false;
        }
        if !ruta_por_tunel() {
            println!("Reparando la ruta IPv4 predeterminada...");
            let ok = Command::new("ip")
                .args(["-4", "route", "replace", "default", "dev", tun_dev.as_str(), "metric"])
                .arg(&route_metric)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return false;
            }
        }
        if !configurar_dns_tunel(udp_ok) {
            println!("No se pudo verificar DNS. Mantengo el kill switch activo.");
            return false;
        }
        println!("Proxy y proteccion global verificados.");
        return true;
    }

    if hotspot_activo() || ethernet_activo() {
        println!("Desactiva primero el modo de comparticion activo antes de iniciar el proxy.");
        println!("Asi se evita que los clientes compartan una conexion directa durante el cambio.");
        return false;
    }

    let hay_tabla_propia = matches!(preflight_nft, PropiedadTabla::Propia(_));
    let hay_registro_propio = matches!(
        preflight_nft,
        PropiedadTabla::Ausente { registro: Some(_) }
    );
    if Path::new(STATE).is_file()
        || Path::new(PIDFILE).is_file()
        || hay_tabla_propia
        || hay_registro_propio
    {
        println!("Se encontraron restos de una sesion anterior. Limpiando antes de iniciar...");
        if !desactivar_proxy(cfg) {
            return false;
        }
    }

    if !buscar_tun2socks(cfg) {
        println!("No encuentro tun2socks. Utiliza la opcion 11 para instalarlo.");
        return false;
    }
    actualizar_proxy(cfg);
    if !validar_ip(&cfg.proxy_ip) || cfg.proxy_port == 0 {
        println!("IP o puerto SOCKS5 no valido.");
        return false;
    }

    let ruta_upstream = match ruta_upstream_para_ip_con(&cfg.proxy_ip, &tun_dev, ip_output) {
        Ok(r) => r,
        Err(e) => {
            println!("No se pudo detectar la interfaz fisica para llegar al SOCKS5: {}", e);
            return false;
        }
    };
    let iface = ruta_upstream.iface;
    let gw = ruta_upstream.gw;

    if !probar_proxy_tcp(cfg) {
        println!(
            "No se puede abrir TCP hacia {}:{} por la ruta actual.",
            cfg.proxy_ip, cfg.proxy_port
        );
        println!("Comprueba el tethering USB y la direccion del servidor SOCKS5.");
        return false;
    }

    let udp_ok = match probar_proxy_udp(cfg) {
        Ok(true) => {
            println!("Proxy SOCKS5 soporta UDP ASSOCIATE: DNS por UDP/53 nativo.");
            true
        }
        Ok(false) => {
            println!("Proxy SOCKS5 NO soporta UDP ASSOCIATE: se usara DoT (TCP/853) para DNS.");
            false
        }
        Err(e) => {
            println!(
                "No se pudo determinar soporte UDP ({}): se asume no soportado y se usara DoT.",
                e
            );
            false
        }
    };

    if Command::new("ip")
        .args(["link", "show", tun_dev.as_str()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        println!("La interfaz {} ya existe sin una sesion registrada. No se modificara.", tun_dev);
        return false;
    }

    let mut ruta_agregada = 0;
    let exact = Command::new("ip")
        .args(["-4", "route", "show", "exact"])
        .arg(format!("{}/32", cfg.proxy_ip))
        .output();
    let exact_present = exact
        .map(|o| o.status.success() && !out_text(o).trim().is_empty())
        .unwrap_or(false);
    if !exact_present {
        let ok = if !gw.is_empty() {
            Command::new("ip")
                .args(["-4", "route", "add"])
                .arg(format!("{}/32", cfg.proxy_ip))
                .args(["via", &gw, "dev", &iface])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            Command::new("ip")
                .args(["-4", "route", "add"])
                .arg(format!("{}/32", cfg.proxy_ip))
                .args(["dev", &iface, "scope", "link"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        if !ok {
            return false;
        }
        ruta_agregada = 1;
    }

    let add_link = Command::new("ip")
        .args(["tuntap", "add", "dev", tun_dev.as_str(), "mode", "tun"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !add_link {
        if ruta_agregada == 1 {
            let _ = Command::new("ip")
                .args(["-4", "route", "del"])
                .arg(format!("{}/32", cfg.proxy_ip))
                .status();
        }
        return false;
    }

    let addr_ok = Command::new("ip")
        .args(["addr", "add", tun_addr.as_str(), "dev", tun_dev.as_str()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let link_up = addr_ok
        && Command::new("ip")
            .args(["link", "set", tun_dev.as_str(), "up"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    if !link_up {
        let _ = Command::new("ip").args(["link", "del", tun_dev.as_str()]).status();
        if ruta_agregada == 1 {
            let _ = Command::new("ip")
                .args(["-4", "route", "del"])
                .arg(format!("{}/32", cfg.proxy_ip))
                .status();
        }
        return false;
    }

    let ipv6 = if Command::new("ip")
        .args(["-6", "route", "show", "default"])
        .output()
        .map(|o| !out_text(o).trim().is_empty())
        .unwrap_or(false)
    {
        1
    } else {
        0
    };
    let gw_state = if gw.is_empty() { "-" } else { gw.as_str() };
    let udp_flag = if udp_ok { "1" } else { "0" };
    if let Err(e) = write_private(
        STATE,
        &format!(
            "{} {} {} {} {} {}\n",
            cfg.proxy_ip, iface, gw_state, ipv6, ruta_agregada, udp_flag
        ),
    ) {
        println!("No se pudo escribir el estado: {}", e);
        let _ = Command::new("ip").args(["link", "del", tun_dev.as_str()]).status();
        if ruta_agregada == 1 {
            let _ = Command::new("ip")
                .args(["-4", "route", "del"])
                .arg(format!("{}/32", cfg.proxy_ip))
                .status();
        }
        return false;
    }

    let log = match abrir_log_sesion_nueva() {
        Ok(f) => f,
        Err(e) => {
            println!("No se pudo abrir {} de forma segura: {}", LOG, e);
            desactivar_proxy(cfg);
            return false;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            println!("No se pudo duplicar el descriptor de {}: {}", LOG, e);
            desactivar_proxy(cfg);
            return false;
        }
    };
    let yaml = match Tun2socksYaml::desde_config(cfg, &tun_dev, &iface)
        .and_then(|y| y.serializar())
    {
        Ok(y) => y,
        Err(e) => {
            println!("No se pudo generar la configuracion YAML de tun2socks: {}", e);
            desactivar_proxy(cfg);
            return false;
        }
    };
    let (yaml_nombre, yaml_archivo) = match crear_yaml_privado_sesion(yaml.as_bytes()) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "No se pudo crear el archivo de configuracion privado de tun2socks: {}",
                e
            );
            desactivar_proxy(cfg);
            return false;
        }
    };
    drop(yaml_archivo);
    drop(yaml);
    let ruta_yaml = format!("{}/{}", RUNTIME_DIR, yaml_nombre);
    let mut cmd = preparar_comando_tun2socks(cfg, &ruta_yaml);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            println!("No se pudo iniciar tun2socks: {}", e);
            if !limpiar_yaml_si_libre(cfg, &yaml_nombre) {
                println!(
                    "No se pudo eliminar el YAML {}; se conservan el estado y los recursos.",
                    yaml_nombre
                );
                return false;
            }
            desactivar_proxy(cfg);
            return false;
        }
    };
    let pid = child.id() as i32;
    std::thread::sleep(Duration::from_secs(1));
    match child.try_wait() {
        Ok(Some(_)) => {
            println!("tun2socks no permanecio ejecutandose. Revisa {}", LOG);
            if !limpiar_yaml_si_libre(cfg, &yaml_nombre) {
                println!(
                    "No se pudo eliminar el YAML {}; se conservan el estado y los recursos.",
                    yaml_nombre
                );
                return false;
            }
            let _ = fs::remove_file(PIDFILE);
            desactivar_proxy(cfg);
            return false;
        }
        Ok(None) => {}
        Err(e) => {
            let msg = format!("No se pudo comprobar el estado de tun2socks: {}", e);
            return abortar_activacion_sin_pidfile(cfg, &mut child, pid, &yaml_nombre, &msg);
        }
    }
    let start_ticks = match proc_start_ticks(pid) {
        Some(t) => t,
        None => {
            return abortar_activacion_sin_pidfile(
                cfg,
                &mut child,
                pid,
                &yaml_nombre,
                &format!("tun2socks no permanecio ejecutandose. Revisa {}", LOG),
            );
        }
    };
    if let Err(e) = write_private(
        PIDFILE,
        &format!("{} {} config={}\n", pid, start_ticks, yaml_nombre),
    ) {
        let msg = format!("No se pudo escribir el PID: {}", e);
        return abortar_activacion_sin_pidfile(cfg, &mut child, pid, &yaml_nombre, &msg);
    }
    std::thread::sleep(Duration::from_secs(1));
    if !pidfile_matches_process(cfg) {
        return abortar_activacion_sin_pidfile(
            cfg,
            &mut child,
            pid,
            &yaml_nombre,
            &format!("No se pudo validar el proceso tun2socks. Revisa {}", LOG),
        );
    }
    // Recolector en segundo plano para evitar procesos zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });

    // La proteccion se instala ANTES de cambiar la ruta por defecto.
    if !instalar_killswitch(&iface, &cfg.proxy_ip, cfg.proxy_port) {
        println!("No se activa el proxy sin proteccion global.");
        desactivar_proxy(cfg);
        return false;
    }

    let default_ok = Command::new("ip")
        .args(["-4", "route", "add", "default", "dev", tun_dev.as_str(), "metric"])
        .arg(&route_metric)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !default_ok {
        println!("No se pudo establecer la ruta IPv4 por {}.", tun_dev);
        desactivar_proxy(cfg);
        return false;
    }

    if !configurar_dns_tunel(udp_ok) {
        println!("No se pudo aplicar/verificar DNS. Se revierte la activacion.");
        desactivar_proxy(cfg);
        return false;
    }

    if !ruta_por_tunel() {
        println!("La ruta IPv4 no utiliza {}. Se revierte la activacion.", tun_dev);
        desactivar_proxy(cfg);
        return false;
    }

    println!();
    println!("PROXY SOCKS5 ACTIVADO CON PROTECCION GLOBAL.");
    println!("Servidor: {}:{}", cfg.proxy_ip, cfg.proxy_port);
    println!("Interfaz fisica: {}", iface);
    println!("Tunel: {}", tun_dev);
    println!("Kill switch: Fedora + hotspot Wi-Fi + Ethernet");
    println!("IPv6: bloqueado fuera del loopback mientras el proxy este activo");
    println!("DNS: 1.1.1.1 / 8.8.8.8 por {}", tun_dev);
    println!(
        "UDP ASSOCIATE: {}",
        if udp_ok {
            "soportado (DNS UDP/53)"
        } else {
            "no soportado (DNS DoT/TCP853)"
        }
    );
    imprimir_aislamiento_clientes();
    println!("Log: {}", LOG);
    true
}

fn detener_proceso_tun2socks_en(
    cfg: &Config,
    pidfile: &Path,
    runtime_dir: &Path,
    tun_actual: &str,
) -> Result<Option<String>, String> {
    if !pidfile.is_file() {
        return Ok(None);
    }
    let info = leer_pidfile_en(pidfile).ok_or_else(|| {
        "PIDFILE invalido; no se enviaran senales a ningun proceso.".to_string()
    })?;
    if info.start_ticks.is_empty() {
        return Err(
            "PIDFILE sin start_ticks: identidad incompleta; no se envia ninguna senal. Se conservan YAML, estado y kill switch."
                .to_string(),
        );
    }
    let pid = info.pid;
    if unsafe { libc::kill(pid, 0) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(info.config);
        }
        return Err(format!(
            "No se pudo comprobar el proceso tun2socks (PID {}): {}; no se envia SIGKILL.",
            pid, err
        ));
    }
    let coincide = || pidfile_matches_info_en(cfg, &info, runtime_dir, tun_actual);
    if !coincide() {
        return Err(
            "El PID guardado ya no corresponde al ejecutable tun2socks; no se mata. Se conservan el YAML y el estado."
                .to_string(),
        );
    }
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    for _ in 0..20 {
        if !coincide() {
            return Ok(info.config);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // Revalidar identidad y starttime inmediatamente antes de SIGKILL.
    if coincide() {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    for _ in 0..20 {
        if !coincide() {
            return Ok(info.config);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if coincide() {
        return Err(format!(
            "No se pudo confirmar la terminacion de tun2socks (PID {}); se conservan el YAML y el estado.",
            pid
        ));
    }
    Ok(info.config)
}

fn preparar_desactivacion_en<F: FuenteProcesos>(
    cfg: &Config,
    pidfile: &Path,
    runtime_dir: &Path,
    tun_actual: &str,
    fuente: &F,
) -> Result<Option<String>, String> {
    if pidfile.is_file() {
        return detener_proceso_tun2socks_en(cfg, pidfile, runtime_dir, tun_actual);
    }
    match escanear_procesos_con(cfg, runtime_dir, tun_actual, fuente) {
        EscaneoProcesos::Libre => Ok(None),
        EscaneoProcesos::Encontrado(pids) => {
            let lista = pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "Se detecto un proceso tun2socks potencialmente activo sin PIDFILE (PID {}). No se envian senales automaticamente; se requiere recuperacion manual o una identidad verificable.",
                lista
            ))
        }
        EscaneoProcesos::Indeterminado => Err(
            "La inspeccion de procesos tun2socks no fue concluyente; se trata como posible proceso activo y no se retiran tun, estado, YAML ni kill switch. Se requiere recuperacion manual."
                .to_string(),
        ),
    }
}

fn preparar_desactivacion(cfg: &Config) -> Result<Option<String>, String> {
    preparar_desactivacion_en(
        cfg,
        Path::new(PIDFILE),
        Path::new(RUNTIME_DIR),
        &tun(),
        &ProcFs,
    )
}

fn desactivar_proxy(cfg: &mut Config) -> bool {
    ejecutar_si_preflight_ok(
        "desactivar proxy",
        || preflight_retirada_killswitch(),
        || desactivar_proxy_tras_preflight(cfg),
    )
}

fn desactivar_proxy_tras_preflight(cfg: &mut Config) -> bool {
    let tun_dev = tun();
    let route_metric = metric().to_string();
    // Primero se detienen ambos modos de comparticion; el kill switch permanece
    // instalado hasta retirar el tunel y sus rutas.
    if hotspot_activo() || Path::new(HOTSPOT_STATE).is_file() {
        if !desactivar_hotspot() {
            println!("No se continua: el hotspot no pudo apagarse/restaurarse con seguridad.");
            return false;
        }
    }
    if ethernet_activo() || Path::new(ETHERNET_STATE).is_file() {
        if !desactivar_ethernet() {
            println!("No se continua: el modo Ethernet no pudo apagarse/restaurarse con seguridad.");
            return false;
        }
    }

    let yaml_config = match preparar_desactivacion(cfg) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", e);
            println!(
                "No se completa la desactivacion; se conservan estado, YAML, tun y proteccion."
            );
            return false;
        }
    };
    if let Some(nombre) = yaml_config {
        if !limpiar_yaml_si_libre(cfg, &nombre) {
            println!(
                "No se pudo eliminar el YAML {}; se conservan estado y proteccion para reintentar.",
                nombre
            );
            return false;
        }
    }

    if !Path::new(STATE).is_file() && !Path::new(PIDFILE).is_file() {
        match consultar_existencia_tabla(&killswitch_table()) {
            ExistenciaTabla::Existe { .. } => {
                println!("No hay sesion tun2socks, pero existe una tabla kill switch residual.");
                if !quitar_killswitch() {
                    return false;
                }
            }
            ExistenciaTabla::Ausente => {
                println!("El proxy ya esta desactivado.");
            }
            ExistenciaTabla::Indeterminada { motivo } => {
                println!(
                    "No se pudo determinar si existe una tabla kill switch residual: {}; no se modifica nada.",
                    motivo
                );
                return false;
            }
        }
        return true;
    }

    let mut ip_guardada = String::new();
    let mut iface = String::new();
    let mut gw = String::new();
    let mut ruta_agregada = "1".to_string();
    if let Some(st) = proxy_state_read() {
        ip_guardada = st.ip;
        iface = st.upstream_iface;
        gw = st.upstream_gw;
        let _ = st.ipv6;
        ruta_agregada = st.route_added;
    } else if Path::new(STATE).is_file() {
        println!("El archivo de estado esta incompleto; se hara limpieza conservadora.");
    }

    // El proceso ya se detuvo o se confirmo ausente; ahora se retiran ruta y DNS.
    let _ = Command::new("ip")
        .args(["-4", "route", "del", "default", "dev", tun_dev.as_str(), "metric"])
        .arg(&route_metric)
        .status();
    let _ = Command::new("ip")
        .args(["-6", "route", "del", "default", "dev", tun_dev.as_str(), "metric"])
        .arg(&route_metric)
        .status();
    restaurar_dns();

    if ruta_agregada == "1" && !ip_guardada.is_empty() {
        if !gw.is_empty() && !iface.is_empty() {
            let _ = Command::new("ip")
                .args(["-4", "route", "del"])
                .arg(format!("{}/32", ip_guardada))
                .args(["via", &gw, "dev", &iface])
                .status();
        } else if !iface.is_empty() {
            let _ = Command::new("ip")
                .args(["-4", "route", "del"])
                .arg(format!("{}/32", ip_guardada))
                .args(["dev", &iface])
                .status();
        }
    }

    let _ = Command::new("ip").args(["link", "del", tun_dev.as_str()]).status();
    let _ = fs::remove_file(PIDFILE);
    let _ = fs::remove_file(STATE);

    // La red normal se restaura al final, retirando el guard tras la limpieza.
    if !quitar_killswitch() {
        println!("ATENCION: se conserva el kill switch porque no se pudo retirar.");
        println!(
            "La conectividad normal podria seguir bloqueada; revisa nft list table inet {}.",
            killswitch_table()
        );
        return false;
    }

    println!("Proxy DESACTIVADO.");
    println!("DNS revertido (DoT restaurado); tunel y rutas retirados.");
    println!("Conexion normal restaurada; kill switch desactivado por solicitud.");
    true
}

// ------------------------- Hotspot -------------------------
fn nmcli_get(conn: &str, field: &str) -> String {
    let o = Command::new("nmcli")
        .args(["-g", field, "connection", "show", conn])
        .output();
    o.map(|o| out_text(o).trim().to_string()).unwrap_or_default()
}

fn check_perfil_hotspot() -> Result<(), String> {
    let conn = hotspot_conn();
    if !ok_cmd("nmcli", &["connection", "show", conn.as_str()]) {
        return Err(format!("No existe el perfil NetworkManager '{}'.", conn));
    }
    let iface = nmcli_get(&conn, "connection.interface-name");
    let mode = nmcli_get(&conn, "802-11-wireless.mode");
    let ipv4 = nmcli_get(&conn, "ipv4.method");
    let ipv6 = nmcli_get(&conn, "ipv6.method");
    let hot = hotspot_iface();
    if !iface.is_empty() && iface != hot {
        return Err(format!(
            "El perfil usa '{}', pero la interfaz hotspot configurada es '{}'.",
            iface, hot
        ));
    }
    if mode != "ap" {
        return Err("El perfil no esta configurado en modo AP.".to_string());
    }
    if ipv4 != "shared" {
        return Err("El perfil debe utilizar ipv4.method shared.".to_string());
    }
    if ipv6 != "disabled" {
        return Err(format!(
            "El perfil debe tener ipv6.method disabled. Corrigelo con: sudo nmcli connection modify '{}' ipv6.method disabled",
            conn
        ));
    }
    Ok(())
}

fn validar_perfil_hotspot() -> bool {
    match check_perfil_hotspot() {
        Ok(()) => true,
        Err(e) => {
            println!("{}", e);
            false
        }
    }
}

fn normalize_dhcp_range(s: &str) -> String {
    s.split(',')
        .map(|p| p.trim())
        .collect::<Vec<_>>()
        .join(",")
}

fn check_perfil_ethernet() -> Result<(), String> {
    let conn = ethernet_conn();
    if !ok_cmd("nmcli", &["connection", "show", conn.as_str()]) {
        return Err(format!(
            "No existe el perfil NetworkManager '{}'.",
            conn
        ));
    }
    let iface = nmcli_get(&conn, "connection.interface-name");
    let method = nmcli_get(&conn, "ipv4.method");
    let addresses = nmcli_get(&conn, "ipv4.addresses");
    let dhcp_range = nmcli_get(&conn, "ipv4.shared-dhcp-range");
    let ipv6 = nmcli_get(&conn, "ipv6.method");
    let never_default = nmcli_get(&conn, "ipv4.never-default");
    let autoconnect = nmcli_get(&conn, "connection.autoconnect");

    let eth = ethernet_iface();
    if !iface.is_empty() && iface != eth {
        return Err(format!(
            "El perfil '{}' esta ligado a '{}', no a '{}'.",
            conn, iface, eth
        ));
    }
    if method != "shared" {
        return Err("El perfil Ethernet debe usar ipv4.method shared.".to_string());
    }
    let eth_addr = ethernet_address();
    if addresses != eth_addr {
        return Err(format!(
            "Direccion incorrecta en {}: '{}' (esperada: {}).",
            conn, addresses, eth_addr
        ));
    }
    let expected_range = ethernet_dhcp_range();
    if normalize_dhcp_range(&dhcp_range) != normalize_dhcp_range(&expected_range) {
        return Err(format!(
            "Rango DHCP incorrecto: '{}' (esperado: {}).",
            dhcp_range, expected_range
        ));
    }
    if ipv6 != "disabled" {
        return Err("El perfil Ethernet debe tener IPv6 desactivado.".to_string());
    }
    if autoconnect != "no" {
        return Err("El perfil debe mantener connection.autoconnect=no para evitar compartir sin el kill switch.".to_string());
    }
    match never_default.as_str() {
        "yes" | "si" | "sí" | "true" | "1" => Ok(()),
        _ => Err("El perfil debe tener ipv4.never-default=yes.".to_string()),
    }
}

fn validar_perfil_ethernet() -> bool {
    match check_perfil_ethernet() {
        Ok(()) => true,
        Err(e) => {
            println!("{}", e);
            if e.contains("No existe") {
                println!("Crealo con la configuracion indicada antes de activar este modo.");
            }
            false
        }
    }
}

fn sysctl_get_ip_forward() -> String {
    let v = text_cmd("sysctl", &["-n", "net.ipv4.ip_forward"]).trim().to_string();
    if v == "0" || v == "1" { v } else { "0".to_string() }
}

fn sysctl_set_ip_forward(value: &str) -> bool {
    Command::new("sysctl")
        .arg("-w")
        .arg(format!("net.ipv4.ip_forward={}", value))
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn activar_hotspot(cfg: &mut Config) -> bool {
    if ethernet_activo() {
        println!("Desactiva primero el modo Ethernet antes de activar el hotspot Wi-Fi.");
        return false;
    }
    if !proxy_activo(cfg) || !ruta_por_tunel() {
        println!("No se puede activar el hotspot: primero activa y verifica tun2socks.");
        return false;
    }
    let tun_actual = tun();
    let st = match proxy_state_read() {
        Some(s) if validar_estado_proxy(&s, &tun_actual).is_ok() => s,
        _ => {
            println!("No se puede recuperar el estado upstream del proxy.");
            return false;
        }
    };
    let hot_check = hotspot_iface();
    if let Err(e) =
        comprobar_upstream_para_comparticion_con(Some(&st), &hot_check, &tun_actual, ip_output)
    {
        println!("{}", e);
        return false;
    }
    let proteccion = evaluar_proteccion_actual(cfg.proxy_port);
    if let Err(e) = aplicar_decision_proteccion(&proteccion, || {
        instalar_killswitch(&st.upstream_iface, &st.ip, cfg.proxy_port)
    }) {
        println!(
            "No se activa el hotspot: {}. Se conserva el kill switch existente.",
            e
        );
        return false;
    }
    if !validar_perfil_hotspot() {
        return false;
    }
    let hot = hotspot_iface();
    let conn = hotspot_conn();
    let ssid = hotspot_ssid();
    let hot_net = hotspot_network();
    let tun_dev = tun();

    if hotspot_activo() {
        if !hotspot_en_interfaz_correcta() {
            println!("El perfil esta activo, pero no aparece sobre {}.", hot);
            return false;
        }
        println!("El hotspot ya esta activo y protegido por el kill switch global.");
        return true;
    }

    let ip_forward_previo = sysctl_get_ip_forward();
    if let Err(e) = write_private(HOTSPOT_STATE, &format!("{}\n", ip_forward_previo)) {
        println!("No se pudo escribir el estado del hotspot: {}", e);
        return false;
    }
    if !sysctl_set_ip_forward("1") {
        let _ = fs::remove_file(HOTSPOT_STATE);
        println!("No se pudo habilitar ip_forward.");
        return false;
    }

    let up_ok = Command::new("nmcli")
        .args(["connection", "up", conn.as_str()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !up_ok {
        println!("No se pudo activar el hotspot sin interaccion. Intentando con solicitud de clave...");
        let ask_ok = Command::new("nmcli")
            .args(["--ask", "connection", "up", conn.as_str()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ask_ok {
            let _ = sysctl_set_ip_forward(&ip_forward_previo);
            let _ = fs::remove_file(HOTSPOT_STATE);
            println!("No se pudo activar el hotspot. El proxy permanece protegido.");
            return false;
        }
    }

    if !hotspot_activo() || !hotspot_en_interfaz_correcta() {
        println!("NetworkManager no activo el perfil en la interfaz esperada.");
        let _ = Command::new("nmcli")
            .args(["connection", "down", conn.as_str()])
            .status();
        let _ = sysctl_set_ip_forward(&ip_forward_previo);
        let _ = fs::remove_file(HOTSPOT_STATE);
        return false;
    }

    println!();
    println!("HOTSPOT ACTIVADO Y PROTEGIDO.");
    println!("SSID: {}", ssid);
    println!("Interfaz: {}", hot);
    print!("{}", text_cmd("ip", &["-br", "-4", "address", "show", hot.as_str()]));
    println!("Red: {}", hot_net);
    println!("Salida: {}", tun_dev);
    println!("IPv6 de clientes: desactivado/bloqueado");
    imprimir_aislamiento_clientes();
    true
}

fn desactivar_hotspot() -> bool {
    let estado_previo = read_first_line(HOTSPOT_STATE).unwrap_or_default();
    let conn = hotspot_conn();
    if hotspot_activo() {
        let ok = Command::new("nmcli")
            .args(["connection", "down", conn.as_str()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            println!("No se pudo desactivar el hotspot; se conserva la proteccion y el estado.");
            return false;
        }
        println!("Hotspot desactivado.");
    } else {
        println!("El hotspot ya estaba desactivado (incluido apagado desde KDE).");
    }

    if estado_previo == "0" || estado_previo == "1" {
        if !sysctl_set_ip_forward(&estado_previo) {
            println!(
                "No se pudo restaurar ip_forward={}. Se conserva el archivo de estado.",
                estado_previo
            );
            return false;
        }
        let _ = fs::remove_file(HOTSPOT_STATE);
        println!("Reenvio IPv4 restaurado a: {}", estado_previo);
    } else if Path::new(HOTSPOT_STATE).is_file() {
        println!("Estado de ip_forward invalido; no se modifico el valor actual.");
        return false;
    }
    // El guard global NO se retira aqui.
    true
}

fn estado_hotspot() {
    let hot = hotspot_iface();
    let conn = hotspot_conn();
    println!("========== HOTSPOT ==========");
    if hotspot_activo() {
        println!("Estado: ACTIVADO");
        if hotspot_en_interfaz_correcta() {
            println!("Interfaz activa: {}", hot);
        } else {
            println!("ADVERTENCIA: interfaz activa distinta de la esperada.");
        }
    } else {
        println!("Estado: DESACTIVADO");
    }
    println!("Perfil: {}", conn);
    println!("Interfaz configurada: {}", hot);
    println!("Red esperada: {}", hotspot_network());
    match evaluar_proteccion_actual(proxy_port_runtime()) {
        ProteccionEstado::Valido => println!("Kill switch global: ACTIVADO"),
        ProteccionEstado::Ausente => println!("Kill switch global: DESACTIVADO"),
        ProteccionEstado::Degradado { registrado, actual } => {
            println!("Kill switch global: DEGRADADO (upstream registrado '{}', actual '{}')", registrado, actual)
        }
        ProteccionEstado::Indeterminado { motivo } => {
            println!("Kill switch global: INDETERMINADO ({})", motivo)
        }
    }
    print!(
        "{}",
        text_cmd(
            "nmcli",
            &["-f", "GENERAL.STATE,GENERAL.CONNECTION", "device", "show", hot.as_str()]
        )
    );
    print!(
        "{}",
        text_cmd("ip", &["-br", "-4", "address", "show", hot.as_str()])
    );

    println!();
    println!("========== CLIENTES CONECTADOS ==========");
    if command_exists("iw") {
        let dump = text_cmd("iw", &["dev", hot.as_str(), "station", "dump"]);
        let mut any = false;
        for line in dump.lines() {
            if line.contains("Station ")
                || line.contains("signal:")
                || line.contains("connected time:")
            {
                println!("{}", line);
                any = true;
            }
        }
        if !any {
            println!("No se detectan clientes.");
        }
    } else {
        println!("El comando iw no esta instalado.");
    }

    println!();
    println!("========== CONCESIONES DHCP ==========");
    let leases = format!("/var/lib/NetworkManager/dnsmasq-{}.leases", hot);
    match fs::read_to_string(&leases) {
        Ok(s) => print!("{}", s),
        Err(_) => println!("No se encontro el archivo de concesiones DHCP."),
    }
}

// ------------------------- Comparticion Ethernet -------------------------
fn nmcli_device_connection(iface: &str) -> String {
    let o = Command::new("nmcli")
        .args(["-g", "GENERAL.CONNECTION", "device", "show", iface])
        .output();
    o.map(|o| out_text(o).trim().to_string())
        .unwrap_or_default()
}

fn restaurar_perfil_previo_ethernet(previous_connection: &str) -> bool {
    let eth_conn = ethernet_conn();
    if previous_connection.is_empty()
        || previous_connection == "--"
        || previous_connection == eth_conn
    {
        return true;
    }
    let eth = ethernet_iface();
    let current = nmcli_device_connection(&eth);
    if current == previous_connection {
        return true;
    }
    let ok = Command::new("nmcli")
        .args(["--wait", "8", "connection", "up", previous_connection, "ifname", eth.as_str()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        println!("Aviso: no se pudo restaurar el perfil anterior '{}'.", previous_connection);
        println!("Si el DHCP del Askey sigue desactivado, puede no obtener una concesion.");
        return false;
    }
    true
}

fn rollback_ethernet(previous_connection: &str, ip_forward_previo: &str) {
    let _ = Command::new("nmcli")
        .args(["connection", "down", &ethernet_conn()])
        .status();
    let _ = restaurar_perfil_previo_ethernet(previous_connection);
    let _ = sysctl_set_ip_forward(ip_forward_previo);
    let _ = fs::remove_file(ETHERNET_STATE);
}

fn interface_has_address(iface: &str, address: &str) -> bool {
    let o = Command::new("ip")
        .args(["-4", "-o", "address", "show", "dev", iface])
        .output();
    o.map(|o| out_text(o).contains(address)).unwrap_or(false)
}

fn activar_ethernet(cfg: &mut Config, confirmacion_previa: Option<&str>) -> bool {
    if !proxy_activo(cfg) || !ruta_por_tunel() {
        println!("No se puede activar Ethernet: primero activa y verifica tun2socks.");
        return false;
    }
    if hotspot_activo() || Path::new(HOTSPOT_STATE).is_file() {
        println!("Desactiva el hotspot Wi-Fi antes de activar el modo Ethernet.");
        return false;
    }
    let tun_actual = tun();
    let st = match proxy_state_read() {
        Some(s) if validar_estado_proxy(&s, &tun_actual).is_ok() => s,
        _ => {
            println!("No se puede recuperar el estado upstream del proxy.");
            return false;
        }
    };
    let eth_check = ethernet_iface();
    if let Err(e) =
        comprobar_upstream_para_comparticion_con(Some(&st), &eth_check, &tun_actual, ip_output)
    {
        println!("{}", e);
        return false;
    }
    if !validar_perfil_ethernet() {
        return false;
    }
    if Path::new(ETHERNET_STATE).is_file() && !ethernet_activo() {
        println!("Existe un estado Ethernet anterior, pero el perfil no esta activo.");
        println!("Ejecuta la opcion 13 para limpiar y restaurar el estado anterior.");
        return false;
    }
    let proteccion = evaluar_proteccion_actual(cfg.proxy_port);
    if let Err(e) = aplicar_decision_proteccion(&proteccion, || {
        instalar_killswitch(&st.upstream_iface, &st.ip, cfg.proxy_port)
    }) {
        println!(
            "No se activa Ethernet: {}. Se conserva el kill switch existente.",
            e
        );
        return false;
    }

    if ethernet_activo() {
        if ethernet_en_interfaz_correcta()
            && Path::new(ETHERNET_STATE).is_file()
            && ruta_por_tunel()
        {
            println!("El modo Ethernet ya esta activo y protegido.");
            return true;
        }
        println!("El perfil Ethernet ya estaba activo fuera de una sesion segura del script.");
        println!("Desactivalo desde NetworkManager y vuelve a usar la opcion 12.");
        return false;
    }

    println!();
    println!("IMPORTANTE: antes de continuar, ambos pools DHCP del Askey deben estar en Disable:");
    println!("  Indice 0: TEF_IPTV");
    println!("  Indice 1: DHCP general");
    let eth_gw = gateway_cidr_de_red(&ethernet_network())
        .map(|g| ipv4_sin_prefijo(&g))
        .unwrap_or_else(|| "192.168.1.1".to_string());
    println!(
        "Si alguno sigue activo, puede entregar gateway {} y evitar el tunel.",
        eth_gw
    );
    let confirmacion = match confirmacion_previa {
        Some(c) => c.to_string(),
        None => read_line("Escribe DESACTIVADOS para confirmar ambos pools apagados: ")
            .unwrap_or_default(),
    };
    if confirmacion.trim() != "DESACTIVADOS" {
        println!("Confirmacion no recibida. No se activa Ethernet.");
        return false;
    }

    let eth = ethernet_iface();
    let eth_conn = ethernet_conn();
    let eth_addr = ethernet_address();
    let eth_dhcp = ethernet_dhcp_range();
    let eth_net = ethernet_network();
    let tun_dev = tun();
    let ip_forward_previo = sysctl_get_ip_forward();
    let mut previous_connection = nmcli_device_connection(&eth);
    if previous_connection.is_empty() {
        previous_connection = "--".to_string();
    }
    if let Err(e) = write_private(
        ETHERNET_STATE,
        &format!("{}\n{}\n", ip_forward_previo, previous_connection),
    ) {
        println!("No se pudo escribir el estado Ethernet: {}", e);
        return false;
    }
    if !sysctl_set_ip_forward("1") {
        let _ = fs::remove_file(ETHERNET_STATE);
        println!("No se pudo habilitar ip_forward.");
        return false;
    }

    let up_ok = Command::new("nmcli")
        .args(["connection", "up", eth_conn.as_str(), "ifname", eth.as_str()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !up_ok {
        let _ = restaurar_perfil_previo_ethernet(&previous_connection);
        let _ = sysctl_set_ip_forward(&ip_forward_previo);
        let _ = fs::remove_file(ETHERNET_STATE);
        println!("No se pudo activar {}. El kill switch permanece activo.", eth_conn);
        return false;
    }

    if !ethernet_activo() || !ethernet_en_interfaz_correcta() {
        println!("NetworkManager no activo el perfil en {}.", eth);
        rollback_ethernet(&previous_connection, &ip_forward_previo);
        return false;
    }

    if !interface_has_address(&eth, &eth_addr) {
        println!("La interfaz no recibio la direccion esperada {}.", eth_addr);
        rollback_ethernet(&previous_connection, &ip_forward_previo);
        return false;
    }

    if !ruta_por_tunel() {
        println!("La ruta predeterminada dejo de utilizar {}. Se desactiva el modo Ethernet.", tun_dev);
        rollback_ethernet(&previous_connection, &ip_forward_previo);
        return false;
    }

    println!();
    println!("COMPARTICION ETHERNET ACTIVADA Y PROTEGIDA.");
    println!("Interfaz: {}", eth);
    println!("IP del P51: {}", eth_addr);
    println!("DHCP: {}", eth_dhcp);
    println!("Gateway y DNS anunciados: {}", ipv4_sin_prefijo(&eth_addr));
    println!("Red: {}", eth_net);
    println!("Salida: {}", tun_dev);
    println!("IPv6: desactivado/bloqueado");
    println!("Kill switch: activo; Ethernet no puede salir directamente por la interfaz fisica.");
    println!(
        "Comprueba las concesiones en /var/lib/NetworkManager/dnsmasq-{}.leases",
        eth
    );
    imprimir_aislamiento_clientes();
    true
}

fn desactivar_ethernet() -> bool {
    let mut ip_forward_previo = String::new();
    let mut previous_connection = String::new();
    if Path::new(ETHERNET_STATE).is_file() {
        if let Ok(content) = fs::read_to_string(ETHERNET_STATE) {
            let mut lines = content.lines();
            ip_forward_previo = lines.next().unwrap_or("").trim().to_string();
            previous_connection = lines.next().unwrap_or("").trim().to_string();
        }
    }

    if ethernet_activo() {
        let ok = Command::new("nmcli")
            .args(["connection", "down", &ethernet_conn()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            println!("No se pudo desactivar Ethernet; se conserva la proteccion y el estado.");
            return false;
        }
        println!("Comparticion Ethernet desactivada.");
    } else {
        println!("La comparticion Ethernet ya estaba desactivada.");
    }

    let _ = restaurar_perfil_previo_ethernet(&previous_connection);

    if ip_forward_previo == "0" || ip_forward_previo == "1" {
        if !sysctl_set_ip_forward(&ip_forward_previo) {
            println!(
                "No se pudo restaurar ip_forward={}. Se conserva el archivo de estado.",
                ip_forward_previo
            );
            return false;
        }
        println!("Reenvio IPv4 restaurado a: {}", ip_forward_previo);
    } else if Path::new(ETHERNET_STATE).is_file() {
        println!("Estado ip_forward invalido; no se modifico el valor actual.");
        return false;
    }
    let _ = fs::remove_file(ETHERNET_STATE);
    true
}

fn estado_ethernet() {
    let eth = ethernet_iface();
    let conn = ethernet_conn();
    let eth_addr = ethernet_address();
    let eth_dhcp = ethernet_dhcp_range();
    println!("========== ETHERNET COMPARTIDO ==========");
    if ethernet_activo() {
        println!("Estado: ACTIVADO");
        if ethernet_en_interfaz_correcta() {
            println!("Interfaz activa: {}", eth);
        } else {
            println!("ADVERTENCIA: perfil activo en una interfaz inesperada.");
        }
    } else {
        println!("Estado: DESACTIVADO");
    }
    println!("Perfil: {}", conn);
    println!("Interfaz configurada: {}", eth);
    println!("IP esperada: {}", eth_addr);
    println!("Rango DHCP: {}", eth_dhcp);
    print!(
        "{}",
        text_cmd(
            "nmcli",
            &[
                "-f",
                "GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS,IP4.GATEWAY",
                "device",
                "show",
                eth.as_str()
            ]
        )
    );
    print!(
        "{}",
        text_cmd("ip", &["-br", "-4", "address", "show", eth.as_str()])
    );
    println!();
    println!("========== CONCESIONES DHCP ETHERNET ==========");
    let leases = format!("/var/lib/NetworkManager/dnsmasq-{}.leases", eth);
    match fs::read_to_string(&leases) {
        Ok(s) => print!("{}", s),
        Err(_) => println!("No se encontro el archivo de concesiones DHCP."),
    }
    if let Ok(s) = fs::read_to_string(ETHERNET_STATE) {
        let flat: String = s
            .lines()
            .map(|l| format!("{} ", l))
            .collect::<Vec<_>>()
            .join("");
        println!("Estado previo ip_forward/perfil: {}", flat);
    }
}

fn estado_proxy(cfg: &mut Config) {
    println!("========== PROXY SOCKS5 ==========");
    if proxy_activo(cfg) {
        println!("Proceso tun2socks: ACTIVO y verificado");
    } else if Path::new(STATE).is_file() || Path::new(PIDFILE).is_file() {
        println!("Proceso tun2socks: INCONSISTENTE (hay archivos de estado, pero no se valida el proceso)");
    } else {
        println!("Proceso tun2socks: DESACTIVADO");
    }
    println!("Servidor: {}:{}", cfg.proxy_ip, cfg.proxy_port);
    if buscar_tun2socks(cfg) {
        println!("Ejecutable: {}", cfg.tun2socks);
    } else {
        println!("tun2socks: no instalado");
    }
    println!();
    println!("========== PROTECCION ==========");
    let tun_dev = tun();
    let proteccion = evaluar_proteccion_actual(cfg.proxy_port);
    match &proteccion {
        ProteccionEstado::Valido => {
            println!("Kill switch global: ACTIVADO");
            println!("Fedora: salida por {}, SOCKS5 y DHCPv4 autorizado; IPv6 bloqueado.", tun_dev);
            println!("Hotspot y Ethernet: solo reenvio IPv4 por {}; upstream excluido.", tun_dev);
        }
        ProteccionEstado::Ausente => println!("Kill switch global: DESACTIVADO"),
        ProteccionEstado::Degradado { registrado, actual } => {
            println!(
                "Kill switch global: DEGRADADO (upstream registrado '{}', actual '{}'); no se retira ni reemplaza.",
                registrado, actual
            );
        }
        ProteccionEstado::Indeterminado { motivo } => {
            println!(
                "Kill switch global: INDETERMINADO ({}); no se retira ni reemplaza.",
                motivo
            );
        }
    }
    let udp_ok = proxy_state_read()
        .map(|s| s.udp_supported == "1")
        .unwrap_or(false);
    let dot_on = text_cmd("resolvectl", &["status", tun_dev.as_str()])
        .contains("+DNSOverTLS");
    println!(
        "DNS tunel: {} (UDP ASSOCIATE: {}, DoT: {})",
        if dot_on {
            "DoT/TCP853"
        } else if udp_ok {
            "UDP/53 nativo"
        } else {
            "TCP/53 fallback (lento)"
        },
        if udp_ok {
            "soportado"
        } else {
            "no soportado"
        },
        if dot_on {
            "activo"
        } else {
            "inactivo"
        }
    );
    println!();
    println!("========== RUTAS IPV4 ==========");
    print!("{}", text_cmd("ip", &["-4", "route", "show", "default"]));
    println!();
    println!("========== RUTAS IPV6 ==========");
    print!("{}", text_cmd("ip", &["-6", "route", "show", "default"]));
    println!();
    if command_exists("resolvectl") {
        let tun_dev = tun();
        print!("{}", text_cmd("resolvectl", &["status", tun_dev.as_str()]));
    }
    println!();
    estado_hotspot();
    println!();
    estado_ethernet();
    println!();
    if let Ok(s) = fs::read_to_string(HOTSPOT_STATE) {
        println!("Estado previo ip_forward: {}", s.trim());
    }
    match read_first_line(SAVED_IP) {
        Some(ip) => println!("IP guardada: {}", ip),
        None => println!("IP guardada: ninguna"),
    }
}

// ------------------------- curl seguro -------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CurlConfigOption {
    Proxy,
    ProxyUser,
}

impl CurlConfigOption {
    fn nombre(self) -> &'static str {
        match self {
            CurlConfigOption::Proxy => "proxy",
            CurlConfigOption::ProxyUser => "proxy-user",
        }
    }
}

// `-q` debe ser siempre el primer argumento para ignorar .curlrc.
fn comando_curl() -> Command {
    let mut cmd = Command::new("curl");
    cmd.arg("-q");
    cmd
}

fn args_curl_directos(extra: &[&str]) -> Vec<String> {
    let mut args = vec!["-q".to_string()];
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

fn escapar_valor_curl_config(valor: &str) -> Result<String, String> {
    if valor.is_empty() {
        return Err("El valor de configuracion de curl no puede estar vacio.".to_string());
    }
    let mut out = String::with_capacity(valor.len());
    for c in valor.chars() {
        if c == '\0' || c == '\r' || c == '\n' || c.is_control() {
            return Err(
                "El valor de configuracion de curl contiene caracteres de control no permitidos."
                    .to_string(),
            );
        }
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    Ok(out)
}

fn serializar_curl_config(opciones: &[(CurlConfigOption, &str)]) -> Result<String, String> {
    let mut out = String::new();
    for (idx, (opt, valor)) in opciones.iter().enumerate() {
        if opciones[..idx].iter().any(|(previa, _)| previa == opt) {
            return Err("Opcion de configuracion de curl duplicada.".to_string());
        }
        let escapado = escapar_valor_curl_config(valor)?;
        out.push_str(opt.nombre());
        out.push_str(" = \"");
        out.push_str(&escapado);
        out.push_str("\"\n");
    }
    Ok(out)
}

fn construir_curl_proxy_config(
    proxy_ip: &str,
    proxy_port: u16,
    usuario: &str,
    clave: &str,
) -> Result<String, String> {
    if !validar_ip(proxy_ip) || proxy_port == 0 {
        return Err("Proxy no valido para configurar curl.".to_string());
    }
    let proxy = format!("socks5h://{}:{}", proxy_ip, proxy_port);
    if usuario.is_empty() {
        serializar_curl_config(&[(CurlConfigOption::Proxy, proxy.as_str())])
    } else {
        let credenciales = format!("{}:{}", usuario, clave);
        serializar_curl_config(&[
            (CurlConfigOption::Proxy, proxy.as_str()),
            (CurlConfigOption::ProxyUser, credenciales.as_str()),
        ])
    }
}

fn escribir_curl_config_stdin(
    child: &mut std::process::Child,
    config: &str,
) -> io::Result<()> {
    let mut stdin = child.stdin.take().ok_or_else(|| {
        io::Error::new(io::ErrorKind::Other, "stdin de curl no disponible")
    })?;
    stdin.write_all(config.as_bytes())?;
    stdin.flush()?;
    drop(stdin);
    Ok(())
}

fn ejecutar_curl_config_stdin(
    cmd: &mut Command,
    config: &str,
) -> io::Result<std::process::ExitStatus> {
    cmd.stdin(Stdio::piped());
    let mut child = cmd.spawn()?;
    if escribir_curl_config_stdin(&mut child, config).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "No se pudo enviar la configuracion a curl",
        ));
    }
    child.wait()
}

fn serializar_solicitud_curl_proxy(
    proxy_ip: &str,
    proxy_port: u16,
    usuario: &str,
    clave: &str,
) -> Result<Vec<u8>, String> {
    if !validar_ip(proxy_ip) || proxy_port == 0 {
        return Err("Proxy no valido.".to_string());
    }
    if usuario.contains('\0') || clave.contains('\0') {
        return Err("Credenciales no validas.".to_string());
    }
    let mut out = Vec::new();
    out.extend_from_slice(proxy_ip.as_bytes());
    out.push(0);
    out.extend_from_slice(proxy_port.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(usuario.as_bytes());
    out.push(0);
    out.extend_from_slice(clave.as_bytes());
    Ok(out)
}

fn parsear_solicitud_curl_proxy(
    texto: &str,
) -> Result<(String, u16, String, String), String> {
    let campos: Vec<&str> = texto.split('\0').collect();
    if campos.len() != 4 {
        return Err("Solicitud interna invalida.".to_string());
    }
    let ip = campos[0].to_string();
    let puerto: u16 = campos[1]
        .parse()
        .map_err(|_| "Puerto de proxy no valido.".to_string())?;
    if !validar_ip(&ip) || puerto == 0 {
        return Err("Proxy no valido.".to_string());
    }
    Ok((ip, puerto, campos[2].to_string(), campos[3].to_string()))
}

fn leer_solicitud_curl_proxy_stdin() -> Result<(String, u16, String, String), String> {
    let mut raw = Vec::new();
    io::stdin()
        .read_to_end(&mut raw)
        .map_err(|_| "No se pudo leer la solicitud interna por stdin.".to_string())?;
    let texto = String::from_utf8(raw).map_err(|_| "Solicitud interna invalida.".to_string())?;
    parsear_solicitud_curl_proxy(&texto)
}

fn ejecutar_curl_ip_publica_proxy(
    proxy_ip: &str,
    proxy_port: u16,
    usuario: &str,
    clave: &str,
) -> bool {
    let config = match construir_curl_proxy_config(proxy_ip, proxy_port, usuario, clave) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    let mut cmd = comando_curl();
    cmd.args([
        "--config",
        "-",
        "-sS",
        "--max-time",
        "12",
        "https://api.ipify.org",
    ]);
    match ejecutar_curl_config_stdin(&mut cmd, &config) {
        Ok(status) => status.success(),
        Err(e) => {
            println!("No se pudo ejecutar curl: {}", e);
            false
        }
    }
}

fn sha256_archivo(path: &Path) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut f = File::open(path)?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) => return Err(e),
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

// ------------------------- Instalador tun2socks -------------------------
fn instalar_tun2socks(cfg: &mut Config, metodo_previo: Option<&str>) -> bool {
    if buscar_tun2socks(cfg) {
        println!("tun2socks ya esta instalado: {}", cfg.tun2socks);
        println!("No se descargara ni se reemplazara.");
        let _ = Command::new(&cfg.tun2socks)
            .arg("--version")
            .stderr(Stdio::null())
            .status();
        return true;
    }
    if Path::new(TUN2SOCKS_DEFAULT).exists() {
        println!(
            "Existe {}, pero no es ejecutable. No se sobrescribira automaticamente.",
            TUN2SOCKS_DEFAULT
        );
        return false;
    }
    if proxy_activo(cfg) || hotspot_activo() || ethernet_activo() {
        println!("Desactiva proxy y los modos de comparticion antes de instalar tun2socks.");
        return false;
    }
    let arch = text_cmd("uname", &["-m"]).trim().to_string();
    if arch != "x86_64" {
        println!("Instalador preparado para Linux x86_64; arquitectura: {}", arch);
        return false;
    }
    if !command_exists("curl") {
        println!("Falta curl. Instala con: sudo dnf install curl");
        return false;
    }

    println!("Version oficial: {}", TUN2SOCKS_VERSION);
    println!("SHA-256 esperado: {}", TUN2SOCKS_SHA256);
    println!("Destino: /usr/local/bin/tun2socks");
    println!();
    println!("1) Descargar directamente (sin proxy)");
    println!("2) Descargar mediante SOCKS5 ({}:{})", cfg.proxy_ip, cfg.proxy_port);
    let metodo = match metodo_previo {
        Some(m) => m.trim().to_string(),
        None => read_line("Metodo de descarga: ")
            .unwrap_or_default()
            .trim()
            .to_string(),
    };

    let tmpdir = TempDir(PathBuf::from(format!(
        "/tmp/proxy-tun2socks-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    )));
    if let Err(e) = fs::create_dir(&tmpdir.0) {
        println!("No se pudo crear el directorio temporal: {}", e);
        return false;
    }
    let _ = fs::set_permissions(&tmpdir.0, fs::Permissions::from_mode(0o700));
    let zipfile = tmpdir.0.join(TUN2SOCKS_ASSET);
    let tmpbin = tmpdir.0.join("tun2socks");

    match metodo.as_str() {
        "1" => {
            println!("Descargando desde GitHub sin proxy...");
            let ok = comando_curl()
                .args(["--fail", "--location", "--show-error", "--retry", "2"])
                .arg(TUN2SOCKS_URL)
                .arg("-o")
                .arg(&zipfile)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                println!("Fallo la descarga directa.");
                return false;
            }
        }
        "2" => {
            actualizar_proxy(cfg);
            if !probar_proxy_tcp(cfg) {
                println!("No se puede alcanzar {}:{}.", cfg.proxy_ip, cfg.proxy_port);
                return false;
            }
            let config = match construir_curl_proxy_config(
                &cfg.proxy_ip,
                cfg.proxy_port,
                &cfg.proxy_user,
                &cfg.proxy_pass,
            ) {
                Ok(c) => c,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            let mut cmd = comando_curl();
            cmd.args([
                "--config",
                "-",
                "--fail",
                "--location",
                "--show-error",
                "--retry",
                "2",
            ]);
            cmd.arg(TUN2SOCKS_URL).arg("-o").arg(&zipfile);
            println!("Descargando mediante SOCKS5...");
            let ok = ejecutar_curl_config_stdin(&mut cmd, &config)
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                println!("Fallo la descarga mediante SOCKS5.");
                return false;
            }
        }
        _ => {
            println!("Opcion no valida.");
            return false;
        }
    }

    // Verificar SHA-256 del archivo descargado.
    let got = match sha256_archivo(&zipfile) {
        Ok(v) => v,
        Err(e) => {
            println!("No se pudo calcular SHA-256 del ZIP descargado: {}", e);
            return false;
        }
    };
    if !got.eq_ignore_ascii_case(TUN2SOCKS_SHA256) {
        println!("SHA-256 incorrecto. No se instalara el archivo.");
        println!("SHA-256 esperado: {}", TUN2SOCKS_SHA256);
        println!("SHA-256 obtenido: {}", got);
        return false;
    }

    // Extraer el ejecutable. Se acepta el nombre real del release
    // (tun2socks-linux-amd64) y tambien "tun2socks".
    let result: Result<(), String> = (|| {
        let file = File::open(&zipfile).map_err(|e| format!("No se pudo abrir el zip: {}", e))?;
        let mut archive = ZipArchive::new(file)
            .map_err(|e| format!("Zip invalido: {}", e))?;
        let mut candidates = Vec::new();
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| format!("Entrada zip invalida: {}", e))?;
            if entry.is_dir() {
                continue;
            }
            let name = Path::new(entry.name())
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name == "tun2socks" || name.starts_with("tun2socks-") {
                candidates.push(i);
            }
        }
        if candidates.len() != 1 {
            return Err(format!(
                "Se esperaba un ejecutable tun2socks; encontrados: {}",
                candidates.len()
            ));
        }
        let mut entry = archive
            .by_index(candidates[0])
            .map_err(|e| format!("Entrada zip invalida: {}", e))?;
        if entry.size() == 0 || entry.size() > 100 * 1024 * 1024 {
            return Err("Tamano del ejecutable inesperado".to_string());
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmpbin)
            .map_err(|e| format!("No se pudo crear el binario extraido: {}", e))?;
        io::copy(&mut entry, &mut out).map_err(|e| format!("Error escribiendo binario: {}", e))?;
        Ok(())
    })();
    if let Err(e) = result {
        println!("Error extrayendo tun2socks: {}", e);
        return false;
    }

    let _ = fs::set_permissions(&tmpbin, fs::Permissions::from_mode(0o755));
    let version_ok = Command::new("timeout")
        .arg("8")
        .arg(&tmpbin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !version_ok {
        println!("El binario extraido no supera la prueba --version. No se instalara.");
        return false;
    }

    // Instalar sin sobrescribir un archivo que aparezca durante la descarga.
    let final_path = Path::new(TUN2SOCKS_DEFAULT);
    if final_path.exists() {
        println!(
            "{} aparecio durante la descarga; no se reemplazo.",
            TUN2SOCKS_DEFAULT
        );
        return false;
    }
    let staged = format!("/usr/local/bin/.tun2socks.install.{}", std::process::id());
    if fs::copy(&tmpbin, &staged).is_err() {
        let _ = fs::remove_file(&staged);
        println!("No se pudo preparar el binario en /usr/local/bin.");
        return false;
    }
    let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    // link() falla si el destino ya existe: instalacion atomica sin sobrescribir.
    let linked = unsafe {
        let c_path = std::ffi::CString::new(staged.as_bytes()).unwrap();
        let c_dest = std::ffi::CString::new(TUN2SOCKS_DEFAULT.as_bytes()).unwrap();
        libc::link(c_path.as_ptr(), c_dest.as_ptr()) == 0
    };
    let _ = fs::remove_file(&staged);
    if !linked {
        if final_path.exists() {
            println!(
                "{} aparecio durante la instalacion; no se reemplazo.",
                TUN2SOCKS_DEFAULT
            );
        } else {
            println!("No se pudo instalar tun2socks.");
        }
        return false;
    }
    drop(tmpdir);

    cfg.tun2socks = TUN2SOCKS_DEFAULT.to_string();
    if is_executable(Path::new(&cfg.tun2socks))
        && Command::new("timeout")
            .arg("8")
            .arg(&cfg.tun2socks)
            .arg("--version")
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    {
        println!("tun2socks instalado y verificado en {}.", cfg.tun2socks);
        return true;
    }
    println!("La instalacion no pudo verificarse correctamente.");
    false
}

// ------------------------- Menu -------------------------
fn menu(cfg: &mut Config) {
    loop {
        actualizar_proxy(cfg);
        println!();
        println!("======== PROXY SOCKS5 + COMPARTICION ========");
        println!("Proxy: {}:{}", cfg.proxy_ip, cfg.proxy_port);
        if buscar_tun2socks(cfg) {
            println!("tun2socks: instalado ({})", cfg.tun2socks);
        } else {
            println!("tun2socks: no instalado");
        }
        println!("----------------------------------------------");
        println!("1) Activar proxy (kill switch global)");
        println!("2) Desactivar proxy y restaurar red normal");
        println!("3) Consultar estado completo");
        println!("----------------------------------------------");
        println!("4) Cambiar IP del proxy");
        println!("5) Guardar IP actual");
        println!("6) Cargar IP guardada");
        println!("7) Eliminar IP guardada");
        println!("----------------------------------------------");
        println!("8) Activar hotspot Wi-Fi (requiere proxy activo)");
        println!("9) Desactivar hotspot Wi-Fi");
        println!("10) Consultar estado del hotspot/clientes");
        println!("----------------------------------------------");
        println!("11) Descargar / instalar tun2socks");
        println!("12) Activar comparticion Ethernet (Askey)");
        println!("13) Desactivar comparticion Ethernet");
        println!("14) Consultar estado Ethernet/clientes");
        println!("----------------------------------------------");
        println!("0) Salir");
        println!("==============================================");
        let opcion = match read_line("Selecciona: ") {
            Some(s) => s.trim().to_string(),
            None => return,
        };
        match opcion.as_str() {
            "1" => {
                activar_proxy(cfg);
            }
            "2" => {
                desactivar_proxy(cfg);
            }
            "3" => estado_proxy(cfg),
            "4" => {
                cambiar_ip(cfg);
            }
            "5" => {
                guardar_ip(cfg);
            }
            "6" => {
                cargar_ip(cfg);
            }
            "7" => {
                borrar_ip();
            }
            "8" => {
                activar_hotspot(cfg);
            }
            "9" => {
                desactivar_hotspot();
            }
            "10" => estado_hotspot(),
            "11" => {
                instalar_tun2socks(cfg, None);
            }
            "12" => {
                activar_ethernet(cfg, None);
            }
            "13" => {
                desactivar_ethernet();
            }
            "14" => estado_ethernet(),
            "0" => return,
            _ => println!("Opcion incorrecta."),
        }
        pausa();
    }
}

// ------------------------- Reparacion de perfiles -------------------------
fn repair_hotspot_profile(password: Option<&str>) -> bool {
    let hot = hotspot_iface();
    let conn = hotspot_conn();
    let ssid = hotspot_ssid();
    let hotspot_addr = hotspot_gateway_cidr();
    let exists = ok_cmd("nmcli", &["connection", "show", conn.as_str()]);
    if exists {
        let ok = Command::new("nmcli")
            .args([
                "connection",
                "modify",
                conn.as_str(),
                "connection.interface-name",
                hot.as_str(),
                "connection.autoconnect",
                "no",
                "802-11-wireless.mode",
                "ap",
                "802-11-wireless.ssid",
                ssid.as_str(),
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                hotspot_addr.as_str(),
                "ipv6.method",
                "disabled",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            println!("No se pudo modificar el perfil '{}'.", conn);
            return false;
        }
        println!("Perfil '{}' reparado.", conn);
    } else {
        let pwd = password.unwrap_or("").trim();
        if pwd.len() < 8 {
            println!(
                "No existe el perfil '{}'. Indica una clave WPA de al menos 8 caracteres para crearlo.",
                conn
            );
            return false;
        }
        let ok = Command::new("nmcli")
            .args([
                "connection",
                "add",
                "type",
                "wifi",
                "ifname",
                hot.as_str(),
                "con-name",
                conn.as_str(),
                "autoconnect",
                "no",
                "ssid",
                ssid.as_str(),
                "802-11-wireless.mode",
                "ap",
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                hotspot_addr.as_str(),
                "ipv6.method",
                "disabled",
                "wifi-sec.key-mgmt",
                "wpa-psk",
                "wifi-sec.psk",
                pwd,
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            println!("No se pudo crear el perfil '{}'.", conn);
            return false;
        }
        println!("Perfil '{}' creado.", conn);
    }
    match check_perfil_hotspot() {
        Ok(()) => {
            println!("Perfil hotspot validado correctamente.");
            true
        }
        Err(e) => {
            println!("{}", e);
            false
        }
    }
}

fn repair_ethernet_profile() -> bool {
    let eth = ethernet_iface();
    let conn = ethernet_conn();
    let eth_addr = ethernet_address();
    let eth_dhcp = ethernet_dhcp_range();
    let exists = ok_cmd("nmcli", &["connection", "show", conn.as_str()]);
    let ok = if exists {
        Command::new("nmcli")
            .args([
                "connection",
                "modify",
                conn.as_str(),
                "connection.interface-name",
                eth.as_str(),
                "connection.autoconnect",
                "no",
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                eth_addr.as_str(),
                "ipv4.shared-dhcp-range",
                eth_dhcp.as_str(),
                "ipv4.never-default",
                "yes",
                "ipv6.method",
                "disabled",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        Command::new("nmcli")
            .args([
                "connection",
                "add",
                "type",
                "ethernet",
                "ifname",
                eth.as_str(),
                "con-name",
                conn.as_str(),
                "autoconnect",
                "no",
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                eth_addr.as_str(),
                "ipv4.shared-dhcp-range",
                eth_dhcp.as_str(),
                "ipv4.never-default",
                "yes",
                "ipv6.method",
                "disabled",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if !ok {
        println!("No se pudo crear/reparar el perfil '{}'.", conn);
        return false;
    }
    match check_perfil_ethernet() {
        Ok(()) => {
            println!("Perfil Ethernet validado correctamente.");
            true
        }
        Err(e) => {
            println!("{}", e);
            false
        }
    }
}

// ------------------------- CLI: version y doctor -------------------------
fn output_con_timeout(cmd: &str, args: &[&str], espera: Duration) -> Result<Output, String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("no se pudo ejecutar '{}': {}", cmd, e))?;
    let inicio = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if inicio.elapsed() >= espera {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("tiempo de espera agotado ({} s)", espera.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("error esperando a '{}': {}", cmd, e));
            }
        }
    }
    child
        .wait_with_output()
        .map_err(|e| format!("no se pudo leer la salida de '{}': {}", cmd, e))
}

fn salida_limpia(out: &Output) -> String {
    let mut partes = Vec::new();
    for texto in [&out.stdout, &out.stderr] {
        for linea in String::from_utf8_lossy(texto).lines() {
            let l = linea.trim();
            if !l.is_empty() {
                partes.push(l.to_string());
            }
        }
    }
    if partes.is_empty() {
        "sin salida".to_string()
    } else {
        partes.join(" | ")
    }
}

fn version_tun2socks(ruta: &str) -> Result<String, String> {
    let out = output_con_timeout(ruta, &["--version"], Duration::from_secs(3))?;
    let detalle = salida_limpia(&out);
    if !out.status.success() {
        let estado = out
            .status
            .code()
            .map(|c| format!("codigo de salida {}", c))
            .unwrap_or_else(|| "terminado por senal".to_string());
        return Err(format!("{} ({})", detalle, estado));
    }
    Ok(detalle)
}

fn run_version() -> i32 {
    println!("proxy-manager {}", env!("CARGO_PKG_VERSION"));
    let mut cfg = Config::default();
    load_config(&mut cfg);
    if !buscar_tun2socks(&mut cfg) {
        println!("tun2socks: no instalado");
        return 0;
    }
    match version_tun2socks(&cfg.tun2socks) {
        Ok(v) => println!("tun2socks: {}", v),
        Err(e) => println!(
            "tun2socks: no se pudo obtener la version ({}): {}",
            cfg.tun2socks, e
        ),
    }
    0
}

fn push_unico(v: &mut Vec<String>, s: String) {
    if !v.iter().any(|x| x == &s) {
        v.push(s);
    }
}

fn doctor_os_nombre() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    std::env::consts::OS.to_string()
}

fn doctor_kernel() -> String {
    if command_exists("uname") {
        let k = text_cmd("uname", &["-r"]).trim().to_string();
        if !k.is_empty() {
            return k;
        }
    }
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "no disponible".to_string())
}

fn doctor_gestor_paquetes() -> Option<&'static str> {
    for g in ["dnf", "pacman", "apt-get"] {
        if command_exists(g) {
            return Some(g);
        }
    }
    None
}

fn doctor_paquete(gestor: &str, herramienta: &str) -> Option<&'static str> {
    match gestor {
        "dnf" => match herramienta {
            "ip" => Some("iproute"),
            "nmcli" => Some("NetworkManager"),
            "nft" => Some("nftables"),
            "sysctl" => Some("procps-ng"),
            "resolvectl" | "systemctl" => Some("systemd"),
            "curl" => Some("curl"),
            "iw" => Some("iw"),
            "konsole" => Some("konsole"),
            _ => None,
        },
        "pacman" => match herramienta {
            "ip" => Some("iproute2"),
            "nmcli" => Some("networkmanager"),
            "nft" => Some("nftables"),
            "sysctl" => Some("procps-ng"),
            "resolvectl" | "systemctl" => Some("systemd"),
            "curl" => Some("curl"),
            "iw" => Some("iw"),
            "konsole" => Some("konsole"),
            _ => None,
        },
        "apt-get" => match herramienta {
            "ip" => Some("iproute2"),
            "nmcli" => Some("networkmanager"),
            "nft" => Some("nftables"),
            "sysctl" => Some("procps"),
            "resolvectl" | "systemctl" => Some("systemd"),
            "curl" => Some("curl"),
            "iw" => Some("iw"),
            "konsole" => Some("konsole"),
            _ => None,
        },
        _ => None,
    }
}

fn leer_config_kernel() -> Option<String> {
    let rel = fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    fs::read_to_string(format!("/boot/config-{}", rel.trim())).ok()
}

fn modulo_cargado(nombre: &str) -> bool {
    if Path::new(&format!("/sys/module/{}", nombre)).exists() {
        return true;
    }
    if let Ok(s) = fs::read_to_string("/proc/modules") {
        return s
            .lines()
            .any(|l| l.split_whitespace().next() == Some(nombre));
    }
    false
}

fn doctor_iface_estado(iface: &str) -> (bool, String, String) {
    let base = Path::new("/sys/class/net").join(iface);
    if !base.exists() {
        return (false, "ausente".to_string(), String::new());
    }
    let oper = fs::read_to_string(base.join("operstate"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "desconocido".to_string());
    let estado = match oper.as_str() {
        "up" => "presente y up".to_string(),
        "down" => "presente pero down".to_string(),
        "unknown" => "presente (estado unknown)".to_string(),
        "dormant" => "presente (dormant)".to_string(),
        otro => format!("presente ({})", otro),
    };
    let addr = text_cmd("ip", &["-br", "-4", "addr", "show", "dev", iface])
        .trim()
        .to_string();
    (true, estado, addr)
}

fn run_doctor() -> i32 {
    let mut cfg = Config::default();
    load_config(&mut cfg);
    cfg.apply_runtime();
    let tun2socks_instalado = buscar_tun2socks(&mut cfg);
    let tun2socks_ruta = cfg.tun2socks.clone();

    let mut correctos: Vec<String> = Vec::new();
    let mut advertencias: Vec<String> = Vec::new();
    let mut errores: Vec<String> = Vec::new();
    let mut herramientas_faltantes: Vec<String> = Vec::new();
    let mut recomendaciones: Vec<String> = Vec::new();

    println!("========== PROXY MANAGER DOCTOR ==========");
    println!();

    // A. Aplicacion
    let os_nombre = doctor_os_nombre();
    let kernel = doctor_kernel();
    println!("[A] Aplicacion");
    println!("  proxy-manager: {}", env!("CARGO_PKG_VERSION"));
    println!("  Sistema operativo: {}", os_nombre);
    println!("  Arquitectura: {}", std::env::consts::ARCH);
    println!("  Kernel: {}", kernel);
    push_unico(
        &mut correctos,
        format!(
            "Aplicacion proxy-manager {} ({} / {})",
            env!("CARGO_PKG_VERSION"),
            os_nombre,
            std::env::consts::ARCH
        ),
    );
    println!();

    // B. Dependencias
    println!("[B] Dependencias");
    let deps: [(&str, &str, bool, bool); 8] = [
        (
            "ip",
            "rutas, interfaces, direcciones y enlaces del tunel",
            true,
            false,
        ),
        (
            "nmcli",
            "perfiles y activacion de hotspot/Ethernet; tambien requerido al iniciar",
            true,
            false,
        ),
        (
            "nft",
            "kill switch, aislamiento input_guard y reglas de reenvio/NAT",
            true,
            false,
        ),
        (
            "sysctl",
            "lectura/activacion de net.ipv4.ip_forward y arranque de la app",
            true,
            false,
        ),
        (
            "resolvectl",
            "DNS del tunel y DoT sobre systemd-resolved",
            true,
            false,
        ),
        (
            "curl",
            "descarga de tun2socks solo cuando no esta instalado",
            false,
            false,
        ),
        (
            "iw",
            "listado de clientes Wi-Fi en el hotspot",
            false,
            true,
        ),
        (
            "konsole",
            "abrir el modo CLI desde un entorno grafico sin terminal",
            false,
            true,
        ),
    ];
    for (nombre, impacto, critica_base, opcional) in deps {
        let disponible = command_exists(nombre);
        let critica = if nombre == "curl" {
            !tun2socks_instalado
        } else {
            critica_base
        };
        if disponible {
            let nota = if nombre == "curl" && tun2socks_instalado {
                " (disponible; no necesario porque tun2socks ya esta instalado)"
            } else {
                ""
            };
            println!("  [OK] {}: {}{}", nombre, impacto, nota);
            push_unico(&mut correctos, format!("Dependencia disponible: {}", nombre));
        } else {
            herramientas_faltantes.push(nombre.to_string());
            if critica {
                println!("  [FALTA] {} (critica): {}", nombre, impacto);
                push_unico(
                    &mut errores,
                    format!("Dependencia critica faltante: {} ({})", nombre, impacto),
                );
            } else if opcional {
                println!("  [FALTA] {} (opcional, no critica): {}", nombre, impacto);
                push_unico(
                    &mut advertencias,
                    format!(
                        "Herramienta opcional ausente: {} ({}), no impide el funcionamiento",
                        nombre, impacto
                    ),
                );
            } else {
                println!(
                    "  [FALTA] {} (no critica mientras tun2socks este instalado): {}",
                    nombre, impacto
                );
                push_unico(
                    &mut advertencias,
                    format!("Herramienta ausente sin impacto inmediato: {}", nombre),
                );
            }
        }
    }
    println!();

    // C. Servicios del sistema
    println!("[C] Servicios del sistema");
    let mut resolved_activo = false;
    let mut networkmanager_activo = false;
    if command_exists("systemctl") {
        resolved_activo = ok_cmd("systemctl", &["is-active", "--quiet", "systemd-resolved"]);
        networkmanager_activo = ok_cmd("systemctl", &["is-active", "--quiet", "NetworkManager"]);
        if resolved_activo {
            println!("  [OK] systemd-resolved: activo");
            push_unico(&mut correctos, "Servicio systemd-resolved activo".to_string());
        } else {
            println!("  [ERROR] systemd-resolved: inactivo (necesario para DNS del tunel/DoT)");
            push_unico(
                &mut errores,
                "systemd-resolved inactivo: impide configurar/verificar el DNS del tunel".to_string(),
            );
        }
        if networkmanager_activo {
            println!("  [OK] NetworkManager: activo");
            push_unico(&mut correctos, "Servicio NetworkManager activo".to_string());
        } else {
            println!("  [ERROR] NetworkManager: inactivo (necesario para modo compartir Internet)");
            push_unico(
                &mut errores,
                "NetworkManager inactivo: impide activar hotspot/Ethernet compartido".to_string(),
            );
        }
    } else {
        println!("  [ERROR] systemctl no disponible: no se pueden consultar servicios systemd");
        herramientas_faltantes.push("systemctl".to_string());
        push_unico(
            &mut errores,
            "systemctl no disponible: la aplicacion y la consulta de servicios lo requieren".to_string(),
        );
    }
    println!();

    // D. Capacidades del kernel
    println!("[D] Capacidades del kernel");
    let dev_tun = Path::new("/dev/net/tun");
    let dev_tun_ok = fs::metadata(dev_tun)
        .map(|m| m.file_type().is_char_device())
        .unwrap_or(false);
    let dev_tun_msg = match fs::metadata(dev_tun) {
        Ok(m) => format!(
            "/dev/net/tun presente, permisos {:04o}{}",
            m.permissions().mode() & 0o777,
            if m.file_type().is_char_device() {
                ", dispositivo de caracteres"
            } else {
                ", no es dispositivo de caracteres"
            }
        ),
        Err(e) => format!("/dev/net/tun no disponible: {}", e),
    };
    let tun_driver_ok =
        Path::new("/sys/class/misc/tun").exists() || modulo_cargado("tun");
    let tun_ok = dev_tun_ok && tun_driver_ok;
    if dev_tun_ok {
        println!("  [OK] {}", dev_tun_msg);
    } else {
        println!("  [ERROR] {}", dev_tun_msg);
    }
    if tun_driver_ok {
        println!("  [OK] Controlador TUN: disponible (integrado o cargado)");
    } else {
        println!("  [ERROR] Controlador TUN no verificado (no aparece /sys/class/misc/tun ni modulo tun)");
    }
    if tun_ok {
        push_unico(&mut correctos, "TUN disponible (/dev/net/tun y controlador)".to_string());
    } else {
        push_unico(
            &mut errores,
            "Capacidad TUN incompleta (/dev/net/tun o controlador no disponible)".to_string(),
        );
    }
    if command_exists("nft") {
        let ver = text_cmd("nft", &["--version"])
            .trim()
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        println!(
            "  [OK] nftables: comando nft disponible{}",
            if ver.is_empty() {
                String::new()
            } else {
                format!(" ({})", ver)
            }
        );
        push_unico(&mut correctos, "Comando nft disponible".to_string());
        let nf_tables_obs =
            modulo_cargado("nf_tables") || Path::new("/sys/module/nf_tables").exists();
        if nf_tables_obs {
            println!("  [OK] Soporte nf_tables en kernel: modulo/soporte observado");
            push_unico(
                &mut correctos,
                "Soporte nf_tables observado en kernel".to_string(),
            );
        } else {
            println!("  [AVISO] Soporte nf_tables en kernel no verificable sin privilegios (puede estar integrado o autocargarse)");
            push_unico(
                &mut advertencias,
                "Soporte nf_tables en kernel no verificable sin privilegios".to_string(),
            );
        }
    } else {
        println!("  [ERROR] nftables: comando nft no disponible");
    }
    let reject_cargado = modulo_cargado("nft_reject")
        || Path::new("/sys/module/nft_reject").exists()
        || Path::new("/sys/module/nft_reject_ipv4").exists();
    let reject_config = leer_config_kernel()
        .map(|c| {
            c.lines().any(|l| {
                let l = l.trim();
                l.starts_with("CONFIG_NFT_REJECT=")
                    || l.starts_with("CONFIG_NFT_REJECT_IPV4=")
                    || l.starts_with("CONFIG_NFT_REJECT_INET=")
            })
        })
        .unwrap_or(false);
    if reject_cargado {
        println!("  [OK] nft_reject: disponible/cargado (no critico para el ruleset actual)");
    } else if reject_config {
        println!("  [OK] nft_reject: presente en configuracion del kernel (integrado o como modulo)");
    } else {
        println!("  [AVISO] nft_reject: disponibilidad no verificable sin privilegios (puede estar integrado o autocargarse; no critico)");
        push_unico(
            &mut advertencias,
            "nft_reject no verificable sin privilegios (no critico)".to_string(),
        );
    }
    println!();

    // E. tun2socks
    println!("[E] tun2socks");
    let mut tun2socks_version_ok = false;
    if tun2socks_instalado {
        println!("  [OK] Instalado: {}", tun2socks_ruta);
        push_unico(
            &mut correctos,
            format!("tun2socks instalado en {}", tun2socks_ruta),
        );
        match version_tun2socks(&tun2socks_ruta) {
            Ok(v) => {
                println!("  Version: {}", v);
                tun2socks_version_ok = true;
                push_unico(
                    &mut correctos,
                    "Version de tun2socks obtenida con --version".to_string(),
                );
            }
            Err(e) => {
                println!("  [AVISO] No se pudo obtener la version: {}", e);
                push_unico(
                    &mut advertencias,
                    format!("tun2socks no respondio a --version: {}", e),
                );
            }
        }
    } else {
        println!("  [ERROR] tun2socks no instalado (necesario para el tunel)");
        println!("  Ruta por defecto: {}", TUN2SOCKS_DEFAULT);
        push_unico(
            &mut errores,
            "tun2socks no instalado: impide activar el modo proxy SOCKS5 local".to_string(),
        );
    }
    println!();

    // F. Configuracion
    println!("[F] Configuracion");
    println!("  (no se muestra el contenido de la configuracion ni credenciales)");
    match fs::metadata(CONFIG_FILE) {
        Ok(meta) => {
            let permisos = meta.permissions().mode() & 0o777;
            let legible = File::open(CONFIG_FILE).is_ok();
            println!("  [OK] {}: existe, permisos {:04o}", CONFIG_FILE, permisos);
            if permisos != 0o600 {
                println!("  [AVISO] {}: los permisos recomendados son 0600", CONFIG_FILE);
                push_unico(
                    &mut advertencias,
                    format!(
                        "{} tiene permisos {:04o} (recomendado 0600)",
                        CONFIG_FILE, permisos
                    ),
                );
                recomendaciones.push(format!("Ajustar permisos: sudo chmod 600 {}", CONFIG_FILE));
            } else {
                push_unico(
                    &mut correctos,
                    format!("{} existe con permisos 0600", CONFIG_FILE),
                );
            }
            if !legible {
                println!("  [AVISO] {} no es legible sin privilegios; los valores de red mostrados pueden ser los predeterminados", CONFIG_FILE);
                push_unico(
                    &mut advertencias,
                    format!(
                        "{} no legible sin privilegios; algunos valores pueden ser predeterminados",
                        CONFIG_FILE
                    ),
                );
            }
        }
        Err(e) => {
            if e.kind() == io::ErrorKind::NotFound {
                println!("  [AVISO] {}: no existe (se usan valores por defecto)", CONFIG_FILE);
                push_unico(
                    &mut advertencias,
                    format!("{} no existe; se usan valores por defecto", CONFIG_FILE),
                );
            } else {
                println!("  [AVISO] {}: no se pudo consultar ({})", CONFIG_FILE, e);
                push_unico(
                    &mut advertencias,
                    format!("No se pudo consultar {}: {}", CONFIG_FILE, e),
                );
            }
        }
    }
    if Path::new(SAVED_IP).exists() {
        println!("  [OK] {}: existe", SAVED_IP);
        push_unico(&mut correctos, format!("{} existe", SAVED_IP));
    } else {
        println!("  [INFO] {}: no existe", SAVED_IP);
    }
    match fs::metadata(STATE) {
        Ok(_) => match fs::read_to_string(STATE) {
            Ok(content) => {
                let campos = content.split_whitespace().count();
                let formato = match campos {
                    6 => "formato actual de 6 campos (incluye udp_supported)",
                    5 => "formato heredado de 5 campos (compatible, udp_supported se asume 0)",
                    _ => "formato inesperado",
                };
                if campos == 5 || campos == 6 {
                    println!("  [OK] {}: existe, {} campos, {}", STATE, campos, formato);
                    push_unico(
                        &mut correctos,
                        format!("{} valido ({} campos)", STATE, campos),
                    );
                } else {
                    println!("  [AVISO] {}: existe, {} campos, {}", STATE, campos, formato);
                    push_unico(
                        &mut advertencias,
                        format!("{} tiene {} campos (se esperaban 5 o 6)", STATE, campos),
                    );
                }
            }
            Err(e) => {
                println!(
                    "  [AVISO] {}: existe, pero no se puede leer sin privilegios ({})",
                    STATE, e
                );
                push_unico(
                    &mut advertencias,
                    format!(
                        "{} no legible sin privilegios; no se pudo verificar el formato",
                        STATE
                    ),
                );
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("  [INFO] {}: no existe", STATE);
        }
        Err(e) => {
            println!("  [AVISO] {}: no se pudo consultar ({})", STATE, e);
            push_unico(
                &mut advertencias,
                format!("No se pudo consultar {}: {}", STATE, e),
            );
        }
    }
    println!();

    // G. Interfaces de red
    println!("[G] Interfaces de red");
    let tun_dev = tun();
    let default_routes = text_cmd("ip", &["-4", "route", "show", "default"]);
    let mut entrada: Option<String> = None;
    for line in default_routes.lines() {
        if let Some(dev) = token_after(line, "dev") {
            if dev != tun_dev.as_str() && valid_iface(dev) {
                entrada = Some(dev.to_string());
                break;
            }
        }
    }
    let hot = hotspot_iface();
    let eth = ethernet_iface();
    match &entrada {
        Some(iface_e) => {
            let (existe, estado, addr) = doctor_iface_estado(iface_e);
            println!("  Entrada detectada por ruta por defecto: {}", iface_e);
            if existe {
                println!("    Estado: {}", estado);
                if !addr.is_empty() {
                    println!("    IPv4: {}", addr);
                }
                if estado.contains("up") {
                    push_unico(
                        &mut correctos,
                        format!("Interfaz de entrada {} presente y up", iface_e),
                    );
                } else {
                    push_unico(
                        &mut advertencias,
                        format!("Interfaz de entrada {} no esta up (no critico)", iface_e),
                    );
                }
            } else {
                println!("    Estado: ausente en /sys/class/net");
                push_unico(
                    &mut advertencias,
                    format!("Interfaz de entrada {} ausente (no critico por si sola)", iface_e),
                );
            }
            if iface_e.as_str() == hot.as_str() {
                println!("    Nota: coincide con la interfaz detectada para hotspot; no se asume capacidad simultanea de entrada y salida Wi-Fi.");
            }
        }
        None => {
            println!(
                "  [AVISO] No se pudo determinar interfaz de entrada por ruta por defecto (puede estar desconectada o solo existir ruta por {})",
                tun_dev
            );
            push_unico(
                &mut advertencias,
                "No se pudo determinar interfaz de entrada por ruta por defecto (no critico)"
                    .to_string(),
            );
        }
    }

    let (eth_existe, eth_estado, eth_addr_actual) = doctor_iface_estado(&eth);
    println!("  Ethernet:");
    println!("    Interfaz detectada/configurada: {} ({})", eth, eth_estado);
    if !eth_addr_actual.is_empty() {
        println!("    IPv4 actual: {}", eth_addr_actual);
    }
    println!(
        "    Configuracion: perfil={} direccion={} red={} dhcp={}",
        ethernet_conn(),
        ethernet_address(),
        ethernet_network(),
        ethernet_dhcp_range()
    );
    if command_exists("nmcli") {
        let conn_eth = ethernet_conn();
        if ok_cmd("nmcli", &["connection", "show", conn_eth.as_str()]) {
            match check_perfil_ethernet() {
                Ok(()) => println!("    Perfil: existe y pasa validacion (shared, IPv6 desactivado, never-default)"),
                Err(e) => println!("    Perfil: existe pero requiere revision: {}", e),
            }
        } else {
            println!("    Perfil: no existe (se puede crear/reparar antes de activar Ethernet)");
        }
        if ethernet_activo() {
            if ethernet_en_interfaz_correcta() {
                println!("    Conexion activa: si (perfil Ethernet activo en {})", eth);
            } else {
                println!("    Conexion activa: perfil activo en otra interfaz");
            }
        } else {
            println!("    Conexion activa: no");
        }
    }
    if !eth_existe {
        println!("    [INFO] Interfaz fisica ausente; no es error critico si no se usa el modo router");
        push_unico(
            &mut advertencias,
            format!("Interfaz Ethernet {} ausente (no critico)", eth),
        );
    } else if !eth_estado.contains("up") {
        println!("    [INFO] Interfaz presente pero no up; no es error critico por si sola");
        push_unico(
            &mut advertencias,
            format!("Interfaz Ethernet {} presente pero no up (no critico)", eth),
        );
    }

    let (hot_existe, hot_estado, hot_addr_actual) = doctor_iface_estado(&hot);
    println!("  Hotspot Wi-Fi:");
    println!("    Interfaz detectada/configurada: {} ({})", hot, hot_estado);
    if !hot_addr_actual.is_empty() {
        println!("    IPv4 actual: {}", hot_addr_actual);
    }
    let hot_gw = hotspot_gateway_cidr();
    println!(
        "    Configuracion: perfil={} red={} gateway/DNS={}",
        hotspot_conn(),
        hotspot_network(),
        ipv4_sin_prefijo(&hot_gw)
    );
    if command_exists("nmcli") {
        let conn_hot = hotspot_conn();
        if ok_cmd("nmcli", &["connection", "show", conn_hot.as_str()]) {
            match check_perfil_hotspot() {
                Ok(()) => println!("    Perfil: existe y pasa validacion (AP, shared, IPv6 desactivado)"),
                Err(e) => println!("    Perfil: existe pero requiere revision: {}", e),
            }
        } else {
            println!("    Perfil: no existe (se puede crear/reparar antes de activar hotspot)");
        }
        if hotspot_activo() {
            if hotspot_en_interfaz_correcta() {
                println!("    Conexion activa: si (perfil hotspot activo en {})", hot);
            } else {
                println!("    Conexion activa: perfil activo en otra interfaz");
            }
        } else {
            println!("    Conexion activa: no");
        }
    }
    if !hot_existe {
        println!("    [INFO] Interfaz fisica ausente; no es error critico si no se usa el modo router");
        push_unico(
            &mut advertencias,
            format!("Interfaz hotspot {} ausente (no critico)", hot),
        );
    } else if !hot_estado.contains("up") {
        println!("    [INFO] Interfaz presente pero no up; no es error critico por si sola");
        push_unico(
            &mut advertencias,
            format!("Interfaz hotspot {} presente pero no up (no critico)", hot),
        );
    }
    println!("  Nota: la existencia fisica de una interfaz no garantiza que pueda compartir Internet ni que pueda recibir y emitir Wi-Fi a la vez.");
    println!();

    // H. Firewall externo
    println!("[H] Firewall externo");
    let mut firewall_activo = false;
    if command_exists("ufw") {
        match output_con_timeout("ufw", &["status"], Duration::from_secs(3)) {
            Ok(out) => {
                let texto = salida_limpia(&out);
                let lower = texto.to_lowercase();
                if out.status.success() && lower.contains("status: active") {
                    println!("  [AVISO] UFW: activo; pueden existir reglas externas que afecten al funcionamiento");
                    push_unico(
                        &mut advertencias,
                        "UFW activo: revisar reglas externas que puedan afectar".to_string(),
                    );
                    firewall_activo = true;
                } else if out.status.success() && lower.contains("status: inactive") {
                    println!("  [OK] UFW: inactivo");
                    push_unico(&mut correctos, "UFW inactivo".to_string());
                } else if out.status.success() {
                    println!("  [AVISO] UFW: estado no reconocido: {}", texto);
                    push_unico(
                        &mut advertencias,
                        format!("UFW estado no reconocido: {}", texto),
                    );
                } else {
                    println!(
                        "  [AVISO] UFW: no se pudo consultar sin privilegios: {}",
                        texto
                    );
                    push_unico(
                        &mut advertencias,
                        "UFW no verificable sin privilegios".to_string(),
                    );
                }
            }
            Err(e) => {
                println!("  [AVISO] UFW: no se pudo consultar: {}", e);
                push_unico(
                    &mut advertencias,
                    format!("UFW no verificable: {}", e),
                );
            }
        }
    } else {
        println!("  [INFO] UFW: no instalado o no disponible");
    }
    if command_exists("firewall-cmd") {
        match output_con_timeout("firewall-cmd", &["--state"], Duration::from_secs(3)) {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
                let texto = salida_limpia(&out);
                if out.status.success() && stdout == "running" {
                    println!("  [AVISO] firewalld: activo; pueden existir reglas externas que afecten al funcionamiento");
                    push_unico(
                        &mut advertencias,
                        "firewalld activo: revisar reglas externas que puedan afectar".to_string(),
                    );
                    firewall_activo = true;
                } else if out.status.success() && stdout == "not running" {
                    println!("  [OK] firewalld: inactivo");
                    push_unico(&mut correctos, "firewalld inactivo".to_string());
                } else {
                    println!("  [AVISO] firewalld: no se pudo verificar: {}", texto);
                    push_unico(
                        &mut advertencias,
                        format!("firewalld no verificable: {}", texto),
                    );
                }
            }
            Err(e) => {
                println!("  [AVISO] firewalld: no se pudo consultar: {}", e);
                push_unico(
                    &mut advertencias,
                    format!("firewalld no verificable: {}", e),
                );
            }
        }
    } else {
        println!("  [INFO] firewalld: firewall-cmd no disponible (no detectado)");
    }
    println!("  Nota: no se modifica ningun firewall externo; si esta activo, revisar reglas que puedan afectar a DHCP, DNS, forwarding o NAT.");
    println!();

    // I. Diagnostico por modo
    println!("[I] Diagnostico por modo");
    let herramientas_base = ["ip", "nmcli", "nft", "sysctl", "systemctl"];
    let faltan_base: Vec<&str> = herramientas_base
        .iter()
        .copied()
        .filter(|h| !command_exists(h))
        .collect();
    let mut criticos_local: Vec<String> = Vec::new();

    println!("  Modo proxy SOCKS5 local:");
    if faltan_base.is_empty() {
        println!("    [OK] Herramientas base disponibles: ip, nmcli, nft, sysctl, systemctl");
    } else {
        let msg = format!("faltan herramientas base: {}", faltan_base.join(", "));
        println!("    [ERROR] {}", msg);
        criticos_local.push(msg);
    }
    if resolved_activo {
        println!("    [OK] systemd-resolved activo para DNS/DoT del tunel");
    } else {
        let msg =
            "systemd-resolved inactivo (configurar_dns_tunel no puede completar el DNS del tunel)"
                .to_string();
        println!("    [ERROR] {}", msg);
        criticos_local.push(msg);
    }
    if tun_ok {
        println!("    [OK] TUN disponible (/dev/net/tun y controlador)");
    } else {
        let msg = "TUN no disponible (/dev/net/tun o controlador ausente)".to_string();
        println!("    [ERROR] {}", msg);
        criticos_local.push(msg);
    }
    if command_exists("nft") {
        println!("    [OK] nftables disponible para kill switch y aislamiento");
    } else {
        let msg = "nftables no disponible".to_string();
        println!("    [ERROR] {}", msg);
        criticos_local.push(msg);
    }
    if tun2socks_instalado {
        println!("    [OK] tun2socks instalado ({})", tun2socks_ruta);
        if tun2socks_version_ok {
            println!("    [OK] tun2socks responde a --version");
        } else {
            println!("    [AVISO] no se pudo obtener la version de tun2socks");
        }
    } else {
        let msg = "tun2socks no instalado".to_string();
        println!("    [ERROR] {}", msg);
        criticos_local.push(msg);
        if command_exists("curl") {
            println!("    [AVISO] curl disponible para instalar tun2socks desde el instalador integrado");
        } else {
            let msg2 = "curl no disponible para instalar tun2socks".to_string();
            println!("    [ERROR] {}", msg2);
            criticos_local.push(msg2);
        }
    }
    if tun2socks_instalado && !command_exists("curl") {
        println!("    [INFO] curl ausente: no impide funcionar con tun2socks ya instalado");
    }
    if firewall_activo {
        println!("    [AVISO] Firewall externo activo: revisar que no bloquee tun0, SOCKS5, DHCP o DNS");
    }
    if criticos_local.is_empty() {
        println!("    [OK] Sin problemas criticos detectados para el modo proxy SOCKS5 local.");
    } else {
        println!(
            "    [ERROR] Modo proxy SOCKS5 local con problemas criticos: {}",
            criticos_local.join("; ")
        );
    }

    let mut criticos_router = criticos_local.clone();
    println!("  Modo compartir Internet:");
    if criticos_local.is_empty() {
        println!("    [OK] Base del proxy SOCKS5 local operativa (el modo router requiere el proxy activo)");
    } else {
        println!(
            "    [ERROR] Requiere el proxy SOCKS5 local operativo; faltan: {}",
            criticos_local.join("; ")
        );
    }
    if networkmanager_activo && command_exists("nmcli") {
        println!("    [OK] NetworkManager activo y nmcli disponible para perfiles hotspot/Ethernet");
    } else {
        let msg = "NetworkManager inactivo o nmcli ausente".to_string();
        println!("    [ERROR] {}", msg);
        if !criticos_router.contains(&msg) {
            criticos_router.push(msg);
        }
    }
    if command_exists("sysctl") {
        let fwd = sysctl_get_ip_forward();
        if fwd == "1" {
            println!("    [OK] net.ipv4.ip_forward=1 (activo)");
        } else {
            println!(
                "    [INFO] net.ipv4.ip_forward={}; activar_hotspot/ethernet lo habilita durante la activacion",
                fwd
            );
        }
    } else {
        let msg = "sysctl no disponible para habilitar/restaurar ip_forward".to_string();
        println!("    [ERROR] {}", msg);
        if !criticos_router.contains(&msg) {
            criticos_router.push(msg);
        }
    }
    if command_exists("nmcli") {
        let conn_eth = ethernet_conn();
        if ok_cmd("nmcli", &["connection", "show", conn_eth.as_str()]) {
            let method = nmcli_get(&conn_eth, "ipv4.method");
            if method == "shared" {
                println!(
                    "    [OK] Perfil Ethernet '{}': ipv4.method=shared (NetworkManager presta DHCP y DNS con dnsmasq al activarlo)",
                    conn_eth
                );
            } else {
                println!(
                    "    [AVISO] Perfil Ethernet '{}': ipv4.method='{}' (se esperaba shared); revisar con reparacion de perfil",
                    conn_eth, method
                );
                push_unico(
                    &mut advertencias,
                    format!("Perfil Ethernet '{}' no usa ipv4.method=shared", conn_eth),
                );
            }
        } else {
            println!(
                "    [AVISO] Perfil Ethernet '{}': no existe (crear/reparar antes de activar; no critico si no se usa)",
                conn_eth
            );
            push_unico(
                &mut advertencias,
                format!("Perfil Ethernet '{}' no existe (no critico si no se usa)", conn_eth),
            );
        }
        let conn_hot = hotspot_conn();
        if ok_cmd("nmcli", &["connection", "show", conn_hot.as_str()]) {
            let method = nmcli_get(&conn_hot, "ipv4.method");
            if method == "shared" {
                println!(
                    "    [OK] Perfil hotspot '{}': ipv4.method=shared (NetworkManager presta DHCP y DNS con dnsmasq al activarlo)",
                    conn_hot
                );
            } else {
                println!(
                    "    [AVISO] Perfil hotspot '{}': ipv4.method='{}' (se esperaba shared); revisar con reparacion de perfil",
                    conn_hot, method
                );
                push_unico(
                    &mut advertencias,
                    format!("Perfil hotspot '{}' no usa ipv4.method=shared", conn_hot),
                );
            }
        } else {
            println!(
                "    [AVISO] Perfil hotspot '{}': no existe (crear/reparar antes de activar; no critico si no se usa)",
                conn_hot
            );
            push_unico(
                &mut advertencias,
                format!("Perfil hotspot '{}' no existe (no critico si no se usa)", conn_hot),
            );
        }
    }
    if ethernet_activo() {
        let pid_eth = format!("/run/nm-dnsmasq-{}.pid", ethernet_iface());
        if Path::new(&pid_eth).exists() {
            println!("    [OK] Ethernet activo: dnsmasq de NetworkManager en ejecucion (DHCP/DNS locales)");
            push_unico(
                &mut correctos,
                "dnsmasq de NetworkManager activo para Ethernet".to_string(),
            );
        } else {
            println!(
                "    [AVISO] Ethernet activo pero no se observa {}; verificar DHCP/DNS",
                pid_eth
            );
            push_unico(
                &mut advertencias,
                "Ethernet activo sin pid de dnsmasq observable".to_string(),
            );
        }
    }
    if hotspot_activo() {
        let pid_hot = format!("/run/nm-dnsmasq-{}.pid", hotspot_iface());
        if Path::new(&pid_hot).exists() {
            println!("    [OK] Hotspot activo: dnsmasq de NetworkManager en ejecucion (DHCP/DNS locales)");
            push_unico(
                &mut correctos,
                "dnsmasq de NetworkManager activo para hotspot".to_string(),
            );
        } else {
            println!(
                "    [AVISO] Hotspot activo pero no se observa {}; verificar DHCP/DNS",
                pid_hot
            );
            push_unico(
                &mut advertencias,
                "Hotspot activo sin pid de dnsmasq observable".to_string(),
            );
        }
    }
    if !ethernet_activo() && !hotspot_activo() {
        println!("    [INFO] Sin hotspot/Ethernet activos ahora; DHCP/DNS locales se activan con el perfil compartido y no se pueden verificar en ejecucion.");
    }
    if criticos_router.is_empty() {
        println!("    [OK] Sin problemas criticos detectados para el modo compartir Internet (segun lo comprobable sin privilegios).");
    } else {
        println!(
            "    [ERROR] Modo compartir Internet con problemas criticos: {}",
            criticos_router.join("; ")
        );
    }
    println!("    [INFO] La conectividad real, DHCP/DNS de clientes y reglas nftables requieren pruebas manuales con privilegios.");
    println!();

    let resultado_critico = !criticos_local.is_empty() || !criticos_router.is_empty();

    // J. Resumen
    println!("[J] Resumen");
    println!("  Elementos correctos ({}):", correctos.len());
    for item in &correctos {
        println!("    - {}", item);
    }
    if correctos.is_empty() {
        println!("    - Ninguno");
    }
    println!("  Advertencias ({}):", advertencias.len());
    for item in &advertencias {
        println!("    - {}", item);
    }
    if advertencias.is_empty() {
        println!("    - Ninguna");
    }
    println!("  Errores criticos ({}):", errores.len());
    for item in &errores {
        println!("    - {}", item);
    }
    if errores.is_empty() {
        println!("    - Ninguno");
    }
    println!();

    // K. Recomendaciones concretas e instalacion por distribucion
    println!("[K] Recomendaciones concretas");
    let mut hay_reco = false;
    if !herramientas_faltantes.is_empty() {
        match doctor_gestor_paquetes() {
            Some(gestor) => {
                let mut paquetes: Vec<&'static str> = Vec::new();
                for h in &herramientas_faltantes {
                    if let Some(p) = doctor_paquete(gestor, h) {
                        if !paquetes.contains(&p) {
                            paquetes.push(p);
                        }
                    }
                }
                if !paquetes.is_empty() {
                    let cmd = match gestor {
                        "dnf" => format!("sudo dnf install {}", paquetes.join(" ")),
                        "pacman" => format!("sudo pacman -S {}", paquetes.join(" ")),
                        "apt-get" => format!("sudo apt-get install {}", paquetes.join(" ")),
                        _ => String::new(),
                    };
                    if !cmd.is_empty() {
                        println!("    - Instalar herramientas faltantes: {}", cmd);
                        hay_reco = true;
                    }
                }
            }
            None => {
                println!("    - No se pudo detectar dnf, pacman ni apt-get; instala las herramientas faltantes con el gestor de paquetes de tu distribucion (sin asumir nombres de paquetes).");
                hay_reco = true;
            }
        }
    }
    if !tun2socks_instalado {
        println!(
            "    - Instalar tun2socks con el instalador integrado (requiere curl) o colocar el ejecutable en {}",
            TUN2SOCKS_DEFAULT
        );
        hay_reco = true;
    }
    if !resolved_activo && command_exists("systemctl") {
        println!("    - Iniciar systemd-resolved (systemctl enable --now systemd-resolved) y verificar resolvectl status.");
        hay_reco = true;
    }
    if !networkmanager_activo && command_exists("systemctl") {
        println!("    - Iniciar NetworkManager (systemctl enable --now NetworkManager).");
        hay_reco = true;
    }
    if !tun_ok {
        println!("    - Cargar o instalar soporte TUN en el kernel y comprobar /dev/net/tun.");
        hay_reco = true;
    }
    if firewall_activo {
        println!("    - Revisar las reglas del firewall externo (UFW/firewalld) para permitir DHCP, DNS, NAT y forwarding; no se desactivan automaticamente.");
        hay_reco = true;
    }
    for r in &recomendaciones {
        println!("    - {}", r);
        hay_reco = true;
    }
    if !hay_reco {
        println!("    - No se requieren acciones de instalacion; revisar las advertencias si las hay.");
    }
    println!();
    println!(
        "Resultado: {}",
        if resultado_critico {
            "CON PROBLEMAS CRITICOS"
        } else {
            "SIN PROBLEMAS CRITICOS DETECTADOS"
        }
    );
    if resultado_critico { 1 } else { 0 }
}

// ------------------------- Acciones internas (GUI/CLI) -------------------------
fn run_internal_action(args: &[String]) -> i32 {
    {
        let mut boot = Config::default();
        load_config(&mut boot);
        boot.apply_runtime();
    }
    let action = args.first().map(String::as_str).unwrap_or("");
    match action {
        "probe-tcp" => {
            let host = args.get(1).cloned().unwrap_or_default();
            let port_s = args.get(2).cloned().unwrap_or_default();
            if host.trim().is_empty() {
                println!("Host no valido.");
                return 1;
            }
            let port: u16 = match port_s.parse() {
                Ok(p) if p >= 1 => p,
                _ => {
                    println!("Puerto no valido: {}", port_s);
                    return 1;
                }
            };
            let addr: SocketAddr = if validar_ip(&host) {
                SocketAddr::from((Ipv4Addr::from_str(&host).unwrap(), port))
            } else {
                match (host.as_str(), port).to_socket_addrs() {
                    Ok(mut addrs) => match addrs.next() {
                        Some(a) => a,
                        None => {
                            println!("No se pudo resolver {}:{}", host, port);
                            return 1;
                        }
                    },
                    Err(e) => {
                        println!("No se pudo resolver {}:{}: {}", host, port, e);
                        return 1;
                    }
                }
            };
            let start = std::time::Instant::now();
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(_) => {
                    println!(
                        "TCP {}:{} accesible ({} ms) via {}.",
                        host,
                        port,
                        start.elapsed().as_millis(),
                        addr
                    );
                    0
                }
                Err(e) => {
                    println!("No se pudo conectar a {}:{} ({}): {}", host, port, addr, e);
                    1
                }
            }
        }
        "probe-udp" => {
            let mut cfg = Config::default();
            load_config(&mut cfg);

            if let Some(h) = args.get(1) {
                let h = h.trim();
                if !h.is_empty() {
                    cfg.proxy_ip = h.to_string();
                }
            }

            if let Some(p) = args.get(2) {
                if let Ok(port) = p.trim().parse::<u16>() {
                    if port >= 1 {
                        cfg.proxy_port = port;
                    }
                }
            }

            if !validar_ip(&cfg.proxy_ip) || cfg.proxy_port == 0 {
                println!("IP o puerto del proxy no valido.");
                return 1;
            }

            match probar_proxy_udp(&cfg) {
                Ok(true) => {
                    println!(
                        "UDP ASSOCIATE soportado por {}:{}",
                        cfg.proxy_ip, cfg.proxy_port
                    );
                    0
                }
                Ok(false) => {
                    println!(
                        "UDP ASSOCIATE NO soportado por {}:{}",
                        cfg.proxy_ip, cfg.proxy_port
                    );
                    1
                }
                Err(e) => {
                    println!(
                        "Error probando UDP en {}:{}: {}",
                        cfg.proxy_ip, cfg.proxy_port, e
                    );
                    1
                }
            }
        }
        "gui-env" => {
            hydrate_gui_env();
            for k in [
                "WAYLAND_DISPLAY",
                "WAYLAND_SOCKET",
                "XDG_RUNTIME_DIR",
                "DISPLAY",
                "XAUTHORITY",
                "DBUS_SESSION_BUS_ADDRESS",
            ] {
                match env::var(k) {
                    Ok(v) => println!("{}={}", k, v),
                    Err(_) => println!("{}=(no definido)", k),
                }
            }
            0
        }
        "check-system" => {
            for (cmd, arg) in [
                ("ip", "-V"),
                ("nmcli", "--version"),
                ("nft", "--version"),
                ("sysctl", "--version"),
                ("resolvectl", "--version"),
                ("curl", "--version"),
                ("tun2socks", "--version"),
                ("uname", "-m"),
            ] {
                if command_exists(cmd) {
                    let out = if cmd == "curl" {
                        text_cmd(cmd, &["-q", arg])
                    } else {
                        text_cmd(cmd, &[arg])
                    };
                    let line = out.lines().next().unwrap_or("").trim();
                    println!("[OK] {}: {}", cmd, line);
                } else {
                    println!("[FALTA] {}", cmd);
                }
            }
            println!(
                "systemd-resolved: {}",
                if ok_cmd("systemctl", &["is-active", "--quiet", "systemd-resolved"]) {
                    "activo"
                } else {
                    "inactivo"
                }
            );
            for p in [TUN2SOCKS_DEFAULT, CONFIG_FILE, SAVED_IP] {
                println!(
                    "{}: {}",
                    p,
                    if Path::new(p).exists() { "existe" } else { "no existe" }
                );
            }
            println!(
                "{}: {}",
                LOG,
                if log_runtime_existe() { "existe" } else { "no existe" }
            );
            0
        }
        "curl-public-ip-proxy" => match leer_solicitud_curl_proxy_stdin() {
            Ok((proxy_ip, proxy_port, usuario, clave)) => {
                if ejecutar_curl_ip_publica_proxy(&proxy_ip, proxy_port, &usuario, &clave) {
                    0
                } else {
                    1
                }
            }
            Err(e) => {
                println!("{}", e);
                1
            }
        },
        "repair-hotspot" => {
            let pwd = args.get(1).map(String::as_str);
            if repair_hotspot_profile(pwd) { 0 } else { 1 }
        }
        "repair-ethernet" => {
            if repair_ethernet_profile() { 0 } else { 1 }
        }
        "doctor" => run_doctor(),
        _ => {
            let mut cfg = Config::default();
            load_config(&mut cfg);
            cfg.apply_runtime();
            actualizar_proxy(&mut cfg);
            let ok = match action {
                "activate-proxy" => activar_proxy(&mut cfg),
                "deactivate-proxy" => desactivar_proxy(&mut cfg),
                "save-ip" => guardar_ip(&cfg),
                "load-ip" => cargar_ip(&mut cfg),
                "delete-ip" => borrar_ip(),
                "validate-hotspot" => validar_perfil_hotspot(),
                "validate-ethernet" => validar_perfil_ethernet(),
                "activate-hotspot" => activar_hotspot(&mut cfg),
                "deactivate-hotspot" => desactivar_hotspot(),
                "activate-ethernet" => {
                    let conf = args.get(1).map(String::as_str).unwrap_or("");
                    activar_ethernet(&mut cfg, Some(conf))
                }
                "deactivate-ethernet" => desactivar_ethernet(),
                "install-tun2socks" => {
                    let m = args.get(1).map(String::as_str).unwrap_or("1");
                    instalar_tun2socks(&mut cfg, Some(m))
                }
                _ => {
                    println!("Accion interna desconocida: {}", action);
                    false
                }
            };
            if ok { 0 } else { 1 }
        }
    }
}

fn current_exe() -> PathBuf {
    env::current_exe().unwrap_or_else(|_| PathBuf::from("proxy-manager"))
}

fn acquire_lock() -> Option<File> {
    let _ = fs::create_dir_all("/run/lock");
    let lock_file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(LOCKFILE)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("No se pudo abrir {}: {}", LOCKFILE, e);
            return None;
        }
    };
    unsafe {
        libc::fcntl(lock_file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        println!("Ya hay otra instancia de proxy-manager ejecutandose.");
        return None;
    }
    Some(lock_file)
}

fn gui_env_vars() -> Vec<String> {
    let mut vars = Vec::new();
    for name in [
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "HOME",
        "LANG",
        "LC_ALL",
    ] {
        if let Ok(v) = env::var(name) {
            if !v.is_empty() {
                vars.push(format!("{}={}", name, v));
            }
        }
    }
    vars
}

// Recupera el entorno grafico del usuario original cuando la GUI se inicia
// como root (por ejemplo con `sudo ./proxy-manager`): sudo suele eliminar
// WAYLAND_DISPLAY/XDG_RUNTIME_DIR y dejar DISPLAY sin cookie X11.
fn hydrate_gui_env() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let uid: Option<u32> = env::var("SUDO_UID")
        .ok()
        .or_else(|| env::var("PKEXEC_UID").ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .or_else(|| {
            env::var("SUDO_USER").ok().and_then(|name| {
                let out = text_cmd("id", &["-u", &name]);
                out.trim().parse::<u32>().ok()
            })
        });
    let uid = match uid {
        Some(u) if u != 0 => u,
        _ => return,
    };
    let runtime = format!("/run/user/{}", uid);
    if !Path::new(&runtime).is_dir() {
        return;
    }

    // Reunir variables de sesion desde los procesos del usuario original.
    // WAYLAND_SOCKET es un descriptor de archivo valido solo en el proceso
    // original; nunca debe copiarse a otro proceso.
    env::remove_var("WAYLAND_SOCKET");
    let wanted = [
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
    ];
    let mut found: Vec<(String, String)> = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let proc_path = entry.path();
            let meta = match fs::metadata(&proc_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.uid() != uid {
                continue;
            }
            let environ = match fs::read(proc_path.join("environ")) {
                Ok(b) => b,
                Err(_) => continue,
            };
            for kv in environ.split(|b| *b == 0) {
                let kv = String::from_utf8_lossy(kv);
                if let Some((k, v)) = kv.split_once('=') {
                    if !v.is_empty()
                        && wanted.contains(&k)
                        && !found.iter().any(|(fk, _)| fk == k)
                    {
                        found.push((k.to_string(), v.to_string()));
                    }
                }
            }
            if found.len() >= wanted.len() {
                break;
            }
        }
    }

    for (k, v) in &found {
        env::set_var(k, v);
    }
    // El runtime del usuario es la referencia fiable para Wayland.
    env::set_var("XDG_RUNTIME_DIR", &runtime);
    if env::var("DBUS_SESSION_BUS_ADDRESS").is_err()
        && Path::new(&format!("{}/bus", runtime)).exists()
    {
        env::set_var(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}/bus", runtime),
        );
    }

    let wayland_ok = env::var("WAYLAND_DISPLAY")
        .ok()
        .map(|d| Path::new(&runtime).join(d).exists())
        .unwrap_or(false);
    if !wayland_ok {
        if let Ok(entries) = fs::read_dir(&runtime) {
            let mut sockets: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !name.starts_with("wayland-") || name.ends_with(".lock") {
                        return None;
                    }
                    let ft = e.file_type().ok()?;
                    if ft.is_socket() {
                        Some(name)
                    } else {
                        None
                    }
                })
                .collect();
            sockets.sort();
            if let Some(sock) = sockets.first() {
                env::set_var("WAYLAND_DISPLAY", sock);
            }
        }
    }
    // Si XAUTHORITY apunta a un archivo inexistente, no molesta a Wayland,
    // pero se limpia para evitar avisos si se cae a X11.
    if let Ok(xa) = env::var("XAUTHORITY") {
        if !xa.is_empty() && !Path::new(&xa).exists() {
            env::remove_var("XAUTHORITY");
        }
    }
}

fn elevate_and_run_gui(exe: &Path) -> i32 {
    let envs = gui_env_vars();
    let tty = unsafe { libc::isatty(0) } == 1;
    let status = if tty {
        let mut cmd = Command::new("sudo");
        cmd.arg("--").arg("env");
        for e in &envs {
            cmd.arg(e);
        }
        cmd.arg(exe).arg("--gui");
        cmd.status()
    } else {
        let env_bin = find_in_path("env").unwrap_or_else(|| PathBuf::from("/usr/bin/env"));
        let mut cmd = Command::new("pkexec");
        cmd.arg(env_bin);
        for e in &envs {
            cmd.arg(e);
        }
        cmd.arg(exe).arg("--gui");
        cmd.status()
    };
    match status {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("No se pudo elevar privilegios para la GUI: {}", e);
            1
        }
    }
}

fn main() {
    unsafe {
        libc::umask(0o077);
    }
    let args: Vec<String> = env::args().collect();

    // Subcomandos de diagnostico (solo lectura, sin root)
    if let Some(arg1) = args.get(1) {
        if arg1 == "--version" {
            std::process::exit(run_version());
        }
        if arg1 == "--doctor" {
            std::process::exit(run_doctor());
        }
    }

    // Modo interno no interactivo usado por la GUI (se ejecuta ya como root).
    if let Some(pos) = args.iter().position(|a| a == "--internal-action") {
        std::process::exit(run_internal_action(&args[pos + 1..]));
    }

    let exe = current_exe();
    let cli_mode = args.iter().skip(1).any(|a| a == "--cli");

    if !cli_mode {
        // Interfaz grafica por defecto.
        if unsafe { libc::geteuid() } != 0 {
            std::process::exit(elevate_and_run_gui(&exe));
        }
        let _lock_guard = match acquire_lock() {
            Some(l) => l,
            None => std::process::exit(1),
        };
        for cmd in ["ip", "nmcli", "nft", "sysctl", "systemctl"] {
            if !command_exists(cmd) {
                eprintln!("Falta el comando requerido: {}", cmd);
                std::process::exit(1);
            }
        }
        hydrate_gui_env();
        let mut cfg = Config::default();
        load_config(&mut cfg);
        cfg.apply_runtime();
        actualizar_proxy(&mut cfg);
        if let Err(e) = gui::run_gui(cfg) {
            eprintln!("No se pudo iniciar la interfaz grafica: {}", e);
            std::process::exit(1);
        }
        return;
    }

    // Modo CLI clasico (--cli).
    if unsafe { libc::isatty(0) } != 1 {
        if command_exists("konsole") {
            let status = Command::new("konsole")
                .arg("-e")
                .arg(&exe)
                .args(env::args_os().skip(1))
                .status();
            std::process::exit(status.ok().and_then(|s| s.code()).unwrap_or(1));
        }
        eprintln!("Ejecuta este script desde una terminal.");
        std::process::exit(1);
    }

    if unsafe { libc::geteuid() } != 0 {
        let status = Command::new("sudo")
            .arg("--")
            .arg(&exe)
            .args(env::args_os().skip(1))
            .status();
        match status {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("No se pudo ejecutar sudo: {}", e);
                std::process::exit(1);
            }
        }
    }

    let _lock_guard = match acquire_lock() {
        Some(l) => l,
        None => std::process::exit(1),
    };
    for cmd in ["ip", "nmcli", "nft", "sysctl", "systemctl"] {
        if !command_exists(cmd) {
            eprintln!("Falta el comando requerido: {}", cmd);
            std::process::exit(1);
        }
    }

    let mut cfg = Config::default();
    load_config(&mut cfg);
    cfg.apply_runtime();
    actualizar_proxy(&mut cfg);
    menu(&mut cfg);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    struct MockSocks {
        port: u16,
        auth_rx: mpsc::Receiver<(String, String)>,
        request_rx: mpsc::Receiver<Vec<u8>>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl MockSocks {
        fn join(&mut self) {
            if let Some(h) = self.join.take() {
                let _ = h.join();
            }
        }
    }

    fn leer_exacto(stream: &mut std::net::TcpStream, n: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn spawn_mock_socks(
        expected_user: &str,
        expected_pass: &str,
        body: &str,
        hold_rx: Option<mpsc::Receiver<()>>,
    ) -> MockSocks {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (auth_tx, auth_rx) = mpsc::channel();
        let (request_tx, request_rx) = mpsc::channel();
        let expected_user = expected_user.to_string();
        let expected_pass = expected_pass.to_string();
        let body = body.to_string();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let head = match leer_exacto(&mut stream, 2) {
                Ok(v) => v,
                Err(_) => return,
            };
            if head[0] != 5 {
                return;
            }
            let methods = match leer_exacto(&mut stream, head[1] as usize) {
                Ok(v) => v,
                Err(_) => return,
            };
            if !methods.contains(&2) {
                let _ = stream.write_all(&[5, 0xff]);
                return;
            }
            if stream.write_all(&[5, 2]).is_err() {
                return;
            }
            let ver_ulen = match leer_exacto(&mut stream, 2) {
                Ok(v) => v,
                Err(_) => return,
            };
            if ver_ulen[0] != 1 {
                return;
            }
            let user = match leer_exacto(&mut stream, ver_ulen[1] as usize) {
                Ok(v) => v,
                Err(_) => return,
            };
            let plen = match leer_exacto(&mut stream, 1) {
                Ok(v) => v,
                Err(_) => return,
            };
            let pass = match leer_exacto(&mut stream, plen[0] as usize) {
                Ok(v) => v,
                Err(_) => return,
            };
            let user_s = String::from_utf8_lossy(&user).into_owned();
            let pass_s = String::from_utf8_lossy(&pass).into_owned();
            let _ = auth_tx.send((user_s.clone(), pass_s.clone()));
            if user_s != expected_user || pass_s != expected_pass {
                let _ = stream.write_all(&[1, 1]);
                return;
            }
            if stream.write_all(&[1, 0]).is_err() {
                return;
            }
            let req_head = match leer_exacto(&mut stream, 4) {
                Ok(v) => v,
                Err(_) => return,
            };
            if req_head[0] != 5 || req_head[1] != 1 {
                return;
            }
            match req_head[3] {
                1 => {
                    if leer_exacto(&mut stream, 4 + 2).is_err() {
                        return;
                    }
                }
                3 => {
                    let len = match leer_exacto(&mut stream, 1) {
                        Ok(v) => v[0] as usize,
                        Err(_) => return,
                    };
                    if leer_exacto(&mut stream, len + 2).is_err() {
                        return;
                    }
                }
                4 => {
                    if leer_exacto(&mut stream, 16 + 2).is_err() {
                        return;
                    }
                }
                _ => return,
            }
            if stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .is_err()
            {
                return;
            }
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        request.extend_from_slice(&buf[..n]);
                        if request.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = request_tx.send(request);
            if let Some(rx) = hold_rx {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.as_bytes().len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        MockSocks {
            port,
            auth_rx,
            request_rx,
            join: Some(handle),
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = Path::new("/tmp/opencode");
        let _ = fs::create_dir_all(base);
        let dir = base.join(format!(
            "proxy-manager-test-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ejecutar_curl_capturando(
        config: &str,
        extra_args: &[&str],
        env_dir: Option<&Path>,
    ) -> std::process::Output {
        let mut cmd = comando_curl();
        cmd.args(["--config", "-"]);
        cmd.args(extra_args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = env_dir {
            cmd.env("HOME", dir)
                .env("CURL_HOME", dir)
                .env("XDG_CONFIG_HOME", dir)
                .current_dir(dir);
        }
        let mut child = cmd.spawn().unwrap();
        escribir_curl_config_stdin(&mut child, config).unwrap();
        child.wait_with_output().unwrap()
    }

    #[test]
    fn curl_config_serializa_escapa_y_rechaza_controles() {
        let config = serializar_curl_config(&[
            (CurlConfigOption::Proxy, "socks5h://127.0.0.1:1080"),
            (
                CurlConfigOption::ProxyUser,
                "SOCKS_USER_MARKER:p a\"s\\s#;:@ñ",
            ),
        ])
        .unwrap();
        assert_eq!(
            config,
            "proxy = \"socks5h://127.0.0.1:1080\"\nproxy-user = \"SOCKS_USER_MARKER:p a\\\"s\\\\s#;:@ñ\"\n"
        );

        for bad in ["\0", "\r", "\n", "\t", "\x01", "\x7f"] {
            let valor = format!("SOCKS_USER_MARKER:SOCKS_PASSWORD_MARKER{}", bad);
            let err = serializar_curl_config(&[(CurlConfigOption::ProxyUser, valor.as_str())])
                .unwrap_err();
            assert!(!err.contains("SOCKS_USER_MARKER"));
            assert!(!err.contains("SOCKS_PASSWORD_MARKER"));
        }

        let err = serializar_curl_config(&[
            (CurlConfigOption::Proxy, "socks5h://127.0.0.1:1"),
            (CurlConfigOption::Proxy, "socks5h://127.0.0.1:2"),
        ])
        .unwrap_err();
        assert!(!err.contains("socks5h"));
    }

    #[test]
    fn solicitud_interna_curl_proxy_conserva_campos() {
        let clave = "SOCKS_PASSWORD_MARKER p\"a\\s#;:@ñ";
        let payload = serializar_solicitud_curl_proxy(
            "127.0.0.1",
            1080,
            "SOCKS_USER_MARKER",
            clave,
        )
        .unwrap();
        let texto = String::from_utf8(payload).unwrap();
        let (ip, puerto, usuario, pass) = parsear_solicitud_curl_proxy(&texto).unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(puerto, 1080);
        assert_eq!(usuario, "SOCKS_USER_MARKER");
        assert_eq!(pass, clave);

        let err = serializar_solicitud_curl_proxy(
            "127.0.0.1",
            1080,
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER\0x",
        )
        .unwrap_err();
        assert!(!err.contains("SOCKS_"));
        let err = parsear_solicitud_curl_proxy("127.0.0.1\0no-es-puerto\0u\0p").unwrap_err();
        assert!(!err.contains("no-es-puerto"));
    }

    #[test]
    fn curl_config_stdin_autentica_y_no_expone_marcadores_en_argv() {
        if !command_exists("curl") {
            return;
        }
        let (hold_tx, hold_rx) = mpsc::channel();
        let mut mock = spawn_mock_socks(
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER",
            "203.0.113.10\n",
            Some(hold_rx),
        );
        let config = construir_curl_proxy_config(
            "127.0.0.1",
            mock.port,
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER",
        )
        .unwrap();
        let mut cmd = comando_curl();
        cmd.args([
            "--config",
            "-",
            "-sS",
            "--max-time",
            "5",
            "http://ip.test/",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let pid = child.id();
        escribir_curl_config_stdin(&mut child, &config).unwrap();

        let (user, pass) = mock
            .auth_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("curl no envio autenticacion por stdin");
        assert_eq!(user, "SOCKS_USER_MARKER");
        assert_eq!(pass, "SOCKS_PASSWORD_MARKER");

        let raw_cmdline = fs::read(format!("/proc/{}/cmdline", pid)).unwrap();
        let cmdline = String::from_utf8_lossy(&raw_cmdline);
        let args: Vec<&str> = cmdline.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(args.get(1), Some(&"-q"));
        assert!(!cmdline.contains("SOCKS_USER_MARKER"));
        assert!(!cmdline.contains("SOCKS_PASSWORD_MARKER"));
        assert!(!args.iter().any(|a| *a == "--proxy-user"));
        assert!(args.contains(&"--config"));
        assert!(args.contains(&"-"));

        hold_tx.send(()).unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "stderr: {}", stderr);
        assert!(stdout.contains("203.0.113.10"));
        assert!(!stdout.contains("SOCKS_USER_MARKER"));
        assert!(!stdout.contains("SOCKS_PASSWORD_MARKER"));
        assert!(!stderr.contains("SOCKS_USER_MARKER"));
        assert!(!stderr.contains("SOCKS_PASSWORD_MARKER"));
        mock.join();
    }

    #[test]
    fn curl_config_stdin_soporta_caracteres_especiales_y_no_imprime_secretos() {
        if !command_exists("curl") {
            return;
        }
        let user = "SOCKS_USER_MARKER \"q\" \\ #;@ñ";
        let pass = "SOCKS_PASSWORD_MARKER p\"a\\s#;:@ñ";
        let mut mock = spawn_mock_socks(user, pass, "198.51.100.7\n", None);
        let config = construir_curl_proxy_config("127.0.0.1", mock.port, user, pass).unwrap();
        let out = ejecutar_curl_capturando(
            &config,
            &["-sS", "--max-time", "5", "http://ip.test/"],
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "stderr: {}", stderr);
        assert!(stdout.contains("198.51.100.7"));
        assert!(!stdout.contains("SOCKS_USER_MARKER"));
        assert!(!stdout.contains("SOCKS_PASSWORD_MARKER"));
        assert!(!stderr.contains("SOCKS_USER_MARKER"));
        assert!(!stderr.contains("SOCKS_PASSWORD_MARKER"));
        let (got_user, got_pass) = mock
            .auth_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("sin autenticacion");
        assert_eq!(got_user, user);
        assert_eq!(got_pass, pass);
        mock.join();
    }

    #[test]
    fn curl_ignora_curlrc_con_q() {
        if !command_exists("curl") {
            return;
        }
        let dir = temp_test_dir("curlrc");
        let curlrc = "proxy = \"http://127.0.0.1:1\"\nuser-agent = \"CURLRC_MARKER\"\nfail\n";
        fs::write(dir.join(".curlrc"), curlrc).unwrap();
        fs::write(dir.join("curlrc"), curlrc).unwrap();

        let mut mock = spawn_mock_socks(
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER",
            "respuesta-local\n",
            None,
        );
        let config = construir_curl_proxy_config(
            "127.0.0.1",
            mock.port,
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER",
        )
        .unwrap();
        let out = ejecutar_curl_capturando(
            &config,
            &["-sS", "--max-time", "5", "http://ip.test/"],
            Some(&dir),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "stderr: {}", stderr);
        assert!(stdout.contains("respuesta-local"));
        let request = mock
            .request_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("sin peticion HTTP");
        let request_text = String::from_utf8_lossy(&request);
        assert!(!request_text.contains("CURLRC_MARKER"));
        mock.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn curl_autenticacion_incorrecta_falla_sin_imprimir_secretos() {
        if !command_exists("curl") {
            return;
        }
        let mut mock = spawn_mock_socks(
            "SOCKS_USER_MARKER",
            "clave-correcta-ficticia",
            "no-debe-llegar\n",
            None,
        );
        let config = construir_curl_proxy_config(
            "127.0.0.1",
            mock.port,
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER_INCORRECTA",
        )
        .unwrap();
        let out = ejecutar_curl_capturando(
            &config,
            &["-sS", "--max-time", "5", "http://ip.test/"],
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(!stdout.contains("SOCKS_USER_MARKER"));
        assert!(!stdout.contains("SOCKS_PASSWORD_MARKER"));
        assert!(!stderr.contains("SOCKS_USER_MARKER"));
        assert!(!stderr.contains("SOCKS_PASSWORD_MARKER"));
        let (_, got_pass) = mock
            .auth_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("sin intento de autenticacion");
        assert_eq!(got_pass, "SOCKS_PASSWORD_MARKER_INCORRECTA");
        mock.join();
    }

    #[test]
    fn invocaciones_curl_usan_q_y_no_argv_con_credenciales() {
        let mut cmd = comando_curl();
        cmd.arg("--version");
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args.first().copied(), Some(std::ffi::OsStr::new("-q")));
        let directos = args_curl_directos(&["-sS", "http://127.0.0.1/"]);
        assert_eq!(directos.first().map(String::as_str), Some("-q"));

        let main_src = include_str!("main.rs");
        let sin_tests = main_src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(sin_tests.matches("Command::new(\"curl\")").count(), 1);
        assert!(!sin_tests.contains("--proxy-user"));
        let gui_src = include_str!("gui.rs");
        assert!(!gui_src.contains("Command::new(\"curl\")"));
        assert!(!gui_src.contains("--proxy-user"));
        assert!(!gui_src.contains("format!(\"{}:{}\", self.cfg.proxy_user, self.cfg.proxy_pass)"));
    }

    #[test]
    fn diagnostico_gui_no_expone_credenciales_socks5() {
        let gui_src = include_str!("gui.rs");
        let ini = gui_src.find("fn diagnostics_text(").unwrap();
        let fin = gui_src[ini..]
            .find("// ------------------------- Barra superior")
            .unwrap()
            + ini;
        let diag = &gui_src[ini..fin];
        assert!(!diag.contains("proxy_user"));
        assert!(!diag.contains("proxy_pass"));
        assert!(!diag.contains("cfg.socks"));
        assert!(!diag.contains("socks5://"));
        assert!(!diag.contains("usuario"));
    }

    #[test]
    fn sha256_archivo_y_descarga_conservan_comportamiento() {
        if !command_exists("curl") {
            return;
        }
        let dir = temp_test_dir("sha256");
        let file = dir.join("abc.bin");
        fs::write(&file, b"abc").unwrap();
        let esperado_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_archivo(&file).unwrap(), esperado_abc);
        fs::write(&file, b"abd").unwrap();
        assert_ne!(sha256_archivo(&file).unwrap(), esperado_abc);

        let contenido = b"contenido-ficticio-tun2socks";
        let esperado = format!("{:x}", Sha256::digest(contenido));
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = contenido.to_vec();
        let hilo = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        });
        let directo = dir.join("directo.zip");
        let url = format!("http://127.0.0.1:{}/asset.zip", port);
        let status = comando_curl()
            .args(["--fail", "--location", "--show-error", "--retry", "2"])
            .arg(&url)
            .arg("-o")
            .arg(&directo)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        hilo.join().unwrap();
        assert_eq!(fs::read(&directo).unwrap(), contenido);
        assert_eq!(sha256_archivo(&directo).unwrap(), esperado);

        let mut mock = spawn_mock_socks(
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER",
            std::str::from_utf8(contenido).unwrap(),
            None,
        );
        let config = construir_curl_proxy_config(
            "127.0.0.1",
            mock.port,
            "SOCKS_USER_MARKER",
            "SOCKS_PASSWORD_MARKER",
        )
        .unwrap();
        let proxy_file = dir.join("proxy.zip");
        let mut cmd = comando_curl();
        cmd.args([
            "--config",
            "-",
            "--fail",
            "--location",
            "--show-error",
            "--retry",
            "2",
            "http://ip.test/asset.zip",
            "-o",
        ])
        .arg(&proxy_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        let status = ejecutar_curl_config_stdin(&mut cmd, &config).unwrap();
        assert!(status.success());
        mock.join();
        assert_eq!(fs::read(&proxy_file).unwrap(), contenido);
        assert_eq!(sha256_archivo(&proxy_file).unwrap(), esperado);
        let _ = fs::remove_dir_all(&dir);
    }

    fn uid_prueba() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn dir_temporal_u1a2(nombre: &str) -> PathBuf {
        static CONTADOR: AtomicUsize = AtomicUsize::new(0);
        loop {
            let n = CONTADOR.fetch_add(1, Ordering::SeqCst);
            let base = env::temp_dir().join(format!(
                "proxy-manager-u1a2-{}-{}-{}",
                std::process::id(),
                n,
                nombre
            ));
            match fs::create_dir(&base) {
                Ok(()) => return base,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("No se pudo crear directorio temporal de prueba: {}", e),
            }
        }
    }

    #[test]
    fn directorio_privado_se_crea_y_valida() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("dir-privado");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let meta = fs::symlink_metadata(&runtime).unwrap();
        assert!(meta.is_dir());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o700);
        validar_directorio_privado_fd(dir.as_raw_fd(), uid).unwrap();
        assert!(abrir_directorio_privado(&runtime, false, uid).is_ok());
        assert!(abrir_directorio_privado(&runtime, false, uid.wrapping_add(1)).is_err());
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(abrir_directorio_privado(&runtime, false, uid).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn directorio_privado_rechaza_symlink() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("dir-symlink");
        let real = base.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = base.join("runtime");
        std::os::unix::fs::symlink(&real, &runtime).unwrap();
        let uid = uid_prueba();
        assert!(abrir_directorio_privado(&runtime, true, uid).is_err());
        assert!(abrir_directorio_privado(&runtime, false, uid).is_err());
        let meta = fs::symlink_metadata(&real).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o700);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn directorio_privado_rechaza_archivo_regular() {
        let base = dir_temporal_u1a2("dir-archivo");
        let runtime = base.join("runtime");
        fs::write(&runtime, b"no-es-directorio").unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o600)).unwrap();
        let uid = uid_prueba();
        assert!(abrir_directorio_privado(&runtime, true, uid).is_err());
        assert!(abrir_directorio_privado(&runtime, false, uid).is_err());
        assert_eq!(fs::read(&runtime).unwrap(), b"no-es-directorio");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_se_crea_con_permisos_0600() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("log-permisos");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let archivo = abrir_log_nueva_sesion_en(&dir, uid).unwrap();
        drop(archivo);
        let meta = fs::symlink_metadata(runtime.join(LOG_NAME)).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.nlink(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_se_lee_mediante_descriptor_validado() {
        let base = dir_temporal_u1a2("log-lectura");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let mut log = abrir_log_nueva_sesion_en(&dir, uid).unwrap();
        log.write_all(b"linea de prueba\n").unwrap();
        log.sync_all().unwrap();
        drop(log);
        let mut lectura = abrir_log_lectura_en(&dir, uid).unwrap();
        let mut contenido = String::new();
        lectura.read_to_string(&mut contenido).unwrap();
        assert_eq!(contenido, "linea de prueba\n");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_se_trunca_mediante_descriptor_validado() {
        let base = dir_temporal_u1a2("log-truncado");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let mut log = abrir_log_nueva_sesion_en(&dir, uid).unwrap();
        log.write_all(b"contenido previo").unwrap();
        drop(log);
        truncar_log_en(&dir, uid).unwrap();
        assert_eq!(fs::metadata(runtime.join(LOG_NAME)).unwrap().len(), 0);
        let mut lectura = abrir_log_lectura_en(&dir, uid).unwrap();
        let mut contenido = String::new();
        lectura.read_to_string(&mut contenido).unwrap();
        assert!(contenido.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_rechaza_symlink_y_no_modifica_destino() {
        let base = dir_temporal_u1a2("log-symlink");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let destino = base.join("destino.log");
        fs::write(&destino, b"no tocar").unwrap();
        fs::set_permissions(&destino, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&destino, runtime.join(LOG_NAME)).unwrap();
        assert!(abrir_log_lectura_en(&dir, uid).is_err());
        assert!(abrir_log_nueva_sesion_en(&dir, uid).is_err());
        assert!(truncar_log_en(&dir, uid).is_err());
        assert_eq!(fs::read(&destino).unwrap(), b"no tocar");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_rechaza_archivo_con_multiples_enlaces() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("log-hardlink");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let mut log = abrir_log_nueva_sesion_en(&dir, uid).unwrap();
        log.write_all(b"no truncar").unwrap();
        drop(log);
        let ruta = runtime.join(LOG_NAME);
        fs::hard_link(&ruta, base.join("enlace.log")).unwrap();
        assert_eq!(fs::metadata(&ruta).unwrap().nlink(), 2);
        assert!(abrir_log_lectura_en(&dir, uid).is_err());
        assert!(abrir_log_nueva_sesion_en(&dir, uid).is_err());
        assert!(truncar_log_en(&dir, uid).is_err());
        assert_eq!(fs::read(&ruta).unwrap(), b"no truncar");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_rechaza_archivos_no_regulares() {
        let base = dir_temporal_u1a2("log-no-regular");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let ruta = runtime.join(LOG_NAME);

        fs::create_dir(&ruta).unwrap();
        fs::set_permissions(&ruta, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(abrir_log_lectura_en(&dir, uid).is_err());
        assert!(abrir_log_nueva_sesion_en(&dir, uid).is_err());
        fs::remove_dir(&ruta).unwrap();

        let cpath = CString::new(ruta.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        let fifo = unsafe { File::from_raw_fd(fd) };
        let st = fstat_fd(fifo.as_raw_fd()).unwrap();
        assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFIFO);
        assert!(validar_archivo_privado_fd(fifo.as_raw_fd(), uid, 0o600).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn log_lectura_rechaza_fifo_sin_bloquear() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("log-fifo-lectura");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let ruta = runtime.join(LOG_NAME);
        let cpath = CString::new(ruta.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let antes = fs::symlink_metadata(&ruta).unwrap();
        assert!(antes.file_type().is_fifo());

        let inicio = std::time::Instant::now();
        assert!(abrir_log_lectura_en(&dir, uid).is_err());
        assert!(inicio.elapsed() < Duration::from_secs(1));

        let despues = fs::symlink_metadata(&ruta).unwrap();
        assert!(despues.file_type().is_fifo());
        assert_eq!(despues.ino(), antes.ino());
        assert_eq!(despues.mode() & 0o7777, 0o600);
        assert_eq!(despues.nlink(), 1);
        assert_eq!(despues.uid(), uid);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn archivo_privado_exclusivo_no_sobrescribe() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("exclusivo");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = "config-privada.yaml";
        let archivo = crear_archivo_privado_exclusivo_en(&dir, nombre, b"primero", uid).unwrap();
        drop(archivo);
        let ruta = runtime.join(nombre);
        let meta = fs::symlink_metadata(&ruta).unwrap();
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(fs::read(&ruta).unwrap(), b"primero");
        assert!(crear_archivo_privado_exclusivo_en(&dir, nombre, b"segundo", uid).is_err());
        assert_eq!(fs::read(&ruta).unwrap(), b"primero");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fallo_de_validacion_no_modifica_el_log() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("sin-modificar");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let mut log = abrir_log_nueva_sesion_en(&dir, uid).unwrap();
        log.write_all(b"contenido intocable").unwrap();
        drop(log);
        let ruta = runtime.join(LOG_NAME);
        fs::set_permissions(&ruta, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(abrir_log_nueva_sesion_en(&dir, uid).is_err());
        assert!(truncar_log_en(&dir, uid).is_err());
        assert!(abrir_log_lectura_en(&dir, uid).is_err());
        assert_eq!(fs::read(&ruta).unwrap(), b"contenido intocable");
        assert_eq!(fs::symlink_metadata(&ruta).unwrap().mode() & 0o7777, 0o644);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn yaml_tun2socks_serializa_cinco_claves_con_warn_y_timeout() {
        let mut cfg = Config::default();
        cfg.proxy_ip = "10.0.0.2".to_string();
        cfg.proxy_port = 1080;
        cfg.proxy_user = "us er@x".to_string();
        cfg.proxy_pass = "p:a/ss".to_string();
        actualizar_proxy(&mut cfg);
        let proxy_esperado = "socks5://us%20er%40x:p%3Aa%2Fss@10.0.0.2:1080";
        assert_eq!(cfg.socks, proxy_esperado);

        let yaml = Tun2socksYaml::desde_config(&cfg, "tun0", "wlp4s0").unwrap();
        assert_eq!(yaml.proxy, proxy_esperado);
        let texto = yaml.serializar().unwrap();
        assert_eq!(
            texto,
            format!(
                "device: \"tun0\"\nproxy: \"{}\"\ninterface: \"wlp4s0\"\nloglevel: \"warn\"\nudp-timeout: \"60s\"\n",
                proxy_esperado
            )
        );
        let claves: Vec<&str> = texto
            .lines()
            .map(|l| l.split_once(':').unwrap().0)
            .collect();
        assert_eq!(
            claves,
            vec!["device", "proxy", "interface", "loglevel", "udp-timeout"]
        );
        assert!(!texto.contains("%25"));
        assert!(!texto.contains("tun-pre-up"));
        assert!(!texto.contains("tun-post-up"));
    }

    #[test]
    fn yaml_tun2socks_escapa_escalares_y_rechaza_controles() {
        assert_eq!(
            escalar_yaml(r#"a\b"c"#).unwrap(),
            r#""a\\b\"c""#
        );
        for malo in ["a\0b", "a\nb", "a\rb", "a\tb", "a\u{7f}b", "a\u{85}b"] {
            assert!(escalar_yaml(malo).is_err(), "no rechazo {:?}", malo);
        }
        let yaml = Tun2socksYaml {
            device: "tun0".to_string(),
            proxy: r#"socks5://u\"x@h:1"#.to_string(),
            interface: "eth0".to_string(),
            loglevel: "warn".to_string(),
            udp_timeout: "60s".to_string(),
        };
        let texto = yaml.serializar().unwrap();
        assert_eq!(texto.lines().count(), 5);
        assert!(texto.contains(
            r##"proxy: "socks5://u\\\"x@h:1""##
        ));
    }

    #[test]
    fn yaml_tun2socks_valida_device_interface_y_valores_cerrados() {
        let mut cfg = Config::default();
        cfg.proxy_port = 1080;
        assert!(Tun2socksYaml::desde_config(&cfg, "tun/0", "eth0").is_err());
        assert!(Tun2socksYaml::desde_config(&cfg, "tun0", "eth 0").is_err());

        let mut yaml = Tun2socksYaml::desde_config(&cfg, "tun0", "eth0").unwrap();
        yaml.device = "tun/0".to_string();
        assert!(yaml.serializar().is_err());
        yaml.device = "tun0".to_string();
        yaml.interface = "eth 0".to_string();
        assert!(yaml.serializar().is_err());
        yaml.interface = "eth0".to_string();
        yaml.loglevel = "info".to_string();
        assert!(yaml.serializar().is_err());
        yaml.loglevel = "warn".to_string();
        yaml.udp_timeout = "10s".to_string();
        assert!(yaml.serializar().is_err());
        yaml.udp_timeout = "60s".to_string();
        assert!(yaml.serializar().is_ok());
    }

    #[test]
    fn tun2socks_recibe_solo_ruta_yaml_sin_credenciales_en_argv() {
        let mut cfg = Config::default();
        cfg.proxy_ip = "203.0.113.5".to_string();
        cfg.proxy_port = 1080;
        cfg.proxy_user = "SOCKS_USER_MARKER".to_string();
        cfg.proxy_pass = "SOCKS_PASSWORD_MARKER".to_string();
        cfg.tun2socks = "/usr/local/bin/tun2socks".to_string();
        let yaml = Tun2socksYaml::desde_config(&cfg, "tun0", "wlp4s0").unwrap();
        let texto = yaml.serializar().unwrap();
        assert!(texto.contains("SOCKS_USER_MARKER"));
        assert!(texto.contains("SOCKS_PASSWORD_MARKER"));
        assert!(texto.contains("loglevel: \"warn\""));

        let ruta = "/run/proxy-manager/proxy-manager-123-1-0.yaml";
        let cmd = preparar_comando_tun2socks(&cfg, ruta);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["--config".to_string(), ruta.to_string()]);
        for a in &args {
            assert!(!a.contains("SOCKS_USER_MARKER"));
            assert!(!a.contains("SOCKS_PASSWORD_MARKER"));
            assert!(!a.contains("--proxy"));
            assert!(!a.contains("socks5://"));
        }
        let err = Tun2socksYaml::desde_config(&cfg, "tun/bad", "wlp4s0").unwrap_err();
        let msg = format!("{}", err);
        assert!(!msg.contains("SOCKS_USER_MARKER"));
        assert!(!msg.contains("SOCKS_PASSWORD_MARKER"));
        assert!(!msg.contains("socks5://"));
    }

    #[test]
    fn yaml_archivo_exclusivo_y_eliminacion_por_basename_validado() {
        use std::os::unix::fs::MetadataExt;
        let base = dir_temporal_u1a2("yaml-archivo");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = nombre_yaml_sesion(4242, 7, 0);
        assert!(validar_basename_yaml(&nombre));
        let contenido = b"device: \"tun0\"\n";
        let archivo =
            crear_archivo_privado_exclusivo_en(&dir, &nombre, contenido, uid).unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let meta = fs::symlink_metadata(&ruta).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.nlink(), 1);
        assert_eq!(fs::read(&ruta).unwrap(), contenido);
        assert!(crear_archivo_privado_exclusivo_en(&dir, &nombre, b"otro", uid).is_err());
        assert_eq!(fs::read(&ruta).unwrap(), contenido);

        for malo in [
            "",
            "proxy-manager-1.yaml/../x",
            "../proxy-manager-1.yaml",
            "/run/proxy-manager/proxy-manager-1.yaml",
            "proxy-manager-../1.yaml",
            "otro.yaml",
            "proxy-manager-1.yml",
            "proxy-manager-1.yaml\n",
            "proxy-manager-1.yaml/2",
        ] {
            assert!(!validar_basename_yaml(malo), "acepto {:?}", malo);
            assert!(eliminar_archivo_yaml_en(&dir, malo, uid).is_err());
        }
        assert!(ruta.exists());
        eliminar_archivo_yaml_en(&dir, &nombre, uid).unwrap();
        assert!(!ruta.exists());
        eliminar_archivo_yaml_en(&dir, &nombre, uid).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pidfile_parsea_legacy_y_config_sin_romper_formato() {
        let legacy = parse_pidfile("123 456\n").unwrap();
        assert_eq!(legacy.pid, 123);
        assert_eq!(legacy.start_ticks, "456");
        assert!(legacy.config.is_none());

        let solo_pid = parse_pidfile("123\n").unwrap();
        assert_eq!(solo_pid.pid, 123);
        assert_eq!(solo_pid.start_ticks, "");
        assert!(solo_pid.config.is_none());

        let nuevo =
            parse_pidfile("123 456 config=proxy-manager-123-1-0.yaml\n").unwrap();
        assert_eq!(nuevo.pid, 123);
        assert_eq!(nuevo.start_ticks, "456");
        assert_eq!(
            nuevo.config.as_deref(),
            Some("proxy-manager-123-1-0.yaml")
        );

        for malo in [
            "0 456\n",
            "abc 456\n",
            "123 456 config=../x.yaml\n",
            "123 456 config=/run/proxy-manager/proxy-manager-1.yaml\n",
            "123 456 config=proxy-manager-1.yaml extra\n",
            "123 456 config=proxy-manager-1.yaml config=proxy-manager-2.yaml\n",
            "123 456 foo=bar\n",
        ] {
            assert!(parse_pidfile(malo).is_none(), "acepto {:?}", malo);
        }
    }

    #[test]
    fn cmdline_reconoce_config_yaml_y_rechaza_rutas_distintas() {
        let ruta = "/run/proxy-manager/proxy-manager-123-1-0.yaml";
        let args = vec![
            "/usr/local/bin/tun2socks".to_string(),
            "--config".to_string(),
            ruta.to_string(),
        ];
        assert!(cmdline_usa_config(&args, ruta));
        assert!(!cmdline_usa_config(
            &args,
            "/run/proxy-manager/proxy-manager-123-1-1.yaml"
        ));
        let eq = vec![format!("--config={}", ruta)];
        assert!(cmdline_usa_config(&eq, ruta));
        let legacy = vec![
            "tun2socks".to_string(),
            "--device".to_string(),
            "tun0".to_string(),
            "--proxy".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ];
        assert!(!cmdline_usa_config(&legacy, ruta));
    }

    #[test]
    fn cmdline_real_no_expone_credenciales_ni_ruta_sensible() {
        use std::os::unix::fs::PermissionsExt;
        let base = dir_temporal_u1a2("cmdline-real");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = nombre_yaml_sesion(5656, 1, 0);
        let mut cfg = Config::default();
        cfg.proxy_ip = "203.0.113.9".to_string();
        cfg.proxy_port = 1080;
        cfg.proxy_user = "SOCKS_USER_MARKER".to_string();
        cfg.proxy_pass = "SOCKS_PASSWORD_MARKER".to_string();
        actualizar_proxy(&mut cfg);
        let yaml = Tun2socksYaml::desde_config(&cfg, "tun0", "wlp4s0")
            .unwrap()
            .serializar()
            .unwrap();
        assert!(yaml.contains("SOCKS_USER_MARKER"));
        assert!(yaml.contains("SOCKS_PASSWORD_MARKER"));
        let archivo =
            crear_archivo_privado_exclusivo_en(&dir, &nombre, yaml.as_bytes(), uid).unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let ruta_str = ruta.to_string_lossy().into_owned();
        assert!(!nombre.contains("SOCKS_"));
        assert!(!ruta_str.contains("SOCKS_"));
        assert!(!ruta_str.contains("203.0.113.9"));

        let script = base.join("tun2socks-falso.sh");
        fs::write(&script, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        let mut cfg_falso = cfg.clone();
        cfg_falso.tun2socks = script.to_string_lossy().into_owned();
        let mut cmd = preparar_comando_tun2socks(&cfg_falso, &ruta_str);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();
        let pid = child.id() as i32;
        let mut raw = Vec::new();
        for _ in 0..50 {
            raw = fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
            if String::from_utf8_lossy(&raw).contains("--config") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let cmdline = String::from_utf8_lossy(&raw);
        assert!(cmdline.contains("--config"));
        assert!(cmdline.contains(&ruta_str));
        assert!(!cmdline.contains("SOCKS_USER_MARKER"));
        assert!(!cmdline.contains("SOCKS_PASSWORD_MARKER"));
        assert!(!cmdline.contains("socks5://"));
        assert!(!cmdline.contains("203.0.113.9"));
        matar_y_esperar(&mut child);
        let _ = fs::remove_dir_all(&base);
    }

    fn spawn_shell_vivo(args: &[String]) -> std::process::Child {
        let child = Command::new("/bin/sh")
            .args(["-c", "while :; do sleep 1; done", "sh"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let mut listo = false;
        for _ in 0..200 {
            if let Ok(raw) = fs::read(format!("/proc/{}/cmdline", pid)) {
                let cmd = parse_cmdline(&raw);
                if cmd.iter().any(|a| a == "sh") && cmd.len() >= 4 + args.len() {
                    listo = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(listo, "el proceso hijo no reflejo sus argumentos tras el exec");
        child
    }

    fn matar_y_esperar(child: &mut std::process::Child) {
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
    }

    #[test]
    fn spawn_fallido_no_elimina_yaml_si_hay_proceso_activo() {
        let base = dir_temporal_u1a2("spawn-fallido");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = nombre_yaml_sesion(5151, 1, 0);
        let archivo =
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid)
                .unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        let mut cmd = Command::new(base.join("tun2socks-inexistente"));
        cmd.arg("--config").arg(&ruta);
        assert!(cmd.spawn().is_err());
        assert!(ruta.exists(), "el spawn fallido no debe borrar el YAML");

        assert!(!limpiar_yaml_en_con(&dir, &nombre, uid, |_| {
            EstadoUsoYaml::EnUso
        }));
        assert!(ruta.exists());

        assert!(limpiar_yaml_en_con(&dir, &nombre, uid, |n| {
            estado_uso_yaml_en(&cfg, n, &runtime)
        }));
        assert!(!ruta.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn identidad_dudosa_no_mata_y_conserva_yaml() {
        let base = dir_temporal_u1a2("identidad-dudosa");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = nombre_yaml_sesion(5252, 1, 0);
        let archivo =
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid)
                .unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        let mut child = spawn_shell_vivo(&[]);
        let pid = child.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        fs::write(
            &pidfile,
            format!("{} {} config={}\n", pid, ticks, nombre),
        )
        .unwrap();

        assert!(!pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun0"
        ));
        let err = detener_proceso_tun2socks_en(&cfg, &pidfile, &runtime, "tun0").unwrap_err();
        assert!(err.contains("no se mata"));
        assert!(child.try_wait().unwrap().is_none());
        assert!(ruta.exists());

        fs::write(&pidfile, "pid-invalido\n").unwrap();
        assert!(detener_proceso_tun2socks_en(&cfg, &pidfile, &runtime, "tun0").is_err());
        assert!(ruta.exists());

        matar_y_esperar(&mut child);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn terminar_hijo_confirmado_espera_salida_real() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        assert!(terminar_hijo_confirmado(&mut child, pid));
        assert!(child.try_wait().unwrap().is_some());
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0);
    }

    #[test]
    fn yaml_activo_no_se_elimina_hasta_confirmar_terminacion() {
        let base = dir_temporal_u1a2("yaml-activo");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = nombre_yaml_sesion(5353, 1, 0);
        let archivo =
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid)
                .unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let ruta_str = ruta.to_string_lossy().into_owned();

        let mut child = spawn_shell_vivo(&["--config".to_string(), ruta_str]);
        let pid = child.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        fs::write(
            &pidfile,
            format!("{} {} config={}\n", pid, ticks, nombre),
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        assert!(pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun0"
        ));
        assert_eq!(
            estado_uso_yaml_en(&cfg, &nombre, &runtime),
            EstadoUsoYaml::EnUso
        );
        assert!(!limpiar_yaml_en_con(&dir, &nombre, uid, |n| {
            estado_uso_yaml_en(&cfg, n, &runtime)
        }));
        assert!(ruta.exists(), "no se borra el YAML de un proceso activo");

        let detenido = detener_proceso_tun2socks_en(&cfg, &pidfile, &runtime, "tun0").unwrap();
        assert_eq!(detenido.as_deref(), Some(nombre.as_str()));
        let _ = child.wait();
        assert!(ruta.exists(), "detener no borra el YAML por si mismo");
        assert_ne!(
            estado_uso_yaml_en(&cfg, &nombre, &runtime),
            EstadoUsoYaml::EnUso
        );

        assert!(limpiar_yaml_en_con(&dir, &nombre, uid, |n| {
            estado_uso_yaml_en(&cfg, n, &runtime)
        }));
        assert!(!ruta.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pidfile_reconoce_proceso_nuevo_y_legacy_proxy() {
        let base = dir_temporal_u1a2("reconocer-proceso");
        let runtime = base.join("runtime");
        let uid = uid_prueba();
        let dir = abrir_directorio_privado(&runtime, true, uid).unwrap();
        let nombre = nombre_yaml_sesion(5454, 1, 0);
        let archivo =
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid)
                .unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let pidfile = base.join("proxy-toggle.pid");
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        let mut nuevo = spawn_shell_vivo(&[
            "--config".to_string(),
            ruta.to_string_lossy().into_owned(),
        ]);
        let pid = nuevo.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        fs::write(
            &pidfile,
            format!("{} {} config={}\n", pid, ticks, nombre),
        )
        .unwrap();
        assert!(pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun0"
        ));
        assert!(!pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &base,
            "tun0"
        ));
        matar_y_esperar(&mut nuevo);

        let mut legacy = spawn_shell_vivo(&[
            "--device".to_string(),
            "tun0".to_string(),
            "--proxy".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ]);
        let pid = legacy.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        fs::write(&pidfile, format!("{} {}\n", pid, ticks)).unwrap();
        assert!(pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun0"
        ));
        assert!(!pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun9"
        ));
        let mut otro_exe = cfg.clone();
        otro_exe.tun2socks = "/bin/cat".to_string();
        assert!(!pidfile_matches_process_en(
            &otro_exe,
            &pidfile,
            &runtime,
            "tun0"
        ));
        matar_y_esperar(&mut legacy);

        let _ = fs::remove_dir_all(&base);
    }

    #[derive(Clone)]
    struct MockProceso {
        exe: Result<PathBuf, i32>,
        cmdline: Result<Vec<String>, i32>,
        vivo: bool,
    }

    #[derive(Clone)]
    struct MockProcesos {
        pids: Result<Vec<i32>, String>,
        procesos: Vec<(i32, MockProceso)>,
    }

    impl MockProcesos {
        fn vacio() -> Self {
            Self {
                pids: Ok(Vec::new()),
                procesos: Vec::new(),
            }
        }

        fn con(pid: i32, proceso: MockProceso) -> Self {
            Self {
                pids: Ok(vec![pid]),
                procesos: vec![(pid, proceso)],
            }
        }

        fn proceso(&self, pid: i32) -> Option<&MockProceso> {
            self.procesos
                .iter()
                .find(|(p, _)| *p == pid)
                .map(|(_, proc)| proc)
        }
    }

    impl FuenteProcesos for MockProcesos {
        fn listar_pids(&self) -> Result<Vec<i32>, String> {
            self.pids.clone()
        }

        fn leer_exe(&self, pid: i32) -> io::Result<PathBuf> {
            match self.proceso(pid) {
                Some(p) => match &p.exe {
                    Ok(path) => Ok(path.clone()),
                    Err(code) => Err(io::Error::from_raw_os_error(*code)),
                },
                None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
            }
        }

        fn leer_cmdline(&self, pid: i32) -> io::Result<Vec<u8>> {
            match self.proceso(pid) {
                Some(p) => match &p.cmdline {
                    Ok(args) => Ok(args.join("\0").into_bytes()),
                    Err(code) => Err(io::Error::from_raw_os_error(*code)),
                },
                None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
            }
        }

        fn existe(&self, pid: i32) -> bool {
            self.proceso(pid).map(|p| p.vivo).unwrap_or(false)
        }
    }

    fn cfg_tun2socks_sh() -> Config {
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();
        cfg
    }

    fn mock_proceso(
        exe: Result<PathBuf, i32>,
        cmdline: Result<Vec<String>, i32>,
        vivo: bool,
    ) -> MockProceso {
        MockProceso {
            exe,
            cmdline,
            vivo,
        }
    }

    #[test]
    fn pidfile_sin_start_ticks_no_permite_senales_ni_desactivacion() {
        let base = dir_temporal_u1a2("pidfile-sin-ticks");
        let runtime = base.join("runtime");
        fs::create_dir(&runtime).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        let nombre = nombre_yaml_sesion(6161, 1, 0);
        let yaml = runtime.join(&nombre);
        fs::write(&yaml, b"device: \"tun0\"\n").unwrap();
        let estado = base.join("proxy-toggle.state");
        fs::write(&estado, b"203.0.113.1 eth0 - 0 1 0\n").unwrap();
        let cfg = cfg_tun2socks_sh();

        let mut child = spawn_shell_vivo(&[
            "--config".to_string(),
            yaml.to_string_lossy().into_owned(),
        ]);
        let pid = child.id() as i32;
        fs::write(&pidfile, format!("{}\n", pid)).unwrap();

        let info = leer_pidfile_en(&pidfile).unwrap();
        assert_eq!(info.pid, pid);
        assert_eq!(info.start_ticks, "");
        assert!(info.config.is_none());

        assert!(!pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun0"
        ));
        let err = detener_proceso_tun2socks_en(&cfg, &pidfile, &runtime, "tun0").unwrap_err();
        assert!(err.contains("start_ticks"));
        assert!(err.contains("kill switch"));
        let mock = MockProcesos::vacio();
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &mock).unwrap_err();
        assert!(err.contains("start_ticks"));
        assert!(child.try_wait().unwrap().is_none(), "el proceso sigue vivo");
        assert!(yaml.exists(), "el YAML se conserva");
        assert!(estado.exists(), "el estado se conserva");
        assert_eq!(fs::read_to_string(&pidfile).unwrap(), format!("{}\n", pid));

        matar_y_esperar(&mut child);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pidfile_legacy_con_start_ticks_permite_detener_proceso_verificado() {
        let base = dir_temporal_u1a2("pidfile-legacy-detener");
        let runtime = base.join("runtime");
        fs::create_dir(&runtime).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        let cfg = cfg_tun2socks_sh();
        let mut child = spawn_shell_vivo(&[
            "--device".to_string(),
            "tun0".to_string(),
            "--proxy".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ]);
        let pid = child.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        fs::write(&pidfile, format!("{} {}\n", pid, ticks)).unwrap();
        assert!(pidfile_matches_process_en(
            &cfg,
            &pidfile,
            &runtime,
            "tun0"
        ));
        let resultado = detener_proceso_tun2socks_en(&cfg, &pidfile, &runtime, "tun0").unwrap();
        assert_eq!(resultado, None);
        let _ = child.wait();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn uso_yaml_distingue_libre_en_uso_e_indeterminado() {
        let cfg = cfg_tun2socks_sh();
        let expected = fs::canonicalize("/bin/sh").unwrap();
        let runtime = PathBuf::from("/run/proxy-manager-prueba");
        let nombre = nombre_yaml_sesion(7171, 1, 0);
        let ruta = runtime.join(&nombre).to_string_lossy().into_owned();
        let args_yaml = vec![
            "tun2socks".to_string(),
            "--config".to_string(),
            ruta.clone(),
        ];

        let mut sin_listar = MockProcesos::vacio();
        sin_listar.pids = Err("proc no disponible".to_string());
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &sin_listar),
            EstadoUsoYaml::Indeterminado
        );

        let ajeno_cmd_err = MockProcesos::con(
            100,
            mock_proceso(
                Ok(PathBuf::from("/bin/cat")),
                Err(libc::EACCES),
                true,
            ),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &ajeno_cmd_err),
            EstadoUsoYaml::Libre
        );

        let candidato_cmd_err = MockProcesos::con(
            101,
            mock_proceso(Ok(expected.clone()), Err(libc::EACCES), true),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &candidato_cmd_err),
            EstadoUsoYaml::Indeterminado
        );

        let en_uso = MockProcesos::con(
            102,
            mock_proceso(Ok(expected.clone()), Ok(args_yaml.clone()), true),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &en_uso),
            EstadoUsoYaml::EnUso
        );

        let exe_err_cmd_match = MockProcesos::con(
            103,
            mock_proceso(Err(libc::EACCES), Ok(args_yaml.clone()), true),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &exe_err_cmd_match),
            EstadoUsoYaml::Indeterminado
        );

        let exe_err_cmd_ajeno = MockProcesos::con(
            104,
            mock_proceso(
                Err(libc::EACCES),
                Ok(vec!["otro".to_string(), "proceso".to_string()]),
                true,
            ),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &exe_err_cmd_ajeno),
            EstadoUsoYaml::Libre
        );

        let ambos_err = MockProcesos::con(
            105,
            mock_proceso(Err(libc::EACCES), Err(libc::EACCES), true),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &ambos_err),
            EstadoUsoYaml::Indeterminado
        );

        let desaparecido = MockProcesos::con(
            106,
            mock_proceso(Err(libc::ENOENT), Err(libc::ENOENT), false),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &desaparecido),
            EstadoUsoYaml::Libre
        );

        let enoent_pero_vivo = MockProcesos::con(
            107,
            mock_proceso(Err(libc::ENOENT), Err(libc::ENOENT), true),
        );
        assert_eq!(
            estado_uso_yaml_con(&cfg, &nombre, &runtime, &enoent_pero_vivo),
            EstadoUsoYaml::Indeterminado
        );
        let _ = ruta;
    }

    #[test]
    fn escaneo_instalacion_detecta_nuevo_y_legacy_con_tokens_exactos() {
        let cfg = cfg_tun2socks_sh();
        let expected = fs::canonicalize("/bin/sh").unwrap();
        let runtime = PathBuf::from("/run/proxy-manager-prueba");
        let nombre = nombre_yaml_sesion(7272, 1, 0);
        let ruta = runtime.join(&nombre).to_string_lossy().into_owned();
        let mock = MockProcesos {
            pids: Ok(vec![200, 201, 202, 203]),
            procesos: vec![
                (
                    200,
                    mock_proceso(
                        Ok(expected.clone()),
                        Ok(vec!["tun2socks".to_string(), "--config".to_string(), ruta]),
                        true,
                    ),
                ),
                (
                    201,
                    mock_proceso(
                        Ok(expected.clone()),
                        Ok(vec![
                            "tun2socks".to_string(),
                            "--device".to_string(),
                            "tun0".to_string(),
                            "--proxy".to_string(),
                            "socks5://127.0.0.1:1080".to_string(),
                        ]),
                        true,
                    ),
                ),
                (
                    202,
                    mock_proceso(
                        Ok(expected.clone()),
                        Ok(vec![
                            "tun2socks".to_string(),
                            "--device".to_string(),
                            "tun0x".to_string(),
                            "--proxy".to_string(),
                        ]),
                        true,
                    ),
                ),
                (
                    203,
                    mock_proceso(
                        Ok(expected),
                        Ok(vec![
                            "tun2socks".to_string(),
                            "--device".to_string(),
                            "tun0".to_string(),
                            "--proxyfoo".to_string(),
                        ]),
                        true,
                    ),
                ),
            ],
        };
        let resultado = escanear_procesos_con(&cfg, &runtime, "tun0", &mock);
        assert_eq!(resultado, EscaneoProcesos::Encontrado(vec![200, 201]));
    }

    #[test]
    fn pidfile_ausente_bloquea_desactivacion_si_hay_proceso_o_duda() {
        let base = dir_temporal_u1a2("pidfile-ausente");
        let runtime = base.join("runtime");
        fs::create_dir(&runtime).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        let cfg = cfg_tun2socks_sh();
        let expected = fs::canonicalize("/bin/sh").unwrap();
        let nombre = nombre_yaml_sesion(7373, 1, 0);
        let yaml = runtime.join(&nombre);
        fs::write(&yaml, b"device: \"tun0\"\n").unwrap();
        let estado = base.join("proxy-toggle.state");
        fs::write(&estado, b"203.0.113.1 eth0 - 0 1 0\n").unwrap();
        let ruta = yaml.to_string_lossy().into_owned();

        let libre = MockProcesos::vacio();
        assert_eq!(
            preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &libre),
            Ok(None)
        );

        let nuevo = MockProcesos::con(
            300,
            mock_proceso(
                Ok(expected.clone()),
                Ok(vec![
                    "tun2socks".to_string(),
                    "--config".to_string(),
                    ruta.clone(),
                ]),
                true,
            ),
        );
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &nuevo)
            .unwrap_err();
        assert!(err.contains("PID 300"));
        assert!(err.contains("recuperacion manual"));
        assert!(yaml.exists());
        assert!(estado.exists());
        assert!(!pidfile.exists());

        let legacy = MockProcesos::con(
            301,
            mock_proceso(
                Ok(expected.clone()),
                Ok(vec![
                    "tun2socks".to_string(),
                    "--device".to_string(),
                    "tun0".to_string(),
                    "--proxy".to_string(),
                    "socks5://127.0.0.1:1080".to_string(),
                ]),
                true,
            ),
        );
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &legacy)
            .unwrap_err();
        assert!(err.contains("PID 301"));
        assert!(yaml.exists());
        assert!(estado.exists());

        let mut indeterminado = MockProcesos::vacio();
        indeterminado.pids = Err("error".to_string());
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &indeterminado)
            .unwrap_err();
        assert!(err.contains("concluyente"));
        assert!(err.contains("kill switch"));
        assert!(yaml.exists());
        assert!(estado.exists());

        let cmd_ilegible = MockProcesos::con(
            302,
            mock_proceso(Ok(expected), Err(libc::EACCES), true),
        );
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &cmd_ilegible)
            .unwrap_err();
        assert!(err.contains("concluyente"));
        assert!(yaml.exists());
        assert!(estado.exists());

        let _ = fs::remove_dir_all(&base);
    }
    fn roles_nft_prueba() -> NftRoles {
        NftRoles {
            table: "p51_proxy_guard".to_string(),
            tun: "tun0".to_string(),
            proxy_port: 1080,
            hotspot_iface: "wlan0".to_string(),
            hotspot_network: "10.42.0.0/24".to_string(),
            ethernet_iface: "eth0".to_string(),
            ethernet_network: "192.168.1.0/24".to_string(),
        }
    }

    fn estado_proxy_prueba(upstream: &str, ip: &str) -> ProxyState {
        ProxyState {
            ip: ip.to_string(),
            upstream_iface: upstream.to_string(),
            upstream_gw: "192.168.1.1".to_string(),
            ipv6: "0".to_string(),
            route_added: "1".to_string(),
            udp_supported: "1".to_string(),
        }
    }

    fn ruta_falsa(dev: &str) -> Result<String, String> {
        Ok(format!(
            "10.221.171.82 dev {} via 192.168.1.1 src 192.168.1.2 uid 0\n    cache\n",
            dev
        ))
    }

    fn spec_prueba(upstream: &str, hot: &str, eth: &str) -> KillswitchSpec {
        let mut roles = roles_nft_prueba();
        roles.hotspot_iface = hot.to_string();
        roles.ethernet_iface = eth.to_string();
        construir_spec_killswitch(&roles, upstream, "10.221.171.82").unwrap()
    }

    fn contar_subcadena(texto: &str, aguja: &str) -> usize {
        texto.matches(aguja).count()
    }

    fn cadena_de(rules: &str, nombre: &str) -> String {
        let inicio = rules
            .find(&format!("chain {} {{", nombre))
            .expect("cadena no encontrada");
        let resto = &rules[inicio..];
        let fin = resto.find("\n    }\n").unwrap_or(resto.len());
        resto[..fin].to_string()
    }

    #[test]
    fn nft_hotspot_y_ethernet_distintos_del_upstream_aparecen_una_vez() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        assert_eq!(spec.clientes.len(), 2);
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert_eq!(contar_subcadena(&input, "iifname \"wlan0\""), 9);
        assert_eq!(contar_subcadena(&input, "iifname \"eth0\""), 9);
        assert_eq!(contar_subcadena(&forward, "iifname \"wlan0\""), 4);
        assert_eq!(contar_subcadena(&forward, "iifname \"eth0\""), 4);
        assert!(!rules.contains("iifname \"wwan0\""));
        assert!(!rules.contains("iifname \"\""));
    }

    #[test]
    fn nft_hotspot_igual_al_upstream_se_excluye_y_ethernet_permanece() {
        let spec = spec_prueba("wlan0", "wlan0", "eth0");
        assert_eq!(spec.clientes.len(), 1);
        assert_eq!(spec.clientes[0].iface, "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert!(!input.contains("iifname \"wlan0\""));
        assert!(!forward.contains("iifname \"wlan0\""));
        assert!(input.contains("iifname \"eth0\""));
        assert!(forward.contains("iifname \"eth0\""));
        let output = cadena_de(&rules, "output_guard");
        assert!(!output.contains("oifname \"wlan0\" ip daddr 10.42.0.0/24"));
        assert!(output.contains("oifname \"wlan0\" ip daddr 10.221.171.82 tcp dport 1080"));
    }

    #[test]
    fn nft_ethernet_igual_al_upstream_se_excluye_y_hotspot_permanece() {
        let spec = spec_prueba("eth0", "wlan0", "eth0");
        assert_eq!(spec.clientes.len(), 1);
        assert_eq!(spec.clientes[0].iface, "wlan0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert!(!input.contains("iifname \"eth0\""));
        assert!(!forward.contains("iifname \"eth0\""));
        assert!(input.contains("iifname \"wlan0\""));
        assert!(forward.contains("iifname \"wlan0\""));
        let output = cadena_de(&rules, "output_guard");
        assert!(!output.contains("oifname \"eth0\" ip daddr 192.168.1.0/24"));
    }

    #[test]
    fn nft_hotspot_y_ethernet_iguales_no_duplican_bloques() {
        let mut roles = roles_nft_prueba();
        roles.ethernet_iface = "wlan0".to_string();
        roles.ethernet_network = "10.42.0.0/24".to_string();
        let spec = construir_spec_killswitch(&roles, "wwan0", "10.221.171.82").unwrap();
        assert_eq!(spec.clientes.len(), 1);
        assert!(spec.clientes[0].es_ethernet);
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert_eq!(contar_subcadena(&input, "iifname \"wlan0\""), 9);
        assert_eq!(contar_subcadena(&forward, "iifname \"wlan0\""), 4);

        let mut roles2 = roles_nft_prueba();
        roles2.ethernet_iface = "wlan0".to_string();
        roles2.ethernet_network = "192.168.1.0/24".to_string();
        assert!(construir_spec_killswitch(&roles2, "wwan0", "10.221.171.82").is_err());
    }

    #[test]
    fn nft_tres_interfaces_iguales_no_generan_reglas_de_clientes() {
        let spec = spec_prueba("wlan0", "wlan0", "wlan0");
        assert!(spec.clientes.is_empty());
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        assert!(!rules.contains("iifname"));
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert!(!input.contains("wlan0"));
        assert!(!forward.contains("wlan0"));
    }

    #[test]
    fn upstream_registrado_distinto_del_actual_es_degradado() {
        let roles = roles_nft_prueba();
        let st = estado_proxy_prueba("wlp4s0", "10.221.171.82");
        let spec = construir_spec_killswitch(&roles, "wlp4s0", "10.221.171.82").unwrap();
        let rules = generar_reglas_nft(&spec);
        let estado = evaluar_proteccion_con(
            Some(&st),
            true,
            Some(&rules),
            Ok("wlan0".to_string()),
            &roles,
        );
        assert_eq!(
            estado,
            ProteccionEstado::Degradado {
                registrado: "wlp4s0".to_string(),
                actual: "wlan0".to_string(),
            }
        );
        let mut llamadas = 0;
        let res = aplicar_decision_proteccion(&estado, || {
            llamadas += 1;
            true
        });
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("wlp4s0"));
        assert_eq!(llamadas, 0, "no debe borrar ni reemplazar con discrepancia");
    }

    #[test]
    fn upstream_actual_indeterminado_falla_de_forma_segura() {
        let roles = roles_nft_prueba();
        let st = estado_proxy_prueba("wlp4s0", "10.221.171.82");
        let estado = evaluar_proteccion_con(
            Some(&st),
            true,
            Some("tabla existente"),
            Err("ip route get fallo".to_string()),
            &roles,
        );
        match &estado {
            ProteccionEstado::Indeterminado { motivo } => {
                assert!(motivo.contains("wlp4s0"));
                assert!(motivo.contains("ip route get fallo"));
            }
            otro => panic!("esperaba indeterminado, obtenido {:?}", otro),
        }
        let mut llamadas = 0;
        assert!(aplicar_decision_proteccion(&estado, || {
            llamadas += 1;
            true
        })
        .is_err());
        assert_eq!(llamadas, 0);
    }

    #[test]
    fn upstream_se_detecta_por_ruta_al_socks5_no_por_ruta_por_defecto_tun() {
        let mut args_vistos: Vec<Vec<String>> = Vec::new();
        let res = ruta_upstream_para_ip_con("10.221.171.82", "tun0", |args| {
            args_vistos.push(args.iter().map(|s| s.to_string()).collect());
            if args.contains(&"1.1.1.1") {
                ruta_falsa("tun0")
            } else {
                ruta_falsa("wlp4s0")
            }
        })
        .unwrap();
        assert_eq!(res.iface, "wlp4s0");
        assert_eq!(res.gw, "192.168.1.1");
        assert_eq!(
            args_vistos,
            vec![vec![
                "-4".to_string(),
                "route".to_string(),
                "get".to_string(),
                "10.221.171.82".to_string()
            ]]
        );
        assert!(!args_vistos[0].iter().any(|a| a == "1.1.1.1"));
        assert!(parse_ruta_upstream("1.1.1.1 dev tun0 src 198.18.0.1\n", "tun0").is_err());
    }

    #[test]
    fn input_guard_exige_established_antes_del_descarte_por_origen() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        let establecido = "iifname \"wlan0\" ct state established,related counter accept";
        let descarte = "iifname \"wlan0\" ip saddr != 10.42.0.0/24 counter drop";
        let input = cadena_de(&rules, "input_guard");
        let pos_est = input.find(establecido).unwrap();
        let pos_desc = input.find(descarte).unwrap();
        assert!(pos_est < pos_desc);

        let mut lineas: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let i_est = lineas.iter().position(|l| l.trim() == establecido).unwrap();
        let i_desc = lineas.iter().rposition(|l| l.trim() == descarte).unwrap();
        lineas.swap(i_est, i_desc);
        let alterado = lineas.join("\n");
        assert!(validar_reglas_killswitch(&alterado, &spec).is_err());
    }

    #[test]
    fn forward_guard_valida_orden_de_reglas() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        let saddr = "iifname \"wlan0\" ip saddr != 10.42.0.0/24 counter drop";
        let aceptar = "iifname \"wlan0\" oifname \"tun0\" counter accept";
        assert!(rules.find(saddr).unwrap() < rules.find(aceptar).unwrap());
        let mut lineas: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let i_s = lineas.iter().position(|l| l.trim() == saddr).unwrap();
        let i_a = lineas.iter().position(|l| l.trim() == aceptar).unwrap();
        lineas.swap(i_s, i_a);
        assert!(validar_reglas_killswitch(&lineas.join("\n"), &spec).is_err());
    }

    #[test]
    fn upstream_no_aparece_en_reglas_de_clientes_de_cadenas_protegidas() {
        let spec = spec_prueba("wlan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert!(!input.contains("wlan0"));
        assert!(!forward.contains("wlan0"));

        let mut lineas: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let idx = lineas.iter().position(|l| l.trim() == "chain input_guard {").unwrap();
        lineas.insert(
            idx + 2,
            "        iifname \"wlan0\" counter drop".to_string(),
        );
        assert!(validar_reglas_killswitch(&lineas.join("\n"), &spec).is_err());

        let mut lineas2: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let idx2 = lineas2.iter().position(|l| l.trim() == "chain output_guard {").unwrap();
        lineas2.insert(
            idx2 + 2,
            "        oifname \"wlan0\" ip daddr 10.42.0.0/24 counter accept".to_string(),
        );
        assert!(validar_reglas_killswitch(&lineas2.join("\n"), &spec).is_err());
    }

    #[test]
    fn comparticion_sobre_upstream_se_rechaza_antes_de_efectos() {
        let st = estado_proxy_prueba("wlp4s0", "10.221.171.82");
        let mut efectos: Vec<&str> = Vec::new();
        let resultado: Result<(), String> = (|| {
            comprobar_upstream_para_comparticion_con(
                Some(&st),
                "wlp4s0",
                "tun0",
                |_| ruta_falsa("wlp4s0"),
            )?;
            efectos.push("nmcli connection up");
            efectos.push("sysctl -w net.ipv4.ip_forward=1");
            Ok(())
        })();
        let err = resultado.unwrap_err();
        assert!(err.contains("interfaz upstream"));
        assert!(efectos.is_empty());

        let err = comprobar_upstream_para_comparticion_con(
            Some(&st),
            "eth0",
            "tun0",
            |_| ruta_falsa("eth0"),
        )
        .unwrap_err();
        assert!(err.contains("wlp4s0"));
        assert!(err.contains("eth0"));

        let err = comprobar_upstream_para_comparticion_con(
            Some(&st),
            "eth0",
            "tun0",
            |_| Err("sin ruta".to_string()),
        )
        .unwrap_err();
        assert!(err.contains("indeterminado"));

        // La IP invalida del estado ya se rechaza antes de compartir.
        let st_malo = estado_proxy_prueba("wlp4s0", "no-es-ip");
        assert!(comprobar_upstream_para_comparticion_con(
            Some(&st_malo),
            "eth0",
            "tun0",
            |_| ruta_falsa("wlp4s0")
        )
        .is_err());
    }

    #[test]
    fn nft_no_se_reinstala_si_la_tabla_ya_cubre_las_interfaces() {
        let roles = roles_nft_prueba();
        let st = estado_proxy_prueba("wwan0", "10.221.171.82");
        let spec = construir_spec_killswitch(&roles, "wwan0", "10.221.171.82").unwrap();
        let rules = generar_reglas_nft(&spec);
        let estado = evaluar_proteccion_con(
            Some(&st),
            true,
            Some(&rules),
            Ok("wwan0".to_string()),
            &roles,
        );
        assert_eq!(estado, ProteccionEstado::Valido);
        let mut instalaciones = 0;
        aplicar_decision_proteccion(&estado, || {
            instalaciones += 1;
            true
        })
        .unwrap();
        assert_eq!(instalaciones, 0);

        let ausente = evaluar_proteccion_con(
            Some(&st),
            false,
            None,
            Ok("wwan0".to_string()),
            &roles,
        );
        assert_eq!(ausente, ProteccionEstado::Ausente);
        let mut instalaciones = 0;
        aplicar_decision_proteccion(&ausente, || {
            instalaciones += 1;
            true
        })
        .unwrap();
        assert_eq!(instalaciones, 1);
    }

    #[test]
    fn nft_nombres_invalidos_y_estado_incompleto_fallan_de_forma_segura() {
        assert!(construir_clientes_nft("wwan0", "wlan/0", "10.42.0.0/24", "eth0", "192.168.1.0/24").is_err());
        assert!(construir_clientes_nft("wwan 0", "wlan0", "10.42.0.0/24", "eth0", "192.168.1.0/24").is_err());
        assert!(construir_clientes_nft("wwan0", "wlan0", "no-cidr", "eth0", "192.168.1.0/24").is_err());
        assert!(construir_clientes_nft("wwan0", "wlan0", "10.42.0.0/24", "eth0", "192.168.1.0/33").is_err());

        let roles = roles_nft_prueba();
        assert_eq!(
            evaluar_proteccion_con(None, false, None, Ok("wwan0".to_string()), &roles),
            ProteccionEstado::Ausente
        );
        assert!(matches!(
            evaluar_proteccion_con(None, true, Some("x"), Ok("wwan0".to_string()), &roles),
            ProteccionEstado::Indeterminado { .. }
        ));
        let st_ip_mala = estado_proxy_prueba("wwan0", "no-ip");
        assert!(matches!(
            evaluar_proteccion_con(Some(&st_ip_mala), true, Some("x"), Ok("wwan0".to_string()), &roles),
            ProteccionEstado::Indeterminado { .. }
        ));
        let st_iface_mala = estado_proxy_prueba("wwan/0", "10.221.171.82");
        assert!(matches!(
            evaluar_proteccion_con(Some(&st_iface_mala), true, Some("x"), Ok("wwan0".to_string()), &roles),
            ProteccionEstado::Indeterminado { .. }
        ));
        let st_valido = estado_proxy_prueba("wwan0", "10.221.171.82");
        assert!(matches!(
            evaluar_proteccion_con(
                Some(&st_valido),
                true,
                Some("contenido ajeno"),
                Ok("wwan0".to_string()),
                &roles
            ),
            ProteccionEstado::Indeterminado { .. }
        ));
        let mut roles_malos = roles_nft_prueba();
        roles_malos.hotspot_iface = "wlan/0".to_string();
        assert!(construir_spec_killswitch(&roles_malos, "wwan0", "10.221.171.82").is_err());
    }

    fn token_prueba(c: char) -> String {
        std::iter::repeat(c).take(32).collect()
    }

    fn roles_owner_prueba() -> NftRoles {
        roles_nft_prueba()
    }

    fn registro_propietario_prueba(
        tabla: &str,
        state: EstadoInstalacionNft,
        token: char,
    ) -> NftOwnership {
        let roles = roles_owner_prueba();
        NftOwnership {
            schema: NFT_OWNER_SCHEMA,
            state,
            installation_id: "0123456789abcdef0123456789abcdef".to_string(),
            family: "inet".to_string(),
            table: tabla.to_string(),
            owner_chain: format!("{}{}", NFT_OWNER_CHAIN_PREFIX, token_prueba(token)),
            tun: roles.tun,
            upstream: "wwan0".to_string(),
            proxy_ip: "10.221.171.82".to_string(),
            proxy_port: 1080,
            hotspot_iface: roles.hotspot_iface,
            hotspot_network: roles.hotspot_network,
            ethernet_iface: roles.ethernet_iface,
            ethernet_network: roles.ethernet_network,
        }
    }

    fn reglas_para_registro(rec: &NftOwnership) -> String {
        let spec = rec.spec().unwrap();
        generar_reglas_nft_con_marca(&spec, Some(&rec.owner_chain)).unwrap()
    }

    #[derive(Default)]
    struct MockNftEstado {
        tables: Vec<(String, String)>,
        list_tables_err: Option<String>,
        list_table_err: Option<String>,
        apply_err: Option<String>,
        apply_installs: bool,
        delete_err: Option<String>,
        delete_keeps_table: bool,
        delete_after_err_list: bool,
        delete_hook: Option<Box<dyn Fn() + Send>>,
        delete_calls: usize,
        calls: Vec<String>,
    }

    struct MockNft {
        inner: std::sync::Mutex<MockNftEstado>,
    }

    impl MockNft {
        fn new() -> Self {
            Self {
                inner: std::sync::Mutex::new(MockNftEstado {
                    apply_installs: true,
                    ..Default::default()
                }),
            }
        }

        fn con_tabla(tabla: &str, reglas: &str) -> Self {
            let m = Self::new();
            m.inner
                .lock()
                .unwrap()
                .tables
                .push((tabla.to_string(), reglas.to_string()));
            m
        }

        fn tabla(&self, name: &str) -> Option<String> {
            self.inner
                .lock()
                .unwrap()
                .tables
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, r)| r.clone())
        }

        fn calls(&self) -> Vec<String> {
            self.inner.lock().unwrap().calls.clone()
        }
    }

    impl NftBackend for MockNft {
        fn list_tables(&self) -> Result<String, String> {
            let mut st = self.inner.lock().unwrap();
            st.calls.push("list_tables".to_string());
            if let Some(e) = &st.list_tables_err {
                return Err(e.clone());
            }
            Ok(st
                .tables
                .iter()
                .map(|(n, _)| format!("table inet {}", n))
                .collect::<Vec<_>>()
                .join("\n"))
        }

        fn list_table(&self, table: &str) -> Result<String, String> {
            let mut st = self.inner.lock().unwrap();
            st.calls.push(format!("list_table:{}", table));
            if let Some(e) = &st.list_table_err {
                return Err(e.clone());
            }
            st.tables
                .iter()
                .find(|(n, _)| n == table)
                .map(|(_, r)| r.clone())
                .ok_or_else(|| "tabla no encontrada".to_string())
        }

        fn apply_batch(&self, batch: &str) -> Result<(), String> {
            let mut st = self.inner.lock().unwrap();
            st.calls.push("apply_batch".to_string());
            if st.apply_installs {
                let name = batch
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .and_then(|l| l.split_whitespace().nth(2))
                    .unwrap_or("desconocida")
                    .to_string();
                st.tables.retain(|(n, _)| *n != name);
                st.tables.push((name, batch.to_string()));
            }
            if let Some(e) = &st.apply_err {
                return Err(e.clone());
            }
            Ok(())
        }

        fn delete_table(&self, table: &str) -> Result<(), String> {
            let mut st = self.inner.lock().unwrap();
            st.calls.push(format!("delete_table:{}", table));
            st.delete_calls += 1;
            if let Some(e) = &st.delete_err {
                return Err(e.clone());
            }
            if let Some(hook) = st.delete_hook.as_ref() {
                hook();
            }
            if !st.delete_keeps_table {
                st.tables.retain(|(n, _)| n != table);
            }
            if st.delete_after_err_list {
                st.list_tables_err = Some("fallo posterior de nft list tables".to_string());
            }
            Ok(())
        }
    }

    fn dir_propiedad_test(tag: &str) -> (PathBuf, PathBuf) {
        let base = dir_temporal_u1a2(tag);
        let dir = base.join("etc");
        (base, dir)
    }

    fn crear_dir_propiedad(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn escribir_registro_crudo(dir: &Path, contenido: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        crear_dir_propiedad(dir);
        let ruta = dir.join(NFT_OWNER_FILE);
        fs::write(&ruta, contenido).unwrap();
        fs::set_permissions(&ruta, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn preparar_propiedad(
        dir: &Path,
        uid: u32,
        mock: &MockNft,
        rec: &NftOwnership,
    ) -> String {
        let reglas = reglas_para_registro(rec);
        crear_registro_propietario_en(dir, uid, rec).unwrap();
        mock.inner
            .lock()
            .unwrap()
            .tables
            .push((rec.table.clone(), reglas.clone()));
        reglas
    }

    fn evaluar_existente(rec: &NftOwnership, reglas: &str) -> Result<PropiedadTabla, String> {
        evaluar_propiedad_tabla(
            &rec.table,
            &ExistenciaTabla::Existe {
                reglas: reglas.to_string(),
            },
            Ok(Some(rec.clone())),
        )
    }

    fn no_autoriza_retirada(rec: &NftOwnership, reglas: &str) -> bool {
        match evaluar_existente(rec, reglas) {
            Ok(PropiedadTabla::Propia(_)) => false,
            Ok(_) | Err(_) => true,
        }
    }

    fn reemplazar_linea_en_cadena(reglas: &str, cadena: &str, vieja: &str, nueva: &str) -> String {
        let ini = reglas.find(&format!("chain {} {{", cadena)).unwrap();
        let fin = reglas[ini..].find("\n    }\n").unwrap() + ini + 7;
        let bloque = &reglas[ini..fin];
        let mut cambiado = false;
        let nuevo: String = bloque
            .lines()
            .map(|l| {
                if !cambiado && l.trim() == vieja {
                    cambiado = true;
                    nueva.to_string()
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(cambiado, "no se encontro la linea a reemplazar");
        format!("{}{}{}", &reglas[..ini], nuevo, &reglas[fin..])
    }

    fn insertar_en_cadena(reglas: &str, cadena: &str, nueva: &str) -> String {
        let ini = reglas.find(&format!("chain {} {{", cadena)).unwrap();
        let fin = reglas[ini..].find("\n    }\n").unwrap() + ini + 6;
        format!("{}\n{}\n{}", &reglas[..fin], nueva, &reglas[fin..])
    }

    fn intercambiar_lineas_en_cadena(reglas: &str, cadena: &str, a: &str, b: &str) -> String {
        let ini = reglas.find(&format!("chain {} {{", cadena)).unwrap();
        let fin = reglas[ini..].find("\n    }\n").unwrap() + ini + 7;
        let mut lineas: Vec<String> = reglas[ini..fin].lines().map(|l| l.to_string()).collect();
        let ia = lineas.iter().position(|l| l.trim() == a).unwrap();
        let ib = lineas.iter().position(|l| l.trim() == b).unwrap();
        lineas.swap(ia, ib);
        format!(
            "{}{}{}",
            &reglas[..ini],
            lineas.join("\n"),
            &reglas[fin..]
        )
    }

    #[test]
    fn registro_propiedad_parsea_serializa_y_rechaza_invalidos() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let texto = serializar_registro_propietario(&rec);
        let parsed = parse_registro_propietario(&texto).unwrap();
        assert_eq!(parsed, rec);

        let mut malos = vec![
            String::new(),
            texto.replace("schema=2", "schema=1"),
            texto.replace("state=owned", "state=unknown"),
            texto.replace(
                "installation_id=0123456789abcdef0123456789abcdef",
                "installation_id=XYZ",
            ),
            texto.replace("family=inet", "family=ip"),
            texto.replace("table=p51_proxy_guard", "table=tabla/mala"),
            texto.replace("proxy_port=1080", "proxy_port=0"),
            texto.replace("upstream=wwan0", "upstream=tun0"),
            texto.replace("hotspot_network=10.42.0.0/24", "hotspot_network=no-cidr"),
            format!("{}table=otra\n", texto),
            texto.replace("state=owned\n", ""),
            format!("{}extra=1\n", texto),
        ];
        let sin_owner = texto
            .lines()
            .filter(|l| !l.starts_with("owner_chain="))
            .collect::<Vec<_>>()
            .join("\n");
        malos.push(sin_owner);
        for malo in malos {
            assert!(parse_registro_propietario(&malo).is_err(), "acepto {:?}", malo);
        }
        assert!(parse_registro_propietario(&texto.replace("schema=2", "schema=1"))
            .unwrap_err()
            .contains("conserva"));
    }

    #[test]
    fn registro_propiedad_persistente_es_atomico_privado_y_condicional() {
        use std::os::unix::fs::MetadataExt;
        let (base, dir) = dir_propiedad_test("propiedad-persistente");
        let uid = uid_prueba();
        let rec1 = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
        let rec2 = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'b');
        assert!(leer_registro_propietario_en(&dir, uid).unwrap().is_none());
        crear_registro_propietario_en(&dir, uid, &rec1).unwrap();
        let ruta = dir.join(NFT_OWNER_FILE);
        let meta = fs::symlink_metadata(&ruta).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.nlink(), 1);
        assert_eq!(fs::symlink_metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec1.clone()));

        assert!(crear_registro_propietario_en(&dir, uid, &rec2).is_err());
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec1.clone()));

        assert!(actualizar_registro_propietario_en(&dir, uid, &rec2, &rec1).is_err());
        actualizar_registro_propietario_en(&dir, uid, &rec1, &rec2).unwrap();
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec2.clone()));

        assert!(eliminar_registro_propietario_en(&dir, uid, &rec1).is_err());
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec2.clone()));
        eliminar_registro_propietario_en(&dir, uid, &rec2).unwrap();
        assert!(!ruta.exists());
        assert!(eliminar_registro_propietario_en(&dir, uid, &rec2).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_rechaza_symlink_permisos_inseguros_y_contenido_invalido() {
        use std::os::unix::fs::PermissionsExt;
        let base = dir_temporal_u1a2("propiedad-inseguro");
        let dir = base.join("etc");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');

        crear_dir_propiedad(&dir);
        let victima = base.join("victima");
        fs::write(&victima, b"no tocar").unwrap();
        fs::set_permissions(&victima, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&victima, dir.join(NFT_OWNER_FILE)).unwrap();
        assert!(leer_registro_propietario_en(&dir, uid).is_err());
        assert!(crear_registro_propietario_en(&dir, uid, &rec).is_err());
        assert!(eliminar_registro_propietario_en(&dir, uid, &rec).is_err());
        assert_eq!(fs::read(&victima).unwrap(), b"no tocar");
        fs::remove_file(dir.join(NFT_OWNER_FILE)).unwrap();

        escribir_registro_crudo(&dir, serializar_registro_propietario(&rec).as_bytes());
        fs::set_permissions(dir.join(NFT_OWNER_FILE), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(leer_registro_propietario_en(&dir, uid).is_err());
        assert!(crear_registro_propietario_en(&dir, uid, &rec).is_err());
        fs::set_permissions(dir.join(NFT_OWNER_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(dir.join(NFT_OWNER_FILE), b"contenido invalido\n").unwrap();
        assert!(leer_registro_propietario_en(&dir, uid).is_err());
        assert!(crear_registro_propietario_en(&dir, uid, &rec).is_err());
        assert_eq!(fs::read(dir.join(NFT_OWNER_FILE)).unwrap(), b"contenido invalido\n");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_fallo_fsync_archivo_no_declara_persistencia() {
        let (base, dir) = dir_propiedad_test("fsync-archivo");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
        let err = escribir_registro_propietario_con(
            &dir,
            uid,
            &rec,
            &|_| Err(io::Error::new(io::ErrorKind::Other, "fallo fsync archivo")),
            &|_| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("no se declara persistencia"));
        assert!(leer_contenido_registro_propietario_en(&dir, uid).unwrap().is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_fallo_fsync_directorio_informa_estado_ambiguo() {
        let (base, dir) = dir_propiedad_test("fsync-dir");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
        let err = escribir_registro_propietario_con(
            &dir,
            uid,
            &rec,
            &|_| Ok(()),
            &|_| Err(io::Error::new(io::ErrorKind::Other, "fallo fsync dir")),
        )
        .unwrap_err();
        assert!(err.contains("ambiguo"));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_update_fallido_conserva_preparing() {
        let (base, dir) = dir_propiedad_test("update-preparing");
        let uid = uid_prueba();
        let prep = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
        let owned = prep.con_estado(EstadoInstalacionNft::Owned);
        crear_registro_propietario_en(&dir, uid, &prep).unwrap();
        let err = escribir_registro_propietario_con(
            &dir,
            uid,
            &owned,
            &|_| Err(io::Error::new(io::ErrorKind::Other, "fallo fsync")),
            &|_| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("no se declara persistencia"));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(prep));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn propiedad_tabla_valida_marca_especificacion_y_reglas_completas() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'c');
        let reglas = reglas_para_registro(&rec);
        assert!(reglas.contains(&format!("chain {} {{", rec.owner_chain)));
        assert_eq!(
            evaluar_existente(&rec, &reglas).unwrap(),
            PropiedadTabla::Propia(rec.clone())
        );
        assert!(matches!(
            evaluar_propiedad_tabla(
                &rec.table,
                &ExistenciaTabla::Existe { reglas: reglas.clone() },
                Ok(None)
            )
            .unwrap(),
            PropiedadTabla::Ajena { .. }
        ));
        let mut otro = rec.clone();
        otro.installation_id = "fedcba9876543210fedcba9876543210".to_string();
        assert_eq!(
            evaluar_existente(&otro, &reglas).unwrap(),
            PropiedadTabla::Propia(otro)
        );
        let mut rec_otra_tabla = rec.clone();
        rec_otra_tabla.table = "otra".to_string();
        assert!(matches!(
            evaluar_propiedad_tabla(
                &rec.table,
                &ExistenciaTabla::Existe { reglas: reglas.clone() },
                Ok(Some(rec_otra_tabla))
            )
            .unwrap(),
            PropiedadTabla::Ajena { .. }
        ));
        assert!(generar_reglas_nft_con_marca(&rec.spec().unwrap(), Some("marca-invalida")).is_err());
    }

    #[test]
    fn propiedad_tabla_rechaza_marca_ausente_o_con_reglas() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'd');
        let sin_marca = generar_reglas_nft(&rec.spec().unwrap());
        assert!(no_autoriza_retirada(&rec, &sin_marca));

        let reglas = reglas_para_registro(&rec);
        let con_reglas = reglas.replace(
            &format!("    chain {} {{\n    }}\n", rec.owner_chain),
            &format!("    chain {} {{\n        counter accept\n    }}\n", rec.owner_chain),
        );
        assert_ne!(reglas, con_reglas);
        assert!(no_autoriza_retirada(&rec, &con_reglas));
    }

    #[test]
    fn propiedad_tabla_rechaza_cadenas_funcionales_modificadas_o_desordenadas() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'e');
        let reglas = reglas_para_registro(&rec);

        let output_malo = reemplazar_linea_en_cadena(
            &reglas,
            "output_guard",
            "oifname \"lo\" counter accept",
            "oifname \"lo\" counter drop",
        );
        assert!(no_autoriza_retirada(&rec, &output_malo));

        let forward_malo = reemplazar_linea_en_cadena(
            &reglas,
            "forward_guard",
            "iifname \"wlan0\" oifname \"tun0\" counter accept",
            "iifname \"wlan0\" oifname \"tun0\" counter drop",
        );
        assert!(no_autoriza_retirada(&rec, &forward_malo));

        let input_malo = reemplazar_linea_en_cadena(
            &reglas,
            "input_guard",
            "iifname \"wlan0\" icmp type echo-request counter accept",
            "iifname \"wlan0\" icmp type echo-request counter drop",
        );
        assert!(no_autoriza_retirada(&rec, &input_malo));

        let orden_malo = intercambiar_lineas_en_cadena(
            &reglas,
            "input_guard",
            "iifname \"wlan0\" ct state established,related counter accept",
            "iifname \"wlan0\" ip saddr != 10.42.0.0/24 counter drop",
        );
        assert!(no_autoriza_retirada(&rec, &orden_malo));

        let extra_en_cadena = insertar_en_cadena(
            &reglas,
            "output_guard",
            "        ip daddr 8.8.8.8 counter accept",
        );
        assert!(no_autoriza_retirada(&rec, &extra_en_cadena));
    }

    #[test]
    fn propiedad_tabla_rechaza_reglas_de_cliente_sobre_upstream_y_cadenas_desconocidas() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'f');
        let reglas = reglas_para_registro(&rec);
        let con_upstream = insertar_en_cadena(
            &reglas,
            "input_guard",
            "        iifname \"wwan0\" counter drop",
        );
        assert!(no_autoriza_retirada(&rec, &con_upstream));

        let con_cadena_extra = reglas.replace(
            "    chain input_guard {",
            "    chain desconocida {\n    }\n    chain input_guard {",
        );
        assert_ne!(reglas, con_cadena_extra);
        assert!(no_autoriza_retirada(&rec, &con_cadena_extra));

        let con_cadena_duplicada = reglas.replace(
            "    chain input_guard {",
            "    chain output_guard {\n    }\n    chain input_guard {",
        );
        assert!(no_autoriza_retirada(&rec, &con_cadena_duplicada));
    }

    #[test]
    fn existencia_nft_distingue_ausente_indeterminada_y_presente() {
        let mock = MockNft::new();
        assert_eq!(
            consultar_existencia_tabla_con(&mock, "p51_proxy_guard"),
            ExistenciaTabla::Ausente
        );
        let mock = MockNft::new();
        mock.inner.lock().unwrap().list_tables_err = Some("permiso denegado".to_string());
        match consultar_existencia_tabla_con(&mock, "p51_proxy_guard") {
            ExistenciaTabla::Indeterminada { motivo } => assert!(motivo.contains("permiso denegado")),
            otro => panic!("esperaba indeterminada, obtenido {:?}", otro),
        }
        let mock = MockNft::new();
        mock.inner.lock().unwrap().list_tables_err = Some("salida rara".to_string());
        assert!(matches!(
            consultar_existencia_tabla_con(&mock, "p51_proxy_guard"),
            ExistenciaTabla::Indeterminada { .. }
        ));

        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        mock.inner.lock().unwrap().list_table_err = Some("fallo lectura".to_string());
        match consultar_existencia_tabla_con(&mock, "p51_proxy_guard") {
            ExistenciaTabla::Indeterminada { motivo } => assert!(motivo.contains("fallo lectura")),
            otro => panic!("esperaba indeterminada, obtenido {:?}", otro),
        }
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        assert!(matches!(
            consultar_existencia_tabla_con(&mock, "p51_proxy_guard"),
            ExistenciaTabla::Existe { .. }
        ));
    }

    #[test]
    fn retirada_rechaza_tabla_ajena_sin_registro_sin_delete() {
        let (base, dir) = dir_propiedad_test("retirada-ajena");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("no se puede demostrar"));
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retirada_rechaza_registro_corrupto_o_identificador_invalido() {
        let (base, dir) = dir_propiedad_test("retirada-corrupta");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let reglas = reglas_para_registro(&rec);
        escribir_registro_crudo(&dir, b"registro corrupto\n");
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        assert!(quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).is_err());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(fs::read(dir.join(NFT_OWNER_FILE)).unwrap(), b"registro corrupto\n");

        escribir_registro_crudo(
            &dir,
            serializar_registro_propietario(&rec)
                .replace(
                    "installation_id=0123456789abcdef0123456789abcdef",
                    "installation_id=invalido",
                )
                .as_bytes(),
        );
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        assert!(quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).is_err());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert!(fs::read(dir.join(NFT_OWNER_FILE))
            .unwrap()
            .windows(8)
            .any(|w| w == b"invalido"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retirada_nunca_elimina_tabla_con_marca_o_reglas_no_verificables() {
        let casos: Vec<(&str, Box<dyn Fn(&str, &NftOwnership) -> String>)> = vec![
            (
                "marca-ausente",
                Box::new(|_: &str, rec: &NftOwnership| generar_reglas_nft(&rec.spec().unwrap())),
            ),
            (
                "marca-con-reglas",
                Box::new(|reglas: &str, rec: &NftOwnership| {
                    reglas.replace(
                        &format!("    chain {} {{\n    }}\n", rec.owner_chain),
                        &format!("    chain {} {{\n        counter accept\n    }}\n", rec.owner_chain),
                    )
                }),
            ),
            (
                "output-modificado",
                Box::new(|reglas: &str, _: &NftOwnership| {
                    reemplazar_linea_en_cadena(
                        reglas,
                        "output_guard",
                        "oifname \"lo\" counter accept",
                        "oifname \"lo\" counter drop",
                    )
                }),
            ),
            (
                "forward-modificado",
                Box::new(|reglas: &str, _: &NftOwnership| {
                    reemplazar_linea_en_cadena(
                        reglas,
                        "forward_guard",
                        "iifname \"wlan0\" oifname \"tun0\" counter accept",
                        "iifname \"wlan0\" oifname \"tun0\" counter drop",
                    )
                }),
            ),
            (
                "input-modificado",
                Box::new(|reglas: &str, _: &NftOwnership| {
                    reemplazar_linea_en_cadena(
                        reglas,
                        "input_guard",
                        "iifname \"wlan0\" icmp type echo-request counter accept",
                        "iifname \"wlan0\" icmp type echo-request counter drop",
                    )
                }),
            ),
            (
                "cliente-upstream",
                Box::new(|reglas: &str, _: &NftOwnership| {
                    insertar_en_cadena(
                        reglas,
                        "input_guard",
                        "        iifname \"wwan0\" counter drop",
                    )
                }),
            ),
            (
                "cadena-desconocida",
                Box::new(|reglas: &str, _: &NftOwnership| {
                    reglas.replace(
                        "    chain input_guard {",
                        "    chain desconocida {\n    }\n    chain input_guard {",
                    )
                }),
            ),
            (
                "orden-incompatible",
                Box::new(|reglas: &str, _: &NftOwnership| {
                    intercambiar_lineas_en_cadena(
                        reglas,
                        "input_guard",
                        "iifname \"wlan0\" ct state established,related counter accept",
                        "iifname \"wlan0\" ip saddr != 10.42.0.0/24 counter drop",
                    )
                }),
            ),
        ];
        for (idx, (nombre, mutar)) in casos.into_iter().enumerate() {
            let (base, dir) = dir_propiedad_test(&format!("retirada-caso-{}", idx));
            let uid = uid_prueba();
            let rec = registro_propietario_prueba(
                "p51_proxy_guard",
                EstadoInstalacionNft::Owned,
                'a',
            );
            let reglas = reglas_para_registro(&rec);
            let mutadas = mutar(&reglas, &rec);
            assert_ne!(reglas, mutadas, "el caso {} no modifico las reglas", nombre);
            crear_registro_propietario_en(&dir, uid, &rec).unwrap();
            let mock = MockNft::con_tabla("p51_proxy_guard", &mutadas);
            let res = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid);
            assert!(res.is_err(), "el caso {} no fue rechazado", nombre);
            assert_eq!(mock.inner.lock().unwrap().delete_calls, 0, "el caso {} ejecuto delete", nombre);
            assert_eq!(mock.tabla("p51_proxy_guard"), Some(mutadas));
            assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn retirada_propia_integra_y_preparing_verificada_autoriza_retirada() {
        for state in [EstadoInstalacionNft::Owned, EstadoInstalacionNft::Preparing] {
            let (base, dir) = dir_propiedad_test("retirada-propia");
            let uid = uid_prueba();
            let rec = registro_propietario_prueba("p51_proxy_guard", state, 'b');
            let mock = MockNft::new();
            let _ = preparar_propiedad(&dir, uid, &mock, &rec);
            quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap();
            assert_eq!(mock.inner.lock().unwrap().delete_calls, 1);
            assert!(mock.tabla("p51_proxy_guard").is_none());
            assert!(leer_registro_propietario_en(&dir, uid).unwrap().is_none());
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn retirada_preparing_con_tabla_incompatible_no_elimina() {
        let (base, dir) = dir_propiedad_test("preparing-incompatible");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'b');
        let reglas = reglas_para_registro(&rec);
        let malas = reemplazar_linea_en_cadena(
            &reglas,
            "input_guard",
            "iifname \"wlan0\" icmp type echo-request counter accept",
            "iifname \"wlan0\" icmp type echo-request counter drop",
        );
        crear_registro_propietario_en(&dir, uid, &rec).unwrap();
        let mock = MockNft::con_tabla("p51_proxy_guard", &malas);
        assert!(quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).is_err());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(malas));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retirada_tabla_ausente_y_registro_propio_exacto_limpia_registro_sin_delete() {
        let (base, dir) = dir_propiedad_test("ausente-registro");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'c');
        crear_registro_propietario_en(&dir, uid, &rec).unwrap();
        let mock = MockNft::new();
        quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap();
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert!(leer_registro_propietario_en(&dir, uid).unwrap().is_none());

        escribir_registro_crudo(&dir, b"corrupto\n");
        let mock = MockNft::new();
        assert!(quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).is_err());
        assert_eq!(fs::read(dir.join(NFT_OWNER_FILE)).unwrap(), b"corrupto\n");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retirada_fallos_delete_o_verificacion_posterior_conservan_registro() {
        // nft delete falla
        let (base, dir) = dir_propiedad_test("delete-falla");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'd');
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().delete_err = Some("fallo delete".to_string());
        assert!(quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).is_err());
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec.clone()));
        assert!(mock.tabla("p51_proxy_guard").is_some());
        let _ = fs::remove_dir_all(&base);

        // nft delete "funciona" pero la tabla persiste
        let (base, dir) = dir_propiedad_test("delete-persiste");
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().delete_keeps_table = true;
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("sigue presente"));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec.clone()));
        assert!(mock.tabla("p51_proxy_guard").is_some());
        let _ = fs::remove_dir_all(&base);

        // nft delete funciona pero consulta posterior falla
        let (base, dir) = dir_propiedad_test("delete-post-falla");
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().delete_after_err_list = true;
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("no se pudo confirmar la ausencia"));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retirada_no_borra_registro_nuevo_si_cambia_antes_de_eliminarlo() {
        let (base, dir) = dir_propiedad_test("registro-cambia");
        let uid = uid_prueba();
        let rec_a = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'e');
        let rec_b = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'f');
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec_a);
        let dir_hook = dir.clone();
        let rec_a_hook = rec_a.clone();
        let rec_b_hook = rec_b.clone();
        mock.inner.lock().unwrap().delete_hook = Some(Box::new(move || {
            actualizar_registro_propietario_en(
                &dir_hook,
                uid_prueba(),
                &rec_a_hook,
                &rec_b_hook,
            )
            .unwrap();
        }));
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("cambio antes de eliminarlo"));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec_b));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retirada_error_nft_indeterminado_no_elimina_ni_toca_registro() {
        let (base, dir) = dir_propiedad_test("indeterminada");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '1');
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().list_tables_err = Some("sin permisos".to_string());
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("indeterminada"));
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn preflight_fallido_no_detiene_hotspot_ethernet_ni_toca_estado() {
        let mut efectos = Vec::new();
        let ok = ejecutar_si_preflight_ok(
            "desactivar proxy",
            || Err("tabla ajena".to_string()),
            || {
                efectos.push("desactivar_hotspot");
                efectos.push("desactivar_ethernet");
                efectos.push("detener_tun2socks");
                efectos.push("eliminar_yaml");
                efectos.push("eliminar_pidfile");
                efectos.push("eliminar_state");
                efectos.push("rutas");
                efectos.push("dns");
                efectos.push("tun");
                efectos.push("nft_delete");
                true
            },
        );
        assert!(!ok);
        assert!(efectos.is_empty());
    }

    #[test]
    fn activacion_con_tabla_desconocida_no_limpia_ni_inicia_sesion() {
        let (base, dir) = dir_propiedad_test("activacion-ajena");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '2');
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        let mut efectos = Vec::new();
        let res = ejecutar_si_preflight_ok(
            "activar proxy",
            || preflight_activacion_killswitch_con("p51_proxy_guard", &dir, uid, &mock),
            || {
                efectos.push("limpieza");
                efectos.push("nueva_sesion");
                true
            },
        );
        assert!(!res);
        assert!(efectos.is_empty());
        assert!(mock.calls().iter().all(|c| c.starts_with("list_")));
        assert!(mock.tabla("p51_proxy_guard").is_some());

        let mock_ausente = MockNft::new();
        assert_eq!(
            preflight_activacion_killswitch_con("p51_proxy_guard", &dir, uid, &mock_ausente).unwrap(),
            PropiedadTabla::Ausente { registro: None }
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn abortar_activacion_con_preflight_fallido_conserva_proceso_y_archivos() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "while :; do sleep 1; done"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let base = dir_temporal_u1a2("abortar-preflight");
        let yaml = base.join("proxy-manager-1.yaml");
        let pidfile = base.join("proxy-toggle.pid");
        fs::write(&yaml, b"device: \"tun0\"\n").unwrap();
        fs::write(&pidfile, b"1 1\n").unwrap();
        let mut efectos = 0;
        let res = ejecutar_si_preflight_ok(
            "abortar activacion",
            || Err("registro corrupto".to_string()),
            || {
                efectos += 1;
                let _ = fs::remove_file(&yaml);
                let _ = fs::remove_file(&pidfile);
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                false
            },
        );
        assert!(!res);
        assert_eq!(efectos, 0);
        assert!(yaml.exists());
        assert!(pidfile.exists());
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
        matar_y_esperar(&mut child);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn instalacion_transaccional_completa_preparing_a_owned() {
        let (base, dir) = dir_propiedad_test("instalar-ok");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let spec = construir_spec_killswitch(&roles, "wwan0", "10.221.171.82").unwrap();
        let mock = MockNft::new();
        let rec = instalar_killswitch_con(
            &mock,
            &spec,
            &roles,
            &dir,
            uid,
            || Ok("0123456789abcdef0123456789abcdef".to_string()),
            || Ok(token_prueba('a')),
        )
        .unwrap();
        assert_eq!(rec.state, EstadoInstalacionNft::Owned);
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec.clone()));
        let reglas = mock.tabla("p51_proxy_guard").unwrap();
        validar_reglas_killswitch(&reglas, &spec).unwrap();
        match evaluar_propiedad_tabla(
            "p51_proxy_guard",
            &ExistenciaTabla::Existe { reglas },
            Ok(Some(rec)),
        )
        .unwrap()
        {
            PropiedadTabla::Propia(rec_final) => {
                assert_eq!(rec_final.state, EstadoInstalacionNft::Owned)
            }
            otro => panic!("esperaba propiedad propia, obtenido {:?}", otro),
        }
        let calls = mock.calls();
        assert_eq!(calls.first().map(String::as_str), Some("list_tables"));
        assert!(calls.iter().any(|c| c == "apply_batch"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn instalacion_rollback_elimina_preparing_solo_si_tabla_ausente() {
        let (base, dir) = dir_propiedad_test("instalar-batch-falla");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let spec = construir_spec_killswitch(&roles, "wwan0", "10.221.171.82").unwrap();
        let mock = MockNft::new();
        mock.inner.lock().unwrap().apply_installs = false;
        mock.inner.lock().unwrap().apply_err = Some("fallo batch".to_string());
        assert!(instalar_killswitch_con(
            &mock,
            &spec,
            &roles,
            &dir,
            uid,
            || Ok("0123456789abcdef0123456789abcdef".to_string()),
            || Ok(token_prueba('b')),
        )
        .is_err());
        assert!(leer_registro_propietario_en(&dir, uid).unwrap().is_none());
        let _ = fs::remove_dir_all(&base);

        let (base, dir) = dir_propiedad_test("instalar-creada-error");
        let mock = MockNft::new();
        mock.inner.lock().unwrap().apply_err = Some("error tras crear".to_string());
        assert!(instalar_killswitch_con(
            &mock,
            &spec,
            &roles,
            &dir,
            uid,
            || Ok("0123456789abcdef0123456789abcdef".to_string()),
            || Ok(token_prueba('c')),
        )
        .is_err());
        let rec = leer_registro_propietario_en(&dir, uid).unwrap().unwrap();
        assert_eq!(rec.state, EstadoInstalacionNft::Preparing);
        assert!(mock.tabla("p51_proxy_guard").is_some());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn instalacion_rechaza_tabla_existente_o_consulta_indeterminada() {
        let (base, dir) = dir_propiedad_test("instalar-conflicto");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let spec = construir_spec_killswitch(&roles, "wwan0", "10.221.171.82").unwrap();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'd');
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        let err = instalar_killswitch_con(
            &mock,
            &spec,
            &roles,
            &dir,
            uid,
            || Ok("0123456789abcdef0123456789abcdef".to_string()),
            || Ok(token_prueba('e')),
        )
        .unwrap_err();
        assert!(err.contains("ya existe"));
        assert!(!mock.calls().iter().any(|c| c == "apply_batch"));

        let mock = MockNft::new();
        mock.inner.lock().unwrap().list_tables_err = Some("nft caido".to_string());
        let err = instalar_killswitch_con(
            &mock,
            &spec,
            &roles,
            &dir,
            uid,
            || Ok("0123456789abcdef0123456789abcdef".to_string()),
            || Ok(token_prueba('e')),
        )
        .unwrap_err();
        assert!(err.contains("no se pudo confirmar"));
        assert!(leer_registro_propietario_en(&dir, uid).unwrap().is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn instalacion_rechaza_marca_distinta_sin_modificar_tabla() {
        let (base, dir) = dir_propiedad_test("instalar-marca-distinta");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let spec = construir_spec_killswitch(&roles, "wwan0", "10.221.171.82").unwrap();
        // El mock aplica un batch que deja una tabla con marca ajena.
        struct MockMarcaAjena {
            inner: MockNft,
            tabla: std::sync::Mutex<String>,
        }
        impl NftBackend for MockMarcaAjena {
            fn list_tables(&self) -> Result<String, String> {
                self.inner.list_tables()
            }
            fn list_table(&self, t: &str) -> Result<String, String> {
                self.inner.list_table(t)
            }
            fn apply_batch(&self, _batch: &str) -> Result<(), String> {
                let reglas = "table inet p51_proxy_guard {\n    chain owner_ajeno {\n    }\n}\n";
                *self.tabla.lock().unwrap() = reglas.to_string();
                self.inner
                    .inner
                    .lock()
                    .unwrap()
                    .tables
                    .push(("p51_proxy_guard".to_string(), reglas.to_string()));
                Ok(())
            }
            fn delete_table(&self, t: &str) -> Result<(), String> {
                self.inner.delete_table(t)
            }
        }
        let m = MockMarcaAjena {
            inner: MockNft::new(),
            tabla: std::sync::Mutex::new(String::new()),
        };
        let err = instalar_killswitch_con(
            &m,
            &spec,
            &roles,
            &dir,
            uid,
            || Ok("0123456789abcdef0123456789abcdef".to_string()),
            || Ok(token_prueba('f')),
        )
        .unwrap_err();
        assert!(err.contains("marca") || err.contains("propiedad") || err.contains("cadenas"));
        let rec = leer_registro_propietario_en(&dir, uid).unwrap().unwrap();
        assert_eq!(rec.state, EstadoInstalacionNft::Preparing);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auditoria_no_existe_ruta_alternativa_de_borrado_sin_propiedad() {
        let main_src = include_str!("main.rs");
        let sin_tests = main_src.split("#[cfg(test)]").next().unwrap();
        assert!(!sin_tests.contains("fn killswitch_table_existe"));
        assert!(!sin_tests.contains("fn tabla_nft_existe"));
        assert!(!sin_tests.contains("aplicar_decision_retirada"));
        assert_eq!(sin_tests.matches("Command::new(\"nft\")").count(), 2);
        assert_eq!(sin_tests.matches("\"delete\", \"table\"").count(), 1);
        assert!(!sin_tests.contains("delete table inet"));
    }

}
