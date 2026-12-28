#!/usr/bin/env rust
// Gestor unificado SOCKS5 + tun2socks + hotspot Wi-Fi / Ethernet para Fedora/Linux.
// Traduccion a Rust de proxy-manager-v2.sh con correcciones.

use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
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

const TUN: &str = "tun0";
const METRIC: u32 = 1;
const TUN_ADDRESS: &str = "198.18.0.1/15";

const HOTSPOT_CONN: &str = "Proxy-Hotspot";
const HOTSPOT_IFACE: &str = "wlp4s0";
const HOTSPOT_SSID: &str = "P51-Proxy";
const HOTSPOT_NETWORK: &str = "10.42.0.0/24";

const ETHERNET_CONN: &str = "Proxy-Ethernet";
const ETHERNET_IFACE: &str = "enp0s25";
const ETHERNET_ADDRESS: &str = "192.168.1.2/24";
const ETHERNET_NETWORK: &str = "192.168.1.0/24";
const ETHERNET_DHCP_RANGE: &str = "192.168.1.117,192.168.1.254";

const STATE: &str = "/run/proxy-toggle.state";
const PIDFILE: &str = "/run/proxy-toggle.pid";
const LOG: &str = "/tmp/proxy-toggle.log";
const SAVED_IP: &str = "/etc/proxy-toggle-ip";
const HOTSPOT_STATE: &str = "/run/proxy-hotspot-toggle.state";
const ETHERNET_STATE: &str = "/run/proxy-ethernet-toggle.state";
const KILLSWITCH_TABLE: &str = "p51_proxy_guard";
const LOCKFILE: &str = "/run/lock/proxy-manager.lock";
const TUN2SOCKS_DEFAULT: &str = "/usr/local/bin/tun2socks";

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
    }
}

struct ProxyState {
    ip: String,
    upstream_iface: String,
    upstream_gw: String,
    ipv6: String,
    route_added: String,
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
            _ => {}
        }
    }
}

fn save_config(cfg: &Config) -> io::Result<()> {
    let content = format!(
        "proxy_ip={}\nproxy_port={}\nproxy_user={}\nproxy_pass={}\nethernet_iface={}\nhotspot_iface={}\n",
        cfg.proxy_ip,
        cfg.proxy_port,
        percent_encode(&cfg.proxy_user),
        percent_encode(&cfg.proxy_pass),
        cfg.ethernet_iface,
        cfg.hotspot_iface,
    );
    write_private(CONFIG_FILE, &content)
}

fn actualizar_proxy(cfg: &mut Config) {
    if !cfg.proxy_user.is_empty() {
        cfg.socks = format!(
            "socks5://{}:{}@{}:{}",
            percent_encode(&cfg.proxy_user),
            percent_encode(&cfg.proxy_pass),
            cfg.proxy_ip,
            cfg.proxy_port
        );
    } else {
        cfg.socks = format!("socks5://{}:{}", cfg.proxy_ip, cfg.proxy_port);
    }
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
    Some(ProxyState {
        ip,
        upstream_iface: iface,
        upstream_gw: gw,
        ipv6,
        route_added,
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

fn pidfile_matches_process(cfg: &Config) -> bool {
    let content = match fs::read_to_string(PIDFILE) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut it = content.split_whitespace();
    let pid_s = match it.next() {
        Some(s) => s,
        None => return false,
    };
    let saved_start = it.next().unwrap_or("");
    let pid: i32 = match pid_s.parse() {
        Ok(p) if p > 0 => p,
        _ => return false,
    };
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    let exe = match fs::read_link(format!("/proc/{}/exe", pid)) {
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
    let cmdline = match fs::read(format!("/proc/{}/cmdline", pid)) {
        Ok(b) => String::from_utf8_lossy(&b).replace('\0', " "),
        Err(_) => return false,
    };
    if !cmdline.contains(&format!("--device {}", TUN)) || !cmdline.contains("--proxy") {
        return false;
    }
    if !saved_start.is_empty() {
        match proc_start_ticks(pid) {
            Some(actual) if actual == saved_start => {}
            _ => return false,
        }
    }
    true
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
    pidfile_matches_process(cfg) && iface_is_up(TUN)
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
    token_after(line, "dev") == Some(TUN)
}

fn killswitch_table_existe() -> bool {
    ok_cmd("nft", &["list", "table", "inet", KILLSWITCH_TABLE])
}

fn killswitch_activo() -> bool {
    let o = Command::new("nft")
        .args(["list", "table", "inet", KILLSWITCH_TABLE])
        .output();
    let rules = match o {
        Ok(o) => out_text(o),
        Err(_) => return false,
    };
    let eth = ethernet_iface();
    rules.contains("chain output_guard")
        && rules.contains("chain forward_guard")
        && rules.contains("meta nfproto ipv6")
        && rules.contains(&format!("oifname \"{}\"", TUN))
        && rules.contains(&format!("iifname \"{}\"", eth))
        && rules.contains(ETHERNET_NETWORK)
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
    connection_activa(HOTSPOT_CONN)
}

fn hotspot_en_interfaz_correcta() -> bool {
    connection_en_interfaz(HOTSPOT_CONN, &hotspot_iface())
}

fn ethernet_activo() -> bool {
    connection_activa(ETHERNET_CONN)
}

fn ethernet_en_interfaz_correcta() -> bool {
    connection_en_interfaz(ETHERNET_CONN, &ethernet_iface())
}

fn probar_proxy_tcp(cfg: &Config) -> bool {
    let ip = match Ipv4Addr::from_str(&cfg.proxy_ip) {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    let addr = SocketAddr::from((ip, cfg.proxy_port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok()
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
const NFT_TEMPLATE: &str = r##" table inet @TABLE@ {
     chain output_guard {
         type filter hook output priority -5; policy accept;
         oifname "lo" counter accept
         meta nfproto ipv6 counter drop
         oifname "@TUN@" counter accept

         # Respuestas/administracion en la LAN del hotspot Wi-Fi.
         oifname "@HOTSPOT_DEV@" ip daddr @HOTSPOT_NETWORK@ counter accept
         oifname "@HOTSPOT_DEV@" udp sport 67 udp dport 68 counter accept

         # Respuestas DHCP/DNS y administracion en la LAN Ethernet.
         oifname "@ETHERNET_DEV@" ip daddr @ETHERNET_NETWORK@ counter accept
         oifname "@ETHERNET_DEV@" udp sport 67 udp dport 68 counter accept
         # DHCP cliente, necesario si se restaura el perfil Ethernet normal.
         oifname "@ETHERNET_DEV@" udp sport 68 udp dport 67 counter accept

         # El unico trafico externo permitido al host es el socket SOCKS5
         # por su interfaz upstream y la renovacion DHCPv4 de esa interfaz.
         oifname "@UPSTREAM@" ip daddr @PROXY_IP@ tcp dport @PROXY_PORT@ counter accept
         oifname "@UPSTREAM@" ip daddr @PROXY_IP@ udp dport @PROXY_PORT@ counter accept
         oifname "@UPSTREAM@" udp sport 68 udp dport 67 counter accept
         counter drop
     }
     chain forward_guard {
         type filter hook forward priority -5; policy accept;

         # Clientes del hotspot Wi-Fi: solo IPv4 de la subred esperada hacia tun0.
         iifname "@HOTSPOT_DEV@" meta nfproto ipv6 counter drop
         iifname "@HOTSPOT_DEV@" ip saddr != @HOTSPOT_NETWORK@ counter drop
         iifname "@HOTSPOT_DEV@" oifname "@TUN@" counter accept
         iifname "@HOTSPOT_DEV@" counter drop

         # Clientes conectados al Askey: solo IPv4 de la LAN hacia tun0.
         iifname "@ETHERNET_DEV@" meta nfproto ipv6 counter drop
         iifname "@ETHERNET_DEV@" ip saddr != @ETHERNET_NETWORK@ counter drop
         iifname "@ETHERNET_DEV@" oifname "@TUN@" counter accept
         iifname "@ETHERNET_DEV@" counter drop
     }
 }
"##;

fn instalar_killswitch(upstream_iface: &str, proxy_ip: &str, proxy_port: u16) -> bool {
    if !command_exists("nft") {
        println!("No se encuentra nftables.");
        return false;
    }
    if !valid_iface(upstream_iface) {
        println!("Interfaz upstream no valida.");
        return false;
    }
    let hot = hotspot_iface();
    let eth = ethernet_iface();
    if !valid_iface(&hot) {
        println!("Interfaz hotspot no valida.");
        return false;
    }
    if !valid_iface(&eth) {
        println!("Interfaz Ethernet no valida.");
        return false;
    }
    if !validar_ip(proxy_ip) {
        println!("IP SOCKS5 no valida para el kill switch.");
        return false;
    }
    if proxy_port == 0 {
        println!("Puerto SOCKS5 no valido para el kill switch.");
        return false;
    }

    let mut batch = String::new();
    if killswitch_table_existe() {
        batch.push_str(&format!("delete table inet {}\n", KILLSWITCH_TABLE));
    }
    batch.push_str(
        &NFT_TEMPLATE
            .replace("@TABLE@", KILLSWITCH_TABLE)
            .replace("@TUN@", TUN)
            .replace("@HOTSPOT_DEV@", &hot)
            .replace("@HOTSPOT_NETWORK@", HOTSPOT_NETWORK)
            .replace("@ETHERNET_DEV@", &eth)
            .replace("@ETHERNET_NETWORK@", ETHERNET_NETWORK)
            .replace("@UPSTREAM@", upstream_iface)
            .replace("@PROXY_IP@", proxy_ip)
            .replace("@PROXY_PORT@", &proxy_port.to_string()),
    );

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
        println!("No se pudo preparar el batch de nftables: {}", e);
        return false;
    }
    let ok = Command::new("nft")
        .arg("-f")
        .arg(&path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = fs::remove_file(&path);
    if !ok {
        println!("No se pudo instalar el kill switch nftables.");
        return false;
    }
    true
}

fn quitar_killswitch() -> bool {
    if killswitch_table_existe() {
        let ok = Command::new("nft")
            .args(["delete", "table", "inet", KILLSWITCH_TABLE])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            println!("No se pudo eliminar la tabla {}.", KILLSWITCH_TABLE);
            return false;
        }
    }
    true
}

fn configurar_dns_tunel() -> bool {
    if !command_exists("resolvectl") || !ok_cmd("systemctl", &["is-active", "--quiet", "systemd-resolved"]) {
        println!("systemd-resolved/resolvectl no esta activo; no se puede garantizar la configuracion DNS.");
        return false;
    }
    if !ok_cmd("resolvectl", &["dns", TUN, "1.1.1.1", "8.8.8.8"]) {
        return false;
    }
    if !ok_cmd("resolvectl", &["domain", TUN, "~."]) {
        return false;
    }
    let _ = ok_cmd("resolvectl", &["default-route", TUN, "yes"]);
    let status = text_cmd("resolvectl", &["status", TUN]);
    status.contains("1.1.1.1")
}

fn restaurar_dns() {
    if command_exists("resolvectl") && ok_cmd("systemctl", &["is-active", "--quiet", "systemd-resolved"]) {
        let _ = Command::new("resolvectl")
            .args(["revert", TUN])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

// ------------------------- Proxy tun2socks -------------------------
fn activar_proxy(cfg: &mut Config) -> bool {
    actualizar_proxy(cfg);
    if proxy_activo(cfg) {
        println!("El proxy ya esta activo.");
        if !killswitch_activo() {
            let st = match proxy_state_read() {
                Some(s) => s,
                None => {
                    println!("Estado de proxy incompleto; no se modifica.");
                    return false;
                }
            };
            println!("Reinstalando la proteccion global que faltaba...");
            if !instalar_killswitch(&st.upstream_iface, &st.ip, cfg.proxy_port) {
                return false;
            }
        }
        if !ruta_por_tunel() {
            println!("Reparando la ruta IPv4 predeterminada...");
            let ok = Command::new("ip")
                .args(["-4", "route", "replace", "default", "dev", TUN, "metric"])
                .arg(METRIC.to_string())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return false;
            }
        }
        if !configurar_dns_tunel() {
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

    if Path::new(STATE).is_file() || Path::new(PIDFILE).is_file() || killswitch_table_existe() {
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

    let route_out = Command::new("ip")
        .args(["-4", "route", "get"])
        .arg(&cfg.proxy_ip)
        .output();
    let ruta = route_out.map(out_text).unwrap_or_default();
    let first_line = ruta.lines().next().unwrap_or("");
    let iface = token_after(first_line, "dev").unwrap_or("").to_string();
    let gw = token_after(first_line, "via").unwrap_or("").to_string();
    if iface.is_empty() || iface == TUN {
        println!("No se pudo detectar la interfaz fisica para llegar al SOCKS5.");
        println!("Ruta: {}", if first_line.is_empty() { "ninguna" } else { first_line });
        return false;
    }

    if !probar_proxy_tcp(cfg) {
        println!(
            "No se puede abrir TCP hacia {}:{} por la ruta actual.",
            cfg.proxy_ip, cfg.proxy_port
        );
        println!("Comprueba el tethering USB y la direccion del servidor SOCKS5.");
        return false;
    }

    if Command::new("ip")
        .args(["link", "show", TUN])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        println!("La interfaz {} ya existe sin una sesion registrada. No se modificara.", TUN);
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
        .args(["tuntap", "add", "dev", TUN, "mode", "tun"])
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
        .args(["addr", "add", TUN_ADDRESS, "dev", TUN])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let link_up = addr_ok
        && Command::new("ip")
            .args(["link", "set", TUN, "up"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    if !link_up {
        let _ = Command::new("ip").args(["link", "del", TUN]).status();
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
    if let Err(e) = write_private(
        STATE,
        &format!(
            "{} {} {} {} {}\n",
            cfg.proxy_ip, iface, gw_state, ipv6, ruta_agregada
        ),
    ) {
        println!("No se pudo escribir el estado: {}", e);
        let _ = Command::new("ip").args(["link", "del", TUN]).status();
        if ruta_agregada == 1 {
            let _ = Command::new("ip")
                .args(["-4", "route", "del"])
                .arg(format!("{}/32", cfg.proxy_ip))
                .status();
        }
        return false;
    }

    let log = match OpenOptions::new().create(true).append(true).open(LOG) {
        Ok(f) => f,
        Err(e) => {
            println!("No se pudo abrir {}: {}", LOG, e);
            desactivar_proxy(cfg);
            return false;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            println!("No se pudo abrir {}: {}", LOG, e);
            desactivar_proxy(cfg);
            return false;
        }
    };
    let mut cmd = Command::new(&cfg.tun2socks);
    cmd.args([
        "--device",
        TUN,
        "--proxy",
        &cfg.socks,
        "--interface",
        &iface,
        "--udp-timeout",
        "60s",
        "--loglevel",
        "info",
    ])
    .stdin(Stdio::null())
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
            desactivar_proxy(cfg);
            return false;
        }
    };
    let pid = child.id() as i32;
    // Recolector en segundo plano para evitar procesos zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    std::thread::sleep(Duration::from_secs(1));
    let start_ticks = match proc_start_ticks(pid) {
        Some(t) => t,
        None => {
            println!("tun2socks no permanecio ejecutandose. Revisa {}", LOG);
            desactivar_proxy(cfg);
            return false;
        }
    };
    if let Err(e) = write_private(PIDFILE, &format!("{} {}\n", pid, start_ticks)) {
        println!("No se pudo escribir el PID: {}", e);
        desactivar_proxy(cfg);
        return false;
    }
    std::thread::sleep(Duration::from_secs(1));
    if !pidfile_matches_process(cfg) {
        println!("No se pudo validar el proceso tun2socks. Revisa {}", LOG);
        desactivar_proxy(cfg);
        return false;
    }

    // La proteccion se instala ANTES de cambiar la ruta por defecto.
    if !instalar_killswitch(&iface, &cfg.proxy_ip, cfg.proxy_port) {
        println!("No se activa el proxy sin proteccion global.");
        desactivar_proxy(cfg);
        return false;
    }

    let default_ok = Command::new("ip")
        .args(["-4", "route", "add", "default", "dev", TUN, "metric"])
        .arg(METRIC.to_string())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !default_ok {
        println!("No se pudo establecer la ruta IPv4 por {}.", TUN);
        desactivar_proxy(cfg);
        return false;
    }

    if !configurar_dns_tunel() {
        println!("No se pudo aplicar/verificar DNS. Se revierte la activacion.");
        desactivar_proxy(cfg);
        return false;
    }

    if !ruta_por_tunel() {
        println!("La ruta IPv4 no utiliza {}. Se revierte la activacion.", TUN);
        desactivar_proxy(cfg);
        return false;
    }

    println!();
    println!("PROXY SOCKS5 ACTIVADO CON PROTECCION GLOBAL.");
    println!("Servidor: {}:{}", cfg.proxy_ip, cfg.proxy_port);
    println!("Interfaz fisica: {}", iface);
    println!("Tunel: {}", TUN);
    println!("Kill switch: Fedora + hotspot Wi-Fi + Ethernet");
    println!("IPv6: bloqueado fuera del loopback mientras el proxy este activo");
    println!("DNS: 1.1.1.1 / 8.8.8.8 por {}", TUN);
    println!("Log: {}", LOG);
    true
}

fn detener_proceso_tun2socks(cfg: &Config) -> bool {
    if !Path::new(PIDFILE).is_file() {
        return true;
    }
    let content = fs::read_to_string(PIDFILE).unwrap_or_default();
    let pid_s = content.split_whitespace().next().unwrap_or("");
    let pid: i32 = match pid_s.parse() {
        Ok(p) if p > 0 => p,
        _ => {
            println!("PIDFILE invalido; no se enviaran senales a ningun proceso.");
            return false;
        }
    };
    if pidfile_matches_process(cfg) {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        for _ in 0..20 {
            if !pidfile_matches_process(cfg) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        // Revalidar identidad y starttime inmediatamente antes de SIGKILL.
        if pidfile_matches_process(cfg) {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    } else {
        println!("El PID guardado ya no corresponde al ejecutable tun2socks; no se mata.");
    }
    true
}

fn desactivar_proxy(cfg: &mut Config) -> bool {
    // Primero se detienen ambos modos de comparticion; el kill switch permanece
    // instalado hasta retirar tun0 y sus rutas.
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

    if !Path::new(STATE).is_file() && !Path::new(PIDFILE).is_file() {
        if killswitch_table_existe() {
            println!("No hay sesion tun2socks, pero existe una tabla kill switch residual.");
            if !quitar_killswitch() {
                return false;
            }
        } else {
            println!("El proxy ya esta desactivado.");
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

    // Mantener el kill switch hasta que se hayan retirado tun0 y sus rutas.
    let _ = Command::new("ip")
        .args(["-4", "route", "del", "default", "dev", TUN, "metric"])
        .arg(METRIC.to_string())
        .status();
    let _ = Command::new("ip")
        .args(["-6", "route", "del", "default", "dev", TUN, "metric"])
        .arg(METRIC.to_string())
        .status();
    restaurar_dns();
    let _ = detener_proceso_tun2socks(cfg);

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

    let _ = Command::new("ip").args(["link", "del", TUN]).status();
    let _ = fs::remove_file(PIDFILE);
    let _ = fs::remove_file(STATE);

    // La red normal se restaura al final, retirando el guard tras la limpieza.
    if !quitar_killswitch() {
        println!("ATENCION: se conserva el kill switch porque no se pudo retirar.");
        println!(
            "La conectividad normal podria seguir bloqueada; revisa nft list table inet {}.",
            KILLSWITCH_TABLE
        );
        return false;
    }

    println!("Proxy DESACTIVADO.");
    println!("DNS revertido; tunel y rutas retirados.");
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
    if !ok_cmd("nmcli", &["connection", "show", HOTSPOT_CONN]) {
        return Err(format!("No existe el perfil NetworkManager '{}'.", HOTSPOT_CONN));
    }
    let iface = nmcli_get(HOTSPOT_CONN, "connection.interface-name");
    let mode = nmcli_get(HOTSPOT_CONN, "802-11-wireless.mode");
    let ipv4 = nmcli_get(HOTSPOT_CONN, "ipv4.method");
    let ipv6 = nmcli_get(HOTSPOT_CONN, "ipv6.method");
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
            HOTSPOT_CONN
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
    if !ok_cmd("nmcli", &["connection", "show", ETHERNET_CONN]) {
        return Err(format!(
            "No existe el perfil NetworkManager '{}'.",
            ETHERNET_CONN
        ));
    }
    let iface = nmcli_get(ETHERNET_CONN, "connection.interface-name");
    let method = nmcli_get(ETHERNET_CONN, "ipv4.method");
    let addresses = nmcli_get(ETHERNET_CONN, "ipv4.addresses");
    let dhcp_range = nmcli_get(ETHERNET_CONN, "ipv4.shared-dhcp-range");
    let ipv6 = nmcli_get(ETHERNET_CONN, "ipv6.method");
    let never_default = nmcli_get(ETHERNET_CONN, "ipv4.never-default");
    let autoconnect = nmcli_get(ETHERNET_CONN, "connection.autoconnect");

    let eth = ethernet_iface();
    if !iface.is_empty() && iface != eth {
        return Err(format!(
            "El perfil '{}' esta ligado a '{}', no a '{}'.",
            ETHERNET_CONN, iface, eth
        ));
    }
    if method != "shared" {
        return Err("El perfil Ethernet debe usar ipv4.method shared.".to_string());
    }
    if addresses != ETHERNET_ADDRESS {
        return Err(format!(
            "Direccion incorrecta en {}: '{}' (esperada: {}).",
            ETHERNET_CONN, addresses, ETHERNET_ADDRESS
        ));
    }
    if normalize_dhcp_range(&dhcp_range) != normalize_dhcp_range(ETHERNET_DHCP_RANGE) {
        return Err(format!(
            "Rango DHCP incorrecto: '{}' (esperado: {}).",
            dhcp_range, ETHERNET_DHCP_RANGE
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
    if !killswitch_activo() {
        let st = match proxy_state_read() {
            Some(s) => s,
            None => {
                println!("No se puede recuperar el estado upstream del proxy.");
                return false;
            }
        };
        if !instalar_killswitch(&st.upstream_iface, &st.ip, cfg.proxy_port) {
            return false;
        }
    }
    if !validar_perfil_hotspot() {
        return false;
    }
    let hot = hotspot_iface();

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
        .args(["connection", "up", HOTSPOT_CONN])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !up_ok {
        println!("No se pudo activar el hotspot sin interaccion. Intentando con solicitud de clave...");
        let ask_ok = Command::new("nmcli")
            .args(["--ask", "connection", "up", HOTSPOT_CONN])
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
            .args(["connection", "down", HOTSPOT_CONN])
            .status();
        let _ = sysctl_set_ip_forward(&ip_forward_previo);
        let _ = fs::remove_file(HOTSPOT_STATE);
        return false;
    }

    println!();
    println!("HOTSPOT ACTIVADO Y PROTEGIDO.");
    println!("SSID: {}", HOTSPOT_SSID);
    println!("Interfaz: {}", hot);
    print!("{}", text_cmd("ip", &["-br", "-4", "address", "show", hot.as_str()]));
    println!("Red: {}", HOTSPOT_NETWORK);
    println!("Salida: {}", TUN);
    println!("IPv6 de clientes: desactivado/bloqueado");
    true
}

fn desactivar_hotspot() -> bool {
    let estado_previo = read_first_line(HOTSPOT_STATE).unwrap_or_default();
    if hotspot_activo() {
        let ok = Command::new("nmcli")
            .args(["connection", "down", HOTSPOT_CONN])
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
    println!("Perfil: {}", HOTSPOT_CONN);
    println!("Interfaz configurada: {}", hot);
    println!("Red esperada: {}", HOTSPOT_NETWORK);
    if killswitch_activo() {
        println!("Kill switch global: ACTIVADO");
    } else {
        println!("Kill switch global: DESACTIVADO");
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
    if previous_connection.is_empty()
        || previous_connection == "--"
        || previous_connection == ETHERNET_CONN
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
        .args(["connection", "down", ETHERNET_CONN])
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
    if !validar_perfil_ethernet() {
        return false;
    }
    if Path::new(ETHERNET_STATE).is_file() && !ethernet_activo() {
        println!("Existe un estado Ethernet anterior, pero el perfil no esta activo.");
        println!("Ejecuta la opcion 13 para limpiar y restaurar el estado anterior.");
        return false;
    }
    if !killswitch_activo() {
        let st = match proxy_state_read() {
            Some(s) => s,
            None => {
                println!("No se puede recuperar el estado upstream del proxy.");
                return false;
            }
        };
        if !instalar_killswitch(&st.upstream_iface, &st.ip, cfg.proxy_port) {
            return false;
        }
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
    println!("Si alguno sigue activo, puede entregar gateway 192.168.1.1 y evitar el tunel.");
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
        .args(["connection", "up", ETHERNET_CONN, "ifname", eth.as_str()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !up_ok {
        let _ = restaurar_perfil_previo_ethernet(&previous_connection);
        let _ = sysctl_set_ip_forward(&ip_forward_previo);
        let _ = fs::remove_file(ETHERNET_STATE);
        println!("No se pudo activar {}. El kill switch permanece activo.", ETHERNET_CONN);
        return false;
    }

    if !ethernet_activo() || !ethernet_en_interfaz_correcta() {
        println!("NetworkManager no activo el perfil en {}.", eth);
        rollback_ethernet(&previous_connection, &ip_forward_previo);
        return false;
    }

    if !interface_has_address(&eth, ETHERNET_ADDRESS) {
        println!("La interfaz no recibio la direccion esperada {}.", ETHERNET_ADDRESS);
        rollback_ethernet(&previous_connection, &ip_forward_previo);
        return false;
    }

    if !ruta_por_tunel() {
        println!("La ruta predeterminada dejo de utilizar {}. Se desactiva el modo Ethernet.", TUN);
        rollback_ethernet(&previous_connection, &ip_forward_previo);
        return false;
    }

    println!();
    println!("COMPARTICION ETHERNET ACTIVADA Y PROTEGIDA.");
    println!("Interfaz: {}", eth);
    println!("IP del P51: {}", ETHERNET_ADDRESS);
    println!("DHCP: {}", ETHERNET_DHCP_RANGE);
    println!("Gateway y DNS anunciados: 192.168.1.2");
    println!("Salida: {}", TUN);
    println!("IPv6: desactivado/bloqueado");
    println!("Kill switch: activo; Ethernet no puede salir directamente por la interfaz fisica.");
    println!(
        "Comprueba las concesiones en /var/lib/NetworkManager/dnsmasq-{}.leases",
        eth
    );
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
            .args(["connection", "down", ETHERNET_CONN])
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
    println!("Perfil: {}", ETHERNET_CONN);
    println!("Interfaz configurada: {}", eth);
    println!("IP esperada: {}", ETHERNET_ADDRESS);
    println!("Rango DHCP: {}", ETHERNET_DHCP_RANGE);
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
    if killswitch_activo() {
        println!("Kill switch global: ACTIVADO");
        println!("Fedora: salida por {}, SOCKS5 y DHCPv4 autorizado; IPv6 bloqueado.", TUN);
        println!("Hotspot y Ethernet: solo reenvio IPv4 por {}.", TUN);
    } else {
        println!("Kill switch global: DESACTIVADO");
    }
    println!();
    println!("========== RUTAS IPV4 ==========");
    print!("{}", text_cmd("ip", &["-4", "route", "show", "default"]));
    println!();
    println!("========== RUTAS IPV6 ==========");
    print!("{}", text_cmd("ip", &["-6", "route", "show", "default"]));
    println!();
    if command_exists("resolvectl") {
        print!("{}", text_cmd("resolvectl", &["status", TUN]));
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
            let ok = Command::new("curl")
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
            let proxy_url = format!("socks5h://{}:{}", cfg.proxy_ip, cfg.proxy_port);
            let mut cmd = Command::new("curl");
            cmd.args(["--fail", "--location", "--show-error", "--retry", "2"])
                .args(["--proxy", &proxy_url]);
            if !cfg.proxy_user.is_empty() {
                cmd.args([
                    "--proxy-user",
                    &format!("{}:{}", cfg.proxy_user, cfg.proxy_pass),
                ]);
            }
            cmd.arg(TUN2SOCKS_URL).arg("-o").arg(&zipfile);
            println!("Descargando mediante SOCKS5...");
            let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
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
    let mut hasher = Sha256::new();
    match File::open(&zipfile) {
        Ok(mut f) => {
            let mut buf = [0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => hasher.update(&buf[..n]),
                    Err(_) => {
                        println!("SHA-256 incorrecto. No se instalara el archivo.");
                        return false;
                    }
                }
            }
        }
        Err(_) => {
            println!("SHA-256 incorrecto. No se instalara el archivo.");
            return false;
        }
    }
    let got = format!("{:x}", hasher.finalize());
    if !got.eq_ignore_ascii_case(TUN2SOCKS_SHA256) {
        println!("SHA-256 incorrecto. No se instalara el archivo.");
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
    let exists = ok_cmd("nmcli", &["connection", "show", HOTSPOT_CONN]);
    if exists {
        let ok = Command::new("nmcli")
            .args([
                "connection",
                "modify",
                HOTSPOT_CONN,
                "connection.interface-name",
                hot.as_str(),
                "connection.autoconnect",
                "no",
                "802-11-wireless.mode",
                "ap",
                "802-11-wireless.ssid",
                HOTSPOT_SSID,
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                "10.42.0.1/24",
                "ipv6.method",
                "disabled",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            println!("No se pudo modificar el perfil '{}'.", HOTSPOT_CONN);
            return false;
        }
        println!("Perfil '{}' reparado.", HOTSPOT_CONN);
    } else {
        let pwd = password.unwrap_or("").trim();
        if pwd.len() < 8 {
            println!(
                "No existe el perfil '{}'. Indica una clave WPA de al menos 8 caracteres para crearlo.",
                HOTSPOT_CONN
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
                HOTSPOT_CONN,
                "autoconnect",
                "no",
                "ssid",
                HOTSPOT_SSID,
                "802-11-wireless.mode",
                "ap",
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                "10.42.0.1/24",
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
            println!("No se pudo crear el perfil '{}'.", HOTSPOT_CONN);
            return false;
        }
        println!("Perfil '{}' creado.", HOTSPOT_CONN);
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
    let exists = ok_cmd("nmcli", &["connection", "show", ETHERNET_CONN]);
    let ok = if exists {
        Command::new("nmcli")
            .args([
                "connection",
                "modify",
                ETHERNET_CONN,
                "connection.interface-name",
                eth.as_str(),
                "connection.autoconnect",
                "no",
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                ETHERNET_ADDRESS,
                "ipv4.shared-dhcp-range",
                ETHERNET_DHCP_RANGE,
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
                ETHERNET_CONN,
                "autoconnect",
                "no",
                "ipv4.method",
                "shared",
                "ipv4.addresses",
                ETHERNET_ADDRESS,
                "ipv4.shared-dhcp-range",
                ETHERNET_DHCP_RANGE,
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
        println!("No se pudo crear/reparar el perfil '{}'.", ETHERNET_CONN);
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
                    let out = text_cmd(cmd, &[arg]);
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
            for p in [TUN2SOCKS_DEFAULT, CONFIG_FILE, SAVED_IP, LOG] {
                println!(
                    "{}: {}",
                    p,
                    if Path::new(p).exists() { "existe" } else { "no existe" }
                );
            }
            0
        }
        "repair-hotspot" => {
            let pwd = args.get(1).map(String::as_str);
            if repair_hotspot_profile(pwd) { 0 } else { 1 }
        }
        "repair-ethernet" => {
            if repair_ethernet_profile() { 0 } else { 1 }
        }
        _ => {
            let mut cfg = Config::default();
            load_config(&mut cfg);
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
