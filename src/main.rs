#!/usr/bin/env rust
// Gestor unificado SOCKS5 + tun2socks + hotspot Wi-Fi / Ethernet para Fedora/Linux.
// Traduccion a Rust de proxy-manager-v2.sh con correcciones.

use sha2::{Digest, Sha256};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zip::ZipArchive;

mod cli;
mod gui;
mod pidfile;
mod process_identity;

use pidfile::{parse_pidfile, PidFileInfo};
use process_identity::{cmdline_usa_config, cmdline_usa_legacy, parse_cmdline, parse_start_ticks};
use proxy_manager::core::config::{
    aplicar_config_texto, serializar_config, validar_cidr, validar_cidr_v4, validar_dhcp_range,
    validar_ip, validar_nft_table, validar_perfil_nm, validar_ssid, Config, DEFAULT_METRIC,
    DEFAULT_PROXY_IP, PROXY_PORT, TUN2SOCKS_DEFAULT,
};
use proxy_manager::core::curl_config::{serializar_curl_config, CurlConfigOption};
use proxy_manager::core::dns::{
    evaluar_estado_resolved, planificar_dns_tunel, transporte_dns_efectivo,
};
use proxy_manager::core::ethernet::EthernetProfile;
use proxy_manager::core::firewall::{
    cabecera_tabla_coincide, construir_spec_killswitch, generar_batch_reemplazo_nft_con_marca,
    generar_reglas_nft_con_marca, interpretar_tabla_nft, parse_list_tables,
    serializar_registro_propietario, validar_reglas_killswitch, EstadoInstalacionNft,
    KillswitchSpec, NftOwnership, NftRoles, NFT_OWNER_CHAIN_PREFIX, NFT_OWNER_SCHEMA,
};
use proxy_manager::core::hotspot::HotspotProfile;
use proxy_manager::core::interfaces::{
    seleccionar_interfaz, valid_iface, AtributosInterfaz, CandidatoInterfaz, TipoInterfaz,
};
use proxy_manager::core::nm::{
    parse_conexiones_activas, parse_listado_conexiones, parse_registro_propiedad_nm,
    parse_valor_terse, serializar_registro_propiedad_nm, ConexionActivaNm, ConexionNm,
    adoptar_perfil_legacy, estado_activo_uuid, inspeccionar_perfil, preparar_adopcion_legacy,
    AdopcionLegacy, InspeccionPerfilNm, NmBackend, NmRegistry, PropiedadesGestionadas,
    RecuperacionNm, RegistroPerfilNm, RegistroPropiedadNm, ResultadoPropiedadNm, RolPerfilNm,
    SecretoWpa, SolicitudPerfil, NM_TEMP_PLACEHOLDER,
};
use proxy_manager::core::proxy::{
    comprobar_upstream_para_comparticion_con, ruta_upstream_para_ip_con, token_after, RutaUpstream,
};
use proxy_manager::core::socks5::{construir_proxy_socks5, probar_proxy_tcp, probar_proxy_udp};
use proxy_manager::core::state::{
    ethernet_address, ethernet_conn, ethernet_dhcp_range, ethernet_iface_con_autodeteccion,
    ethernet_network, hotspot_conn, hotspot_iface_con_autodeteccion, hotspot_network, hotspot_ssid,
    killswitch_table, metric, parse_proxy_state, proxy_port_runtime, reset_ethernet_address,
    reset_ethernet_conn, reset_ethernet_dhcp_range, reset_ethernet_iface, reset_ethernet_network,
    reset_hotspot_conn, reset_hotspot_iface, reset_hotspot_network, reset_hotspot_ssid,
    reset_killswitch_table, reset_metric, reset_tun, reset_tun_address, serializar_proxy_state,
    set_ethernet_address, set_ethernet_conn, set_ethernet_dhcp_range, set_ethernet_iface,
    set_ethernet_network, set_hotspot_conn, set_hotspot_iface, set_hotspot_network,
    set_hotspot_ssid, set_killswitch_table, set_metric, set_proxy_port_runtime, set_tun,
    set_tun_address, tun, tun_address, udp_soportado_para_endpoint, validar_estado_proxy, ProxyState,
};
use proxy_manager::core::tun2socks::Tun2socksYaml;

// ========================= CONFIGURACION =========================
const HOTSPOT_IFACE: &str = "wlp4s0";
const DEFAULT_HOTSPOT_GATEWAY_CIDR: &str = "10.42.0.1/24";

const ETHERNET_IFACE: &str = "enp0s25";

const STATE: &str = "/run/proxy-toggle.state";
const PIDFILE: &str = "/run/proxy-toggle.pid";
const RUNTIME_DIR: &str = "/run/proxy-manager";
const LOG_NAME: &str = "proxy-toggle.log";
const LOG: &str = "/run/proxy-manager/proxy-toggle.log";
const UID_ROOT: u32 = 0;
const SAVED_IP: &str = "/etc/proxy-toggle-ip";
const HOTSPOT_STATE: &str = "/run/proxy-hotspot-toggle.state";
const ETHERNET_STATE: &str = "/run/proxy-ethernet-toggle.state";
const NFT_OWNER_DIR: &str = "/etc/proxy-manager";
const NFT_OWNER_FILE: &str = "nft-ownership";
const NM_OWNER_FILE: &str = "nm-ownership";
const LOCKFILE: &str = "/run/lock/proxy-manager.lock";
const TUN2SOCKS_YAML_PREFIX: &str = "proxy-manager-";
const TUN2SOCKS_YAML_SUFFIX: &str = ".yaml";

const TUN2SOCKS_VERSION: &str = "v2.7.0";
const TUN2SOCKS_ASSET: &str = "tun2socks-linux-amd64.zip";
const TUN2SOCKS_SHA256: &str = "a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381";
const TUN2SOCKS_URL: &str =
    "https://github.com/xjasonlyu/tun2socks/releases/download/v2.7.0/tun2socks-linux-amd64.zip";
const CONFIG_FILE: &str = "/etc/proxy-manager.conf";
// =================================================================

// ------------------------- Interfaces de red -------------------------
fn leer_atributos_interfaz(p: &Path) -> AtributosInterfaz {
    AtributosInterfaz {
        tiene_device: p.join("device").exists(),
        wireless: p.join("wireless").exists(),
        phy80211: p.join("phy80211").exists(),
        tipo_ethernet: fs::read_to_string(p.join("type"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false),
        operstate_up: fs::read_to_string(p.join("operstate"))
            .map(|s| s.trim() == "up")
            .unwrap_or(false),
        carrier_up: fs::read_to_string(p.join("carrier"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false),
    }
}

fn observar_interfaces() -> Vec<CandidatoInterfaz> {
    let mut cands = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let nombre = entry.file_name().to_string_lossy().into_owned();
            let atributos = leer_atributos_interfaz(&entry.path());
            cands.push(CandidatoInterfaz { nombre, atributos });
        }
    }
    cands
}

fn detect_ethernet_iface() -> Option<String> {
    let cands = observar_interfaces();
    seleccionar_interfaz(&cands, TipoInterfaz::Ethernet)
}

fn detect_hotspot_iface() -> Option<String> {
    let cands = observar_interfaces();
    seleccionar_interfaz(&cands, TipoInterfaz::Wifi)
}

fn ethernet_iface() -> String {
    ethernet_iface_con_autodeteccion(|| {
        detect_ethernet_iface().unwrap_or_else(|| ETHERNET_IFACE.to_string())
    })
}

fn hotspot_iface() -> String {
    hotspot_iface_con_autodeteccion(|| {
        detect_hotspot_iface().unwrap_or_else(|| HOTSPOT_IFACE.to_string())
    })
}

// ------------------------- Parametros de red -------------------------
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
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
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

trait ConfigRuntime {
    fn apply_runtime(&self);
}

impl ConfigRuntime for Config {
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

fn load_config(cfg: &mut Config) {
    let content = match fs::read_to_string(CONFIG_FILE) {
        Ok(c) => c,
        Err(_) => return,
    };
    for clave in aplicar_config_texto(cfg, &content) {
        eprintln!(
            "Aviso: valor invalido para '{}' en {}; se conserva el valor por defecto.",
            clave, CONFIG_FILE
        );
    }
}

fn save_config(cfg: &Config) -> io::Result<()> {
    let content = serializar_config(cfg);
    write_private(CONFIG_FILE, &content)
}

fn actualizar_proxy(cfg: &mut Config) {
    cfg.socks = construir_proxy_socks5(cfg);
}

fn crear_tun2socks_yaml(cfg: &Config, device: &str, interface: &str) -> io::Result<Tun2socksYaml> {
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
    let proxy = construir_proxy_socks5(cfg);
    Tun2socksYaml::nuevo(device, &proxy, interface)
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
    static CONTADOR_YAML: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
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
    let cpath = CString::new(ruta.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Ruta runtime invalida."))?;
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
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nombre de archivo runtime invalido.",
        )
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
    let archivo = abrir_archivo_en_directorio(dir, LOG_NAME, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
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
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
    matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH))
}

fn proceso_desaparecido<F: FuenteProcesos>(fuente: &F, pid: i32, err: &io::Error) -> bool {
    error_desaparicion(err) && !fuente.existe(pid)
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
    parse_proxy_state(&content)
}

fn proc_start_ticks(pid: i32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    parse_start_ticks(&stat)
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

// ------------------------- Propiedad verificable de nftables -------------------------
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

fn leer_hex_aleatorio(bytes: usize) -> Result<String, String> {
    if bytes == 0 {
        return Err("longitud aleatoria invalida".to_string());
    }
    let mut archivo =
        File::open("/dev/urandom").map_err(|e| format!("no se pudo abrir /dev/urandom: {}", e))?;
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

fn parse_registro_propietario(content: &str) -> Result<NftOwnership, String> {
    let rec = proxy_manager::core::firewall::parse_registro_propietario(content)?;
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
        return Err(format!(
            "no se pudo actualizar atomicamente el registro de propiedad: {}",
            err
        ));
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
    escribir_registro_propietario_con(dir_path, uid_esperado, rec, &fsync_real_fd, &fsync_real_fd)
}

fn crear_registro_propietario_en(
    dir_path: &Path,
    uid_esperado: u32,
    rec: &NftOwnership,
) -> Result<(), String> {
    if leer_contenido_registro_propietario_en(dir_path, uid_esperado)?.is_some() {
        return Err(
            "ya existe un registro de propiedad; no se sobrescribe silenciosamente".to_string(),
        );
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
        return Err(format!(
            "no se pudo eliminar el registro de propiedad: {}",
            e
        ));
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

// ------------------------- Propiedad de perfiles NetworkManager -------------------------
static NM_OWNER_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const NM_OWNER_LOCK_FILE: &str = "nm-ownership.lock";

fn abrir_bloqueo_nm(dir: &File, uid_esperado: u32) -> Result<File, String> {
    let cname = validar_nombre_runtime(NM_OWNER_LOCK_FILE)
        .map_err(|e| format!("nombre de bloqueo NetworkManager invalido: {}", e))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(format!(
            "no se pudo abrir el archivo de bloqueo NetworkManager: {}",
            io::Error::last_os_error()
        ));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    validar_archivo_privado_fd(file.as_raw_fd(), uid_esperado, 0o600)
        .map_err(|e| format!("archivo de bloqueo NetworkManager no seguro: {}", e))?;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(file);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!(
            "no se pudo bloquear el registro NetworkManager: {}",
            e
        ));
    }
}

fn leer_contenido_registro_nm_en_dir(
    dir: &File,
    uid_esperado: u32,
) -> Result<Option<String>, String> {
    let mut archivo = match abrir_archivo_en_directorio(
        dir,
        NM_OWNER_FILE,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "no se pudo abrir el registro de propiedad NetworkManager de forma segura: {}",
                e
            ))
        }
    };
    validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)
        .map_err(|e| format!("registro de propiedad NetworkManager no seguro: {}", e))?;
    let mut buf = Vec::new();
    std::io::Read::take(&mut archivo, 16 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("no se pudo leer el registro de propiedad NetworkManager: {}", e))?;
    if buf.len() > 16 * 1024 {
        return Err("registro de propiedad NetworkManager demasiado grande".to_string());
    }
    let texto = String::from_utf8(buf).map_err(|_| {
        "registro de propiedad NetworkManager no es UTF-8 valido".to_string()
    })?;
    Ok(Some(texto))
}

fn leer_contenido_registro_nm_en(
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
    leer_contenido_registro_nm_en_dir(&dir, uid_esperado)
}

fn leer_registro_nm_en(
    dir_path: &Path,
    uid_esperado: u32,
) -> Result<Option<RegistroPropiedadNm>, String> {
    match leer_contenido_registro_nm_en(dir_path, uid_esperado)? {
        Some(texto) => parse_registro_propiedad_nm(&texto).map(Some),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn escribir_registro_nm_con<FF, FD, FW, FR>(
    dir_path: &Path,
    uid_esperado: u32,
    nuevo: &RegistroPropiedadNm,
    esperado: Option<&RegistroPropiedadNm>,
    sync_file: &FF,
    sync_dir: &FD,
    escribir_archivo: &FW,
    renombrar: &FR,
) -> Result<(), String>
where
    FF: Fn(RawFd) -> io::Result<()>,
    FD: Fn(RawFd) -> io::Result<()>,
    FW: Fn(&mut File, &[u8]) -> io::Result<()>,
    FR: Fn(RawFd, &CString, RawFd, &CString) -> io::Result<()>,
{
    nuevo.validar()?;
    let contenido = serializar_registro_propiedad_nm(nuevo)?;
    let dir = abrir_directorio_privado(dir_path, true, uid_esperado)
        .map_err(|e| format!("no se pudo preparar el directorio de propiedad: {}", e))?;
    let _bloqueo = abrir_bloqueo_nm(&dir, uid_esperado)?;
    let actual = match leer_contenido_registro_nm_en_dir(&dir, uid_esperado)? {
        Some(texto) => Some(parse_registro_propiedad_nm(&texto)?),
        None => None,
    };
    if actual.as_ref() != esperado {
        return Err(
            "el registro de propiedad NetworkManager cambio o no coincide con el esperado; no se sobrescribe"
                .to_string(),
        );
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let contador = NM_OWNER_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp_name = format!(
        "{}.tmp-{}-{}-{}",
        NM_OWNER_FILE,
        std::process::id(),
        nanos,
        contador
    );
    let ctemp = validar_nombre_runtime(&temp_name)
        .map_err(|e| format!("nombre temporal de propiedad NetworkManager invalido: {}", e))?;
    let cname = validar_nombre_runtime(NM_OWNER_FILE).map_err(|e| {
        format!(
            "nombre de registro de propiedad NetworkManager invalido: {}",
            e
        )
    })?;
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
            "no se pudo crear el temporal del registro NetworkManager: {}",
            io::Error::last_os_error()
        ));
    }
    let mut archivo = unsafe { File::from_raw_fd(fd) };
    let resultado = (|| -> io::Result<()> {
        validar_archivo_privado_fd(archivo.as_raw_fd(), uid_esperado, 0o600)?;
        escribir_archivo(&mut archivo, contenido.as_bytes())?;
        sync_file(archivo.as_raw_fd())?;
        Ok(())
    })();
    drop(archivo);
    if let Err(e) = resultado {
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), ctemp.as_ptr(), 0);
        }
        return Err(format!(
            "no se pudo escribir o sincronizar el registro NetworkManager; no se declara persistencia: {}",
            e
        ));
    }
    if let Err(err) = renombrar(
        dir.as_raw_fd(),
        &ctemp,
        dir.as_raw_fd(),
        &cname,
    ) {
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), ctemp.as_ptr(), 0);
        }
        return Err(format!(
            "no se pudo actualizar atomicamente el registro NetworkManager: {}",
            err
        ));
    }
    if let Err(e) = sync_dir(dir.as_raw_fd()) {
        return Err(format!(
            "rename completado pero fsync del directorio fallo: estado ambiguo; registro NetworkManager conservado: {}",
            e
        ));
    }
    Ok(())
}

fn escribir_registro_nm_en(
    dir_path: &Path,
    uid_esperado: u32,
    nuevo: &RegistroPropiedadNm,
    esperado: Option<&RegistroPropiedadNm>,
) -> Result<(), String> {
    escribir_registro_nm_con(
        dir_path,
        uid_esperado,
        nuevo,
        esperado,
        &fsync_real_fd,
        &fsync_real_fd,
        &|f, bytes| f.write_all(bytes),
        &|dfd, cfrom, dto, cto| {
            if unsafe { libc::renameat(dfd, cfrom.as_ptr(), dto, cto.as_ptr()) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        },
    )
}

fn eliminar_registro_nm_con<FD>(
    dir_path: &Path,
    uid_esperado: u32,
    esperado: &RegistroPropiedadNm,
    sync_dir: &FD,
) -> Result<(), String>
where
    FD: Fn(RawFd) -> io::Result<()>,
{
    let dir = abrir_directorio_privado(dir_path, false, uid_esperado)
        .map_err(|e| format!("directorio de propiedad no seguro: {}", e))?;
    let _bloqueo = abrir_bloqueo_nm(&dir, uid_esperado)?;
    let actual = match leer_contenido_registro_nm_en_dir(&dir, uid_esperado)? {
        Some(texto) => Some(parse_registro_propiedad_nm(&texto)?),
        None => None,
    };
    let actual = actual.ok_or_else(|| "el registro NetworkManager ya no existe".to_string())?;
    if actual != *esperado {
        return Err(
            "el registro de propiedad NetworkManager cambio; no se elimina el registro nuevo"
                .to_string(),
        );
    }
    let cname = validar_nombre_runtime(NM_OWNER_FILE).map_err(|e| {
        format!(
            "nombre de registro de propiedad NetworkManager invalido: {}",
            e
        )
    })?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!(
            "no se pudo eliminar el registro de propiedad NetworkManager: {}",
            e
        ));
    }
    if let Err(e) = sync_dir(dir.as_raw_fd()) {
        return Err(format!(
            "registro NetworkManager eliminado pero fsync del directorio fallo: estado ambiguo: {}",
            e
        ));
    }
    Ok(())
}

fn eliminar_registro_nm_en(
    dir_path: &Path,
    uid_esperado: u32,
    esperado: &RegistroPropiedadNm,
) -> Result<(), String> {
    eliminar_registro_nm_con(dir_path, uid_esperado, esperado, &fsync_real_fd)
}

fn leer_registro_nm_actual() -> Result<Option<RegistroPropiedadNm>, String> {
    leer_registro_nm_en(Path::new(NFT_OWNER_DIR), UID_ROOT)
}

fn escribir_registro_nm_actual(
    nuevo: &RegistroPropiedadNm,
    esperado: Option<&RegistroPropiedadNm>,
) -> Result<(), String> {
    escribir_registro_nm_en(Path::new(NFT_OWNER_DIR), UID_ROOT, nuevo, esperado)
}

struct StoreNmArchivo {
    dir: PathBuf,
    uid: u32,
}

impl StoreNmArchivo {
    fn produccion() -> Self {
        Self {
            dir: PathBuf::from(NFT_OWNER_DIR),
            uid: UID_ROOT,
        }
    }
}

impl NmRegistry for StoreNmArchivo {
    fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
        leer_registro_nm_en(&self.dir, self.uid)
    }

    fn escribir(
        &self,
        nuevo: &RegistroPropiedadNm,
        esperado: Option<&RegistroPropiedadNm>,
    ) -> Result<(), String> {
        escribir_registro_nm_en(&self.dir, self.uid, nuevo, esperado)
    }
}

use proxy_manager::core::nm::EstadoPsk;

fn ejecutar_busctl(args: &[&str]) -> Result<String, String> {
    let out = Command::new("busctl")
        .args(args)
        .output()
        .map_err(|_| "no se pudo ejecutar busctl".to_string())?;
    if !out.status.success() {
        return Err("busctl fallo".to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn psk_presente_en_json_secrets(texto: &str) -> EstadoPsk {
    let Some(pos) = texto.find("\"802-11-wireless-security\"") else {
        if texto.contains("{}") {
            return EstadoPsk::Absent;
        }
        return EstadoPsk::Indeterminate("respuesta GetSecrets sin setting esperado".to_string());
    };
    let resto = &texto[pos..];
    let Some(pos_psk) = resto.find("\"psk\"") else {
        if texto.contains('}') {
            return EstadoPsk::Absent;
        }
        return EstadoPsk::Indeterminate("respuesta GetSecrets truncada".to_string());
    };
    let tras = &resto[pos_psk + 5..];
    let Some(comilla_tipo) = tras.find('"') else {
        return EstadoPsk::Indeterminate("respuesta GetSecrets sin valor de psk".to_string());
    };
    let despues_tipo = &tras[comilla_tipo + 1..];
    let Some(fin_tipo) = despues_tipo.find('"') else {
        return EstadoPsk::Indeterminate("respuesta GetSecrets truncada".to_string());
    };
    let tras_tipo = &despues_tipo[fin_tipo + 1..];
    let Some(comilla_valor) = tras_tipo.find('"') else {
        return EstadoPsk::Indeterminate("respuesta GetSecrets sin valor de psk".to_string());
    };
    let valor = &tras_tipo[comilla_valor + 1..];
    let Some(fin) = valor.find('"') else {
        return EstadoPsk::Indeterminate("respuesta GetSecrets truncada".to_string());
    };
    if fin == 0 {
        EstadoPsk::Absent
    } else {
        EstadoPsk::Present
    }
}

fn verificar_psk_por_dbus(uuid: &str) -> EstadoPsk {
    let out = match ejecutar_busctl(&[
        "--json=short",
        "call",
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
        "GetConnectionByUuid",
        "s",
        uuid,
    ]) {
        Ok(s) => s,
        Err(e) => return EstadoPsk::Indeterminate(format!("GetConnectionByUuid: {}", e)),
    };
    let Some(pos) = out.find("/org/freedesktop/NetworkManager/Settings/") else {
        return EstadoPsk::Indeterminate("GetConnectionByUuid sin ruta".to_string());
    };
    let ruta: String = out[pos..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '/' || *c == '_')
        .collect();
    if ruta.is_empty() || ruta.contains("//") {
        return EstadoPsk::Indeterminate("ruta de conexion invalida".to_string());
    }
    let out = match ejecutar_busctl(&[
        "--json=short",
        "call",
        "org.freedesktop.NetworkManager",
        &ruta,
        "org.freedesktop.NetworkManager.Settings.Connection",
        "GetSecrets",
        "s",
        "802-11-wireless-security",
    ]) {
        Ok(s) => s,
        Err(e) => return EstadoPsk::Indeterminate(format!("GetSecrets: {}", e)),
    };
    psk_presente_en_json_secrets(&out)
}

fn verificar_psk_establecida_real(uuid: &str) -> EstadoPsk {
    if !proxy_manager::core::nm::validar_uuid(uuid) {
        return EstadoPsk::Indeterminate("UUID invalido".to_string());
    }
    let keymgmt = match ejecutar_nmcli(
        "verificar key-mgmt",
        &[
            "-t",
            "-g",
            "802-11-wireless-security.key-mgmt",
            "connection",
            "show",
            "uuid",
            uuid,
        ],
    ) {
        Ok(o) => match parse_valor_terse(&out_text(o)) {
            Ok(v) => v,
            Err(_) => return EstadoPsk::Indeterminate("respuesta key-mgmt invalida".to_string()),
        },
        Err(_) => return EstadoPsk::Indeterminate("consulta key-mgmt fallo".to_string()),
    };
    if keymgmt.trim() != "wpa-psk" {
        return EstadoPsk::Absent;
    }
    let flags = match ejecutar_nmcli(
        "verificar psk-flags",
        &[
            "-t",
            "-g",
            "802-11-wireless-security.psk-flags",
            "connection",
            "show",
            "uuid",
            uuid,
        ],
    ) {
        Ok(o) => match parse_valor_terse(&out_text(o)) {
            Ok(v) => v,
            Err(_) => return EstadoPsk::Indeterminate("respuesta psk-flags invalida".to_string()),
        },
        Err(_) => return EstadoPsk::Indeterminate("consulta psk-flags fallo".to_string()),
    };
    let fl = flags.trim();
    if fl != "0" && fl != "none" {
        return EstadoPsk::Indeterminate("psk no almacenada por NetworkManager".to_string());
    }
    let psk = match ejecutar_nmcli(
        "verificar presencia psk",
        &[
            "-t",
            "-g",
            "802-11-wireless-security.psk",
            "connection",
            "show",
            "uuid",
            uuid,
        ],
    ) {
        Ok(o) => match parse_valor_terse(&out_text(o)) {
            Ok(v) => v,
            Err(_) => return verificar_psk_por_dbus(uuid),
        },
        Err(_) => return EstadoPsk::Indeterminate("consulta psk fallo".to_string()),
    };
    let v = psk.trim();
    if v.is_empty() || v == "--" || v == "<hidden>" {
        return verificar_psk_por_dbus(uuid);
    }
    EstadoPsk::Present
}

struct RealNmBackend;

fn ejecutar_nmcli_programa(
    programa: &str,
    operacion: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    ocultar_salida: bool,
) -> Result<Output, String> {
    let mut cmd = Command::new(programa);
    cmd.args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    if ocultar_salida {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("no se pudo ejecutar nmcli ({}): {}", operacion, e))?;
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(data).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no se pudo enviar datos a nmcli ({})", operacion));
            }
        } else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("stdin no disponible para nmcli ({})", operacion));
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("no se pudo esperar a nmcli ({}): {}", operacion, e))?;
    if !out.status.success() {
        let code = out
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "desconocido".to_string());
        return Err(format!("nmcli ({}) fallo con codigo {}", operacion, code));
    }
    Ok(out)
}

fn ejecutar_nmcli(operacion: &str, args: &[&str]) -> Result<Output, String> {
    ejecutar_nmcli_programa("nmcli", operacion, args, None, false)
}

fn construir_args_creacion_nmcli(uuid: &str, args: &[String]) -> Result<Vec<String>, String> {
    if !proxy_manager::core::nm::validar_uuid(uuid) {
        return Err("UUID invalido para crear perfil".to_string());
    }
    let mut full = vec!["connection".to_string(), "add".to_string()];
    full.extend(args.iter().cloned());
    full.push("connection.uuid".to_string());
    full.push(uuid.to_string());
    Ok(full)
}

fn construir_editor_psk_wifi(uuid: &str, secreto: &SecretoWpa) -> Result<Vec<String>, String> {
    if !proxy_manager::core::nm::validar_uuid(uuid) {
        return Err("UUID invalido para configurar PSK wifi".to_string());
    }
    let comandos = vec![
        "set 802-11-wireless-security.key-mgmt wpa-psk".to_string(),
        format!("set 802-11-wireless-security.psk {}", secreto.exponer()),
        "save".to_string(),
        "quit yes".to_string(),
    ];
    Ok(comandos)
}

fn configurar_psk_wifi_por_uuid_con_programa(
    programa: &str,
    uuid: &str,
    secreto: &SecretoWpa,
) -> Result<(), String> {
    let comandos = construir_editor_psk_wifi(uuid, secreto)?;
    let mut datos = String::new();
    for c in comandos {
        datos.push_str(&c);
        datos.push('\n');
    }
    let argv = ["connection", "edit", "uuid", uuid];
    ejecutar_nmcli_programa(
        programa,
        "configurar PSK wifi por UUID con stdin",
        &argv,
        Some(datos.as_bytes()),
        true,
    )
    .map(|_| ())
}

fn crear_perfil_con_programa(
    programa: &str,
    uuid: &str,
    args: &[String],
    secreto_wpa: Option<&SecretoWpa>,
) -> Result<(), String> {
    let full = construir_args_creacion_nmcli(uuid, args)?;
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    ejecutar_nmcli_programa(programa, "crear perfil con UUID", &refs, None, false)?;
    if let Some(secreto) = secreto_wpa {
        configurar_psk_wifi_por_uuid_con_programa(programa, uuid, secreto)?;
    }
    Ok(())
}
impl NmBackend for RealNmBackend {
    fn listar(&self) -> Result<Vec<ConexionNm>, String> {
        let out = ejecutar_nmcli(
            "listar conexiones",
            &["-t", "-f", "UUID,TYPE,NAME", "connection", "show"],
        )?;
        parse_listado_conexiones(&out_text(out))
    }

    fn activas(&self) -> Result<Vec<ConexionActivaNm>, String> {
        let out = ejecutar_nmcli(
            "listar conexiones activas",
            &[
                "-t",
                "-f",
                "UUID,NAME,DEVICE",
                "connection",
                "show",
                "--active",
            ],
        )?;
        parse_conexiones_activas(&out_text(out))
    }

    fn campo(&self, uuid: &str, campo: &str) -> Result<String, String> {
        if !proxy_manager::core::nm::validar_uuid(uuid) {
            return Err("UUID invalido en consulta nmcli".to_string());
        }
        let out = ejecutar_nmcli(
            "consultar campo",
            &["-t", "-g", campo, "connection", "show", "uuid", uuid],
        )?;
        parse_valor_terse(&out_text(out))
    }

    fn crear(
        &self,
        uuid: &str,
        args: &[String],
        secreto_wpa: Option<&SecretoWpa>,
    ) -> Result<(), String> {
        crear_perfil_con_programa("nmcli", uuid, args, secreto_wpa)
    }

    fn modificar_uuid(&self, uuid: &str, args: &[String]) -> Result<(), String> {
        if !proxy_manager::core::nm::validar_uuid(uuid) {
            return Err("UUID invalido para modificar perfil".to_string());
        }
        let mut full: Vec<&str> = vec!["connection", "modify", "uuid", uuid];
        full.extend(args.iter().map(String::as_str));
        ejecutar_nmcli("modificar perfil por UUID", &full).map(|_| ())
    }

    fn activar_uuid(&self, uuid: &str, iface: Option<&str>, ask: bool) -> Result<(), String> {
        if !proxy_manager::core::nm::validar_uuid(uuid) {
            return Err("UUID invalido para activar perfil".to_string());
        }
        let mut full: Vec<&str> = Vec::new();
        if ask {
            full.push("--ask");
        }
        full.extend(["connection", "up", "uuid", uuid]);
        if let Some(i) = iface {
            full.extend(["ifname", i]);
        }
        ejecutar_nmcli("activar perfil por UUID", &full).map(|_| ())
    }

    fn verificar_psk_establecida(&self, uuid: &str) -> proxy_manager::core::nm::EstadoPsk {
        verificar_psk_establecida_real(uuid)
    }

    fn configurar_psk_uuid(&self, uuid: &str, secreto: &SecretoWpa) -> Result<(), String> {
        configurar_psk_wifi_por_uuid_con_programa("nmcli", uuid, secreto)
    }

    fn desactivar_uuid(&self, uuid: &str) -> Result<(), String> {
        if !proxy_manager::core::nm::validar_uuid(uuid) {
            return Err("UUID invalido para desactivar perfil".to_string());
        }
        ejecutar_nmcli(
            "desactivar perfil por UUID",
            &["connection", "down", "uuid", uuid],
        )
        .map(|_| ())
    }
}

fn nm_registro_por_rol(role: proxy_manager::core::nm::RolPerfilNm) -> Result<Option<RegistroPerfilNm>, String> {
    let reg = leer_registro_nm_actual()?;
    Ok(reg.and_then(|r| r.obtener(role).cloned()))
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
            motivo: format!(
                "las reglas no coinciden con la especificacion registrada: {}",
                e
            ),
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
        return Err(
            "la especificacion de propiedad no coincide con las reglas a instalar".to_string(),
        );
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
                ExistenciaTabla::Existe { .. } => {
                    "tabla presente; registro preparing conservado".to_string()
                }
                ExistenciaTabla::Indeterminada { motivo } => {
                    format!(
                        "existencia indeterminada ({}); registro preparing conservado",
                        motivo
                    )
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
                format!(
                    "existencia indeterminada ({}); registro preparing conservado",
                    motivo
                )
            }
        };
        return Err(format!(
            "no se pudo aplicar el batch nft: {}; {}",
            e, rollback
        ));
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
    actualizar_registro_propietario_en(dir_path, uid_esperado, &preparando, &owned).map_err(
        |e| {
            format!(
                "no se pudo actualizar el registro a owned ({}); se conserva para recuperacion",
                e
            )
        },
    )?;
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

fn registro_actualizado_desde_spec(
    actual: &NftOwnership,
    roles: &NftRoles,
    spec: &KillswitchSpec,
) -> Result<NftOwnership, String> {
    if actual.family != "inet" || actual.table != spec.table {
        return Err(format!(
            "el registro de propiedad no corresponde a table inet {}",
            spec.table
        ));
    }
    let mut nuevo = actual.clone();
    nuevo.state = EstadoInstalacionNft::Owned;
    nuevo.family = "inet".to_string();
    nuevo.table = spec.table.clone();
    nuevo.tun = spec.tun.clone();
    nuevo.upstream = spec.upstream.clone();
    nuevo.proxy_ip = spec.proxy_ip.clone();
    nuevo.proxy_port = spec.proxy_port;
    nuevo.hotspot_iface = roles.hotspot_iface.clone();
    nuevo.hotspot_network = roles.hotspot_network.clone();
    nuevo.ethernet_iface = roles.ethernet_iface.clone();
    nuevo.ethernet_network = roles.ethernet_network.clone();
    if nuevo.spec()? != *spec {
        return Err(
            "la especificacion actualizada no coincide con las reglas a instalar".to_string(),
        );
    }
    Ok(nuevo)
}

fn confirmar_propiedad_registro_con<N: NftBackend>(
    nft: &N,
    esperado: &NftOwnership,
) -> Result<(), String> {
    let existencia = consultar_existencia_tabla_con(nft, &esperado.table);
    match evaluar_propiedad_tabla(&esperado.table, &existencia, Ok(Some(esperado.clone()))) {
        Ok(PropiedadTabla::Propia(rec)) if rec == *esperado => Ok(()),
        Ok(PropiedadTabla::Propia(_)) => {
            Err("la tabla instalada no coincide exactamente con el registro esperado".to_string())
        }
        Ok(PropiedadTabla::Ausente { .. }) => {
            Err("la tabla desaparecio durante la verificacion de propiedad".to_string())
        }
        Ok(PropiedadTabla::Ajena { motivo }) => Err(format!(
            "la tabla no supera la validacion de propiedad: {}",
            motivo
        )),
        Err(e) => Err(format!(
            "no se pudo verificar la propiedad de la tabla: {}",
            e
        )),
    }
}

fn confirmar_registro_persistido_con(
    dir_path: &Path,
    uid_esperado: u32,
    esperado: &NftOwnership,
) -> Result<(), String> {
    match leer_registro_propietario_en(dir_path, uid_esperado) {
        Ok(Some(leido)) if leido == *esperado => Ok(()),
        Ok(Some(_)) => {
            Err("el registro persistido no coincide con el registro esperado".to_string())
        }
        Ok(None) => Err("el registro de propiedad desaparecio tras persistirlo".to_string()),
        Err(e) => Err(format!("no se pudo releer el registro de propiedad: {}", e)),
    }
}

/// Actualiza la proteccion existente conservando la propiedad verificada.
/// La tabla se reemplaza en un unico batch atomico; nunca se invoca delete_table.
/// Si el batch se aplica pero la persistencia del registro falla o se interrumpe,
/// la tabla nueva permanece validada y un reintento reconoce el estado desde el
/// registro anterior sin volver a aplicar el batch.
fn actualizar_killswitch_con_persistencia<N, FP>(
    nft: &N,
    spec: &KillswitchSpec,
    roles: &NftRoles,
    dir_path: &Path,
    uid_esperado: u32,
    mut actualizar_registro: FP,
) -> Result<NftOwnership, String>
where
    N: NftBackend,
    FP: FnMut(&NftOwnership, &NftOwnership) -> Result<(), String>,
{
    if !validar_nft_table(&spec.table) {
        return Err("nombre de tabla invalido para actualizar proteccion".to_string());
    }
    let existencia = consultar_existencia_tabla_con(nft, &spec.table);
    let actual = match leer_registro_propietario_en(dir_path, uid_esperado) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(
            "no existe registro de propiedad; no se actualiza una tabla sin propiedad verificable"
                .to_string(),
        ),
        Err(e) => {
            return Err(format!(
                "registro de propiedad corrupto o inaccesible; no se modifica la tabla: {}",
                e
            ))
        }
    };
    if actual.family != "inet" || actual.table != spec.table {
        return Err(format!(
            "el registro de propiedad pertenece a {} {}, no a table inet {}",
            actual.family, actual.table, spec.table
        ));
    }
    let prop_actual = evaluar_propiedad_tabla(&spec.table, &existencia, Ok(Some(actual.clone())))?;
    let rec = match prop_actual {
        PropiedadTabla::Propia(rec) => rec,
        PropiedadTabla::Ausente { .. } => {
            return Err(format!(
                "la tabla inet {} no existe; no se actualiza ni se retira el registro",
                spec.table
            ))
        }
        PropiedadTabla::Ajena { motivo } => {
            // Si el batch anterior se aplico pero no llego a persistirse el registro,
            // la tabla coincide exactamente con el candidato derivado del registro
            // anterior y de la especificacion solicitada.
            let candidato = registro_actualizado_desde_spec(&actual, roles, spec).map_err(|e| {
                format!(
                    "la tabla inet {} no es verificable como propiedad actualizable ({}): {}",
                    spec.table, motivo, e
                )
            })?;
            let prop_candidato =
                evaluar_propiedad_tabla(&spec.table, &existencia, Ok(Some(candidato.clone())))?;
            match prop_candidato {
                PropiedadTabla::Propia(rec) if rec == candidato => {
                    actualizar_registro(&actual, &candidato).map_err(|e| {
                        format!(
                            "la tabla ya estaba actualizada pero no se pudo completar el registro de propiedad: {}; se conserva la proteccion y puede reintentarse",
                            e
                        )
                    })?;
                    confirmar_registro_persistido_con(dir_path, uid_esperado, &candidato)?;
                    confirmar_propiedad_registro_con(nft, &candidato)?;
                    return Ok(candidato);
                }
                _ => {
                    return Err(format!(
                        "la tabla inet {} existe pero no es propiedad verificable de Proxy Manager ({}); no se modifica",
                        spec.table, motivo
                    ))
                }
            }
        }
    };
    let rec_spec = rec.spec()?;
    if rec_spec == *spec {
        if rec.state == EstadoInstalacionNft::Owned {
            return Ok(rec);
        }
        let owned = rec.con_estado(EstadoInstalacionNft::Owned);
        actualizar_registro(&rec, &owned).map_err(|e| {
            format!(
                "no se pudo finalizar el registro owned de la proteccion existente: {}; se conserva la tabla",
                e
            )
        })?;
        confirmar_registro_persistido_con(dir_path, uid_esperado, &owned)?;
        confirmar_propiedad_registro_con(nft, &owned)?;
        return Ok(owned);
    }

    let nuevo = registro_actualizado_desde_spec(&rec, roles, spec)?;
    let batch = generar_batch_reemplazo_nft_con_marca(spec, &nuevo.owner_chain)?;
    nft.apply_batch(&batch).map_err(|e| {
        format!(
            "no se pudo aplicar el batch atomico de actualizacion de la proteccion: {}; se conserva la tabla anterior",
            e
        )
    })?;
    confirmar_propiedad_registro_con(nft, &nuevo).map_err(|e| {
        format!(
            "el batch de actualizacion se aplico pero la tabla resultante no supera la validacion: {}",
            e
        )
    })?;
    actualizar_registro(&rec, &nuevo).map_err(|e| {
        format!(
            "la proteccion nftables se actualizo y permanece instalada, pero no se pudo persistir el registro de propiedad: {}; se conserva el registro anterior para recuperacion",
            e
        )
    })?;
    confirmar_registro_persistido_con(dir_path, uid_esperado, &nuevo)?;
    confirmar_propiedad_registro_con(nft, &nuevo)?;
    Ok(nuevo)
}

fn actualizar_killswitch_con<N: NftBackend>(
    nft: &N,
    spec: &KillswitchSpec,
    roles: &NftRoles,
    dir_path: &Path,
    uid_esperado: u32,
) -> Result<NftOwnership, String> {
    actualizar_killswitch_con_persistencia(
        nft,
        spec,
        roles,
        dir_path,
        uid_esperado,
        |esperado, nuevo| {
            actualizar_registro_propietario_en(dir_path, uid_esperado, esperado, nuevo)
        },
    )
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
                    motivo: "estado persistente ausente o incompleto con tabla existente"
                        .to_string(),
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
            motivo: "el registro de propiedad esta en estado preparing; se requiere recuperacion"
                .to_string(),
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

fn perfil_verificado_para_operacion(
    role: RolPerfilNm,
) -> Result<(RegistroPerfilNm, proxy_manager::core::nm::PerfilNmObservado), String> {
    proxy_manager::core::nm::verificar_owned_para_operacion(
        &RealNmBackend,
        nm_registro_por_rol(role),
        role,
    )
}

fn estado_activo_rol(role: RolPerfilNm) -> Result<(String, proxy_manager::core::nm::EstadoActivoNm), String> {
    let (rec, _) = perfil_verificado_para_operacion(role)?;
    let estado = proxy_manager::core::nm::estado_activo_uuid(&RealNmBackend, &rec.uuid)?;
    Ok((rec.uuid, estado))
}

fn hotspot_activo_resultado() -> Result<(String, proxy_manager::core::nm::EstadoActivoNm), String> {
    estado_activo_rol(RolPerfilNm::Hotspot)
}

fn ethernet_activo_resultado() -> Result<(String, proxy_manager::core::nm::EstadoActivoNm), String> {
    estado_activo_rol(RolPerfilNm::Ethernet)
}

fn hotspot_activo() -> bool {
    matches!(
        hotspot_activo_resultado(),
        Ok((_, proxy_manager::core::nm::EstadoActivoNm::Activo { .. }))
    )
}

fn hotspot_en_interfaz_correcta() -> bool {
    matches!(
        hotspot_activo_resultado(),
        Ok((_, proxy_manager::core::nm::EstadoActivoNm::Activo { device })) if device == hotspot_iface()
    )
}

fn ethernet_activo() -> bool {
    matches!(
        ethernet_activo_resultado(),
        Ok((_, proxy_manager::core::nm::EstadoActivoNm::Activo { .. }))
    )
}

fn ethernet_en_interfaz_correcta() -> bool {
    matches!(
        ethernet_activo_resultado(),
        Ok((_, proxy_manager::core::nm::EstadoActivoNm::Activo { device })) if device == ethernet_iface()
    )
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
fn preparar_spec_killswitch_actual(
    upstream_iface: &str,
    proxy_ip: &str,
    proxy_port: u16,
) -> Result<(KillswitchSpec, NftRoles), String> {
    let st = proxy_state_read().ok_or_else(|| {
        "Estado del proxy ausente o incompleto; no se generan reglas nftables.".to_string()
    })?;
    validar_estado_proxy(&st, &tun()).map_err(|e| format!("Estado del proxy invalido: {}", e))?;
    if st.ip != proxy_ip || st.upstream_iface != upstream_iface {
        return Err(format!(
            "El estado registrado ({} por {}) no coincide con la instalacion solicitada ({} por {}).",
            st.ip, st.upstream_iface, proxy_ip, upstream_iface
        ));
    }
    let actual = ruta_upstream_para_ip_con(&st.ip, &tun(), ip_output)
        .map_err(|e| {
            format!(
                "No se pudo verificar el upstream actual antes de instalar: {}",
                e
            )
        })?
        .iface;
    if actual != st.upstream_iface {
        return Err(format!(
            "Upstream registrado '{}' distinto del actual '{}'; no se generan reglas nuevas.",
            st.upstream_iface, actual
        ));
    }
    let roles = roles_nft_actuales(proxy_port);
    let spec = construir_spec_killswitch(&roles, &st.upstream_iface, &st.ip)
        .map_err(|e| format!("No se pueden generar las reglas nftables: {}", e))?;
    Ok((spec, roles))
}

fn instalar_killswitch(upstream_iface: &str, proxy_ip: &str, proxy_port: u16) -> bool {
    let (spec, roles) = match preparar_spec_killswitch_actual(upstream_iface, proxy_ip, proxy_port)
    {
        Ok(v) => v,
        Err(e) => {
            println!("{}", e);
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

/// Para una sesion nueva: instala la proteccion si no existe o verifica/actualiza
/// la existente sin retirarla. Se usa tras arrancar tun2socks y antes de cambiar
/// la ruta por defecto.
fn asegurar_killswitch_activacion(upstream_iface: &str, proxy_ip: &str, proxy_port: u16) -> bool {
    let (spec, roles) = match preparar_spec_killswitch_actual(upstream_iface, proxy_ip, proxy_port)
    {
        Ok(v) => v,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    let dir = Path::new(NFT_OWNER_DIR);
    match preflight_activacion_killswitch() {
        Ok(PropiedadTabla::Propia(_)) => {
            match actualizar_killswitch_con(&NftReal, &spec, &roles, dir, UID_ROOT) {
                Ok(_) => true,
                Err(e) => {
                    println!(
                        "No se pudo verificar/actualizar el kill switch existente: {}",
                        e
                    );
                    false
                }
            }
        }
        Ok(PropiedadTabla::Ausente { registro: None }) => match instalar_killswitch_con(
            &NftReal,
            &spec,
            &roles,
            dir,
            UID_ROOT,
            || leer_hex_aleatorio(16),
            || leer_hex_aleatorio(16),
        ) {
            Ok(_) => true,
            Err(e) => {
                println!("No se pudo instalar el kill switch nftables: {}", e);
                false
            }
        },
        Ok(PropiedadTabla::Ausente { registro: Some(_) }) => {
            println!("Existe un registro de propiedad sin tabla; no se instala ni sobrescribe.");
            false
        }
        Ok(PropiedadTabla::Ajena { motivo }) => {
            println!(
                "la tabla inet {} existe pero no es propiedad verificable de Proxy Manager ({}); no se modifica",
                spec.table, motivo
            );
            false
        }
        Err(e) => {
            println!("No se pudo verificar la propiedad nftables: {}", e);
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
    let plan = planificar_dns_tunel(udp_supported);
    let tun_dev = tun();
    if !valid_iface(&tun_dev) {
        println!("Interfaz del tunel no valida para DNS.");
        return false;
    }
    if !ok_cmd(
        "resolvectl",
        &[
            "dns",
            tun_dev.as_str(),
            plan.servidores[0],
            plan.servidores[1],
        ],
    ) {
        return false;
    }
    if !ok_cmd("resolvectl", &["domain", tun_dev.as_str(), plan.dominio]) {
        return false;
    }
    let _ = ok_cmd(
        "resolvectl",
        &["default-route", tun_dev.as_str(), plan.default_route],
    );

    if !plan.solicitar_dot {
        let _ = ok_cmd("resolvectl", &["dnsovertls", tun_dev.as_str(), "no"]);
    } else {
        if !ok_cmd("resolvectl", &["dnsovertls", tun_dev.as_str(), "yes"]) {
            println!("Aviso: no se pudo habilitar DoT. DNS usara TCP/53 como fallback (lento).");
        } else {
            let after = text_cmd("resolvectl", &["status", tun_dev.as_str()]);
            if !evaluar_estado_resolved(&after).dot_activo {
                println!("Aviso: DoT fue solicitado pero systemd-resolved no lo muestra activo; DNS usara TCP/53 como fallback (lento).");
            }
        }
    }

    let status = text_cmd("resolvectl", &["status", tun_dev.as_str()]);
    evaluar_estado_resolved(&status).dns_configurado
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamiliaRuta {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RutaAdministrada {
    DefaultTun {
        familia: FamiliaRuta,
        dev: String,
        metric: String,
    },
    ServidorProxy {
        ip: String,
        via: Option<String>,
        dev: String,
    },
}

impl RutaAdministrada {
    fn descripcion(&self) -> String {
        match self {
            RutaAdministrada::DefaultTun {
                familia,
                dev,
                metric,
            } => format!(
                "ruta default {} dev {} metric {}",
                match familia {
                    FamiliaRuta::V4 => "IPv4",
                    FamiliaRuta::V6 => "IPv6",
                },
                dev,
                metric
            ),
            RutaAdministrada::ServidorProxy { ip, via, dev } => match via {
                Some(gw) => format!("ruta {}/32 via {} dev {}", ip, gw, dev),
                None => format!("ruta {}/32 dev {}", ip, dev),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Presencia {
    Presente,
    Ausente,
    Indeterminada(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EstadoDns {
    Aplicada,
    Ausente,
    Indeterminada(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EstadoRecurso {
    Ausente,
    Limpiado,
    Fallo(String),
    Indeterminado(String),
}

impl EstadoRecurso {
    fn es_satisfactorio(&self) -> bool {
        matches!(self, EstadoRecurso::Ausente | EstadoRecurso::Limpiado)
    }
}

trait LimpiezaSistema {
    fn consultar_ruta(&self, ruta: &RutaAdministrada) -> Presencia;
    fn eliminar_ruta(&self, ruta: &RutaAdministrada) -> Result<(), String>;
    fn consultar_tun(&self, dev: &str) -> Presencia;
    fn eliminar_tun(&self, dev: &str) -> Result<(), String>;
    fn consultar_dns(&self, dev: &str) -> EstadoDns;
    fn desactivar_dot_dns(&self, dev: &str) -> Result<(), String>;
    fn revertir_dns(&self, dev: &str) -> Result<(), String>;
}

fn valor_opcion_ruta<'a>(tokens: &'a [&str], clave: &str) -> Option<&'a str> {
    tokens
        .windows(2)
        .find_map(|w| if w[0] == clave { Some(w[1]) } else { None })
}

fn linea_ruta_coincide(linea: &str, ruta: &RutaAdministrada) -> bool {
    let tokens: Vec<&str> = linea.split_whitespace().collect();
    let first = match tokens.first() {
        Some(v) => *v,
        None => return false,
    };
    match ruta {
        RutaAdministrada::DefaultTun { dev, metric, .. } => {
            first == "default"
                && valor_opcion_ruta(&tokens, "dev") == Some(dev.as_str())
                && valor_opcion_ruta(&tokens, "metric") == Some(metric.as_str())
        }
        RutaAdministrada::ServidorProxy { ip, via, dev } => {
            let destino = format!("{}/32", ip);
            if first != ip.as_str() && first != destino.as_str() {
                return false;
            }
            if valor_opcion_ruta(&tokens, "dev") != Some(dev.as_str()) {
                return false;
            }
            match via {
                Some(gw) => valor_opcion_ruta(&tokens, "via") == Some(gw.as_str()),
                None => valor_opcion_ruta(&tokens, "via").is_none(),
            }
        }
    }
}

fn ruta_presente_en_salida(salida: &str, ruta: &RutaAdministrada) -> bool {
    salida.lines().any(|linea| linea_ruta_coincide(linea, ruta))
}

fn parsear_nombres_enlaces(salida: &str) -> Result<Vec<String>, String> {
    let mut nombres = Vec::new();
    for linea in salida.lines() {
        if linea.trim().is_empty() {
            continue;
        }
        let (_, resto) = linea
            .split_once(':')
            .ok_or_else(|| format!("linea de enlace inesperada: '{}'", linea))?;
        let nombre = resto
            .trim_start()
            .split(|c: char| c.is_whitespace() || c == ':')
            .next()
            .unwrap_or("")
            .split('@')
            .next()
            .unwrap_or("");
        if nombre.is_empty() {
            return Err(format!("linea de enlace sin nombre: '{}'", linea));
        }
        nombres.push(nombre.to_string());
    }
    Ok(nombres)
}

fn salida_dns_indica_config_app(salida: &str) -> bool {
    let servidores_app = salida.contains("1.1.1.1") && salida.contains("8.8.8.8");
    let dominio_app = salida.lines().any(|linea| {
        let t = linea.trim_start();
        t.starts_with("DNS Domain:") && t.contains("~.")
    });
    let dot_app = salida.contains("+DNSOverTLS");
    servidores_app || dominio_app || dot_app
}

fn stderr_resumido(o: &Output) -> String {
    let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
    if stderr.is_empty() {
        format!("codigo {:?}", o.status.code())
    } else {
        stderr
    }
}

fn ejecutar_ip(args: &[&str]) -> Result<(), String> {
    let o = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("no se pudo ejecutar ip: {}", e))?;
    if !o.status.success() {
        return Err(format!(
            "ip {} fallo: {}",
            args.join(" "),
            stderr_resumido(&o)
        ));
    }
    Ok(())
}

fn ejecutar_resolvectl(args: &[&str]) -> Result<(), String> {
    let o = Command::new("resolvectl")
        .args(args)
        .output()
        .map_err(|e| format!("no se pudo ejecutar resolvectl: {}", e))?;
    if !o.status.success() {
        return Err(format!(
            "resolvectl {} fallo: {}",
            args.join(" "),
            stderr_resumido(&o)
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EstadoServicioResolved {
    Activo,
    InactivoConfirmado,
    Indeterminado(String),
}

fn parsear_systemctl_show_resolved(salida: &str) -> EstadoServicioResolved {
    let mut load_state: Option<String> = None;
    let mut active_state: Option<String> = None;
    for line in salida.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((clave, valor)) = line.split_once('=') else {
            return EstadoServicioResolved::Indeterminado(
                "salida de systemctl show mal formada".to_string(),
            );
        };
        let valor = valor.trim();
        if valor.is_empty() {
            return EstadoServicioResolved::Indeterminado(format!(
                "propiedad {} vacia en systemctl show",
                clave
            ));
        }
        match clave {
            "LoadState" => {
                if load_state.replace(valor.to_string()).is_some() {
                    return EstadoServicioResolved::Indeterminado(
                        "LoadState duplicado en systemctl show".to_string(),
                    );
                }
            }
            "ActiveState" => {
                if active_state.replace(valor.to_string()).is_some() {
                    return EstadoServicioResolved::Indeterminado(
                        "ActiveState duplicado en systemctl show".to_string(),
                    );
                }
            }
            _ => {}
        }
    }
    let load = match load_state {
        Some(v) => v,
        None => {
            return EstadoServicioResolved::Indeterminado(
                "falta LoadState en systemctl show".to_string(),
            )
        }
    };
    let active = match active_state {
        Some(v) => v,
        None => {
            return EstadoServicioResolved::Indeterminado(
                "falta ActiveState en systemctl show".to_string(),
            )
        }
    };
    match load.as_str() {
        "not-found" => return EstadoServicioResolved::InactivoConfirmado,
        "error" => {
            return EstadoServicioResolved::Indeterminado(
                "systemd no pudo cargar la unidad systemd-resolved".to_string(),
            )
        }
        _ => {}
    }
    match active.as_str() {
        "active" => EstadoServicioResolved::Activo,
        "inactive" => EstadoServicioResolved::InactivoConfirmado,
        "failed" => EstadoServicioResolved::Indeterminado(
            "systemd-resolved en estado failed".to_string(),
        ),
        "activating" | "deactivating" | "reloading" | "refreshing" => {
            EstadoServicioResolved::Indeterminado(format!(
                "systemd-resolved en estado transitorio {}",
                active
            ))
        }
        otro => EstadoServicioResolved::Indeterminado(format!(
            "ActiveState inesperado para systemd-resolved: {}",
            otro
        )),
    }
}

fn consultar_servicio_resolved_con(programa: &str) -> EstadoServicioResolved {
    let o = match Command::new(programa)
        .args([
            "show",
            "--property=LoadState,ActiveState",
            "--no-pager",
            "systemd-resolved.service",
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return EstadoServicioResolved::Indeterminado(format!(
                "no se pudo ejecutar systemctl show: {}",
                e
            ))
        }
    };
    if !o.status.success() {
        let code = o
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "desconocido".to_string());
        return EstadoServicioResolved::Indeterminado(format!(
            "systemctl show fallo con codigo {}: {}",
            code,
            stderr_resumido(&o)
        ));
    }
    let texto = match std::str::from_utf8(&o.stdout) {
        Ok(t) => t,
        Err(_) => {
            return EstadoServicioResolved::Indeterminado(
                "salida de systemctl show no es UTF-8 valida".to_string(),
            )
        }
    };
    parsear_systemctl_show_resolved(texto)
}

fn permitir_consulta_dns_segun_servicio(estado: EstadoServicioResolved) -> Result<(), EstadoDns> {
    match estado {
        EstadoServicioResolved::Activo => Ok(()),
        EstadoServicioResolved::InactivoConfirmado => Err(EstadoDns::Indeterminada(
            "systemd-resolved esta inactivo o la unidad no existe; no se puede verificar si la configuracion DNS del tunel fue restaurada".to_string(),
        )),
        EstadoServicioResolved::Indeterminado(motivo) => Err(EstadoDns::Indeterminada(format!(
            "no se pudo determinar el estado de systemd-resolved: {}",
            motivo
        ))),
    }
}

struct LimpiezaReal;

impl LimpiezaSistema for LimpiezaReal {
    fn consultar_ruta(&self, ruta: &RutaAdministrada) -> Presencia {
        let familia = match ruta {
            RutaAdministrada::DefaultTun {
                familia: FamiliaRuta::V6,
                ..
            } => "-6",
            _ => "-4",
        };
        match ip_output(&[familia, "route", "show"]) {
            Ok(salida) => {
                if ruta_presente_en_salida(&salida, ruta) {
                    Presencia::Presente
                } else {
                    Presencia::Ausente
                }
            }
            Err(e) => Presencia::Indeterminada(format!(
                "no se pudo consultar {}: {}",
                ruta.descripcion(),
                e
            )),
        }
    }

    fn eliminar_ruta(&self, ruta: &RutaAdministrada) -> Result<(), String> {
        match ruta {
            RutaAdministrada::DefaultTun {
                familia,
                dev,
                metric,
            } => {
                let familia_arg = match familia {
                    FamiliaRuta::V4 => "-4",
                    FamiliaRuta::V6 => "-6",
                };
                ejecutar_ip(&[
                    familia_arg,
                    "route",
                    "del",
                    "default",
                    "dev",
                    dev.as_str(),
                    "metric",
                    metric.as_str(),
                ])
            }
            RutaAdministrada::ServidorProxy { ip, via, dev } => {
                let destino = format!("{}/32", ip);
                let mut args: Vec<&str> = vec!["-4", "route", "del", &destino];
                if let Some(gw) = via {
                    args.push("via");
                    args.push(gw.as_str());
                }
                args.push("dev");
                args.push(dev.as_str());
                ejecutar_ip(&args)
            }
        }
    }

    fn consultar_tun(&self, dev: &str) -> Presencia {
        let o = match Command::new("ip").args(["-o", "link", "show"]).output() {
            Ok(o) => o,
            Err(e) => {
                return Presencia::Indeterminada(format!(
                    "no se pudo ejecutar ip -o link show: {}",
                    e
                ))
            }
        };
        if !o.status.success() {
            return Presencia::Indeterminada(format!(
                "ip -o link show fallo: {}",
                stderr_resumido(&o)
            ));
        }
        match parsear_nombres_enlaces(&out_text(o)) {
            Ok(nombres) => {
                if nombres.iter().any(|n| n == dev) {
                    Presencia::Presente
                } else {
                    Presencia::Ausente
                }
            }
            Err(e) => Presencia::Indeterminada(e),
        }
    }

    fn eliminar_tun(&self, dev: &str) -> Result<(), String> {
        ejecutar_ip(&["link", "del", dev])
    }

    fn consultar_dns(&self, dev: &str) -> EstadoDns {
        if !command_exists("resolvectl") {
            return EstadoDns::Indeterminada(
                "resolvectl no disponible; no se puede verificar el DNS del tunel".to_string(),
            );
        }
        if let Err(estado) =
            permitir_consulta_dns_segun_servicio(consultar_servicio_resolved_con("systemctl"))
        {
            return estado;
        }
        let o = match Command::new("resolvectl").args(["status", dev]).output() {
            Ok(o) => o,
            Err(e) => {
                return EstadoDns::Indeterminada(format!(
                    "no se pudo ejecutar resolvectl status {}: {}",
                    dev, e
                ))
            }
        };
        if !o.status.success() {
            return EstadoDns::Indeterminada(format!(
                "resolvectl status {} fallo: {}",
                dev,
                stderr_resumido(&o)
            ));
        }
        let salida = String::from_utf8_lossy(&o.stdout);
        if salida_dns_indica_config_app(&salida) {
            EstadoDns::Aplicada
        } else {
            EstadoDns::Ausente
        }
    }

    fn desactivar_dot_dns(&self, dev: &str) -> Result<(), String> {
        ejecutar_resolvectl(&["dnsovertls", dev, "no"])
    }

    fn revertir_dns(&self, dev: &str) -> Result<(), String> {
        ejecutar_resolvectl(&["revert", dev])
    }
}

fn sufijo_error_operacion(resultado: &Result<(), String>) -> String {
    match resultado {
        Ok(()) => String::new(),
        Err(e) => format!(" ({})", e),
    }
}

fn limpiar_ruta_con<S: LimpiezaSistema>(sistema: &S, ruta: &RutaAdministrada) -> EstadoRecurso {
    let descripcion = ruta.descripcion();
    match sistema.consultar_ruta(ruta) {
        Presencia::Ausente => EstadoRecurso::Ausente,
        Presencia::Indeterminada(motivo) => EstadoRecurso::Indeterminado(format!(
            "{}: no se pudo consultar su estado: {}",
            descripcion, motivo
        )),
        Presencia::Presente => {
            let eliminacion = sistema.eliminar_ruta(ruta);
            match sistema.consultar_ruta(ruta) {
                Presencia::Ausente => EstadoRecurso::Limpiado,
                Presencia::Presente => EstadoRecurso::Fallo(format!(
                    "{} sigue presente tras intentar eliminarla{}",
                    descripcion,
                    sufijo_error_operacion(&eliminacion)
                )),
                Presencia::Indeterminada(motivo) => EstadoRecurso::Indeterminado(format!(
                    "{}: no se pudo verificar su ausencia posterior: {}",
                    descripcion, motivo
                )),
            }
        }
    }
}

fn limpiar_tun_desde_estado_con<S: LimpiezaSistema>(
    sistema: &S,
    dev: &str,
    estado_inicial: Presencia,
) -> EstadoRecurso {
    match estado_inicial {
        Presencia::Ausente => EstadoRecurso::Ausente,
        Presencia::Indeterminada(motivo) => EstadoRecurso::Indeterminado(format!(
            "interfaz TUN {}: no se pudo consultar su estado: {}",
            dev, motivo
        )),
        Presencia::Presente => {
            let eliminacion = sistema.eliminar_tun(dev);
            match sistema.consultar_tun(dev) {
                Presencia::Ausente => EstadoRecurso::Limpiado,
                Presencia::Presente => EstadoRecurso::Fallo(format!(
                    "interfaz TUN {} sigue presente tras intentar eliminarla{}",
                    dev,
                    sufijo_error_operacion(&eliminacion)
                )),
                Presencia::Indeterminada(motivo) => EstadoRecurso::Indeterminado(format!(
                    "interfaz TUN {}: no se pudo verificar su ausencia posterior: {}",
                    dev, motivo
                )),
            }
        }
    }
}

fn limpiar_dns_con<S: LimpiezaSistema>(sistema: &S, dev: &str) -> EstadoRecurso {
    match sistema.consultar_dns(dev) {
        EstadoDns::Ausente => EstadoRecurso::Ausente,
        EstadoDns::Indeterminada(motivo) => EstadoRecurso::Indeterminado(format!(
            "DNS de {}: no se pudo verificar su estado: {}",
            dev, motivo
        )),
        EstadoDns::Aplicada => {
            let dot = sistema.desactivar_dot_dns(dev);
            let revert = sistema.revertir_dns(dev);
            match sistema.consultar_dns(dev) {
                EstadoDns::Ausente => EstadoRecurso::Limpiado,
                EstadoDns::Aplicada => EstadoRecurso::Fallo(format!(
                    "DNS de {} sigue configurado por la aplicacion tras intentar restaurarlo (dnsovertls{}) (revert{})",
                    dev,
                    sufijo_error_operacion(&dot),
                    sufijo_error_operacion(&revert)
                )),
                EstadoDns::Indeterminada(motivo) => EstadoRecurso::Indeterminado(format!(
                    "DNS de {}: no se pudo verificar la restauracion posterior: {}",
                    dev, motivo
                )),
            }
        }
    }
}

fn eliminar_archivo_estado(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("no se pudo eliminar {}: {}", path.display(), e)),
    }
}

fn acumular_fallo_limpieza(fallos: &mut Vec<String>, nombre: &str, resultado: &EstadoRecurso) {
    match resultado {
        EstadoRecurso::Ausente | EstadoRecurso::Limpiado => {}
        EstadoRecurso::Fallo(motivo) => fallos.push(format!("{}: {}", nombre, motivo)),
        EstadoRecurso::Indeterminado(motivo) => {
            fallos.push(format!("{} (indeterminado): {}", nombre, motivo))
        }
    }
}

struct DatosLimpieza<'a> {
    state: &'a Path,
    pidfile: &'a Path,
    tun_dev: &'a str,
    route_metric: &'a str,
    tabla_nft: &'a str,
    nft_dir: &'a Path,
    uid_nft: u32,
}

/// Limpieza verificable e idempotente. El orden es:
/// proceso -> YAML -> rutas -> DNS -> TUN -> proteccion (si explicita) -> archivos.
/// Cualquier fallo o estado indeterminado conserva PIDFILE/STATE y, en modo
/// explicito, impide retirar el kill switch.
fn limpiar_sesion_proxy_con<S, N, P, Y>(
    retirar_proteccion: bool,
    datos: &DatosLimpieza,
    sistema: &S,
    nft: &N,
    preparar_proceso: P,
    limpiar_yaml: Y,
) -> bool
where
    S: LimpiezaSistema,
    N: NftBackend,
    P: FnOnce() -> Result<Option<String>, String>,
    Y: FnOnce(&str) -> bool,
{
    if retirar_proteccion {
        match preflight_retirada_killswitch_con(datos.tabla_nft, datos.nft_dir, datos.uid_nft, nft)
        {
            Ok(PropiedadTabla::Propia(_)) | Ok(PropiedadTabla::Ausente { .. }) => {}
            Ok(PropiedadTabla::Ajena { motivo }) => {
                println!(
                    "la tabla inet {} existe pero no es propiedad verificable de Proxy Manager ({}); no se modifica nada",
                    datos.tabla_nft, motivo
                );
                return false;
            }
            Err(e) => {
                println!(
                    "Preflight de propiedad nftables fallido (desactivar proxy); no se modifica nada: {}",
                    e
                );
                return false;
            }
        }
    }

    let yaml_config = match preparar_proceso() {
        Ok(c) => c,
        Err(e) => {
            println!("{}", e);
            println!("No se completa la limpieza; se conservan estado, YAML, tun y proteccion.");
            return false;
        }
    };
    if let Some(nombre) = yaml_config {
        if !limpiar_yaml(&nombre) {
            println!(
                "No se pudo eliminar el YAML {}; se conservan estado y proteccion para reintentar.",
                nombre
            );
            return false;
        }
    }

    let state_existe = datos.state.is_file();
    let pid_existe = datos.pidfile.is_file();
    if !state_existe && !pid_existe {
        if retirar_proteccion {
            match quitar_killswitch_con(nft, datos.tabla_nft, datos.nft_dir, datos.uid_nft) {
                Ok(()) => {
                    println!("El proxy ya esta desactivado.");
                    return true;
                }
                Err(e) => {
                    println!("No se pudo retirar la proteccion residual: {}", e);
                    return false;
                }
            }
        } else {
            println!(
                "No hay sesion tun2socks activa; se conserva la proteccion nftables existente."
            );
            return true;
        }
    }

    let mut fallos: Vec<String> = Vec::new();
    let mut ruta_proxy: Option<RutaAdministrada> = None;

    if state_existe {
        let estado = fs::read_to_string(datos.state)
            .map_err(|e| format!("no se pudo leer STATE: {}", e))
            .and_then(|texto| {
                parse_proxy_state(&texto).ok_or_else(|| "STATE ilegible o corrupto".to_string())
            });
        match estado {
            Err(e) => {
                fallos.push(format!(
                    "STATE: {}; se conserva para recuperacion manual",
                    e
                ));
            }
            Ok(st) => match validar_estado_proxy(&st, datos.tun_dev) {
                Err(e) => fallos.push(format!("STATE invalido: {}", e)),
                Ok(()) => {
                    if st.route_added != "0" && st.route_added != "1" {
                        fallos.push(format!("STATE: route_added invalido '{}'", st.route_added));
                    } else if st.route_added == "1" {
                        if !st.upstream_gw.is_empty() && !validar_ip(&st.upstream_gw) {
                            fallos.push(format!("STATE: gateway invalido '{}'", st.upstream_gw));
                        } else {
                            ruta_proxy = Some(RutaAdministrada::ServidorProxy {
                                ip: st.ip.clone(),
                                via: if st.upstream_gw.is_empty() {
                                    None
                                } else {
                                    Some(st.upstream_gw.clone())
                                },
                                dev: st.upstream_iface.clone(),
                            });
                        }
                    }
                }
            },
        }
    } else {
        fallos.push(
            "STATE ausente con PIDFILE presente; no se puede verificar la ruta /32 al proxy"
                .to_string(),
        );
    }

    let mut rutas = vec![
        RutaAdministrada::DefaultTun {
            familia: FamiliaRuta::V4,
            dev: datos.tun_dev.to_string(),
            metric: datos.route_metric.to_string(),
        },
        RutaAdministrada::DefaultTun {
            familia: FamiliaRuta::V6,
            dev: datos.tun_dev.to_string(),
            metric: datos.route_metric.to_string(),
        },
    ];
    if let Some(ruta) = ruta_proxy {
        rutas.push(ruta);
    }
    for ruta in &rutas {
        let resultado = limpiar_ruta_con(sistema, ruta);
        acumular_fallo_limpieza(&mut fallos, &ruta.descripcion(), &resultado);
    }

    let tun_inicial = sistema.consultar_tun(datos.tun_dev);
    let dns_resultado = match &tun_inicial {
        Presencia::Ausente => EstadoRecurso::Ausente,
        _ => limpiar_dns_con(sistema, datos.tun_dev),
    };
    acumular_fallo_limpieza(&mut fallos, "DNS", &dns_resultado);

    let tun_resultado =
        if matches!(tun_inicial, Presencia::Presente) && !dns_resultado.es_satisfactorio() {
            println!(
                "No se elimina la interfaz TUN {} hasta confirmar la restauracion DNS.",
                datos.tun_dev
            );
            EstadoRecurso::Fallo(format!(
                "interfaz TUN {} no eliminada porque el DNS no se restauro",
                datos.tun_dev
            ))
        } else {
            limpiar_tun_desde_estado_con(sistema, datos.tun_dev, tun_inicial)
        };
    acumular_fallo_limpieza(&mut fallos, "interfaz TUN", &tun_resultado);

    if !fallos.is_empty() {
        for fallo in &fallos {
            println!("Recurso pendiente de limpieza: {}", fallo);
        }
        println!("Limpieza incompleta; se conservan PIDFILE y STATE para reintentar.");
        return false;
    }

    if retirar_proteccion {
        if let Err(e) = quitar_killswitch_con(nft, datos.tabla_nft, datos.nft_dir, datos.uid_nft) {
            println!("No se pudo retirar el kill switch: {}", e);
            println!("Se conservan PIDFILE y STATE para reintentar.");
            return false;
        }
    }

    if let Err(e) = eliminar_archivo_estado(datos.pidfile) {
        println!("No se pudo eliminar PIDFILE: {}", e);
        println!("Se conserva STATE para reintentar la limpieza.");
        return false;
    }
    if let Err(e) = eliminar_archivo_estado(datos.state) {
        println!("No se pudo eliminar STATE: {}", e);
        println!("Los recursos de red estan limpios; se reintentara la retirada de archivos.");
        return false;
    }

    if retirar_proteccion {
        println!("Proxy DESACTIVADO.");
        println!("DNS restaurado o ya ausente; tunel y rutas retirados.");
        println!("Conexion normal restaurada; kill switch desactivado por solicitud.");
    } else {
        println!("Sesion residual limpiada; se conserva el kill switch existente.");
    }
    true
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
    retirar_proteccion: bool,
) -> bool {
    ejecutar_si_preflight_ok(
        "abortar activacion",
        || {
            if retirar_proteccion {
                preflight_retirada_killswitch()
            } else {
                preflight_activacion_killswitch()
            }
        },
        || {
            println!("{}", mensaje);
            if !terminar_hijo_confirmado(child, pid) {
                println!(
                    "No se pudo confirmar la terminacion de tun2socks; se conservan el YAML {} y el estado.",
                    yaml_nombre
                );
                return false;
            }
            if !detener_comparticion_para_limpieza() {
                return false;
            }
            let tun_dev = tun();
            let route_metric = metric().to_string();
            let tabla_nft = killswitch_table();
            let datos = DatosLimpieza {
                state: Path::new(STATE),
                pidfile: Path::new(PIDFILE),
                tun_dev: &tun_dev,
                route_metric: &route_metric,
                tabla_nft: &tabla_nft,
                nft_dir: Path::new(NFT_OWNER_DIR),
                uid_nft: UID_ROOT,
            };
            let yaml_nombre = yaml_nombre.to_string();
            let _ = limpiar_sesion_proxy_con(
                retirar_proteccion,
                &datos,
                &LimpiezaReal,
                &NftReal,
                || Ok(Some(yaml_nombre)),
                |nombre| limpiar_yaml_si_libre(cfg, nombre),
            );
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
    let preflight_nft = match verificar_propiedad_tabla_actual_con(
        &killswitch_table(),
        Path::new(NFT_OWNER_DIR),
        UID_ROOT,
        &NftReal,
    ) {
        Ok(p) => p,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    if proxy_activo(cfg) {
        println!("El proxy ya esta activo.");
        if let Some(s) = proxy_state_read() {
            if s.ip != cfg.proxy_ip {
                println!(
                    "El estado persistente corresponde al servidor {} pero la configuracion actual apunta a {}; no se reutiliza la capacidad UDP del servidor anterior.",
                    s.ip, cfg.proxy_ip
                );
                return false;
            }
        }
        let udp_ok = proxy_state_read()
            .map(|s| udp_soportado_para_endpoint(&s, &cfg.proxy_ip, cfg.proxy_port))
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
                .args([
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "dev",
                    tun_dev.as_str(),
                    "metric",
                ])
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
    let hay_tabla_ajena = matches!(preflight_nft, PropiedadTabla::Ajena { .. });
    let hay_registro_propio =
        matches!(preflight_nft, PropiedadTabla::Ausente { registro: Some(_) });
    let hay_tabla_presente = hay_tabla_propia || hay_tabla_ajena;
    let hay_restos = Path::new(STATE).is_file()
        || Path::new(PIDFILE).is_file()
        || hay_tabla_presente
        || hay_registro_propio;
    let proteccion_preexistente = hay_tabla_presente;
    let retirar_proteccion = !proteccion_preexistente;

    if !buscar_tun2socks(cfg) {
        println!("No encuentro tun2socks. Utiliza la opcion 11 para instalarlo.");
        return false;
    }
    actualizar_proxy(cfg);
    if !validar_ip(&cfg.proxy_ip) || cfg.proxy_port == 0 {
        println!("IP o puerto SOCKS5 no valido.");
        return false;
    }

    let roles = roles_nft_actuales(cfg.proxy_port);
    let ruta_upstream = match preparar_activacion_proxy_con(
        cfg,
        &roles,
        Path::new(NFT_OWNER_DIR),
        UID_ROOT,
        &NftReal,
        || hay_restos,
        || {
            if limpiar_sesion_proxy(cfg, false) {
                Ok(())
            } else {
                Err(
                    "No se pudo limpiar la sesion residual; se conserva la proteccion existente y no se inicia una sesion nueva."
                        .to_string(),
                )
            }
        },
        || {
            ruta_upstream_para_ip_con(&cfg.proxy_ip, &tun_dev, ip_output).map_err(|e| {
                format!(
                    "No se pudo detectar la interfaz fisica para llegar al SOCKS5: {}",
                    e
                )
            })
        },
        || probar_proxy_tcp(cfg),
        |esperado, nuevo| {
            actualizar_registro_propietario_en(Path::new(NFT_OWNER_DIR), UID_ROOT, esperado, nuevo)
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    let iface = ruta_upstream.iface;
    let gw = ruta_upstream.gw;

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
        println!(
            "La interfaz {} ya existe sin una sesion registrada. No se modificara.",
            tun_dev
        );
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
        let _ = Command::new("ip")
            .args(["link", "del", tun_dev.as_str()])
            .status();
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
    let udp_flag = if udp_ok { "1" } else { "0" };
    let estado_proxy = ProxyState {
        ip: cfg.proxy_ip.clone(),
        upstream_iface: iface.clone(),
        upstream_gw: gw.clone(),
        ipv6: ipv6.to_string(),
        route_added: ruta_agregada.to_string(),
        udp_supported: udp_flag.to_string(),
        proxy_port: Some(cfg.proxy_port),
    };
    if let Err(e) = write_private(STATE, &serializar_proxy_state(&estado_proxy)) {
        println!("No se pudo escribir el estado: {}", e);
        let _ = Command::new("ip")
            .args(["link", "del", tun_dev.as_str()])
            .status();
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
            abortar_activacion_proxy(cfg, retirar_proteccion);
            return false;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => {
            println!("No se pudo duplicar el descriptor de {}: {}", LOG, e);
            abortar_activacion_proxy(cfg, retirar_proteccion);
            return false;
        }
    };
    let yaml = match crear_tun2socks_yaml(cfg, &tun_dev, &iface).and_then(|y| y.serializar()) {
        Ok(y) => y,
        Err(e) => {
            println!(
                "No se pudo generar la configuracion YAML de tun2socks: {}",
                e
            );
            abortar_activacion_proxy(cfg, retirar_proteccion);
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
            abortar_activacion_proxy(cfg, retirar_proteccion);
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
            abortar_activacion_proxy(cfg, retirar_proteccion);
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
            abortar_activacion_proxy(cfg, retirar_proteccion);
            return false;
        }
        Ok(None) => {}
        Err(e) => {
            let msg = format!("No se pudo comprobar el estado de tun2socks: {}", e);
            return abortar_activacion_sin_pidfile(
                cfg,
                &mut child,
                pid,
                &yaml_nombre,
                &msg,
                retirar_proteccion,
            );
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
                retirar_proteccion,
            );
        }
    };
    if let Err(e) = write_private(
        PIDFILE,
        &format!("{} {} config={}\n", pid, start_ticks, yaml_nombre),
    ) {
        let msg = format!("No se pudo escribir el PID: {}", e);
        return abortar_activacion_sin_pidfile(
            cfg,
            &mut child,
            pid,
            &yaml_nombre,
            &msg,
            retirar_proteccion,
        );
    }
    std::thread::sleep(Duration::from_secs(1));
    if !pidfile_matches_process(cfg) {
        return abortar_activacion_sin_pidfile(
            cfg,
            &mut child,
            pid,
            &yaml_nombre,
            &format!("No se pudo validar el proceso tun2socks. Revisa {}", LOG),
            retirar_proteccion,
        );
    }
    // Recolector en segundo plano para evitar procesos zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });

    // La proteccion se instala o actualiza ANTES de cambiar la ruta por defecto.
    if !asegurar_killswitch_activacion(&iface, &cfg.proxy_ip, cfg.proxy_port) {
        println!("No se activa el proxy sin proteccion global.");
        abortar_activacion_proxy(cfg, retirar_proteccion);
        return false;
    }

    let default_ok = Command::new("ip")
        .args([
            "-4",
            "route",
            "add",
            "default",
            "dev",
            tun_dev.as_str(),
            "metric",
        ])
        .arg(&route_metric)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !default_ok {
        println!("No se pudo establecer la ruta IPv4 por {}.", tun_dev);
        abortar_activacion_proxy(cfg, retirar_proteccion);
        return false;
    }

    if !configurar_dns_tunel(udp_ok) {
        println!("No se pudo aplicar/verificar DNS. Se revierte la activacion.");
        abortar_activacion_proxy(cfg, retirar_proteccion);
        return false;
    }

    if !ruta_por_tunel() {
        println!(
            "La ruta IPv4 no utiliza {}. Se revierte la activacion.",
            tun_dev
        );
        abortar_activacion_proxy(cfg, retirar_proteccion);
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
    let info = leer_pidfile_en(pidfile)
        .ok_or_else(|| "PIDFILE invalido; no se enviaran senales a ningun proceso.".to_string())?;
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

fn desactivar_proxy(cfg: &mut Config) -> bool {
    ejecutar_si_preflight_ok(
        "desactivar proxy",
        || preflight_retirada_killswitch(),
        || desactivar_proxy_tras_preflight(cfg),
    )
}

fn desactivar_proxy_tras_preflight(cfg: &mut Config) -> bool {
    limpiar_sesion_proxy(cfg, true)
}

fn detener_comparticion_para_limpieza() -> bool {
    if hotspot_activo() || Path::new(HOTSPOT_STATE).is_file() {
        if !desactivar_hotspot() {
            println!("No se continua: el hotspot no pudo apagarse/restaurarse con seguridad.");
            return false;
        }
    }
    if ethernet_activo() || Path::new(ETHERNET_STATE).is_file() {
        if !desactivar_ethernet() {
            println!(
                "No se continua: el modo Ethernet no pudo apagarse/restaurarse con seguridad."
            );
            return false;
        }
    }
    true
}

/// Limpia una sesion residual o completa una desactivacion explicita.
/// Con `retirar_proteccion == false` nunca llama a quitar_killswitch: conserva
/// la tabla nftables existente mientras se reconstruye la sesion.
fn limpiar_sesion_proxy(cfg: &Config, retirar_proteccion: bool) -> bool {
    if !detener_comparticion_para_limpieza() {
        return false;
    }
    let tun_dev = tun();
    let route_metric = metric().to_string();
    let tabla_nft = killswitch_table();
    let datos = DatosLimpieza {
        state: Path::new(STATE),
        pidfile: Path::new(PIDFILE),
        tun_dev: &tun_dev,
        route_metric: &route_metric,
        tabla_nft: &tabla_nft,
        nft_dir: Path::new(NFT_OWNER_DIR),
        uid_nft: UID_ROOT,
    };
    limpiar_sesion_proxy_con(
        retirar_proteccion,
        &datos,
        &LimpiezaReal,
        &NftReal,
        || {
            preparar_desactivacion_en(
                cfg,
                Path::new(PIDFILE),
                Path::new(RUNTIME_DIR),
                &tun_dev,
                &ProcFs,
            )
        },
        |nombre| limpiar_yaml_si_libre(cfg, nombre),
    )
}

fn abortar_activacion_tras_preflight(cfg: &mut Config, retirar_proteccion: bool) -> bool {
    if retirar_proteccion {
        desactivar_proxy_tras_preflight(cfg)
    } else {
        limpiar_sesion_proxy(cfg, false)
    }
}

fn abortar_activacion_proxy(cfg: &mut Config, retirar_proteccion: bool) -> bool {
    ejecutar_si_preflight_ok(
        "abortar activacion",
        || {
            if retirar_proteccion {
                preflight_retirada_killswitch()
            } else {
                preflight_activacion_killswitch()
            }
        },
        || abortar_activacion_tras_preflight(cfg, retirar_proteccion),
    )
}

/// Secuencia de recuperacion usada por `activar_proxy`:
/// 1. verifica propiedad antes de tocar nada;
/// 2. limpia restos de sesion sin retirar la tabla nftables;
/// 3. detecta upstream y actualiza la proteccion existente en un unico batch;
/// 4. solo despues prueba TCP contra el proxy.
/// Un fallo de TCP deja la proteccion existente instalada.
fn preparar_activacion_proxy_con<N, FRestos, FLimpiar, FDetectar, FTcp, FP>(
    cfg: &Config,
    roles: &NftRoles,
    dir_path: &Path,
    uid_esperado: u32,
    nft: &N,
    hay_restos: FRestos,
    limpiar_restos: FLimpiar,
    mut detectar_upstream: FDetectar,
    probar_tcp: FTcp,
    mut actualizar_registro: FP,
) -> Result<RutaUpstream, String>
where
    N: NftBackend,
    FRestos: FnOnce() -> bool,
    FLimpiar: FnOnce() -> Result<(), String>,
    FDetectar: FnMut() -> Result<RutaUpstream, String>,
    FTcp: FnOnce() -> bool,
    FP: FnMut(&NftOwnership, &NftOwnership) -> Result<(), String>,
{
    if !validar_ip(&cfg.proxy_ip) || cfg.proxy_port == 0 {
        return Err("IP o puerto SOCKS5 no valido.".to_string());
    }
    let mut propiedad =
        verificar_propiedad_tabla_actual_con(&roles.table, dir_path, uid_esperado, nft)?;
    if let PropiedadTabla::Ausente {
        registro: Some(rec),
    } = &propiedad
    {
        if rec.table != roles.table {
            return Err(format!(
                "existe un registro de propiedad de la tabla '{}' mientras se activa '{}'; no se continua",
                rec.table, roles.table
            ));
        }
    }
    let mut ruta_previa: Option<RutaUpstream> = None;
    if matches!(propiedad, PropiedadTabla::Ajena { .. }) {
        // Un intento previo pudo aplicar el batch y fallar antes de persistir el
        // registro. Solo se acepta si la tabla coincide exactamente con el
        // candidato derivado del registro anterior y de la configuracion actual.
        let ruta = detectar_upstream()?;
        let spec = construir_spec_killswitch(roles, &ruta.iface, &cfg.proxy_ip)?;
        actualizar_killswitch_con_persistencia(
            nft,
            &spec,
            roles,
            dir_path,
            uid_esperado,
            &mut actualizar_registro,
        )
        .map_err(|e| {
            format!(
                "la tabla inet {} no es propiedad verificable de Proxy Manager ni una actualizacion interrumpida valida: {}; no se modifica",
                roles.table, e
            )
        })?;
        ruta_previa = Some(ruta);
        propiedad =
            verificar_propiedad_tabla_actual_con(&roles.table, dir_path, uid_esperado, nft)?;
    }
    if hay_restos() {
        println!(
            "Se encontraron restos de una sesion anterior. Limpiando sin retirar la proteccion existente..."
        );
        limpiar_restos()?;
        propiedad =
            verificar_propiedad_tabla_actual_con(&roles.table, dir_path, uid_esperado, nft)?;
    }
    let ruta = match ruta_previa {
        Some(r) => r,
        None => detectar_upstream()?,
    };
    let spec = construir_spec_killswitch(roles, &ruta.iface, &cfg.proxy_ip)?;
    match propiedad {
        PropiedadTabla::Propia(_) => {
            actualizar_killswitch_con_persistencia(
                nft,
                &spec,
                roles,
                dir_path,
                uid_esperado,
                &mut actualizar_registro,
            )
            .map_err(|e| {
                format!(
                    "No se pudo mantener/actualizar la proteccion existente sin retirarla: {}",
                    e
                )
            })?;
        }
        PropiedadTabla::Ausente {
            registro: Some(rec),
        } => {
            if rec.table != roles.table {
                return Err(format!(
                    "el registro de propiedad pertenece a la tabla '{}', no a '{}'; no se modifica",
                    rec.table, roles.table
                ));
            }
            eliminar_registro_propietario_en(dir_path, uid_esperado, &rec).map_err(|e| {
                format!(
                    "no se pudo limpiar el registro de propiedad huerfano sin tabla: {}",
                    e
                )
            })?;
        }
        PropiedadTabla::Ausente { registro: None } => {}
        PropiedadTabla::Ajena { motivo } => {
            return Err(format!(
                "la tabla inet {} existe pero no es propiedad verificable de Proxy Manager ({}); no se modifica",
                roles.table, motivo
            ))
        }
    }
    if !probar_tcp() {
        return Err(format!(
            "No se puede abrir TCP hacia {}:{} por la ruta actual. La proteccion nftables existente permanece instalada.",
            cfg.proxy_ip, cfg.proxy_port
        ));
    }
    Ok(ruta)
}

// ------------------------- Hotspot -------------------------

fn inspeccion_perfil_hotspot() -> InspeccionPerfilNm {
    let role = RolPerfilNm::Hotspot;
    inspeccionar_perfil(
        &RealNmBackend,
        role,
        &hotspot_conn(),
        nm_registro_por_rol(role),
    )
}

fn inspeccion_perfil_ethernet() -> InspeccionPerfilNm {
    let role = RolPerfilNm::Ethernet;
    inspeccionar_perfil(
        &RealNmBackend,
        role,
        &ethernet_conn(),
        nm_registro_por_rol(role),
    )
}

fn perfil_hotspot_validado(obs: &proxy_manager::core::nm::PerfilNmObservado) -> Result<(), String> {
    let perfil = HotspotProfile {
        interface: obs.properties.interface.clone(),
        mode: obs.properties.mode.clone(),
        ipv4_method: obs.properties.ipv4_method.clone(),
        ipv6_method: obs.properties.ipv6_method.clone(),
    };
    proxy_manager::core::hotspot::validar_perfil_hotspot(&perfil, &hotspot_iface(), &hotspot_conn())
}

fn perfil_ethernet_validado(
    obs: &proxy_manager::core::nm::PerfilNmObservado,
) -> Result<(), String> {
    let perfil = EthernetProfile {
        interface: obs.properties.interface.clone(),
        ipv4_method: obs.properties.ipv4_method.clone(),
        ipv4_addresses: obs.properties.ipv4_addresses.clone(),
        ipv4_shared_dhcp_range: obs.properties.shared_dhcp_range.clone(),
        ipv6_method: obs.properties.ipv6_method.clone(),
        ipv4_never_default: obs.properties.ipv4_never_default.clone(),
        autoconnect: obs.properties.autoconnect.clone(),
    };
    proxy_manager::core::ethernet::validar_perfil_ethernet(
        &perfil,
        &ethernet_iface(),
        &ethernet_conn(),
        &ethernet_address(),
        &ethernet_dhcp_range(),
    )
}

fn describir_inspeccion_perfil(role: RolPerfilNm, insp: &InspeccionPerfilNm) -> Result<String, String> {
    let etiqueta = role.como_texto();
    match insp {
        InspeccionPerfilNm::Propio(rec, _) => {
            Ok(format!("Perfil {} propio verificado (UUID {}).", etiqueta, rec.uuid))
        }
        InspeccionPerfilNm::PropioConDeriva(rec, _, motivos) => Err(format!(
            "Perfil {} con UUID {} modificado externamente: {}",
            etiqueta,
            rec.uuid,
            motivos.join("; ")
        )),
        InspeccionPerfilNm::Pendiente(rec) => Err(format!(
            "Perfil {} con operacion pendiente ({}); sera recuperado antes de continuar.",
            etiqueta,
            rec.state.como_texto()
        )),
        InspeccionPerfilNm::Desaparecido(rec) => Err(format!(
            "El UUID registrado {} para {} no existe en NetworkManager; registro conservado.",
            rec.uuid, etiqueta
        )),
        InspeccionPerfilNm::Legacy { uuid, name } => Err(format!(
            "El perfil {} '{}' (UUID {}) existe sin registro de propiedad; no se modifica. Use la adopcion explicita.",
            etiqueta, name, uuid
        )),
        InspeccionPerfilNm::AjenoNombre { uuid, motivo, .. } => Err(format!(
            "Conflicto con perfil ajeno {} (UUID {}): {}; no se modifica.",
            etiqueta, uuid, motivo
        )),
        InspeccionPerfilNm::Ausente => Err(format!(
            "No existe el perfil NetworkManager para {}.",
            etiqueta
        )),
        InspeccionPerfilNm::Indeterminado { motivo } => Err(format!(
            "Estado indeterminado para perfil {}: {}; no se modifica.",
            etiqueta, motivo
        )),
    }
}

fn diagnostico_perfil_texto(role: RolPerfilNm, insp: &InspeccionPerfilNm) -> (bool, String) {
    match insp {
        InspeccionPerfilNm::Propio(rec, obs) => {
            let val = match role {
                RolPerfilNm::Hotspot => perfil_hotspot_validado(obs),
                RolPerfilNm::Ethernet => perfil_ethernet_validado(obs),
            };
            match val {
                Ok(()) => (true, format!("perfil propio valido (UUID {})", rec.uuid)),
                Err(e) => (true, format!("perfil propio con configuracion a revisar (UUID {}): {}", rec.uuid, e)),
            }
        }
        InspeccionPerfilNm::PropioConDeriva(rec, _, motivos) => (true, format!("perfil propio con deriva externa (UUID {}): {}", rec.uuid, motivos.join("; "))),
        InspeccionPerfilNm::Pendiente(rec) => (true, format!("perfil con operacion pendiente {} (UUID {})", rec.state.como_texto(), rec.uuid)),
        InspeccionPerfilNm::Desaparecido(rec) => (false, format!("perfil desaparecido: UUID registrado {} no existe", rec.uuid)),
        InspeccionPerfilNm::Legacy { uuid, .. } => (false, format!("perfil legacy sin registro de propiedad (UUID {})", uuid)),
        InspeccionPerfilNm::AjenoNombre { uuid, motivo, .. } => (false, format!("perfil ajeno con nombre en conflicto (UUID {}): {}", uuid, motivo)),
        InspeccionPerfilNm::Ausente => (false, "perfil ausente".to_string()),
        InspeccionPerfilNm::Indeterminado { motivo } => (false, format!("estado indeterminado: {}", motivo)),
    }
}

fn diagnostico_conexion_texto(res: &Result<(String, proxy_manager::core::nm::EstadoActivoNm), String>) -> String {
    match res {
        Ok((uuid, proxy_manager::core::nm::EstadoActivoNm::Activo { device })) => format!("ACTIVADO (UUID {}, dispositivo {})", uuid, device),
        Ok((_, proxy_manager::core::nm::EstadoActivoNm::Inactivo)) => "INACTIVO confirmado".to_string(),
        Err(e) => format!("INDETERMINADO ({})", e),
    }
}

fn check_perfil_hotspot_insp(insp: &InspeccionPerfilNm) -> Result<(), String> {
    match insp {
        InspeccionPerfilNm::Propio(_, obs) => perfil_hotspot_validado(obs),
        otra => describir_inspeccion_perfil(RolPerfilNm::Hotspot, otra).map(|_| ()),
    }
}

fn check_perfil_hotspot() -> Result<(), String> {
    check_perfil_hotspot_insp(&inspeccion_perfil_hotspot())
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

fn check_perfil_ethernet_insp(insp: &InspeccionPerfilNm) -> Result<(), String> {
    match insp {
        InspeccionPerfilNm::Propio(_, obs) => perfil_ethernet_validado(obs),
        otra => describir_inspeccion_perfil(RolPerfilNm::Ethernet, otra).map(|_| ()),
    }
}

fn check_perfil_ethernet() -> Result<(), String> {
    check_perfil_ethernet_insp(&inspeccion_perfil_ethernet())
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
    let v = text_cmd("sysctl", &["-n", "net.ipv4.ip_forward"])
        .trim()
        .to_string();
    if v == "0" || v == "1" {
        v
    } else {
        "0".to_string()
    }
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
    let uuid_hot = match perfil_verificado_para_operacion(RolPerfilNm::Hotspot) {
        Ok((rec, _)) => rec.uuid,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    let hot = hotspot_iface();
    let conn = hotspot_conn();
    let ssid = hotspot_ssid();
    let hot_net = hotspot_network();
    let tun_dev = tun();

    match estado_activo_uuid(&RealNmBackend, &uuid_hot) {
        Err(e) => {
            println!("No se puede comprobar el estado activo del hotspot: {}", e);
            return false;
        }
        Ok(proxy_manager::core::nm::EstadoActivoNm::Activo { device }) => {
            if device != hot {
                println!("El perfil esta activo, pero no aparece sobre {}.", hot);
                return false;
            }
            println!("El hotspot ya esta activo y protegido por el kill switch global.");
            return true;
        }
        Ok(proxy_manager::core::nm::EstadoActivoNm::Inactivo) => {}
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

    let up_ok = RealNmBackend.activar_uuid(&uuid_hot, None, false).is_ok();
    if !up_ok {
        println!(
            "No se pudo activar el hotspot sin interaccion. Intentando con solicitud de clave..."
        );
        let ask_ok = RealNmBackend.activar_uuid(&uuid_hot, None, true).is_ok();
        if !ask_ok {
            let _ = sysctl_set_ip_forward(&ip_forward_previo);
            let _ = fs::remove_file(HOTSPOT_STATE);
            println!("No se pudo activar el hotspot. El proxy permanece protegido.");
            return false;
        }
    }

    let activo_ok = matches!(
        estado_activo_uuid(&RealNmBackend, &uuid_hot),
        Ok(proxy_manager::core::nm::EstadoActivoNm::Activo { device }) if device == hot
    );
    if !activo_ok {
        println!("NetworkManager no activo el perfil en la interfaz esperada.");
        let _ = RealNmBackend.desactivar_uuid(&uuid_hot);
        let _ = sysctl_set_ip_forward(&ip_forward_previo);
        let _ = fs::remove_file(HOTSPOT_STATE);
        return false;
    }

    println!();
    println!("HOTSPOT ACTIVADO Y PROTEGIDO.");
    println!("SSID: {}", ssid);
    println!("Interfaz: {}", hot);
    print!(
        "{}",
        text_cmd("ip", &["-br", "-4", "address", "show", hot.as_str()])
    );
    println!("Red: {}", hot_net);
    println!("Salida: {}", tun_dev);
    println!("IPv6 de clientes: desactivado/bloqueado");
    imprimir_aislamiento_clientes();
    true
}

fn desactivar_hotspot() -> bool {
    let estado_previo = read_first_line(HOTSPOT_STATE).unwrap_or_default();
    let uuid_hot = match perfil_verificado_para_operacion(RolPerfilNm::Hotspot) {
        Ok((rec, _)) => rec.uuid,
        Err(e) => {
            println!("No se puede identificar el perfil hotspot administrado: {}", e);
            return false;
        }
    };
    match estado_activo_uuid(&RealNmBackend, &uuid_hot) {
        Err(e) => {
            println!("No se puede comprobar el estado activo del hotspot: {}", e);
            return false;
        }
        Ok(proxy_manager::core::nm::EstadoActivoNm::Activo { .. }) => {
            if let Err(e) = RealNmBackend.desactivar_uuid(&uuid_hot) {
                println!("No se pudo desactivar el hotspot ({}); se conserva la proteccion y el estado.", e);
                return false;
            }
            if !matches!(
                estado_activo_uuid(&RealNmBackend, &uuid_hot),
                Ok(proxy_manager::core::nm::EstadoActivoNm::Inactivo)
            ) {
                println!("No se pudo confirmar la desactivacion del hotspot; se conserva el estado.");
                return false;
            }
            println!("Hotspot desactivado.");
        }
        Ok(proxy_manager::core::nm::EstadoActivoNm::Inactivo) => {
            println!("El hotspot ya estaba desactivado (incluido apagado desde KDE).");
        }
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
    let insp = inspeccion_perfil_hotspot();
    let (_, prop_txt) = diagnostico_perfil_texto(RolPerfilNm::Hotspot, &insp);
    println!("Propiedad del perfil: {}", prop_txt);
    println!("Conexion: {}", diagnostico_conexion_texto(&hotspot_activo_resultado()));
    println!("Perfil: {}", conn);
    println!("Interfaz configurada: {}", hot);
    println!("Red esperada: {}", hotspot_network());
    match evaluar_proteccion_actual(proxy_port_runtime()) {
        ProteccionEstado::Valido => println!("Kill switch global: ACTIVADO"),
        ProteccionEstado::Ausente => println!("Kill switch global: DESACTIVADO"),
        ProteccionEstado::Degradado { registrado, actual } => {
            println!(
                "Kill switch global: DEGRADADO (upstream registrado '{}', actual '{}')",
                registrado, actual
            )
        }
        ProteccionEstado::Indeterminado { motivo } => {
            println!("Kill switch global: INDETERMINADO ({})", motivo)
        }
    }
    print!(
        "{}",
        text_cmd(
            "nmcli",
            &[
                "-f",
                "GENERAL.STATE,GENERAL.CONNECTION",
                "device",
                "show",
                hot.as_str()
            ]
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
#[derive(Debug, Clone, PartialEq, Eq)]
struct EstadoEthernetRuntime {
    ip_forward: String,
    prev_uuid: Option<String>,
    prev_tipo: String,
    prev_iface: String,
    prev_nombre_legacy: Option<String>,
}

fn parse_estado_ethernet(content: &str) -> Result<EstadoEthernetRuntime, String> {
    if content.contains('=') {
        let mut version = None;
        let mut ip_forward = None;
        let mut prev_uuid = None;
        let mut prev_tipo = None;
        let mut prev_iface = None;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() { continue; }
            let (k, v) = line.split_once('=').ok_or_else(|| "estado Ethernet invalido".to_string())?;
            match k {
                "version" => version = Some(v.to_string()),
                "ip_forward" => ip_forward = Some(v.to_string()),
                "prev_uuid" => prev_uuid = Some(v.to_string()),
                "prev_type" => prev_tipo = Some(v.to_string()),
                "prev_iface" => prev_iface = Some(v.to_string()),
                _ => return Err(format!("campo desconocido en estado Ethernet: {}", k)),
            }
        }
        if version.as_deref() != Some("2") {
            return Err("version de estado Ethernet no soportada".to_string());
        }
        let ip_forward = ip_forward.ok_or_else(|| "falta ip_forward en estado Ethernet".to_string())?;
        if ip_forward != "0" && ip_forward != "1" {
            return Err("ip_forward invalido en estado Ethernet".to_string());
        }
        let uuid_s = prev_uuid.unwrap_or_default();
        let uuid = if uuid_s.is_empty() || uuid_s == "-" {
            None
        } else {
            if !proxy_manager::core::nm::validar_uuid(&uuid_s) {
                return Err("UUID previo invalido en estado Ethernet".to_string());
            }
            Some(uuid_s)
        };
        let tipo = prev_tipo.unwrap_or_default();
        let iface = prev_iface.unwrap_or_default();
        if uuid.is_some() && (tipo.is_empty() || !valid_iface(&iface)) {
            return Err("estado Ethernet v2 con conexion previa incompleta".to_string());
        }
        return Ok(EstadoEthernetRuntime {
            ip_forward,
            prev_uuid: uuid,
            prev_tipo: tipo,
            prev_iface: iface,
            prev_nombre_legacy: None,
        });
    }
    let mut lines = content.lines();
    let ip = lines.next().unwrap_or("").trim().to_string();
    if ip != "0" && ip != "1" {
        return Err("estado Ethernet legacy con ip_forward invalido".to_string());
    }
    let nombre = lines.next().unwrap_or("").trim().to_string();
    if nombre.is_empty() || nombre == "--" {
        return Err("estado Ethernet legacy sin conexion previa identificable".to_string());
    }
    Ok(EstadoEthernetRuntime {
        ip_forward: ip,
        prev_uuid: None,
        prev_tipo: String::new(),
        prev_iface: String::new(),
        prev_nombre_legacy: Some(nombre),
    })
}

fn serializar_estado_ethernet(est: &EstadoEthernetRuntime) -> String {
    format!(
        "version=2\nip_forward={}\nprev_uuid={}\nprev_type={}\nprev_iface={}\n",
        est.ip_forward,
        est.prev_uuid.as_deref().unwrap_or("-"),
        est.prev_tipo,
        est.prev_iface
    )
}

fn leer_estado_ethernet() -> Result<Option<EstadoEthernetRuntime>, String> {
    if !Path::new(ETHERNET_STATE).is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(ETHERNET_STATE)
        .map_err(|e| format!("no se pudo leer el estado Ethernet: {}", e))?;
    parse_estado_ethernet(&content).map(Some)
}

fn capturar_conexion_previa(iface: &str) -> Result<Option<proxy_manager::core::nm::ConexionActivaNm>, String> {
    let activas = RealNmBackend.activas()?;
    let mut en_iface: Vec<_> = activas.into_iter().filter(|a| a.device == iface).collect();
    if en_iface.len() > 1 {
        return Err("varias conexiones activas en la interfaz Ethernet".to_string());
    }
    Ok(en_iface.pop())
}

fn restaurar_perfil_previo_ethernet_con(
    backend: &dyn NmBackend,
    eth: &str,
    prev: Option<&EstadoEthernetRuntime>,
) -> Result<(), String> {
    let prev = match prev {
        Some(p) => p,
        None => return Ok(()),
    };
    if let Some(nombre) = &prev.prev_nombre_legacy {
        return Err(format!(
            "estado Ethernet legacy solo contiene el nombre '{}'; no se activa un perfil por nombre. Se requiere recuperacion manual; estado conservado.",
            nombre
        ));
    }
    let uuid = match &prev.prev_uuid {
        Some(u) => u.clone(),
        None => return Ok(()),
    };
    let lista = backend.listar()?;
    let encontrado = lista.iter().find(|c| c.uuid == uuid);
    let conn = match encontrado {
        Some(c) => c,
        None => return Err(format!("la conexion previa con UUID {} ya no existe", uuid)),
    };
    if !prev.prev_tipo.is_empty() && conn.tipo != prev.prev_tipo {
        return Err("el tipo de la conexion previa cambio; no se restaura".to_string());
    }
    match estado_activo_uuid(backend, &uuid)? {
        proxy_manager::core::nm::EstadoActivoNm::Activo { device } if device == eth => return Ok(()),
        _ => {}
    }
    backend
        .activar_uuid(&uuid, Some(eth), false)
        .map_err(|e| format!("no se pudo restaurar la conexion previa por UUID: {}", e))?;
    match estado_activo_uuid(backend, &uuid)? {
        proxy_manager::core::nm::EstadoActivoNm::Activo { device } if device == eth => Ok(()),
        _ => Err(
            "la restauracion de la conexion previa no se pudo confirmar en la interfaz"
                .to_string(),
        ),
    }
}

fn restaurar_perfil_previo_ethernet(
    prev: Option<&EstadoEthernetRuntime>,
) -> Result<(), String> {
    restaurar_perfil_previo_ethernet_con(&RealNmBackend, &ethernet_iface(), prev)
}

fn rollback_ethernet(
    uuid_propio: &str,
    previous: Option<&EstadoEthernetRuntime>,
    ip_forward_previo: &str,
) -> bool {
    let _ = RealNmBackend.desactivar_uuid(uuid_propio);
    let restaurado = restaurar_perfil_previo_ethernet(previous);
    let _ = sysctl_set_ip_forward(ip_forward_previo);
    match restaurado {
        Ok(()) => {
            let _ = fs::remove_file(ETHERNET_STATE);
            true
        }
        Err(e) => {
            println!("{}", e);
            false
        }
    }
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
    let uuid_eth = match perfil_verificado_para_operacion(RolPerfilNm::Ethernet) {
        Ok((rec, _)) => rec.uuid,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    let estado_activo_previo = match estado_activo_uuid(&RealNmBackend, &uuid_eth) {
        Ok(e) => e,
        Err(e) => {
            println!("No se puede comprobar el estado activo de Ethernet: {}", e);
            return false;
        }
    };
    let estado_guardado = match leer_estado_ethernet() {
        Ok(e) => e,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    if estado_guardado.is_some()
        && !matches!(estado_activo_previo, proxy_manager::core::nm::EstadoActivoNm::Activo { .. })
    {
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

    if let proxy_manager::core::nm::EstadoActivoNm::Activo { device } = &estado_activo_previo {
        if device == &eth_check
            && estado_guardado.is_some()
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
    let previa_activa = match capturar_conexion_previa(&eth) {
        Ok(v) => v,
        Err(e) => {
            println!("No se puede identificar la conexion previa de {}: {}", eth, e);
            return false;
        }
    };
    let previous_state = match previa_activa {
        Some(a) => {
            let lista = match RealNmBackend.listar() {
                Ok(l) => l,
                Err(e) => {
                    println!("No se pudo consultar el tipo de la conexion previa: {}", e);
                    return false;
                }
            };
            let tipo = match lista.iter().find(|c| c.uuid == a.uuid) {
                Some(c) => c.tipo.clone(),
                None => {
                    println!("La conexion previa activa desaparecio de NetworkManager.");
                    return false;
                }
            };
            EstadoEthernetRuntime {
                ip_forward: ip_forward_previo.clone(),
                prev_uuid: Some(a.uuid),
                prev_tipo: tipo,
                prev_iface: eth.clone(),
                prev_nombre_legacy: None,
            }
        }
        None => EstadoEthernetRuntime {
            ip_forward: ip_forward_previo.clone(),
            prev_uuid: None,
            prev_tipo: String::new(),
            prev_iface: eth.clone(),
            prev_nombre_legacy: None,
        },
    };
    if let Err(e) = write_private(
        ETHERNET_STATE,
        &serializar_estado_ethernet(&previous_state),
    ) {
        println!("No se pudo escribir el estado Ethernet: {}", e);
        return false;
    }
    if !sysctl_set_ip_forward("1") {
        let _ = fs::remove_file(ETHERNET_STATE);
        println!("No se pudo habilitar ip_forward.");
        return false;
    }

    if let Err(e) = RealNmBackend.activar_uuid(&uuid_eth, Some(&eth), false) {
        println!("No se pudo activar {}. El kill switch permanece activo: {}", eth_conn, e);
        let _ = rollback_ethernet(&uuid_eth, Some(&previous_state), &ip_forward_previo);
        return false;
    }

    let activo_ok = matches!(
        estado_activo_uuid(&RealNmBackend, &uuid_eth),
        Ok(proxy_manager::core::nm::EstadoActivoNm::Activo { device }) if device == eth
    );
    if !activo_ok {
        println!("NetworkManager no activo el perfil en {}.", eth);
        rollback_ethernet(&uuid_eth, Some(&previous_state), &ip_forward_previo);
        return false;
    }

    if !interface_has_address(&eth, &eth_addr) {
        println!("La interfaz no recibio la direccion esperada {}.", eth_addr);
        rollback_ethernet(&uuid_eth, Some(&previous_state), &ip_forward_previo);
        return false;
    }

    if !ruta_por_tunel() {
        println!(
            "La ruta predeterminada dejo de utilizar {}. Se desactiva el modo Ethernet.",
            tun_dev
        );
        rollback_ethernet(&uuid_eth, Some(&previous_state), &ip_forward_previo);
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
    let estado = match leer_estado_ethernet() {
        Ok(e) => e,
        Err(e) => {
            println!("{}; no se modifica el estado Ethernet.", e);
            return false;
        }
    };
    let ip_forward_previo = estado
        .as_ref()
        .map(|e| e.ip_forward.clone())
        .unwrap_or_default();
    let uuid_eth = match perfil_verificado_para_operacion(RolPerfilNm::Ethernet) {
        Ok((rec, _)) => rec.uuid,
        Err(e) => {
            println!("No se puede identificar el perfil Ethernet administrado: {}", e);
            return false;
        }
    };
    match estado_activo_uuid(&RealNmBackend, &uuid_eth) {
        Err(e) => {
            println!("No se puede comprobar el estado activo de Ethernet: {}", e);
            return false;
        }
        Ok(proxy_manager::core::nm::EstadoActivoNm::Activo { .. }) => {
            if let Err(e) = RealNmBackend.desactivar_uuid(&uuid_eth) {
                println!("No se pudo desactivar Ethernet ({}); se conserva la proteccion y el estado.", e);
                return false;
            }
            if !matches!(
                estado_activo_uuid(&RealNmBackend, &uuid_eth),
                Ok(proxy_manager::core::nm::EstadoActivoNm::Inactivo)
            ) {
                println!("No se pudo confirmar la desactivacion de Ethernet; se conserva el estado.");
                return false;
            }
            println!("Comparticion Ethernet desactivada.");
        }
        Ok(proxy_manager::core::nm::EstadoActivoNm::Inactivo) => {
            println!("La comparticion Ethernet ya estaba desactivada.");
        }
    }

    let mut restauracion_ok = true;
    if let Err(e) = restaurar_perfil_previo_ethernet(estado.as_ref()) {
        println!("{}", e);
        restauracion_ok = false;
    }

    if ip_forward_previo == "0" || ip_forward_previo == "1" {
        if !sysctl_set_ip_forward(&ip_forward_previo) {
            println!(
                "No se pudo restaurar ip_forward={}. Se conserva el archivo de estado.",
                ip_forward_previo
            );
            return false;
        }
        println!("Reenvio IPv4 restaurado a: {}", ip_forward_previo);
    }
    if !restauracion_ok {
        println!("Se conserva el estado Ethernet para recuperacion manual.");
        return false;
    }
    if estado.is_some() {
        let _ = fs::remove_file(ETHERNET_STATE);
    }
    true
}

fn estado_ethernet() {
    let eth = ethernet_iface();
    let conn = ethernet_conn();
    let eth_addr = ethernet_address();
    let eth_dhcp = ethernet_dhcp_range();
    println!("========== ETHERNET COMPARTIDO ==========");
    let insp = inspeccion_perfil_ethernet();
    let (_, prop_txt) = diagnostico_perfil_texto(RolPerfilNm::Ethernet, &insp);
    println!("Propiedad del perfil: {}", prop_txt);
    println!("Conexion: {}", diagnostico_conexion_texto(&ethernet_activo_resultado()));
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
            println!(
                "Fedora: salida por {}, SOCKS5 y DHCPv4 autorizado; IPv6 bloqueado.",
                tun_dev
            );
            println!(
                "Hotspot y Ethernet: solo reenvio IPv4 por {}; upstream excluido.",
                tun_dev
            );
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
    if let Some(s) = proxy_state_read() {
        if s.ip != cfg.proxy_ip {
            println!(
                "ADVERTENCIA: el estado persistente corresponde a {} y la configuracion actual a {}; udp_supported no se considera valido para el endpoint actual.",
                s.ip, cfg.proxy_ip
            );
        }
    }
    let udp_ok = proxy_state_read()
        .map(|s| udp_soportado_para_endpoint(&s, &cfg.proxy_ip, cfg.proxy_port))
        .unwrap_or(false);
    let estado_dns =
        evaluar_estado_resolved(&text_cmd("resolvectl", &["status", tun_dev.as_str()]));
    let dot_on = estado_dns.dot_activo;
    let transporte = transporte_dns_efectivo(udp_ok, dot_on);
    println!(
        "DNS tunel: {} (UDP ASSOCIATE: {}, DoT: {})",
        transporte.como_texto(),
        if udp_ok { "soportado" } else { "no soportado" },
        if dot_on { "activo" } else { "inactivo" }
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

fn escribir_curl_config_stdin(child: &mut std::process::Child, config: &str) -> io::Result<()> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "stdin de curl no disponible"))?;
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

fn parsear_solicitud_curl_proxy(texto: &str) -> Result<(String, u16, String, String), String> {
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
        println!(
            "Instalador preparado para Linux x86_64; arquitectura: {}",
            arch
        );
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
    println!(
        "2) Descargar mediante SOCKS5 ({}:{})",
        cfg.proxy_ip, cfg.proxy_port
    );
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
        let mut archive = ZipArchive::new(file).map_err(|e| format!("Zip invalido: {}", e))?;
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

// ------------------------- Reparacion de perfiles -------------------------
fn uuid_v4_desde_bytes(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn llenar_aleatorio_con_lector<F>(buf: &mut [u8], mut leer: F) -> Result<(), String>
where
    F: FnMut(&mut [u8]) -> io::Result<usize>,
{
    let mut offset = 0usize;
    while offset < buf.len() {
        match leer(&mut buf[offset..]) {
            Ok(0) => {
                return Err("la fuente aleatoria del sistema no devolvio datos".to_string());
            }
            Ok(n) => {
                if n > buf.len() - offset {
                    return Err(
                        "la fuente aleatoria devolvio mas bytes de los solicitados".to_string()
                    );
                }
                offset += n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!("no se pudo obtener aleatoriedad segura: {}", e));
            }
        }
    }
    Ok(())
}

fn llenar_aleatorio_seguro(buf: &mut [u8]) -> Result<(), String> {
    llenar_aleatorio_con_lector(buf, |dest| {
        let n = unsafe { libc::getrandom(dest.as_mut_ptr() as *mut libc::c_void, dest.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    })
}

fn generar_uuid_v4_con_lector<F>(mut lector: F) -> Result<String, String>
where
    F: FnMut(&mut [u8]) -> Result<(), String>,
{
    let mut bytes = [0u8; 16];
    lector(&mut bytes)?;
    let uuid = uuid_v4_desde_bytes(bytes);
    if !proxy_manager::core::nm::validar_uuid_v4(&uuid) {
        return Err("UUID v4 generado invalido".to_string());
    }
    Ok(uuid)
}

fn generar_uuid_v4() -> Result<String, String> {
    generar_uuid_v4_con_lector(llenar_aleatorio_seguro)
}

fn generar_op_id() -> String {
    use std::sync::atomic::AtomicU64;
    static C: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = C.fetch_add(1, Ordering::SeqCst);
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_err() {
            bytes = [0u8; 16];
        }
    }
    if bytes.iter().all(|b| *b == 0) {
        let h = Sha256::digest(format!("{}-{}-{}", std::process::id(), nanos, n).as_bytes());
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = h[i];
        }
    }
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn solicitud_hotspot(password: Option<&str>) -> Result<SolicitudPerfil, String> {
    let hot = hotspot_iface();
    let conn = hotspot_conn();
    let ssid = hotspot_ssid();
    let addr = hotspot_gateway_cidr();
    if !validar_perfil_nm(&conn) || !valid_iface(&hot) {
        return Err("Perfil o interfaz hotspot no validos.".to_string());
    }
    let props = PropiedadesGestionadas {
        interface: hot.clone(),
        conn_type: "wifi".to_string(),
        autoconnect: "no".to_string(),
        mode: "ap".to_string(),
        ssid: ssid.clone(),
        ipv4_method: "shared".to_string(),
        ipv4_addresses: addr.clone(),
        shared_dhcp_range: String::new(),
        ipv4_never_default: String::new(),
        ipv6_method: "disabled".to_string(),
    };
    let modify_args = vec![
        "connection.id".into(), conn.clone(),
        "connection.interface-name".into(), hot.clone(),
        "connection.autoconnect".into(), "no".into(),
        "802-11-wireless.mode".into(), "ap".into(),
        "802-11-wireless.ssid".into(), ssid.clone(),
        "ipv4.method".into(), "shared".into(),
        "ipv4.addresses".into(), addr.clone(),
        "ipv6.method".into(), "disabled".into(),
    ];
    let mut add_args = vec![
        "type".into(), "wifi".into(),
        "ifname".into(), hot.clone(),
        "con-name".into(), NM_TEMP_PLACEHOLDER.to_string(),
        "autoconnect".into(), "no".into(),
        "ssid".into(), ssid.clone(),
        "802-11-wireless.mode".into(), "ap".into(),
        "ipv4.method".into(), "shared".into(),
        "ipv4.addresses".into(), addr,
        "ipv6.method".into(), "disabled".into(),
    ];
    if let Some(pwd) = password {
        if !pwd.is_empty() {
            SecretoWpa::nuevo(pwd)?;
            add_args.extend(["wifi-sec.key-mgmt".into(), "wpa-psk".into()]);
        }
    }
    let sol = SolicitudPerfil {
        role: RolPerfilNm::Hotspot,
        name: conn,
        interface: hot,
        properties: props,
        add_args,
        modify_args,
    };
    sol.validar()?;
    Ok(sol)
}

fn solicitud_ethernet() -> Result<SolicitudPerfil, String> {
    let eth = ethernet_iface();
    let conn = ethernet_conn();
    let addr = ethernet_address();
    let dhcp = ethernet_dhcp_range();
    if !validar_perfil_nm(&conn) || !valid_iface(&eth) {
        return Err("Perfil o interfaz Ethernet no validos.".to_string());
    }
    let props = PropiedadesGestionadas {
        interface: eth.clone(),
        conn_type: "ethernet".to_string(),
        autoconnect: "no".to_string(),
        mode: String::new(),
        ssid: String::new(),
        ipv4_method: "shared".to_string(),
        ipv4_addresses: addr.clone(),
        shared_dhcp_range: dhcp.clone(),
        ipv4_never_default: "yes".to_string(),
        ipv6_method: "disabled".to_string(),
    };
    let modify_args = vec![
        "connection.id".into(), conn.clone(),
        "connection.interface-name".into(), eth.clone(),
        "connection.autoconnect".into(), "no".into(),
        "ipv4.method".into(), "shared".into(),
        "ipv4.addresses".into(), addr.clone(),
        "ipv4.shared-dhcp-range".into(), dhcp.clone(),
        "ipv4.never-default".into(), "yes".into(),
        "ipv6.method".into(), "disabled".into(),
    ];
    let add_args = vec![
        "type".into(), "ethernet".into(),
        "ifname".into(), eth.clone(),
        "con-name".into(), NM_TEMP_PLACEHOLDER.to_string(),
        "autoconnect".into(), "no".into(),
        "ipv4.method".into(), "shared".into(),
        "ipv4.addresses".into(), addr,
        "ipv4.shared-dhcp-range".into(), dhcp,
        "ipv4.never-default".into(), "yes".into(),
        "ipv6.method".into(), "disabled".into(),
    ];
    let sol = SolicitudPerfil {
        role: RolPerfilNm::Ethernet,
        name: conn,
        interface: eth,
        properties: props,
        add_args,
        modify_args,
    };
    sol.validar()?;
    Ok(sol)
}

fn reparar_hotspot_con_backend(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    password: Option<&str>,
    confirmar_deriva: bool,
) -> bool {
    let role = RolPerfilNm::Hotspot;
    let conn = hotspot_conn();
    let insp = inspeccionar_perfil(backend, role, &conn, nm_registro_por_rol(role));
    match insp {
        InspeccionPerfilNm::Propio(_, obs) => {
            if let Err(e) = perfil_hotspot_validado(&obs) {
                println!("{}", e);
                return false;
            }
            let sol = match solicitud_hotspot(None) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::reparar_perfil_gestionado(backend, store, &sol, false) {
                Ok(rec) => {
                    println!("Perfil '{}' reparado por UUID {}.", conn, rec.uuid);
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
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        InspeccionPerfilNm::PropioConDeriva(rec, _, motivos) => {
            if !confirmar_deriva {
                println!(
                    "El perfil hotspot con UUID {} presenta deriva externa ({}); se requiere reparacion explicita confirmada.",
                    rec.uuid,
                    motivos.join("; ")
                );
                return false;
            }
            let sol = match solicitud_hotspot(None) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::reparar_perfil_gestionado(backend, store, &sol, true) {
                Ok(rec) => {
                    println!("Perfil '{}' reparado explicitamente por UUID {}.", conn, rec.uuid);
                    true
                }
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        InspeccionPerfilNm::Pendiente(_) => {
            let sol = match solicitud_hotspot(None) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            let secreto = match password {
                Some(pwd) => match SecretoWpa::nuevo(pwd) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        println!("{}", e);
                        return false;
                    }
                },
                None => None,
            };
            match proxy_manager::core::nm::recuperar_perfil_pendiente_con_secreto(
                backend,
                store,
                &sol,
                secreto.as_ref(),
            ) {
                Ok(RecuperacionNm::Completado(rec)) => {
                    println!("Recuperacion completada para hotspot (UUID {}).", rec.uuid);
                    true
                }
                Ok(RecuperacionNm::CreatingSinPerfilLimpiado) => {
                    println!("Creacion interrumpida sin perfil asociado; se puede crear de nuevo.");
                    reparar_hotspot_con_backend(backend, store, password, false)
                }
                Ok(RecuperacionNm::CreatingAPreparing(rec)) => {
                    println!(
                        "Perfil hotspot verificado por UUID {}; registro actualizado a preparing. Repita la recuperacion para completar la preparacion.",
                        rec.uuid
                    );
                    false
                }
                Ok(RecuperacionNm::SinPendiente) => {
                    println!("No hay operacion pendiente; reintente la reparacion.");
                    false
                }
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        InspeccionPerfilNm::Ausente => {
            let pwd = password.unwrap_or("");
            if SecretoWpa::nuevo(pwd).is_err() {
                println!(
                    "No existe el perfil '{}'. Indica una clave WPA valida (passphrase ASCII 8-63 o hexadecimal 64) para crearlo.",
                    conn
                );
                return false;
            }
            let sol = match solicitud_hotspot(Some(pwd)) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            let secreto = match SecretoWpa::nuevo(pwd) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            let uuid_previsto = match generar_uuid_v4() {
                Ok(u) => u,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::crear_perfil_gestionado_con_secreto(
                backend,
                store,
                &sol,
                Some(&secreto),
                &generar_op_id(),
                &uuid_previsto,
            ) {
                Ok(rec) => {
                    println!("Perfil '{}' creado y registrado (UUID {}).", conn, rec.uuid);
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
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        otra => match describir_inspeccion_perfil(role, &otra) {
            Ok(m) => {
                println!("{}", m);
                false
            }
            Err(e) => {
                println!("{}", e);
                false
            }
        },
    }
}

fn repair_hotspot_profile(password: Option<&str>) -> bool {
    reparar_hotspot_con_backend(
        &RealNmBackend,
        &StoreNmArchivo::produccion(),
        password,
        false,
    )
}

fn reparar_ethernet_con_backend(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    confirmar_deriva: bool,
) -> bool {
    let role = RolPerfilNm::Ethernet;
    let conn = ethernet_conn();
    let insp = inspeccionar_perfil(backend, role, &conn, nm_registro_por_rol(role));
    match insp {
        InspeccionPerfilNm::Propio(_, obs) => {
            if let Err(e) = perfil_ethernet_validado(&obs) {
                println!("{}", e);
                return false;
            }
            let sol = match solicitud_ethernet() {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::reparar_perfil_gestionado(backend, store, &sol, false) {
                Ok(rec) => {
                    println!("Perfil '{}' reparado por UUID {}.", conn, rec.uuid);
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
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        InspeccionPerfilNm::PropioConDeriva(rec, _, motivos) => {
            if !confirmar_deriva {
                println!(
                    "El perfil Ethernet con UUID {} presenta deriva externa ({}); se requiere reparacion explicita confirmada.",
                    rec.uuid,
                    motivos.join("; ")
                );
                return false;
            }
            let sol = match solicitud_ethernet() {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::reparar_perfil_gestionado(backend, store, &sol, true) {
                Ok(rec) => {
                    println!("Perfil '{}' reparado explicitamente por UUID {}.", conn, rec.uuid);
                    true
                }
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        InspeccionPerfilNm::Pendiente(_) => {
            let sol = match solicitud_ethernet() {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::recuperar_perfil_pendiente(backend, store, &sol) {
                Ok(RecuperacionNm::Completado(rec)) => {
                    println!("Recuperacion completada para Ethernet (UUID {}).", rec.uuid);
                    true
                }
                Ok(RecuperacionNm::CreatingSinPerfilLimpiado) => {
                    println!("Creacion interrumpida sin perfil asociado; se puede crear de nuevo.");
                    reparar_ethernet_con_backend(backend, store, false)
                }
                Ok(RecuperacionNm::CreatingAPreparing(rec)) => {
                    println!(
                        "Perfil Ethernet verificado por UUID {}; registro actualizado a preparing. Repita la recuperacion para completar la preparacion.",
                        rec.uuid
                    );
                    false
                }
                Ok(RecuperacionNm::SinPendiente) => {
                    println!("No hay operacion pendiente; reintente la reparacion.");
                    false
                }
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        InspeccionPerfilNm::Ausente => {
            let sol = match solicitud_ethernet() {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            let uuid_previsto = match generar_uuid_v4() {
                Ok(u) => u,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            match proxy_manager::core::nm::crear_perfil_gestionado(
                backend,
                store,
                &sol,
                &generar_op_id(),
                &uuid_previsto,
            ) {
                Ok(rec) => {
                    println!("Perfil '{}' creado y registrado (UUID {}).", conn, rec.uuid);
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
                Err(e) => {
                    println!("{}", e);
                    false
                }
            }
        }
        otra => match describir_inspeccion_perfil(role, &otra) {
            Ok(m) => {
                println!("{}", m);
                false
            }
            Err(e) => {
                println!("{}", e);
                false
            }
        },
    }
}

fn repair_ethernet_profile() -> bool {
    reparar_ethernet_con_backend(&RealNmBackend, &StoreNmArchivo::produccion(), false)
}

// ------------------------- Adopcion legacy explicita -------------------------
fn preview_adopcion_hotspot() -> Result<AdopcionLegacy, String> {
    let sol = solicitud_hotspot(None)?;
    preparar_adopcion_legacy(
        &RealNmBackend,
        &StoreNmArchivo::produccion(),
        &sol,
    )
}

fn preview_adopcion_ethernet() -> Result<AdopcionLegacy, String> {
    let sol = solicitud_ethernet()?;
    preparar_adopcion_legacy(
        &RealNmBackend,
        &StoreNmArchivo::produccion(),
        &sol,
    )
}

fn adoptar_hotspot_con_backend(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    uuid: &str,
    confirmado: bool,
) -> Result<RegistroPerfilNm, String> {
    let sol = solicitud_hotspot(None)?;
    adoptar_perfil_legacy(backend, store, &sol, uuid, &generar_op_id(), confirmado)
}

fn adoptar_ethernet_con_backend(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    uuid: &str,
    confirmado: bool,
) -> Result<RegistroPerfilNm, String> {
    let sol = solicitud_ethernet()?;
    adoptar_perfil_legacy(backend, store, &sol, uuid, &generar_op_id(), confirmado)
}

fn adoptar_hotspot_confirmado(uuid: &str) -> bool {
    match adoptar_hotspot_con_backend(&RealNmBackend, &StoreNmArchivo::produccion(), uuid, true) {
        Ok(rec) => {
            println!("Perfil hotspot adoptado explicitamente (UUID {}).", rec.uuid);
            true
        }
        Err(e) => {
            println!("{}", e);
            false
        }
    }
}

fn adoptar_ethernet_confirmado(uuid: &str) -> bool {
    match adoptar_ethernet_con_backend(&RealNmBackend, &StoreNmArchivo::produccion(), uuid, true) {
        Ok(rec) => {
            println!("Perfil Ethernet adoptado explicitamente (UUID {}).", rec.uuid);
            true
        }
        Err(e) => {
            println!("{}", e);
            false
        }
    }
}

fn adoptar_hotspot_interactivo() -> bool {
    let cand = match preview_adopcion_hotspot() {
        Ok(c) => c,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    println!("Perfil hotspot candidato a adopcion:");
    println!("  UUID: {}", cand.uuid);
    println!("  Nombre: {}", cand.name);
    println!("  Tipo: {}", cand.profile_type);
    println!("  Interfaz: {}", cand.interface);
    println!("  Validacion: correcta (no se modificaran propiedades)");
    let esperado = format!("ADOPTAR {}", cand.uuid);
    let resp = read_line(&format!("Escribe '{}' para confirmar: ", esperado)).unwrap_or_default();
    if resp.trim() != esperado {
        println!("Adopcion cancelada.");
        return false;
    }
    adoptar_hotspot_confirmado(&cand.uuid)
}

fn adoptar_ethernet_interactivo() -> bool {
    let cand = match preview_adopcion_ethernet() {
        Ok(c) => c,
        Err(e) => {
            println!("{}", e);
            return false;
        }
    };
    println!("Perfil Ethernet candidato a adopcion:");
    println!("  UUID: {}", cand.uuid);
    println!("  Nombre: {}", cand.name);
    println!("  Tipo: {}", cand.profile_type);
    println!("  Interfaz: {}", cand.interface);
    println!("  Validacion: correcta (no se modificaran propiedades)");
    let esperado = format!("ADOPTAR {}", cand.uuid);
    let resp = read_line(&format!("Escribe '{}' para confirmar: ", esperado)).unwrap_or_default();
    if resp.trim() != esperado {
        println!("Adopcion cancelada.");
        return false;
    }
    adoptar_ethernet_confirmado(&cand.uuid)
}

fn leer_password_wpa_interactiva(prompt: &str) -> Result<String, String> {
    if unsafe { libc::isatty(0) } != 1 {
        return Err("Se requiere una terminal interactiva para solicitar la clave WPA.".to_string());
    }
    use std::io::Write as _;
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(0, &mut original) } != 0 {
        return Err("No se pudo consultar la configuracion de la terminal.".to_string());
    }
    let mut sin_eco = original;
    sin_eco.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(0, libc::TCSANOW, &sin_eco) } != 0 {
        return Err("No se pudo desactivar el eco de la terminal.".to_string());
    }
    let leido = read_line("");
    unsafe {
        libc::tcsetattr(0, libc::TCSANOW, &original);
    }
    println!();
    let valor = leido.ok_or_else(|| "No se pudo leer la clave WPA.".to_string())?;
    Ok(valor)
}

fn reparar_hotspot_interactivo() -> bool {
    match inspeccion_perfil_hotspot() {
        InspeccionPerfilNm::Ausente => {
            let pwd = match leer_password_wpa_interactiva("Clave WPA para crear el perfil (no se mostrara): ") {
                Ok(p) => p,
                Err(e) => {
                    println!("{}", e);
                    return false;
                }
            };
            reparar_hotspot_con_backend(
                &RealNmBackend,
                &StoreNmArchivo::produccion(),
                Some(&pwd),
                false,
            )
        }
        InspeccionPerfilNm::PropioConDeriva(rec, _, motivos) => {
            println!("Perfil hotspot con deriva externa:");
            println!("  UUID: {}", rec.uuid);
            println!("  Motivos: {}", motivos.join("; "));
            let esperado = format!("REPARAR {}", rec.uuid);
            let resp = read_line(&format!("Escribe '{}' para confirmar: ", esperado)).unwrap_or_default();
            if resp.trim() != esperado {
                println!("Reparacion cancelada.");
                return false;
            }
            reparar_hotspot_con_backend(
                &RealNmBackend,
                &StoreNmArchivo::produccion(),
                None,
                true,
            )
        }
        _ => repair_hotspot_profile(None),
    }
}

fn reparar_ethernet_interactivo() -> bool {
    match inspeccion_perfil_ethernet() {
        InspeccionPerfilNm::PropioConDeriva(rec, _, motivos) => {
            println!("Perfil Ethernet con deriva externa:");
            println!("  UUID: {}", rec.uuid);
            println!("  Motivos: {}", motivos.join("; "));
            let esperado = format!("REPARAR {}", rec.uuid);
            let resp = read_line(&format!("Escribe '{}' para confirmar: ", esperado)).unwrap_or_default();
            if resp.trim() != esperado {
                println!("Reparacion cancelada.");
                return false;
            }
            reparar_ethernet_con_backend(
                &RealNmBackend,
                &StoreNmArchivo::produccion(),
                true,
            )
        }
        _ => repair_ethernet_profile(),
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
        ("iw", "listado de clientes Wi-Fi en el hotspot", false, true),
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
            push_unico(
                &mut correctos,
                format!("Dependencia disponible: {}", nombre),
            );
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
            push_unico(
                &mut correctos,
                "Servicio systemd-resolved activo".to_string(),
            );
        } else {
            println!("  [ERROR] systemd-resolved: inactivo (necesario para DNS del tunel/DoT)");
            push_unico(
                &mut errores,
                "systemd-resolved inactivo: impide configurar/verificar el DNS del tunel"
                    .to_string(),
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
            "systemctl no disponible: la aplicacion y la consulta de servicios lo requieren"
                .to_string(),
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
    let tun_driver_ok = Path::new("/sys/class/misc/tun").exists() || modulo_cargado("tun");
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
        push_unico(
            &mut correctos,
            "TUN disponible (/dev/net/tun y controlador)".to_string(),
        );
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
        println!(
            "  [OK] nft_reject: presente en configuracion del kernel (integrado o como modulo)"
        );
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
                println!(
                    "  [AVISO] {}: los permisos recomendados son 0600",
                    CONFIG_FILE
                );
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
                println!(
                    "  [AVISO] {}: no existe (se usan valores por defecto)",
                    CONFIG_FILE
                );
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
                    println!(
                        "  [AVISO] {}: existe, {} campos, {}",
                        STATE, campos, formato
                    );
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
                    format!(
                        "Interfaz de entrada {} ausente (no critico por si sola)",
                        iface_e
                    ),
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
    println!(
        "    Interfaz detectada/configurada: {} ({})",
        eth, eth_estado
    );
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
        let insp_e = inspeccion_perfil_ethernet();
        let (_, txt_e) = diagnostico_perfil_texto(RolPerfilNm::Ethernet, &insp_e);
        println!("    Perfil: {}", txt_e);
        println!("    Conexion: {}", diagnostico_conexion_texto(&ethernet_activo_resultado()));
    }
    if !eth_existe {
        println!(
            "    [INFO] Interfaz fisica ausente; no es error critico si no se usa el modo router"
        );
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
    println!(
        "    Interfaz detectada/configurada: {} ({})",
        hot, hot_estado
    );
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
        let insp_h = inspeccion_perfil_hotspot();
        let (_, txt_h) = diagnostico_perfil_texto(RolPerfilNm::Hotspot, &insp_h);
        println!("    Perfil: {}", txt_h);
        println!("    Conexion: {}", diagnostico_conexion_texto(&hotspot_activo_resultado()));
    }
    if !hot_existe {
        println!(
            "    [INFO] Interfaz fisica ausente; no es error critico si no se usa el modo router"
        );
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
                push_unico(&mut advertencias, format!("UFW no verificable: {}", e));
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
            println!(
                "    [AVISO] curl disponible para instalar tun2socks desde el instalador integrado"
            );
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
        println!(
            "    [AVISO] Firewall externo activo: revisar que no bloquee tun0, SOCKS5, DHCP o DNS"
        );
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
        println!(
            "    [OK] NetworkManager activo y nmcli disponible para perfiles hotspot/Ethernet"
        );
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
        let insp_e = inspeccion_perfil_ethernet();
        let (_, txt_e) = diagnostico_perfil_texto(RolPerfilNm::Ethernet, &insp_e);
        if matches!(&insp_e, InspeccionPerfilNm::Propio(_, obs) if perfil_ethernet_validado(obs).is_ok()) {
            println!("    [OK] Perfil Ethernet '{}': ipv4.method=shared (UUID verificado)", conn_eth);
        } else {
            println!("    [AVISO] Perfil Ethernet '{}': {}", conn_eth, txt_e);
            push_unico(&mut advertencias, format!("Perfil Ethernet '{}': {}", conn_eth, txt_e));
        }
        let conn_hot = hotspot_conn();
        let insp_h = inspeccion_perfil_hotspot();
        let (_, txt_h) = diagnostico_perfil_texto(RolPerfilNm::Hotspot, &insp_h);
        if matches!(&insp_h, InspeccionPerfilNm::Propio(_, obs) if perfil_hotspot_validado(obs).is_ok()) {
            println!("    [OK] Perfil hotspot '{}': ipv4.method=shared (UUID verificado)", conn_hot);
        } else {
            println!("    [AVISO] Perfil hotspot '{}': {}", conn_hot, txt_h);
            push_unico(&mut advertencias, format!("Perfil hotspot '{}': {}", conn_hot, txt_h));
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
        println!(
            "    - No se requieren acciones de instalacion; revisar las advertencias si las hay."
        );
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
    if resultado_critico {
        1
    } else {
        0
    }
}

const WPA_STDIN_PROTOCOLO: &str = "PM-WPA-V1";

fn serializar_secreto_wpa_stdin(valor: &str) -> Result<Vec<u8>, String> {
    let secreto = SecretoWpa::nuevo(valor)?;
    let mut out = format!("{} {}\n", WPA_STDIN_PROTOCOLO, secreto.exponer().len()).into_bytes();
    out.extend_from_slice(secreto.exponer().as_bytes());
    Ok(out)
}

fn parsear_secreto_wpa_stdin(raw: &[u8]) -> Result<SecretoWpa, String> {
    if raw.is_empty() {
        return Err("No se recibio la clave WPA esperada por stdin.".to_string());
    }
    if raw.len() > 512 {
        return Err("Entrada de secreto WPA demasiado grande.".to_string());
    }
    let pos = raw
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| "Entrada de secreto WPA incompleta.".to_string())?;
    let cabecera = std::str::from_utf8(&raw[..pos])
        .map_err(|_| "Cabecera de secreto WPA invalida.".to_string())?;
    let mut partes = cabecera.splitn(2, ' ');
    let proto = partes.next().unwrap_or("");
    let len_s = partes.next().unwrap_or("");
    if proto != WPA_STDIN_PROTOCOLO || partes.next().is_some() {
        return Err("Protocolo de secreto WPA no valido.".to_string());
    }
    let len: usize = len_s
        .parse()
        .map_err(|_| "Longitud de secreto WPA invalida.".to_string())?;
    let cuerpo = &raw[pos + 1..];
    if cuerpo.len() != len {
        return Err("Entrada de secreto WPA incompleta o con datos extra.".to_string());
    }
    let texto = std::str::from_utf8(cuerpo)
        .map_err(|_| "Secreto WPA no es UTF-8 valido.".to_string())?;
    SecretoWpa::nuevo(texto)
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
                    if Path::new(p).exists() {
                        "existe"
                    } else {
                        "no existe"
                    }
                );
            }
            println!(
                "{}: {}",
                LOG,
                if log_runtime_existe() {
                    "existe"
                } else {
                    "no existe"
                }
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
            let secreto = match args.get(1).map(String::as_str) {
                None if args.len() == 1 => None,
                Some("--secret-stdin") if args.len() == 2 => {
                    let mut raw = Vec::new();
                    if io::stdin().take(1024).read_to_end(&mut raw).is_err() {
                        println!("No se pudo leer la clave WPA por stdin.");
                        return 1;
                    }
                    match parsear_secreto_wpa_stdin(&raw) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            println!("{}", e);
                            return 1;
                        }
                    }
                }
                _ => {
                    println!("Argumentos no validos para repair-hotspot; la clave WPA no se acepta por argv.");
                    return 1;
                }
            };
            let pwd = secreto.as_ref().map(|s| s.exponer());
            if repair_hotspot_profile(pwd) {
                0
            } else {
                1
            }
        }
        "repair-ethernet" => {
            if repair_ethernet_profile() {
                0
            } else {
                1
            }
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
            if ok {
                0
            } else {
                1
            }
        }
    }
}

fn current_exe() -> PathBuf {
    env::current_exe().unwrap_or_else(|_| PathBuf::from("proxy-manager"))
}

fn abrir_archivo_bloqueo(ruta: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(ruta)
}

fn acquire_lock() -> Option<File> {
    let _ = fs::create_dir_all("/run/lock");
    let lock_file = match abrir_archivo_bloqueo(LOCKFILE) {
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
                    if !v.is_empty() && wanted.contains(&k) && !found.iter().any(|(fk, _)| fk == k)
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
    cli::menu(&mut cfg);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_manager::core::firewall::{construir_clientes_nft, generar_reglas_nft};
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
            if stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).is_err() {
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
    fn solicitud_interna_curl_proxy_conserva_campos() {
        let clave = "SOCKS_PASSWORD_MARKER p\"a\\s#;:@ñ";
        let payload =
            serializar_solicitud_curl_proxy("127.0.0.1", 1080, "SOCKS_USER_MARKER", clave).unwrap();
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
        cmd.args(["--config", "-", "-sS", "--max-time", "5", "http://ip.test/"])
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

        let yaml = crear_tun2socks_yaml(&cfg, "tun0", "wlp4s0").unwrap();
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
    fn crear_tun2socks_yaml_valida_proxy_e_interfaces() {
        let mut cfg = Config::default();
        cfg.proxy_port = 1080;
        assert!(crear_tun2socks_yaml(&cfg, "tun/0", "eth0").is_err());
        assert!(crear_tun2socks_yaml(&cfg, "tun0", "eth 0").is_err());
        cfg.proxy_ip = "no-es-ip".to_string();
        assert!(crear_tun2socks_yaml(&cfg, "tun0", "eth0").is_err());
        cfg.proxy_ip = "127.0.0.1".to_string();
        cfg.proxy_port = 0;
        assert!(crear_tun2socks_yaml(&cfg, "tun0", "eth0").is_err());
        cfg.proxy_port = 1080;
        assert!(crear_tun2socks_yaml(&cfg, "tun0", "eth0").is_ok());
    }

    #[test]
    fn tun2socks_recibe_solo_ruta_yaml_sin_credenciales_en_argv() {
        let mut cfg = Config::default();
        cfg.proxy_ip = "203.0.113.5".to_string();
        cfg.proxy_port = 1080;
        cfg.proxy_user = "SOCKS_USER_MARKER".to_string();
        cfg.proxy_pass = "SOCKS_PASSWORD_MARKER".to_string();
        cfg.tun2socks = "/usr/local/bin/tun2socks".to_string();
        let yaml = crear_tun2socks_yaml(&cfg, "tun0", "wlp4s0").unwrap();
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
        let err = match crear_tun2socks_yaml(&cfg, "tun/bad", "wlp4s0") {
            Err(e) => e,
            Ok(_) => panic!("esperaba error por interfaz invalida"),
        };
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
        let archivo = crear_archivo_privado_exclusivo_en(&dir, &nombre, contenido, uid).unwrap();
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
    fn validar_basename_yaml_pidfile_equivalente_a_validador_global() {
        for caso in [
            "",
            "proxy-manager-123-1-0.yaml",
            "proxy-manager-1.yaml",
            "proxy-manager-../1.yaml",
            "../proxy-manager-1.yaml",
            "/run/proxy-manager/proxy-manager-1.yaml",
            "proxy-manager-1.yaml/../x",
            "proxy-manager-1.yaml/2",
            "proxy-manager-1.yaml\n",
            "otro.yaml",
            "proxy-manager-1.yml",
            "proxy-manager-1.txt",
            "proxy-manager-1.yaml ",
            "proxy-manager-ñ.yaml",
            ".yaml",
            "proxy-manager-.yaml",
        ] {
            assert_eq!(
                validar_basename_yaml(caso),
                pidfile::validar_basename_yaml_pidfile(caso),
                "divergencia para {:?}",
                caso
            );
        }
        let largo = format!("proxy-manager-{}.yaml", "a".repeat(240));
        assert_eq!(
            validar_basename_yaml(&largo),
            pidfile::validar_basename_yaml_pidfile(&largo)
        );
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
        let yaml = crear_tun2socks_yaml(&cfg, "tun0", "wlp4s0")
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
        assert!(
            listo,
            "el proceso hijo no reflejo sus argumentos tras el exec"
        );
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
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid).unwrap();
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
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid).unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        let mut child = spawn_shell_vivo(&[]);
        let pid = child.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        fs::write(&pidfile, format!("{} {} config={}\n", pid, ticks, nombre)).unwrap();

        assert!(!pidfile_matches_process_en(
            &cfg, &pidfile, &runtime, "tun0"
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
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid).unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let ruta_str = ruta.to_string_lossy().into_owned();

        let mut child = spawn_shell_vivo(&["--config".to_string(), ruta_str]);
        let pid = child.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        let pidfile = base.join("proxy-toggle.pid");
        fs::write(&pidfile, format!("{} {} config={}\n", pid, ticks, nombre)).unwrap();
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        assert!(pidfile_matches_process_en(&cfg, &pidfile, &runtime, "tun0"));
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
            crear_archivo_privado_exclusivo_en(&dir, &nombre, b"device: \"tun0\"\n", uid).unwrap();
        drop(archivo);
        let ruta = runtime.join(&nombre);
        let pidfile = base.join("proxy-toggle.pid");
        let mut cfg = Config::default();
        cfg.tun2socks = "/bin/sh".to_string();

        let mut nuevo =
            spawn_shell_vivo(&["--config".to_string(), ruta.to_string_lossy().into_owned()]);
        let pid = nuevo.id() as i32;
        let ticks = proc_start_ticks(pid).unwrap();
        fs::write(&pidfile, format!("{} {} config={}\n", pid, ticks, nombre)).unwrap();
        assert!(pidfile_matches_process_en(&cfg, &pidfile, &runtime, "tun0"));
        assert!(!pidfile_matches_process_en(&cfg, &pidfile, &base, "tun0"));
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
        assert!(pidfile_matches_process_en(&cfg, &pidfile, &runtime, "tun0"));
        assert!(!pidfile_matches_process_en(
            &cfg, &pidfile, &runtime, "tun9"
        ));
        let mut otro_exe = cfg.clone();
        otro_exe.tun2socks = "/bin/cat".to_string();
        assert!(!pidfile_matches_process_en(
            &otro_exe, &pidfile, &runtime, "tun0"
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
        MockProceso { exe, cmdline, vivo }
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

        let mut child =
            spawn_shell_vivo(&["--config".to_string(), yaml.to_string_lossy().into_owned()]);
        let pid = child.id() as i32;
        fs::write(&pidfile, format!("{}\n", pid)).unwrap();

        let info = leer_pidfile_en(&pidfile).unwrap();
        assert_eq!(info.pid, pid);
        assert_eq!(info.start_ticks, "");
        assert!(info.config.is_none());

        assert!(!pidfile_matches_process_en(
            &cfg, &pidfile, &runtime, "tun0"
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
        assert!(pidfile_matches_process_en(&cfg, &pidfile, &runtime, "tun0"));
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
            mock_proceso(Ok(PathBuf::from("/bin/cat")), Err(libc::EACCES), true),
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
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &nuevo).unwrap_err();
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
        let err = preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &legacy).unwrap_err();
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

        let cmd_ilegible =
            MockProcesos::con(302, mock_proceso(Ok(expected), Err(libc::EACCES), true));
        let err =
            preparar_desactivacion_en(&cfg, &pidfile, &runtime, "tun0", &cmd_ilegible).unwrap_err();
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
            proxy_port: Some(1080),
        }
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

        let ausente =
            evaluar_proteccion_con(Some(&st), false, None, Ok("wwan0".to_string()), &roles);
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
        assert!(construir_clientes_nft(
            "wwan0",
            "wlan/0",
            "10.42.0.0/24",
            "eth0",
            "192.168.1.0/24"
        )
        .is_err());
        assert!(construir_clientes_nft(
            "wwan 0",
            "wlan0",
            "10.42.0.0/24",
            "eth0",
            "192.168.1.0/24"
        )
        .is_err());
        assert!(
            construir_clientes_nft("wwan0", "wlan0", "no-cidr", "eth0", "192.168.1.0/24").is_err()
        );
        assert!(
            construir_clientes_nft("wwan0", "wlan0", "10.42.0.0/24", "eth0", "192.168.1.0/33")
                .is_err()
        );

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
            evaluar_proteccion_con(
                Some(&st_ip_mala),
                true,
                Some("x"),
                Ok("wwan0".to_string()),
                &roles
            ),
            ProteccionEstado::Indeterminado { .. }
        ));
        let st_iface_mala = estado_proxy_prueba("wwan/0", "10.221.171.82");
        assert!(matches!(
            evaluar_proteccion_con(
                Some(&st_iface_mala),
                true,
                Some("x"),
                Ok("wwan0".to_string()),
                &roles
            ),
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

    fn parsear_batch_nft_prueba(
        batch: &str,
    ) -> Result<(String, String, Option<Vec<String>>), String> {
        let lineas: Vec<&str> = batch.lines().collect();
        if lineas.is_empty() {
            return Err("batch nft vacio".to_string());
        }
        if let Some(table) = lineas[0].strip_prefix("flush table inet ") {
            if !validar_nft_table(table) {
                return Err(format!("nombre de tabla invalido en batch: '{}'", table));
            }
            let pos = lineas
                .iter()
                .position(|l| l.starts_with("table inet "))
                .ok_or_else(|| "batch de reemplazo sin bloque table".to_string())?;
            if pos != 5 {
                return Err(format!(
                    "batch de reemplazo debe contener flush + 4 delete chain; hay {} lineas previas al bloque",
                    pos
                ));
            }
            let prefijo = format!("delete chain inet {} ", table);
            let mut borradas = Vec::new();
            for linea in &lineas[1..pos] {
                let cadena = linea
                    .strip_prefix(&prefijo)
                    .ok_or_else(|| format!("linea de borrado inesperada: {}", linea))?;
                if cadena.is_empty() || cadena.chars().any(|c| c.is_whitespace()) {
                    return Err(format!("cadena de borrado invalida: '{}'", cadena));
                }
                if borradas.iter().any(|c: &String| c == cadena) {
                    return Err(format!("cadena de borrado duplicada: '{}'", cadena));
                }
                borradas.push(cadena.to_string());
            }
            let mut funcionales = 0;
            let mut propietarias = 0;
            for cadena in &borradas {
                match cadena.as_str() {
                    "output_guard" | "forward_guard" | "input_guard" => funcionales += 1,
                    otra if proxy_manager::core::firewall::cadena_propietario_valida(otra) => {
                        propietarias += 1
                    }
                    otra => return Err(format!("cadena ajena en batch de reemplazo: '{}'", otra)),
                }
            }
            if funcionales != 3 || propietarias != 1 {
                return Err(
                    "batch de reemplazo no borra exactamente las cuatro cadenas propias"
                        .to_string(),
                );
            }
            let reglas = format!("{}\n", lineas[pos..].join("\n"));
            if !cabecera_tabla_coincide(&reglas, table) {
                return Err("bloque table del batch no coincide con flush table".to_string());
            }
            interpretar_tabla_nft(&reglas, table)?;
            Ok((table.to_string(), reglas, Some(borradas)))
        } else {
            let table = lineas[0]
                .strip_prefix("table inet ")
                .and_then(|r| r.strip_suffix(" {"))
                .ok_or_else(|| format!("batch de instalacion invalido: '{}'", lineas[0]))?;
            if !validar_nft_table(table) {
                return Err(format!("nombre de tabla invalido en batch: '{}'", table));
            }
            if !batch.ends_with("}\n") {
                return Err(
                    "batch de instalacion debe terminar con tabla cerrada y salto de linea"
                        .to_string(),
                );
            }
            if !cabecera_tabla_coincide(batch, table) {
                return Err("cabecera de tabla invalida en batch de instalacion".to_string());
            }
            interpretar_tabla_nft(batch, table)?;
            Ok((table.to_string(), batch.to_string(), None))
        }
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
        batches: Vec<String>,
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

        fn batches(&self) -> Vec<String> {
            self.inner.lock().unwrap().batches.clone()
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
            st.batches.push(batch.to_string());
            if st.apply_installs {
                let (name, reglas, borradas) = parsear_batch_nft_prueba(batch)?;
                match borradas {
                    Some(cadenas_borradas) => {
                        let actual = st
                            .tables
                            .iter()
                            .find(|(n, _)| *n == name)
                            .map(|(_, r)| r.clone())
                            .ok_or_else(|| {
                                format!("flush table sobre tabla inexistente: {}", name)
                            })?;
                        let mut actuales: Vec<String> = interpretar_tabla_nft(&actual, &name)?
                            .into_iter()
                            .map(|(n, _)| n)
                            .collect();
                        let mut esperadas = cadenas_borradas.clone();
                        actuales.sort();
                        esperadas.sort();
                        if actuales != esperadas {
                            return Err(format!(
                                "el batch borra cadenas {:?} pero la tabla existente tiene {:?}",
                                esperadas, actuales
                            ));
                        }
                        st.tables.retain(|(n, _)| *n != name);
                        st.tables.push((name, reglas));
                    }
                    None => {
                        if st.tables.iter().any(|(n, _)| *n == name) {
                            return Err(format!(
                                "la tabla {} ya existe; instalacion invalida",
                                name
                            ));
                        }
                        st.tables.push((name, reglas));
                    }
                }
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

    fn preparar_propiedad(dir: &Path, uid: u32, mock: &MockNft, rec: &NftOwnership) -> String {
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
        format!("{}{}{}", &reglas[..ini], lineas.join("\n"), &reglas[fin..])
    }

    #[test]
    fn registro_propiedad_parsea_serializa_y_rechaza_invalidos() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let texto = serializar_registro_propietario(&rec);
        let parsed = parse_registro_propietario(&texto).unwrap();
        assert_eq!(parsed, rec);

        let malos = vec![
            texto.replace("table=p51_proxy_guard", "table=tabla/mala"),
            texto.replace("upstream=wwan0", "upstream=tun0"),
            texto.replace("tun=tun0", "tun=tun/0"),
            texto.replace("hotspot_iface=wlan0", "hotspot_iface=wlan/0"),
            texto.replace("hotspot_network=10.42.0.0/24", "hotspot_network=no-cidr"),
            texto.replace("ethernet_iface=eth0", "ethernet_iface=eth 0"),
            texto.replace(
                "ethernet_network=192.168.1.0/24",
                "ethernet_network=192.168.1.0/33",
            ),
            texto.replace("proxy_ip=10.221.171.82", "proxy_ip=no-es-ip"),
        ];
        for malo in malos {
            assert!(
                parse_registro_propietario(&malo).is_err(),
                "acepto {:?}",
                malo
            );
        }
        assert!(
            parse_registro_propietario(&texto.replace("schema=2", "schema=1"))
                .unwrap_err()
                .contains("conserva")
        );
    }

    #[test]
    fn registro_propiedad_persistente_es_atomico_privado_y_condicional() {
        use std::os::unix::fs::MetadataExt;
        let (base, dir) = dir_propiedad_test("propiedad-persistente");
        let uid = uid_prueba();
        let rec1 =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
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
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec1.clone())
        );

        assert!(crear_registro_propietario_en(&dir, uid, &rec2).is_err());
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec1.clone())
        );

        assert!(actualizar_registro_propietario_en(&dir, uid, &rec2, &rec1).is_err());
        actualizar_registro_propietario_en(&dir, uid, &rec1, &rec2).unwrap();
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec2.clone())
        );

        assert!(eliminar_registro_propietario_en(&dir, uid, &rec1).is_err());
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec2.clone())
        );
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
        assert_eq!(
            fs::read(dir.join(NFT_OWNER_FILE)).unwrap(),
            b"contenido invalido\n"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_fallo_fsync_archivo_no_declara_persistencia() {
        let (base, dir) = dir_propiedad_test("fsync-archivo");
        let uid = uid_prueba();
        let rec =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
        let err = escribir_registro_propietario_con(
            &dir,
            uid,
            &rec,
            &|_| Err(io::Error::new(io::ErrorKind::Other, "fallo fsync archivo")),
            &|_| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("no se declara persistencia"));
        assert!(leer_contenido_registro_propietario_en(&dir, uid)
            .unwrap()
            .is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_fallo_fsync_directorio_informa_estado_ambiguo() {
        let (base, dir) = dir_propiedad_test("fsync-dir");
        let uid = uid_prueba();
        let rec =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
        let err = escribir_registro_propietario_con(&dir, uid, &rec, &|_| Ok(()), &|_| {
            Err(io::Error::new(io::ErrorKind::Other, "fallo fsync dir"))
        })
        .unwrap_err();
        assert!(err.contains("ambiguo"));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_propiedad_update_fallido_conserva_preparing() {
        let (base, dir) = dir_propiedad_test("update-preparing");
        let uid = uid_prueba();
        let prep =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'a');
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
                &ExistenciaTabla::Existe {
                    reglas: reglas.clone()
                },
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
                &ExistenciaTabla::Existe {
                    reglas: reglas.clone()
                },
                Ok(Some(rec_otra_tabla))
            )
            .unwrap(),
            PropiedadTabla::Ajena { .. }
        ));
        assert!(
            generar_reglas_nft_con_marca(&rec.spec().unwrap(), Some("marca-invalida")).is_err()
        );
    }

    #[test]
    fn propiedad_tabla_rechaza_marca_ausente_o_con_reglas() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'd');
        let sin_marca = generar_reglas_nft(&rec.spec().unwrap());
        assert!(no_autoriza_retirada(&rec, &sin_marca));

        let reglas = reglas_para_registro(&rec);
        let con_reglas = reglas.replace(
            &format!("    chain {} {{\n    }}\n", rec.owner_chain),
            &format!(
                "    chain {} {{\n        counter accept\n    }}\n",
                rec.owner_chain
            ),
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
            ExistenciaTabla::Indeterminada { motivo } => {
                assert!(motivo.contains("permiso denegado"))
            }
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
        assert_eq!(
            fs::read(dir.join(NFT_OWNER_FILE)).unwrap(),
            b"registro corrupto\n"
        );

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
                        &format!(
                            "    chain {} {{\n        counter accept\n    }}\n",
                            rec.owner_chain
                        ),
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
            let rec =
                registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
            let reglas = reglas_para_registro(&rec);
            let mutadas = mutar(&reglas, &rec);
            assert_ne!(reglas, mutadas, "el caso {} no modifico las reglas", nombre);
            crear_registro_propietario_en(&dir, uid, &rec).unwrap();
            let mock = MockNft::con_tabla("p51_proxy_guard", &mutadas);
            let res = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid);
            assert!(res.is_err(), "el caso {} no fue rechazado", nombre);
            assert_eq!(
                mock.inner.lock().unwrap().delete_calls,
                0,
                "el caso {} ejecuto delete",
                nombre
            );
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
        let rec =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Preparing, 'b');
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
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec.clone())
        );
        assert!(mock.tabla("p51_proxy_guard").is_some());
        let _ = fs::remove_dir_all(&base);

        // nft delete "funciona" pero la tabla persiste
        let (base, dir) = dir_propiedad_test("delete-persiste");
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().delete_keeps_table = true;
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("sigue presente"));
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec.clone())
        );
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
        let rec_a =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'e');
        let rec_b =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'f');
        let mock = MockNft::new();
        let _ = preparar_propiedad(&dir, uid, &mock, &rec_a);
        let dir_hook = dir.clone();
        let rec_a_hook = rec_a.clone();
        let rec_b_hook = rec_b.clone();
        mock.inner.lock().unwrap().delete_hook = Some(Box::new(move || {
            actualizar_registro_propietario_en(&dir_hook, uid_prueba(), &rec_a_hook, &rec_b_hook)
                .unwrap();
        }));
        let err = quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap_err();
        assert!(err.contains("cambio antes de eliminarlo"));
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec_b)
        );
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
            preflight_activacion_killswitch_con("p51_proxy_guard", &dir, uid, &mock_ausente)
                .unwrap(),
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
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec.clone())
        );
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

    fn ruta_upstream_wwan_prueba() -> RutaUpstream {
        RutaUpstream {
            iface: "wwan0".to_string(),
            gw: "192.168.1.1".to_string(),
        }
    }

    #[test]
    fn batch_reemplazo_tiene_estructura_atomica_y_rechaza_nombres_invalidos() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let spec = rec.spec().unwrap();
        let batch = generar_batch_reemplazo_nft_con_marca(&spec, &rec.owner_chain).unwrap();
        let lineas: Vec<&str> = batch.lines().collect();
        assert_eq!(lineas[0], "flush table inet p51_proxy_guard");
        assert_eq!(lineas[1], "delete chain inet p51_proxy_guard output_guard");
        assert_eq!(lineas[2], "delete chain inet p51_proxy_guard forward_guard");
        assert_eq!(lineas[3], "delete chain inet p51_proxy_guard input_guard");
        assert_eq!(
            lineas[4],
            format!("delete chain inet p51_proxy_guard {}", rec.owner_chain)
        );
        assert_eq!(lineas[5], "table inet p51_proxy_guard {");
        assert!(!batch.contains("delete table"));
        let (tabla, reglas, borradas) = parsear_batch_nft_prueba(&batch).unwrap();
        assert_eq!(tabla, "p51_proxy_guard");
        assert_eq!(reglas, reglas_para_registro(&rec));
        assert_eq!(borradas.unwrap().len(), 4);

        let mut spec_malo = spec.clone();
        spec_malo.table = "p51_proxy_guard\nflush ruleset".to_string();
        assert!(generar_batch_reemplazo_nft_con_marca(&spec_malo, &rec.owner_chain).is_err());
        spec_malo.table = "p51;flush".to_string();
        assert!(generar_batch_reemplazo_nft_con_marca(&spec_malo, &rec.owner_chain).is_err());
        assert!(generar_batch_reemplazo_nft_con_marca(&spec, "pm_owner_x\nflush ruleset").is_err());
    }

    #[test]
    fn mock_nft_rechaza_batches_invalidos_y_registra_aplicados() {
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        assert!(mock.apply_batch("texto invalido\n").is_err());
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas.clone()));
        assert_eq!(mock.batches().len(), 1);

        let valido =
            generar_batch_reemplazo_nft_con_marca(&rec.spec().unwrap(), &rec.owner_chain).unwrap();
        let malo = valido.replace(
            "delete chain inet p51_proxy_guard input_guard",
            "delete chain inet p51_proxy_guard cadena_ajena",
        );
        assert!(mock.apply_batch(&malo).is_err());
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        assert_eq!(mock.batches().len(), 2);
    }

    #[test]
    fn recuperacion_residual_con_tcp_inaccesible_conserva_killswitch_sin_delete() {
        let (base, dir) = dir_propiedad_test("f3-recuperacion-tcp-falla");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let mock = MockNft::new();
        let reglas = preparar_propiedad(&dir, uid, &mock, &rec);
        let cfg = Config::default();
        let mut limpieza = false;
        let mut tcp_llamado = false;
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || {
                limpieza = true;
                Ok(())
            },
            || Ok(ruta_upstream_wwan_prueba()),
            || {
                tcp_llamado = true;
                false
            },
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(res.is_err(), "TCP inaccesible debe abortar la recuperacion");
        assert!(limpieza, "la sesion residual debe intentar limpiarse");
        assert!(tcp_llamado, "debe probarse TCP");
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert!(mock.calls().iter().all(|c| !c.starts_with("delete_table")));
        assert!(mock.batches().is_empty(), "misma IP no requiere batch");
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_con_misma_ip_conserva_tabla_y_registro_sin_batch() {
        let (base, dir) = dir_propiedad_test("f3-recuperacion-misma-ip");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'b');
        let mock = MockNft::new();
        let reglas = preparar_propiedad(&dir, uid, &mock, &rec);
        let cfg = Config::default();
        let limpieza = std::cell::Cell::new(false);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || {
                limpieza.set(true);
                Ok(())
            },
            || Ok(ruta_upstream_wwan_prueba()),
            || true,
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        )
        .unwrap();
        assert_eq!(res, ruta_upstream_wwan_prueba());
        assert!(limpieza.get());
        assert!(mock.batches().is_empty());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_con_ip_distinta_actualiza_en_un_unico_batch_sin_delete() {
        let (base, dir) = dir_propiedad_test("f3-recuperacion-ip-distinta");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'c');
        let mock = MockNft::new();
        let reglas_viejas = preparar_propiedad(&dir, uid, &mock, &rec);
        let mut cfg = Config::default();
        cfg.proxy_ip = "10.221.171.99".to_string();
        let mut candidato = rec.clone();
        candidato.proxy_ip = cfg.proxy_ip.clone();
        let reglas_nuevas = reglas_para_registro(&candidato);
        let batches_al_probar_tcp = std::cell::Cell::new(0usize);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || Ok(()),
            || Ok(ruta_upstream_wwan_prueba()),
            || {
                batches_al_probar_tcp.set(mock.batches().len());
                true
            },
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        )
        .unwrap();
        assert_eq!(res, ruta_upstream_wwan_prueba());
        assert_eq!(batches_al_probar_tcp.get(), 1);
        assert_eq!(mock.batches().len(), 1);
        let batch = &mock.batches()[0];
        assert!(batch.starts_with("flush table inet p51_proxy_guard\n"));
        assert!(batch.contains("delete chain inet p51_proxy_guard output_guard"));
        assert!(!batch.contains("delete table"));
        assert!(batch.contains(&cfg.proxy_ip));
        assert!(!batch.contains(&rec.proxy_ip));
        assert_ne!(reglas_viejas, reglas_nuevas);
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas_nuevas));
        let registrado = leer_registro_propietario_en(&dir, uid).unwrap().unwrap();
        assert_eq!(registrado, candidato);
        assert_eq!(registrado.installation_id, rec.installation_id);
        assert_eq!(registrado.owner_chain, rec.owner_chain);
        assert!(matches!(
            evaluar_propiedad_tabla(
                "p51_proxy_guard",
                &ExistenciaTabla::Existe {
                    reglas: mock.tabla("p51_proxy_guard").unwrap()
                },
                Ok(Some(registrado))
            )
            .unwrap(),
            PropiedadTabla::Propia(_)
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_fallo_batch_conserva_tabla_anterior_y_no_prueba_tcp() {
        let (base, dir) = dir_propiedad_test("f3-fallo-batch");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'd');
        let mock = MockNft::new();
        let reglas_viejas = preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().apply_installs = false;
        mock.inner.lock().unwrap().apply_err = Some("fallo batch simulado".to_string());
        let mut cfg = Config::default();
        cfg.proxy_ip = "10.221.171.99".to_string();
        let tcp_llamado = std::cell::Cell::new(false);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || Ok(()),
            || Ok(ruta_upstream_wwan_prueba()),
            || {
                tcp_llamado.set(true);
                true
            },
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        let err = res.unwrap_err();
        assert!(
            err.contains("fallo batch simulado"),
            "error inesperado: {}",
            err
        );
        assert!(!tcp_llamado.get());
        assert_eq!(mock.batches().len(), 1);
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas_viejas));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_fallo_persistencia_conserva_proteccion_y_permite_reintento() {
        let (base, dir) = dir_propiedad_test("f3-fallo-persistencia");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'e');
        let mock = MockNft::new();
        preparar_propiedad(&dir, uid, &mock, &rec);
        let mut cfg = Config::default();
        cfg.proxy_ip = "10.221.171.99".to_string();
        let mut esperado_nuevo = rec.clone();
        esperado_nuevo.proxy_ip = cfg.proxy_ip.clone();
        let reglas_nuevas = reglas_para_registro(&esperado_nuevo);
        let tcp_llamado = std::cell::Cell::new(false);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || Ok(()),
            || Ok(ruta_upstream_wwan_prueba()),
            || {
                tcp_llamado.set(true);
                true
            },
            |_esperado, _nuevo| Err("fallo persistencia simulado".to_string()),
        );
        let err = res.unwrap_err();
        assert!(
            err.contains("fallo persistencia simulado"),
            "error inesperado: {}",
            err
        );
        assert!(!tcp_llamado.get());
        assert_eq!(mock.batches().len(), 1);
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas_nuevas.clone()));
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(rec.clone())
        );

        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || false,
            || Ok(()),
            || Ok(ruta_upstream_wwan_prueba()),
            || true,
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(
            res.is_ok(),
            "el reintento debe completar la persistencia: {:?}",
            res
        );
        assert_eq!(mock.batches().len(), 1, "no debe repetir el batch");
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas_nuevas));
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(esperado_nuevo)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_interrupcion_entre_batch_y_registro_se_repara_sin_nuevo_batch() {
        let (base, dir) = dir_propiedad_test("f3-interrupcion-nft-registro");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec_viejo =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'f');
        let mut cfg = Config::default();
        cfg.proxy_ip = "10.221.171.99".to_string();
        let mut candidato = rec_viejo.clone();
        candidato.proxy_ip = cfg.proxy_ip.clone();
        let reglas_nuevas = reglas_para_registro(&candidato);
        crear_registro_propietario_en(&dir, uid, &rec_viejo).unwrap();
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas_nuevas);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || Ok(()),
            || Ok(ruta_upstream_wwan_prueba()),
            || true,
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(
            res.is_ok(),
            "debe reconocer la tabla ya actualizada: {:?}",
            res
        );
        assert!(mock.batches().is_empty(), "no debe reaplicar el batch");
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas_nuevas));
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(candidato)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_rechaza_registro_corrupto_o_incompatible_sin_modificar() {
        // Registro corrupto.
        let (base, dir) = dir_propiedad_test("f3-registro-corrupto");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '1');
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        escribir_registro_crudo(&dir, b"contenido invalido\n");
        let cfg = Config::default();
        let limpieza = std::cell::Cell::new(false);
        let tcp = std::cell::Cell::new(false);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || {
                limpieza.set(true);
                Ok(())
            },
            || Ok(ruta_upstream_wwan_prueba()),
            || {
                tcp.set(true);
                true
            },
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(res.is_err());
        assert!(!limpieza.get());
        assert!(!tcp.get());
        assert!(mock.batches().is_empty());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        assert_eq!(
            fs::read(dir.join(NFT_OWNER_FILE)).unwrap(),
            b"contenido invalido\n"
        );
        let _ = fs::remove_dir_all(&base);

        // Registro valido pero incompatible con la marca de la tabla.
        let (base, dir) = dir_propiedad_test("f3-registro-incompatible");
        let rec_b =
            registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '2');
        let reglas_de_b = reglas_para_registro(&rec_b);
        crear_registro_propietario_en(&dir, uid, &rec).unwrap();
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas_de_b);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || Ok(()),
            || Ok(ruta_upstream_wwan_prueba()),
            || true,
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(res.is_err());
        assert!(mock.batches().is_empty());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas_de_b));
        assert_eq!(leer_registro_propietario_en(&dir, uid).unwrap(), Some(rec));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recuperacion_rechaza_tabla_ajena_o_propiedad_indeterminada() {
        let (base, dir) = dir_propiedad_test("f3-tabla-ajena");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '3');
        let reglas = reglas_para_registro(&rec);
        let cfg = Config::default();
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        let limpieza = std::cell::Cell::new(false);
        let tcp = std::cell::Cell::new(false);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || {
                limpieza.set(true);
                Ok(())
            },
            || Ok(ruta_upstream_wwan_prueba()),
            || {
                tcp.set(true);
                true
            },
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(res.is_err());
        assert!(!limpieza.get());
        assert!(!tcp.get());
        assert!(mock.batches().is_empty());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas.clone()));
        let _ = fs::remove_dir_all(&base);

        let (base, dir) = dir_propiedad_test("f3-propiedad-indeterminada");
        let mock = MockNft::new();
        preparar_propiedad(&dir, uid, &mock, &rec);
        mock.inner.lock().unwrap().list_tables_err = Some("nft caido".to_string());
        let limpieza = std::cell::Cell::new(false);
        let res = preparar_activacion_proxy_con(
            &cfg,
            &roles,
            &dir,
            uid,
            &mock,
            || true,
            || {
                limpieza.set(true);
                Ok(())
            },
            || Ok(ruta_upstream_wwan_prueba()),
            || true,
            |esperado, nuevo| actualizar_registro_propietario_en(&dir, uid, esperado, nuevo),
        );
        assert!(res.is_err());
        assert!(!limpieza.get());
        assert!(mock.batches().is_empty());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn actualizacion_f3_00_conserva_forward_policy_drop_y_propiedad() {
        let (base, dir) = dir_propiedad_test("f3-02-actualizacion-propiedad");
        let uid = uid_prueba();
        let roles = roles_owner_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '5');
        let mock = MockNft::new();
        preparar_propiedad(&dir, uid, &mock, &rec);
        let spec_nuevo = construir_spec_killswitch(&roles, "wwan0", "10.221.171.99").unwrap();
        let nuevo = actualizar_killswitch_con(&mock, &spec_nuevo, &roles, &dir, uid).unwrap();
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.batches().len(), 1);
        assert!(!mock.batches()[0].contains("delete table"));
        let reglas = mock.tabla("p51_proxy_guard").unwrap();
        validar_reglas_killswitch(&reglas, &spec_nuevo).unwrap();
        let forward = cadena_de(&reglas, "forward_guard");
        assert!(forward.contains("type filter hook forward priority -5; policy drop;"));
        assert!(forward.contains(
            "iifname \"tun0\" oifname \"wlan0\" ct state established,related ip daddr 10.42.0.0/24 counter accept"
        ));
        assert!(!forward.contains("veth"));
        assert!(!forward.contains("docker0"));
        assert!(!forward.contains("virbr0"));
        assert_eq!(nuevo.owner_chain, rec.owner_chain);
        assert_eq!(nuevo.installation_id, rec.installation_id);
        assert_eq!(
            leer_registro_propietario_en(&dir, uid).unwrap(),
            Some(nuevo.clone())
        );
        assert!(matches!(
            evaluar_propiedad_tabla(
                "p51_proxy_guard",
                &ExistenciaTabla::Existe { reglas },
                Ok(Some(nuevo))
            )
            .unwrap(),
            PropiedadTabla::Propia(_)
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn desactivacion_explicita_retira_solo_con_propiedad_verificada() {
        let (base, dir) = dir_propiedad_test("f3-desactivacion-explicita");
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, '4');
        let mock = MockNft::new();
        preparar_propiedad(&dir, uid, &mock, &rec);
        quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).unwrap();
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 1);
        assert!(mock.tabla("p51_proxy_guard").is_none());
        assert!(leer_registro_propietario_en(&dir, uid).unwrap().is_none());
        let _ = fs::remove_dir_all(&base);

        let (base, dir) = dir_propiedad_test("f3-desactivacion-ajena");
        let reglas = reglas_para_registro(&rec);
        let mock = MockNft::con_tabla("p51_proxy_guard", &reglas);
        assert!(quitar_killswitch_con(&mock, "p51_proxy_guard", &dir, uid).is_err());
        assert_eq!(mock.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(mock.tabla("p51_proxy_guard"), Some(reglas));
        let _ = fs::remove_dir_all(&base);
    }

    fn ruta_default_prueba(familia: FamiliaRuta) -> RutaAdministrada {
        RutaAdministrada::DefaultTun {
            familia,
            dev: "tun0".to_string(),
            metric: "1".to_string(),
        }
    }

    fn ruta_proxy_prueba() -> RutaAdministrada {
        RutaAdministrada::ServidorProxy {
            ip: "203.0.113.5".to_string(),
            via: Some("192.168.1.1".to_string()),
            dev: "wwan0".to_string(),
        }
    }

    fn etiqueta_ruta_prueba(ruta: &RutaAdministrada) -> String {
        match ruta {
            RutaAdministrada::DefaultTun {
                familia,
                dev,
                metric,
            } => format!(
                "default-{}-{}:{}",
                match familia {
                    FamiliaRuta::V4 => "v4",
                    FamiliaRuta::V6 => "v6",
                },
                dev,
                metric
            ),
            RutaAdministrada::ServidorProxy { ip, via, dev } => match via {
                Some(gw) => format!("proxy-{}:via={}:dev={}", ip, gw, dev),
                None => format!("proxy-{}:dev={}", ip, dev),
            },
        }
    }

    fn buscar_ruta_mock(
        rutas: &[(RutaAdministrada, Presencia)],
        ruta: &RutaAdministrada,
    ) -> Presencia {
        rutas
            .iter()
            .find(|(r, _)| r == ruta)
            .map(|(_, p)| p.clone())
            .unwrap_or(Presencia::Ausente)
    }

    fn fijar_ruta_mock(
        rutas: &mut Vec<(RutaAdministrada, Presencia)>,
        ruta: &RutaAdministrada,
        estado: Presencia,
    ) {
        if let Some((_, actual)) = rutas.iter_mut().find(|(r, _)| r == ruta) {
            *actual = estado;
        } else {
            rutas.push((ruta.clone(), estado));
        }
    }

    struct MockLimpiezaEstado {
        rutas: Vec<(RutaAdministrada, Presencia)>,
        tun: Vec<(String, Presencia)>,
        dns: EstadoDns,
        dns_once: Option<EstadoDns>,
        eliminar_ruta_resultado: Result<(), String>,
        eliminar_ruta_efecto: Option<Presencia>,
        eliminar_ruta_por_ruta: Vec<(RutaAdministrada, Result<(), String>, Option<Presencia>)>,
        eliminar_tun_resultado: Result<(), String>,
        eliminar_tun_efecto: Option<Presencia>,
        desactivar_dot_resultado: Result<(), String>,
        revertir_dns_resultado: Result<(), String>,
        revertir_dns_efecto: Option<EstadoDns>,
        dns_post_revertir_once: Option<EstadoDns>,
        llamadas: Vec<String>,
    }

    #[derive(Clone)]
    struct MockLimpieza {
        inner: std::sync::Arc<std::sync::Mutex<MockLimpiezaEstado>>,
    }

    impl MockLimpieza {
        fn new() -> Self {
            Self {
                inner: std::sync::Arc::new(std::sync::Mutex::new(MockLimpiezaEstado {
                    rutas: vec![
                        (ruta_default_prueba(FamiliaRuta::V4), Presencia::Ausente),
                        (ruta_default_prueba(FamiliaRuta::V6), Presencia::Ausente),
                        (ruta_proxy_prueba(), Presencia::Ausente),
                    ],
                    tun: vec![("tun0".to_string(), Presencia::Ausente)],
                    dns: EstadoDns::Ausente,
                    dns_once: None,
                    eliminar_ruta_resultado: Ok(()),
                    eliminar_ruta_efecto: None,
                    eliminar_ruta_por_ruta: Vec::new(),
                    eliminar_tun_resultado: Ok(()),
                    eliminar_tun_efecto: None,
                    desactivar_dot_resultado: Ok(()),
                    revertir_dns_resultado: Ok(()),
                    revertir_dns_efecto: None,
                    dns_post_revertir_once: None,
                    llamadas: Vec::new(),
                })),
            }
        }

        fn set_ruta(&self, ruta: RutaAdministrada, estado: Presencia) {
            let mut st = self.inner.lock().unwrap();
            fijar_ruta_mock(&mut st.rutas, &ruta, estado);
        }

        fn ruta(&self, ruta: &RutaAdministrada) -> Presencia {
            let st = self.inner.lock().unwrap();
            buscar_ruta_mock(&st.rutas, ruta)
        }

        fn set_tun(&self, estado: Presencia) {
            let mut st = self.inner.lock().unwrap();
            st.tun = vec![("tun0".to_string(), estado)];
        }

        fn tun(&self) -> Presencia {
            let st = self.inner.lock().unwrap();
            st.tun
                .iter()
                .find(|(d, _)| d == "tun0")
                .map(|(_, p)| p.clone())
                .unwrap_or(Presencia::Ausente)
        }

        fn set_dns(&self, estado: EstadoDns) {
            self.inner.lock().unwrap().dns = estado;
        }

        fn dns(&self) -> EstadoDns {
            self.inner.lock().unwrap().dns.clone()
        }

        fn set_eliminar_ruta(&self, resultado: Result<(), String>, efecto: Option<Presencia>) {
            let mut st = self.inner.lock().unwrap();
            st.eliminar_ruta_resultado = resultado;
            st.eliminar_ruta_efecto = efecto;
            st.eliminar_ruta_por_ruta.clear();
        }

        fn set_eliminar_ruta_especifica(
            &self,
            ruta: RutaAdministrada,
            resultado: Result<(), String>,
            efecto: Option<Presencia>,
        ) {
            let mut st = self.inner.lock().unwrap();
            st.eliminar_ruta_por_ruta.retain(|(r, _, _)| *r != ruta);
            st.eliminar_ruta_por_ruta.push((ruta, resultado, efecto));
        }

        fn set_eliminar_tun(&self, resultado: Result<(), String>, efecto: Option<Presencia>) {
            let mut st = self.inner.lock().unwrap();
            st.eliminar_tun_resultado = resultado;
            st.eliminar_tun_efecto = efecto;
        }

        fn set_revertir_dns(&self, resultado: Result<(), String>, efecto: Option<EstadoDns>) {
            let mut st = self.inner.lock().unwrap();
            st.revertir_dns_resultado = resultado;
            st.revertir_dns_efecto = efecto;
        }

        fn set_desactivar_dot(&self, resultado: Result<(), String>) {
            self.inner.lock().unwrap().desactivar_dot_resultado = resultado;
        }

        fn set_dns_post_revertir_once(&self, estado: Option<EstadoDns>) {
            self.inner.lock().unwrap().dns_post_revertir_once = estado;
        }

        fn llamadas(&self) -> Vec<String> {
            self.inner.lock().unwrap().llamadas.clone()
        }

        fn contar(&self, prefijo: &str) -> usize {
            self.llamadas()
                .iter()
                .filter(|c| c.starts_with(prefijo))
                .count()
        }

        fn activar_sesion_completa(&self) {
            self.set_ruta(ruta_default_prueba(FamiliaRuta::V4), Presencia::Presente);
            self.set_ruta(ruta_default_prueba(FamiliaRuta::V6), Presencia::Presente);
            self.set_ruta(ruta_proxy_prueba(), Presencia::Presente);
            self.set_tun(Presencia::Presente);
        }
    }

    impl LimpiezaSistema for MockLimpieza {
        fn consultar_ruta(&self, ruta: &RutaAdministrada) -> Presencia {
            let mut st = self.inner.lock().unwrap();
            st.llamadas
                .push(format!("consultar_ruta:{}", etiqueta_ruta_prueba(ruta)));
            buscar_ruta_mock(&st.rutas, ruta)
        }

        fn eliminar_ruta(&self, ruta: &RutaAdministrada) -> Result<(), String> {
            let mut st = self.inner.lock().unwrap();
            st.llamadas
                .push(format!("eliminar_ruta:{}", etiqueta_ruta_prueba(ruta)));
            let especifica = st
                .eliminar_ruta_por_ruta
                .iter()
                .find(|(r, _, _)| r == ruta)
                .map(|(_, resultado, efecto)| (resultado.clone(), efecto.clone()));
            let (resultado, efecto) = match especifica {
                Some((resultado, efecto)) => (resultado, efecto),
                None => (
                    st.eliminar_ruta_resultado.clone(),
                    st.eliminar_ruta_efecto.clone(),
                ),
            };
            if let Some(efecto) = efecto {
                fijar_ruta_mock(&mut st.rutas, ruta, efecto);
            } else if resultado.is_ok() {
                fijar_ruta_mock(&mut st.rutas, ruta, Presencia::Ausente);
            }
            resultado
        }

        fn consultar_tun(&self, dev: &str) -> Presencia {
            let mut st = self.inner.lock().unwrap();
            st.llamadas.push(format!("consultar_tun:{}", dev));
            st.tun
                .iter()
                .find(|(d, _)| d == dev)
                .map(|(_, p)| p.clone())
                .unwrap_or(Presencia::Ausente)
        }

        fn eliminar_tun(&self, dev: &str) -> Result<(), String> {
            let mut st = self.inner.lock().unwrap();
            st.llamadas.push(format!("eliminar_tun:{}", dev));
            let resultado = st.eliminar_tun_resultado.clone();
            if let Some(efecto) = st.eliminar_tun_efecto.clone() {
                if let Some((_, estado)) = st.tun.iter_mut().find(|(d, _)| d == dev) {
                    *estado = efecto;
                } else {
                    st.tun.push((dev.to_string(), efecto));
                }
            } else if resultado.is_ok() {
                if let Some((_, estado)) = st.tun.iter_mut().find(|(d, _)| d == dev) {
                    *estado = Presencia::Ausente;
                } else {
                    st.tun.push((dev.to_string(), Presencia::Ausente));
                }
            }
            resultado
        }

        fn consultar_dns(&self, dev: &str) -> EstadoDns {
            let mut st = self.inner.lock().unwrap();
            st.llamadas.push(format!("consultar_dns:{}", dev));
            if let Some(once) = st.dns_once.take() {
                return once;
            }
            st.dns.clone()
        }

        fn desactivar_dot_dns(&self, dev: &str) -> Result<(), String> {
            let mut st = self.inner.lock().unwrap();
            st.llamadas.push(format!("desactivar_dot:{}", dev));
            st.desactivar_dot_resultado.clone()
        }

        fn revertir_dns(&self, dev: &str) -> Result<(), String> {
            let mut st = self.inner.lock().unwrap();
            st.llamadas.push(format!("revertir_dns:{}", dev));
            let resultado = st.revertir_dns_resultado.clone();
            if resultado.is_ok() {
                st.dns = st.revertir_dns_efecto.clone().unwrap_or(EstadoDns::Ausente);
                if let Some(once) = st.dns_post_revertir_once.take() {
                    st.dns_once = Some(once);
                }
            }
            resultado
        }
    }

    struct FixtureLimpieza {
        base: PathBuf,
        state: PathBuf,
        pidfile: PathBuf,
        nft_dir: PathBuf,
    }

    fn fixture_limpieza(tag: &str) -> FixtureLimpieza {
        let (base, nft_dir) = dir_propiedad_test(tag);
        FixtureLimpieza {
            state: base.join("proxy-toggle.state"),
            pidfile: base.join("proxy-toggle.pid"),
            base,
            nft_dir,
        }
    }

    fn escribir_estado_y_pidfile_validos(fx: &FixtureLimpieza) {
        fs::write(&fx.state, b"203.0.113.5 wwan0 192.168.1.1 0 1 1\n").unwrap();
        fs::write(&fx.pidfile, b"4242 99 config=proxy-manager-1.yaml\n").unwrap();
    }

    fn limpiar_prueba<F, Y>(
        fx: &FixtureLimpieza,
        mock: &MockLimpieza,
        nft: &MockNft,
        retirar_proteccion: bool,
        preparar_proceso: F,
        limpiar_yaml: Y,
    ) -> bool
    where
        F: FnOnce() -> Result<Option<String>, String>,
        Y: FnOnce(&str) -> bool,
    {
        let datos = DatosLimpieza {
            state: &fx.state,
            pidfile: &fx.pidfile,
            tun_dev: "tun0",
            route_metric: "1",
            tabla_nft: "p51_proxy_guard",
            nft_dir: &fx.nft_dir,
            uid_nft: uid_prueba(),
        };
        limpiar_sesion_proxy_con(
            retirar_proteccion,
            &datos,
            mock,
            nft,
            preparar_proceso,
            limpiar_yaml,
        )
    }

    fn limpiar_prueba_simple(
        fx: &FixtureLimpieza,
        mock: &MockLimpieza,
        nft: &MockNft,
        retirar_proteccion: bool,
    ) -> bool {
        limpiar_prueba(fx, mock, nft, retirar_proteccion, || Ok(None), |_| true)
    }

    #[test]
    fn f3_03_rutas_ausentes_y_limpieza_repetida_es_idempotente() {
        let fx = fixture_limpieza("f3-03-rutas-ausentes");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("consultar_ruta:"), 3);
        assert_eq!(mock.contar("eliminar_ruta:"), 0);
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert_eq!(mock.contar("eliminar_tun:"), 0);
        assert_eq!(mock.contar("revertir_dns:"), 0);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        assert!(nft.calls().is_empty());

        let llamadas_antes = mock.llamadas().len();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.llamadas().len(), llamadas_antes);
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_elimina_rutas_ipv4_ipv6_y_proxy_y_verifica() {
        let fx = fixture_limpieza("f3-03-rutas-eliminar");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_dns(EstadoDns::Ausente);
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_ruta:"), 3);
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
            Presencia::Ausente
        );
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V6)),
            Presencia::Ausente
        );
        assert_eq!(mock.ruta(&ruta_proxy_prueba()), Presencia::Ausente);
        let llamadas = mock.llamadas();
        let pos_del = llamadas
            .iter()
            .position(|c| c == "eliminar_ruta:default-v4-tun0:1")
            .unwrap();
        assert!(llamadas[pos_del + 1..]
            .iter()
            .any(|c| c == "consultar_ruta:default-v4-tun0:1"));
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_fallo_ruta_presente_conserva_estado_y_otras_rutas_se_limpian() {
        let fx = fixture_limpieza("f3-03-ruta-fallo-presente");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_eliminar_ruta_especifica(
            ruta_default_prueba(FamiliaRuta::V4),
            Err("fallo simulado".to_string()),
            Some(Presencia::Presente),
        );
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_ruta:"), 3);
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
            Presencia::Presente
        );
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V6)),
            Presencia::Ausente
        );
        assert_eq!(mock.ruta(&ruta_proxy_prueba()), Presencia::Ausente);
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        assert!(nft.calls().is_empty());

        mock.set_eliminar_ruta_especifica(ruta_default_prueba(FamiliaRuta::V4), Ok(()), None);
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
            Presencia::Ausente
        );
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_ruta_indeterminada_por_consulta_no_se_elimina_ni_borra_estado() {
        let fx = fixture_limpieza("f3-03-ruta-indeterminada");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_ruta(
            ruta_default_prueba(FamiliaRuta::V4),
            Presencia::Indeterminada("ip route show fallo".to_string()),
        );
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_ruta:default-v4-tun0:1"), 0);
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
            Presencia::Indeterminada("ip route show fallo".to_string())
        );
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_error_al_eliminar_pero_verificacion_ausente_es_exito() {
        let fx = fixture_limpieza("f3-03-ruta-error-verificada");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_ruta(ruta_default_prueba(FamiliaRuta::V4), Presencia::Presente);
        mock.set_eliminar_ruta(Err("salida no cero".to_string()), Some(Presencia::Ausente));
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_ruta:default-v4-tun0:1"), 1);
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
            Presencia::Ausente
        );
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_tun_ausente_no_se_elimina_ni_toca_dns() {
        let fx = fixture_limpieza("f3-03-tun-ausente");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_dns(EstadoDns::Aplicada);
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("consultar_tun:tun0"), 1);
        assert_eq!(mock.contar("eliminar_tun:"), 0);
        assert_eq!(mock.contar("consultar_dns:"), 0);
        assert_eq!(mock.contar("desactivar_dot:"), 0);
        assert_eq!(mock.contar("revertir_dns:"), 0);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_tun_eliminado_y_verificado() {
        let fx = fixture_limpieza("f3-03-tun-eliminar");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("consultar_tun:tun0"), 2);
        assert_eq!(mock.contar("eliminar_tun:tun0"), 1);
        assert_eq!(mock.tun(), Presencia::Ausente);
        let llamadas = mock.llamadas();
        let pos = llamadas
            .iter()
            .position(|c| c == "eliminar_tun:tun0")
            .unwrap();
        assert_eq!(llamadas[pos + 1], "consultar_tun:tun0");
        assert_eq!(mock.contar("revertir_dns:"), 0);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_tun_fallo_eliminacion_o_presencia_posterior_e_indeterminado() {
        // Fallo de eliminación con TUN presente.
        let fx = fixture_limpieza("f3-03-tun-fallo");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_eliminar_tun(Err("fallo link del".to_string()), None);
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.tun(), Presencia::Presente);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);

        // Éxito de comando pero la verificación posterior confirma presente.
        let fx = fixture_limpieza("f3-03-tun-sigue-presente");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_eliminar_tun(Ok(()), Some(Presencia::Presente));
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.tun(), Presencia::Presente);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);

        // Estado indeterminado.
        let fx = fixture_limpieza("f3-03-tun-indeterminado");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_tun(Presencia::Indeterminada("ip link show fallo".to_string()));
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_tun:"), 0);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_error_tun_pero_verificacion_ausente_es_exito() {
        let fx = fixture_limpieza("f3-03-tun-error-verificado");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_eliminar_tun(Err("salida no cero".to_string()), Some(Presencia::Ausente));
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_tun:tun0"), 1);
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_dns_restauracion_correcta_y_no_modifica_ajeno() {
        let fx = fixture_limpieza("f3-03-dns-ok");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_dns(EstadoDns::Aplicada);
        let nft = MockNft::new();
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("consultar_dns:tun0"), 2);
        assert_eq!(mock.contar("desactivar_dot:tun0"), 1);
        assert_eq!(mock.contar("revertir_dns:tun0"), 1);
        assert_eq!(mock.dns(), EstadoDns::Ausente);
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);

        // DNS ya ausente: no se ejecutan operaciones resolvectl.
        let fx = fixture_limpieza("f3-03-dns-ausente");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_dns(EstadoDns::Ausente);
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("consultar_dns:tun0"), 1);
        assert_eq!(mock.contar("desactivar_dot:"), 0);
        assert_eq!(mock.contar("revertir_dns:"), 0);
        assert_eq!(mock.tun(), Presencia::Ausente);
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_dns_fallo_resolvectl_y_verificacion_indeterminada_conservan_estado() {
        let fx = fixture_limpieza("f3-03-dns-fallo");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_dns(EstadoDns::Aplicada);
        mock.set_desactivar_dot(Err("dot fallo".to_string()));
        mock.set_revertir_dns(Err("revert fallo".to_string()), None);
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.dns(), EstadoDns::Aplicada);
        assert_eq!(mock.contar("desactivar_dot:tun0"), 1);
        assert_eq!(mock.contar("revertir_dns:tun0"), 1);
        assert_eq!(mock.contar("eliminar_tun:"), 0);
        assert_eq!(mock.tun(), Presencia::Presente);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);

        let fx = fixture_limpieza("f3-03-dns-indeterminada");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_dns(EstadoDns::Aplicada);
        mock.set_dns_post_revertir_once(Some(EstadoDns::Indeterminada(
            "resolvectl status fallo".to_string(),
        )));
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_tun:"), 0);
        assert_eq!(mock.tun(), Presencia::Presente);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_dns_reintento_tras_restauracion_parcial() {
        let fx = fixture_limpieza("f3-03-dns-reintento");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_dns(EstadoDns::Aplicada);
        mock.set_revertir_dns(Err("fallo temporal".to_string()), None);
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.dns(), EstadoDns::Aplicada);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let revertir_antes = mock.contar("revertir_dns:");

        mock.set_revertir_dns(Ok(()), None);
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.dns(), EstadoDns::Ausente);
        assert_eq!(mock.contar("revertir_dns:"), revertir_antes + 1);
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_interrupcion_entre_rutas_y_tun_conserva_estado_y_reintenta() {
        let fx = fixture_limpieza("f3-03-interrupcion");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_eliminar_tun(Err("interrupcion TUN".to_string()), None);
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
            Presencia::Ausente
        );
        assert_eq!(
            mock.ruta(&ruta_default_prueba(FamiliaRuta::V6)),
            Presencia::Ausente
        );
        assert_eq!(mock.ruta(&ruta_proxy_prueba()), Presencia::Ausente);
        assert_eq!(mock.tun(), Presencia::Presente);
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let eliminar_antes = mock.contar("eliminar_ruta:");

        mock.set_eliminar_tun(Ok(()), None);
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(mock.contar("eliminar_ruta:"), eliminar_antes);
        assert_eq!(mock.tun(), Presencia::Ausente);
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_estado_corrupto_y_aborto_sin_pidfile_valido_conservan_estado() {
        // STATE corrupto: no se elimina silenciosamente.
        let fx = fixture_limpieza("f3-03-state-corrupto");
        fs::write(&fx.state, b"estado corrupto\n").unwrap();
        fs::write(&fx.pidfile, b"pidfile valido 1\n").unwrap();
        let mock = MockLimpieza::new();
        let nft = MockNft::new();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert_eq!(fs::read(&fx.state).unwrap(), b"estado corrupto\n");
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);

        // Aborto con proceso ya confirmado y PIDFILE inválido: no se borra antes de limpiar.
        let fx = fixture_limpieza("f3-03-aborto-pidfile-invalido");
        fs::write(&fx.state, b"203.0.113.5 wwan0 192.168.1.1 0 1 1\n").unwrap();
        fs::write(&fx.pidfile, b"no-es-un-pidfile\n").unwrap();
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_eliminar_tun(Err("fallo TUN".to_string()), None);
        let nft = MockNft::new();
        let yaml_limpiado = std::cell::Cell::new(false);
        let resultado = limpiar_prueba(
            &fx,
            &mock,
            &nft,
            false,
            || Ok(Some("proxy-manager-1-0.yaml".to_string())),
            |_| {
                yaml_limpiado.set(true);
                true
            },
        );
        assert!(!resultado);
        assert!(yaml_limpiado.get());
        assert_eq!(fs::read(&fx.pidfile).unwrap(), b"no-es-un-pidfile\n");
        assert!(fx.state.exists());

        mock.set_eliminar_tun(Ok(()), None);
        assert!(limpiar_prueba(
            &fx,
            &mock,
            &nft,
            false,
            || Ok(Some("proxy-manager-1-0.yaml".to_string())),
            |_| true,
        ));
        assert!(!fx.pidfile.exists());
        assert!(!fx.state.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_recuperacion_residual_conserva_killswitch_ajeno_y_propio() {
        let fx = fixture_limpieza("f3-03-residual-sin-nft");
        escribir_estado_y_pidfile_validos(&fx);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        // Tabla ajena existente: en residual no se consulta ni se elimina.
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'a');
        let reglas = reglas_para_registro(&rec);
        let nft = MockNft::con_tabla("p51_proxy_guard", &reglas);
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, false));
        assert!(nft.calls().is_empty());
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(nft.tabla("p51_proxy_guard"), Some(reglas));
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_desactivacion_explicita_retira_nft_solo_tras_red_y_conserva_archivos_hasta_entonces() {
        let fx = fixture_limpieza("f3-03-explicita-orden");
        escribir_estado_y_pidfile_validos(&fx);
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'b');
        let nft = MockNft::new();
        preparar_propiedad(&fx.nft_dir, uid, &nft, &rec);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_dns(EstadoDns::Aplicada);

        let snapshot = std::sync::Arc::new(std::sync::Mutex::new(
            None::<(Presencia, Presencia, EstadoDns, bool, bool)>,
        ));
        let mock_hook = mock.clone();
        let state_path = fx.state.clone();
        let pid_path = fx.pidfile.clone();
        let snapshot_hook = snapshot.clone();
        nft.inner.lock().unwrap().delete_hook = Some(Box::new(move || {
            let estado = (
                mock_hook.ruta(&ruta_default_prueba(FamiliaRuta::V4)),
                mock_hook.tun(),
                mock_hook.dns(),
                state_path.exists(),
                pid_path.exists(),
            );
            *snapshot_hook.lock().unwrap() = Some(estado);
        }));

        assert!(limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 1);
        assert!(nft.tabla("p51_proxy_guard").is_none());
        assert!(leer_registro_propietario_en(&fx.nft_dir, uid)
            .unwrap()
            .is_none());
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let snap = snapshot.lock().unwrap().clone().unwrap();
        assert_eq!(snap.0, Presencia::Ausente);
        assert_eq!(snap.1, Presencia::Ausente);
        assert_eq!(snap.2, EstadoDns::Ausente);
        assert!(snap.3, "STATE debe existir hasta retirar la proteccion");
        assert!(snap.4, "PIDFILE debe existir hasta retirar la proteccion");
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_fallo_limpieza_impide_retirar_proteccion_y_conserva_estado() {
        let fx = fixture_limpieza("f3-03-explicita-fallo-red");
        escribir_estado_y_pidfile_validos(&fx);
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'c');
        let nft = MockNft::new();
        let reglas = preparar_propiedad(&fx.nft_dir, uid, &nft, &rec);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        mock.set_ruta(ruta_default_prueba(FamiliaRuta::V4), Presencia::Presente);
        mock.set_eliminar_ruta(Err("fallo ruta".to_string()), Some(Presencia::Presente));
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(nft.tabla("p51_proxy_guard"), Some(reglas));
        assert_eq!(
            leer_registro_propietario_en(&fx.nft_dir, uid).unwrap(),
            Some(rec)
        );
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_fallo_retirada_proteccion_conserva_estado_y_reintento_coherente() {
        let fx = fixture_limpieza("f3-03-explicita-fallo-nft");
        escribir_estado_y_pidfile_validos(&fx);
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'd');
        let nft = MockNft::new();
        preparar_propiedad(&fx.nft_dir, uid, &nft, &rec);
        nft.inner.lock().unwrap().delete_err = Some("fallo delete".to_string());
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();

        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 1);
        assert!(nft.tabla("p51_proxy_guard").is_some());
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        assert_eq!(mock.tun(), Presencia::Ausente);

        nft.inner.lock().unwrap().delete_err = None;
        assert!(limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 2);
        assert!(nft.tabla("p51_proxy_guard").is_none());
        assert!(!fx.state.exists());
        assert!(!fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_tabla_ajena_y_propiedad_indeterminada_conservan_todo() {
        let fx = fixture_limpieza("f3-03-nft-ajena");
        escribir_estado_y_pidfile_validos(&fx);
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'e');
        let reglas = reglas_para_registro(&rec);
        let nft = MockNft::con_tabla("p51_proxy_guard", &reglas);
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(nft.tabla("p51_proxy_guard"), Some(reglas.clone()));
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        assert!(mock.llamadas().is_empty());
        let _ = fs::remove_dir_all(&fx.base);

        let fx = fixture_limpieza("f3-03-nft-indeterminada");
        escribir_estado_y_pidfile_validos(&fx);
        let nft = MockNft::new();
        preparar_propiedad(&fx.nft_dir, uid_prueba(), &nft, &rec);
        nft.inner.lock().unwrap().list_tables_err = Some("nft caido".to_string());
        let mock = MockLimpieza::new();
        mock.activar_sesion_completa();
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 0);
        assert!(nft.tabla("p51_proxy_guard").is_some());
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        assert!(mock.llamadas().is_empty());
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn f3_03_parsers_reales_de_rutas_enlaces_y_dns() {
        let v4 = ruta_default_prueba(FamiliaRuta::V4);
        assert!(linea_ruta_coincide(
            "default dev tun0 scope link metric 1",
            &v4
        ));
        assert!(!linea_ruta_coincide("default dev tun0 metric 2", &v4));
        let proxy = ruta_proxy_prueba();
        assert!(linea_ruta_coincide(
            "203.0.113.5 via 192.168.1.1 dev wwan0",
            &proxy
        ));
        assert!(linea_ruta_coincide(
            "203.0.113.5/32 via 192.168.1.1 dev wwan0",
            &proxy
        ));
        assert!(!linea_ruta_coincide(
            "203.0.113.5 via 192.168.1.2 dev wwan0",
            &proxy
        ));
        let proxy_sin_via = RutaAdministrada::ServidorProxy {
            ip: "203.0.113.5".to_string(),
            via: None,
            dev: "wwan0".to_string(),
        };
        assert!(linea_ruta_coincide(
            "203.0.113.5 dev wwan0 scope link",
            &proxy_sin_via
        ));
        assert!(!linea_ruta_coincide(
            "203.0.113.5 via 192.168.1.1 dev wwan0",
            &proxy_sin_via
        ));

        let nombres = parsear_nombres_enlaces(
            "1: lo: <LOOPBACK> mtu 65536\n2: tun0: <POINTOPOINT> mtu 1500\n3: veth1@if4: <BROADCAST> mtu 1500\n",
        )
        .unwrap();
        assert!(nombres.iter().any(|n| n == "tun0"));
        assert!(nombres.iter().any(|n| n == "veth1"));
        assert!(parsear_nombres_enlaces("linea sin formato").is_err());

        assert!(salida_dns_indica_config_app("DNS Servers: 1.1.1.1 8.8.8.8"));
        assert!(!salida_dns_indica_config_app("DNS Servers: 1.1.1.1"));
        assert!(salida_dns_indica_config_app("DNS Domain: ~."));
        assert!(salida_dns_indica_config_app("DNSOverTLS: +DNSOverTLS"));
        assert!(!salida_dns_indica_config_app("Link 3 (tun0)"));
    }

    fn registro_nm_prueba(role: proxy_manager::core::nm::RolPerfilNm, state: proxy_manager::core::nm::EstadoRegistroNm) -> RegistroPropiedadNm {
        use proxy_manager::core::nm::*;
        let op = "a".repeat(32);
        let props = PropiedadesGestionadas {
            interface: if role == RolPerfilNm::Hotspot { "wlan0".to_string() } else { "eth0".to_string() },
            conn_type: role.tipo_esperado().to_string(),
            autoconnect: "no".to_string(),
            mode: if role == RolPerfilNm::Hotspot { "ap".to_string() } else { String::new() },
            ssid: if role == RolPerfilNm::Hotspot { "P51-Proxy".to_string() } else { String::new() },
            ipv4_method: "shared".to_string(),
            ipv4_addresses: "10.42.0.1/24".to_string(),
            shared_dhcp_range: String::new(),
            ipv4_never_default: String::new(),
            ipv6_method: "disabled".to_string(),
        };
        let uuid = match role { RolPerfilNm::Hotspot => "11111111-1111-1111-1111-111111111111", RolPerfilNm::Ethernet => "22222222-2222-2222-2222-222222222222" };
        let rec = RegistroPerfilNm {
            state,
            role,
            op_id: op,
            uuid: if state == EstadoRegistroNm::Creating { String::new() } else { uuid.to_string() },
            name: if role == RolPerfilNm::Hotspot { "Proxy-Hotspot".to_string() } else { "Proxy-Ethernet".to_string() },
            temp_name: if state == EstadoRegistroNm::Creating { nombre_temporal(&"a".repeat(32)) } else { String::new() },
            profile_type: role.tipo_esperado().to_string(),
            interface: props.interface.clone(),
            fingerprint: if state == EstadoRegistroNm::Creating { String::new() } else { huella_propiedades(role, &props) },
        };
        RegistroPropiedadNm::nuevo().con_perfil(rec)
    }

    #[test]
    fn registro_nm_persistencia_valida_crea_lee_y_conserva() {
        use std::os::unix::fs::PermissionsExt;
        let (base, dir) = dir_propiedad_test("nm-store-valido");
        let uid = uid_prueba();
        assert!(leer_registro_nm_en(&dir, uid).unwrap().is_none());
        let reg = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Hotspot, proxy_manager::core::nm::EstadoRegistroNm::Owned);
        escribir_registro_nm_en(&dir, uid, &reg, None).unwrap();
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(reg.clone()));
        let mut reg2 = reg.clone();
        let _ = &mut reg2;
        let nuevo = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Ethernet, proxy_manager::core::nm::EstadoRegistroNm::Owned);
        escribir_registro_nm_en(&dir, uid, &nuevo, Some(&reg)).unwrap();
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(nuevo.clone()));
        assert!(escribir_registro_nm_en(&dir, uid, &reg, Some(&reg)).is_err());
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(nuevo));
        let ruta = dir.join(NM_OWNER_FILE);
        assert_eq!(fs::metadata(&ruta).unwrap().permissions().mode() & 0o777, 0o600);
        eliminar_registro_nm_en(&dir, uid, &registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Ethernet, proxy_manager::core::nm::EstadoRegistroNm::Owned)).unwrap();
        assert!(leer_registro_nm_en(&dir, uid).unwrap().is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_nm_rechaza_symlink_archivo_no_regular_permisos_y_corrupcion() {
        use std::os::unix::fs::PermissionsExt;
        let (base, dir) = dir_propiedad_test("nm-store-inseguro");
        let uid = uid_prueba();
        let reg = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Hotspot, proxy_manager::core::nm::EstadoRegistroNm::Owned);
        crear_dir_propiedad(&dir);
        let victima = base.join("victima");
        fs::write(&victima, b"no tocar").unwrap();
        fs::set_permissions(&victima, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&victima, dir.join(NM_OWNER_FILE)).unwrap();
        assert!(leer_registro_nm_en(&dir, uid).is_err());
        assert!(escribir_registro_nm_en(&dir, uid, &reg, None).is_err());
        assert_eq!(fs::read(&victima).unwrap(), b"no tocar");
        fs::remove_file(dir.join(NM_OWNER_FILE)).unwrap();

        fs::create_dir(dir.join(NM_OWNER_FILE)).unwrap();
        assert!(leer_registro_nm_en(&dir, uid).is_err());
        fs::remove_dir(dir.join(NM_OWNER_FILE)).unwrap();

        fs::write(dir.join(NM_OWNER_FILE), b"schema=1
").unwrap();
        fs::set_permissions(dir.join(NM_OWNER_FILE), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(leer_registro_nm_en(&dir, uid).is_err());
        assert!(escribir_registro_nm_en(&dir, uid, &reg, None).is_err());
        fs::set_permissions(dir.join(NM_OWNER_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(dir.join(NM_OWNER_FILE), b"schema=1
basura=1
").unwrap();
        assert!(leer_registro_nm_en(&dir, uid).is_err());
        assert!(escribir_registro_nm_en(&dir, uid, &reg, None).is_err());
        assert_eq!(fs::read(dir.join(NM_OWNER_FILE)).unwrap(), b"schema=1
basura=1
");
        fs::remove_file(dir.join(NM_OWNER_FILE)).unwrap();

        fs::write(dir.join(NM_OWNER_FILE), vec![b'a'; 17 * 1024]).unwrap();
        fs::set_permissions(dir.join(NM_OWNER_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(leer_registro_nm_en(&dir, uid).is_err());
        fs::remove_file(dir.join(NM_OWNER_FILE)).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(leer_registro_nm_en(&dir, uid).is_err());
        assert!(escribir_registro_nm_en(&dir, uid, &reg, None).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_nm_fallos_de_escritura_fsync_y_rename_conservan_anterior() {
        let (base, dir) = dir_propiedad_test("nm-store-fallos");
        let uid = uid_prueba();
        let anterior = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Hotspot, proxy_manager::core::nm::EstadoRegistroNm::Owned);
        let nuevo = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Ethernet, proxy_manager::core::nm::EstadoRegistroNm::Owned);
        escribir_registro_nm_en(&dir, uid, &anterior, None).unwrap();
        let ok_sync = |_: RawFd| Ok(());
        let ok_rename = |a: RawFd, b: &CString, c: RawFd, d: &CString| {
            if unsafe { libc::renameat(a, b.as_ptr(), c, d.as_ptr()) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        let err = escribir_registro_nm_con(
            &dir, uid, &nuevo, Some(&anterior),
            &|_| Ok(()), &|_| Ok(()),
            &|_, _| Err(io::Error::new(io::ErrorKind::Other, "fallo escritura")),
            &ok_rename,
        ).unwrap_err();
        assert!(err.contains("no se declara persistencia"));
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(anterior.clone()));
        let err = escribir_registro_nm_con(
            &dir, uid, &nuevo, Some(&anterior),
            &|_| Err(io::Error::new(io::ErrorKind::Other, "fallo fsync")), &|_| Ok(()),
            &|f, b| f.write_all(b), &ok_rename,
        ).unwrap_err();
        assert!(err.contains("no se declara persistencia"));
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(anterior.clone()));
        let err = escribir_registro_nm_con(
            &dir, uid, &nuevo, Some(&anterior),
            &ok_sync, &|_| Ok(()), &|f, b| f.write_all(b),
            &|_, _, _, _| Err(io::Error::new(io::ErrorKind::Other, "fallo rename")),
        ).unwrap_err();
        assert!(err.contains("no se pudo actualizar"));
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(anterior.clone()));
        let err = escribir_registro_nm_con(
            &dir, uid, &nuevo, Some(&anterior),
            &ok_sync, &|_| Err(io::Error::new(io::ErrorKind::Other, "fallo fsync dir")),
            &|f, b| f.write_all(b), &ok_rename,
        ).unwrap_err();
        assert!(err.contains("estado ambiguo"));
        assert_eq!(leer_registro_nm_en(&dir, uid).unwrap(), Some(nuevo.clone()));
        let restos: Vec<_> = fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
        assert!(restos.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn registro_nm_escrituras_concurrentes_no_pierden_actualizacion() {
        let (base, dir) = dir_propiedad_test("nm-store-concurrente");
        let uid = uid_prueba();
        let d1 = dir.clone();
        let d2 = dir.clone();
        let h1 = std::thread::spawn(move || {
            let r = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Hotspot, proxy_manager::core::nm::EstadoRegistroNm::Owned);
            escribir_registro_nm_en(&d1, uid, &r, None)
        });
        let h2 = std::thread::spawn(move || {
            let r = registro_nm_prueba(proxy_manager::core::nm::RolPerfilNm::Ethernet, proxy_manager::core::nm::EstadoRegistroNm::Owned);
            escribir_registro_nm_en(&d2, uid, &r, None)
        });
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        assert!(r1.is_ok() ^ r2.is_ok(), "una escritura debe ganar y otra fallar: {:?} {:?}", r1, r2);
        let final_reg = leer_registro_nm_en(&dir, uid).unwrap().unwrap();
        assert_eq!(final_reg.perfiles.len(), 1);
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

    #[test]
    fn auditoria_internal_action_no_expone_adopcion_ni_confirmacion_reparacion() {
        let main_src = include_str!("main.rs");
        let sin_tests = main_src.split("#[cfg(test)]").next().unwrap();
        let acciones = sin_tests.split("fn run_internal_action").nth(1).unwrap();
        let fin = acciones.find("\nfn current_exe").unwrap();
        let bloque = &acciones[..fin];
        assert!(!bloque.contains("\"adopt-"));
        assert!(!bloque.contains("adoptar_"));
        assert!(!bloque.contains("confirmar_deriva: true"));
        assert!(!bloque.contains("reparar_hotspot_interactivo"));
        assert!(!bloque.contains("reparar_ethernet_interactivo"));
    }


    #[test]
    fn estado_ethernet_versionado_y_legacy_conservan_compatibilidad() {
        let est = EstadoEthernetRuntime {
            ip_forward: "0".into(),
            prev_uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            prev_tipo: "ethernet".into(),
            prev_iface: "eth0".into(),
            prev_nombre_legacy: None,
        };
        let txt = serializar_estado_ethernet(&est);
        assert!(txt.contains("version=2"));
        assert_eq!(parse_estado_ethernet(&txt).unwrap(), est);
        let sin_prev = EstadoEthernetRuntime {
            ip_forward: "1".into(),
            prev_uuid: None,
            prev_tipo: String::new(),
            prev_iface: "eth0".into(),
            prev_nombre_legacy: None,
        };
        let txt2 = serializar_estado_ethernet(&sin_prev);
        assert_eq!(parse_estado_ethernet(&txt2).unwrap(), sin_prev);

        // Formato legacy de dos lineas con nombre: se conserva como legacy, no como UUID.
        let legacy = parse_estado_ethernet("0\nMiConexion\n").unwrap();
        assert_eq!(legacy.ip_forward, "0");
        assert!(legacy.prev_uuid.is_none());
        assert_eq!(legacy.prev_nombre_legacy.as_deref(), Some("MiConexion"));
        assert!(parse_estado_ethernet("2\nMiConexion\n").is_err());
        assert!(parse_estado_ethernet("basura\nMiConexion\n").is_err());
        assert!(parse_estado_ethernet("0\n").is_err());
        assert!(parse_estado_ethernet("version=2\nip_forward=0\nprev_uuid=no-uuid\nprev_type=ethernet\nprev_iface=eth0\n").is_err());
        assert!(parse_estado_ethernet("version=2\nip_forward=0\nprev_uuid=-\nprev_type=\nprev_iface=\n").is_ok());
        assert!(parse_estado_ethernet("version=3\nip_forward=0\nprev_uuid=-\nprev_type=\nprev_iface=\n").is_err());
        assert!(parse_estado_ethernet("version=2\nip_forward=0\nprev_uuid=-\nprev_type=\nprev_iface=\nextra=1\n").is_err());
    }

    #[test]
    fn auditoria_nmcli_critico_solo_usa_adaptador_uuid() {
        let main_src = include_str!("main.rs");
        let sin_tests = main_src.split("#[cfg(test)]").next().unwrap();
        assert!(!sin_tests.contains("Command::new(\"nmcli\")"));
        let ini = sin_tests.find("fn ejecutar_nmcli_programa(").unwrap();
        let fin = sin_tests[ini..].find("\n}\n").unwrap() + ini;
        let bloque = &sin_tests[ini..fin];
        assert_eq!(bloque.matches("Command::new(programa)").count(), 1);
        assert!(!bloque.contains("Command::new(\"nmcli\")"));
        assert!(sin_tests.contains("ejecutar_nmcli_programa(\"nmcli\""));
        assert!(!sin_tests.contains("\"connection\", \"modify\", conn"));
        assert!(sin_tests.contains("\"connection\", \"modify\", \"uuid\""));
        assert!(sin_tests.contains("\"connection\", \"up\", \"uuid\""));
        assert!(sin_tests.contains("\"connection\", \"down\", \"uuid\""));
        assert!(!sin_tests.contains("nmcli_device_connection"));
        assert!(!sin_tests.contains("nmcli_active_connections"));
        assert!(!sin_tests.contains("\"connection\", \"up\", conn"));
        assert!(!sin_tests.contains("\"connection\", \"down\", &ethernet_conn()"));
        assert!(!sin_tests.contains("--show-secrets"));
    }


    #[test]
    fn diagnosticos_distinguen_propiedad_deriva_legacy_ajeno_ausente_indeterminado() {
        let rec = proxy_manager::core::nm::RegistroPerfilNm {
            state: proxy_manager::core::nm::EstadoRegistroNm::Owned,
            role: RolPerfilNm::Hotspot,
            op_id: "a".repeat(32),
            uuid: "11111111-1111-1111-1111-111111111111".into(),
            name: "Proxy-Hotspot".into(),
            temp_name: String::new(),
            profile_type: "wifi".into(),
            interface: "wlan0".into(),
            fingerprint: "0".repeat(64),
        };
        let (_, legacy) = diagnostico_perfil_texto(
            RolPerfilNm::Hotspot,
            &InspeccionPerfilNm::Legacy { uuid: rec.uuid.clone(), name: rec.name.clone() },
        );
        assert!(legacy.contains("legacy"));
        let (_, ajeno) = diagnostico_perfil_texto(
            RolPerfilNm::Hotspot,
            &InspeccionPerfilNm::AjenoNombre { uuid: rec.uuid.clone(), tipo: "wifi".into(), motivo: "x".into() },
        );
        assert!(ajeno.contains("ajeno"));
        let (_, ausente) = diagnostico_perfil_texto(RolPerfilNm::Hotspot, &InspeccionPerfilNm::Ausente);
        assert!(ausente.contains("ausente"));
        let (_, desaparecido) = diagnostico_perfil_texto(
            RolPerfilNm::Hotspot,
            &InspeccionPerfilNm::Desaparecido(rec.clone()),
        );
        assert!(desaparecido.contains("desaparecido"));
        let (_, indet) = diagnostico_perfil_texto(
            RolPerfilNm::Hotspot,
            &InspeccionPerfilNm::Indeterminado { motivo: "error nmcli".into() },
        );
        assert!(indet.contains("indeterminado"));
        let (_, deriva) = diagnostico_perfil_texto(
            RolPerfilNm::Hotspot,
            &InspeccionPerfilNm::PropioConDeriva(rec.clone(), proxy_manager::core::nm::PerfilNmObservado { uuid: rec.uuid.clone(), name: rec.name.clone(), conn_type: "wifi".into(), properties: proxy_manager::core::nm::PropiedadesGestionadas { interface: "wlan0".into(), conn_type: "wifi".into(), autoconnect: "no".into(), mode: "ap".into(), ssid: "P51-Proxy".into(), ipv4_method: "shared".into(), ipv4_addresses: "10.42.0.1/24".into(), shared_dhcp_range: String::new(), ipv4_never_default: String::new(), ipv6_method: "disabled".into() } }, vec!["ssid".into()]),
        );
        assert!(deriva.contains("deriva"));
        let (_, propio) = diagnostico_perfil_texto(
            RolPerfilNm::Hotspot,
            &InspeccionPerfilNm::Indeterminado { motivo: "x".into() },
        );
        assert!(propio.contains("indeterminado"));
        let estado_legacy = EstadoEthernetRuntime {
            ip_forward: "0".into(),
            prev_uuid: None,
            prev_tipo: String::new(),
            prev_iface: String::new(),
            prev_nombre_legacy: Some("ConexionAntigua".into()),
        };
        let err = restaurar_perfil_previo_ethernet(Some(&estado_legacy)).unwrap_err();
        assert!(err.contains("legacy") && err.contains("manual"));
        assert!(err.contains("ConexionAntigua"));
    }


    #[test]
    fn secreto_wpa_protocolo_stdin_valida_y_no_expone_en_cabecera() {
        let marker = "WPA_SECRET_MARKER_SEC01_7F39";
        let raw = serializar_secreto_wpa_stdin(marker).unwrap();
        let cabecera = std::str::from_utf8(&raw[..raw.iter().position(|b| *b == b'\n').unwrap()]).unwrap();
        assert_eq!(cabecera, format!("PM-WPA-V1 {}", marker.len()));
        assert!(!cabecera.contains(marker));
        assert_eq!(parsear_secreto_wpa_stdin(&raw).unwrap().exponer(), marker);
        assert_eq!(format!("{:?}", SecretoWpa::nuevo(marker).unwrap()), "SecretoWpa(<redactado>)");
        assert!(parsear_secreto_wpa_stdin(b"").is_err());
        assert!(parsear_secreto_wpa_stdin(b"PM-WPA-V1 30\n").is_err());
        let mut incompleto = raw.clone();
        incompleto.pop();
        assert!(parsear_secreto_wpa_stdin(&incompleto).is_err());
        let mut extra = raw.clone();
        extra.push(b'x');
        assert!(parsear_secreto_wpa_stdin(&extra).is_err());
        assert!(parsear_secreto_wpa_stdin(b"OTRO 5\nabcde").is_err());
        assert!(serializar_secreto_wpa_stdin("").is_err());
        assert!(serializar_secreto_wpa_stdin("corta").is_err());
    }

    #[test]
    fn secreto_wpa_valida_reglas_networkmanager_y_escapa_editor_sin_inyeccion() {
        let validos = [
            "Passphrase123".to_string(),
            "con espacios internos 123".to_string(),
            "a'b\"c\\d;e$f#g!h&i|j".to_string(),
            "a".repeat(64),
            "0123456789abcdef".repeat(4),
        ];
        let uuid = "44444444-4444-4444-8444-444444444444";
        for v in &validos {
            let sec = SecretoWpa::nuevo(v).unwrap();
            let comandos = construir_editor_psk_wifi(uuid, &sec).unwrap();
            let linea = comandos
                .iter()
                .find(|c| c.starts_with("set 802-11-wireless-security.psk "))
                .unwrap();
            assert_eq!(linea, &format!("set 802-11-wireless-security.psk {}", v));
            assert_eq!(
                comandos
                    .iter()
                    .filter(|c| c.starts_with("set 802-11-wireless-security.psk "))
                    .count(),
                1
            );
            assert_eq!(comandos.iter().filter(|c| c.starts_with("save")).count(), 1);
            assert_eq!(comandos.iter().filter(|c| c.starts_with("quit")).count(), 1);
            assert!(comandos
                .iter()
                .all(|c| !c.contains('\n') && !c.contains('\r')));
        }
        assert!(
            construir_editor_psk_wifi("no-uuid", &SecretoWpa::nuevo("Passphrase123").unwrap())
                .is_err()
        );
        let invalidos: Vec<String> = vec![
            "".into(),
            "corta".into(),
            "siete77".into(),
            "a".repeat(65),
            "x".repeat(64),
            "linea\nset otra cosa".into(),
            "con\tcontrol".into(),
            "ñandú12345".into(),
        ];
        for v in &invalidos {
            assert!(SecretoWpa::nuevo(v).is_err(), "deberia rechazar {:?}", v);
        }
    }

    #[test]
    fn secreto_wpa_no_aparece_en_argv_de_nmcli_ni_en_errores() {
        use std::os::unix::fs::PermissionsExt;
        let marker = "WPA_SECRET_MARKER_SEC01_7F39";
        let base = dir_temporal_u1a2("sec01-fake");
        let args_path = base.join("args.txt");
        let stdin_path = base.join("stdin.bin");
        let script = base.join("fake-nmcli.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nexit 0\n",
                args_path.display(),
                stdin_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let secreto = SecretoWpa::nuevo(marker).unwrap();
        let uuid = "55555555-5555-4555-8555-555555555555";
        configurar_psk_wifi_por_uuid_con_programa(script.to_str().unwrap(), uuid, &secreto)
            .unwrap();
        let argv = fs::read_to_string(&args_path).unwrap();
        let enviado = fs::read(&stdin_path).unwrap();
        assert!(!argv.contains(marker));
        assert!(argv.contains(&format!("connection\nedit\nuuid\n{}", uuid)));
        assert!(!argv.contains("con-name"));
        assert!(String::from_utf8_lossy(&enviado)
            .contains(&format!("set 802-11-wireless-security.psk {}", marker)));
        assert!(String::from_utf8_lossy(&enviado).contains("save\n"));
        // Error de script: el mensaje no contiene el secreto.
        fs::write(&script, "#!/bin/sh\nexit 2\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let err =
            configurar_psk_wifi_por_uuid_con_programa(script.to_str().unwrap(), uuid, &secreto)
                .unwrap_err();
        assert!(err.contains("codigo 2"));
        assert!(!err.contains(marker));
        // Creacion Ethernet/Wi-Fi no secreta incluye exactamente connection.uuid.
        let args = vec![
            "type".to_string(),
            "ethernet".to_string(),
            "con-name".to_string(),
            "pm-nm-tmp".to_string(),
        ];
        let full = construir_args_creacion_nmcli(uuid, &args).unwrap();
        assert!(full.windows(2).any(|w| w == ["connection.uuid", uuid]));
        assert!(construir_args_creacion_nmcli("invalido", &args).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auditoria_gui_no_pasa_wpa_por_argv_y_rechaza_argv_en_internal_action() {
        let gui_src = include_str!("gui.rs");
        let main_src = include_str!("main.rs");
        let sin_tests_gui = gui_src.split("#[cfg(test)]").next().unwrap();
        assert!(!sin_tests_gui.contains("repair-hotspot\", &[&pwd]"));
        assert!(sin_tests_gui.contains("--secret-stdin"));
        assert!(sin_tests_gui.contains("run_action_secreto_wpa"));
        let sin_tests_main = main_src.split("#[cfg(test)]").next().unwrap();
        let acc = sin_tests_main.split("fn run_internal_action").nth(1).unwrap();
        let bloque = &acc[..acc.find("\nfn current_exe").unwrap()];
        assert!(bloque.contains("--secret-stdin"));
        assert!(bloque.contains("no se acepta por argv"));
        assert!(!bloque.contains("args.get(1).map(String::as_str);\n            if repair_hotspot_profile"));
    }


    #[test]
    fn verificacion_psk_dbus_distingue_presente_ausente_vacia_y_malformada() {
        let marker = "WPA_SECRET_MARKER_SEC01_7F39";
        let presente = format!(
            "{{\"type\":\"a{{sa{{sv}}}}\",\"data\":[[[\"802-11-wireless-security\",[[\"psk\",[\"s\",\"{}\"]]]]]]}}",
            marker
        );
        assert_eq!(psk_presente_en_json_secrets(&presente), EstadoPsk::Present);
        assert_eq!(
            psk_presente_en_json_secrets("{\"data\":[[[\"802-11-wireless-security\",[]]]]}"),
            EstadoPsk::Absent
        );
        assert_eq!(
            psk_presente_en_json_secrets("{\"data\":[[[\"802-11-wireless-security\",[[\"psk\",[\"s\",\"\"]]]]]]}"),
            EstadoPsk::Absent
        );
        assert_eq!(psk_presente_en_json_secrets("{}"), EstadoPsk::Absent);
        assert!(matches!(
            psk_presente_en_json_secrets("respuesta basura"),
            EstadoPsk::Indeterminate(_)
        ));
        assert!(matches!(
            psk_presente_en_json_secrets("{\"802-11-wireless-security\": trunca"),
            EstadoPsk::Indeterminate(_)
        ));
    }


    #[test]
    fn systemctl_show_resolved_clasifica_estados_sin_confundir_errores_con_ausencia() {
        assert_eq!(
            parsear_systemctl_show_resolved("LoadState=loaded\nActiveState=active\n"),
            EstadoServicioResolved::Activo
        );
        assert_eq!(
            parsear_systemctl_show_resolved("LoadState=loaded\nActiveState=inactive\n"),
            EstadoServicioResolved::InactivoConfirmado
        );
        assert_eq!(
            parsear_systemctl_show_resolved("LoadState=not-found\nActiveState=inactive\n"),
            EstadoServicioResolved::InactivoConfirmado
        );
        for salida in [
            "LoadState=loaded\nActiveState=failed\n",
            "LoadState=loaded\nActiveState=activating\n",
            "LoadState=loaded\nActiveState=deactivating\n",
            "LoadState=loaded\nActiveState=reloading\n",
            "LoadState=loaded\nActiveState=refreshing\n",
            "LoadState=loaded\nActiveState=desconocido\n",
            "LoadState=error\nActiveState=inactive\n",
            "",
            "basura",
            "LoadState=loaded\n",
            "ActiveState=active\n",
            "LoadState=\nActiveState=active\n",
            "LoadState=loaded\nLoadState=loaded\nActiveState=active\n",
            "LoadState=loaded\nActiveState=active\nActiveState=active\n",
        ] {
            assert!(
                matches!(
                    parsear_systemctl_show_resolved(salida),
                    EstadoServicioResolved::Indeterminado(_)
                ),
                "salida deberia ser indeterminada: {:?}",
                salida
            );
        }
    }

    #[test]
    fn systemctl_show_falso_distingue_activo_inactivo_y_error_de_consulta() {
        use std::os::unix::fs::PermissionsExt;
        let base = dir_temporal_u1a2("dns01-systemctl");
        let script = base.join("systemctl");
        fs::write(
            &script,
            "#!/bin/sh\nprintf 'LoadState=loaded\\nActiveState=active\\n'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            consultar_servicio_resolved_con(script.to_str().unwrap()),
            EstadoServicioResolved::Activo
        );
        fs::write(
            &script,
            "#!/bin/sh\nprintf 'LoadState=loaded\\nActiveState=inactive\\n'\nexit 3\n",
        )
        .unwrap();
        // La salida valida no se interpreta si el codigo de salida es inesperado.
        assert!(matches!(
            consultar_servicio_resolved_con(script.to_str().unwrap()),
            EstadoServicioResolved::Indeterminado(_)
        ));
        fs::write(
            &script,
            "#!/bin/sh\nprintf 'LoadState=loaded\\nActiveState=inactive\\n'\nexit 0\n",
        )
        .unwrap();
        assert_eq!(
            consultar_servicio_resolved_con(script.to_str().unwrap()),
            EstadoServicioResolved::InactivoConfirmado
        );
        let inexistente = base.join("no-existe-systemctl");
        assert!(matches!(
            consultar_servicio_resolved_con(inexistente.to_str().unwrap()),
            EstadoServicioResolved::Indeterminado(_)
        ));
        let _ = fs::remove_dir_all(&base);
    }


    #[test]
    fn dns01r_resolved_inactivo_o_unidad_ausente_no_demuestra_dns_restaurado() {
        assert_eq!(
            permitir_consulta_dns_segun_servicio(EstadoServicioResolved::Activo),
            Ok(())
        );
        for estado in [
            EstadoServicioResolved::InactivoConfirmado,
            EstadoServicioResolved::Indeterminado("error de consulta".into()),
        ] {
            match permitir_consulta_dns_segun_servicio(estado) {
                Err(EstadoDns::Indeterminada(motivo)) => assert!(!motivo.is_empty()),
                otro => panic!("se esperaba indeterminada, obtenido {:?}", otro),
            }
        }
        let inactivo = parsear_systemctl_show_resolved("LoadState=loaded\nActiveState=inactive\n");
        assert!(matches!(
            permitir_consulta_dns_segun_servicio(inactivo),
            Err(EstadoDns::Indeterminada(_))
        ));
        let no_encontrado =
            parsear_systemctl_show_resolved("LoadState=not-found\nActiveState=inactive\n");
        assert!(matches!(
            permitir_consulta_dns_segun_servicio(no_encontrado),
            Err(EstadoDns::Indeterminada(_))
        ));
    }

    #[test]
    fn dns01r_dns_indeterminado_por_servicio_inactivo_conserva_tun_estado_y_proteccion() {
        let fx = fixture_limpieza("dns01r-inactivo-indeterminado");
        escribir_estado_y_pidfile_validos(&fx);
        let uid = uid_prueba();
        let rec = registro_propietario_prueba("p51_proxy_guard", EstadoInstalacionNft::Owned, 'f');
        let nft = MockNft::new();
        let reglas = preparar_propiedad(&fx.nft_dir, uid, &nft, &rec);
        let mock = MockLimpieza::new();
        mock.set_tun(Presencia::Presente);
        mock.set_dns(EstadoDns::Indeterminada(
            "systemd-resolved inactivo; DNS no verificable".to_string(),
        ));
        assert!(!limpiar_prueba_simple(&fx, &mock, &nft, true));
        assert_eq!(mock.contar("eliminar_tun:"), 0);
        assert_eq!(mock.tun(), Presencia::Presente);
        assert_eq!(mock.contar("revertir_dns:"), 0);
        assert_eq!(nft.inner.lock().unwrap().delete_calls, 0);
        assert_eq!(nft.tabla("p51_proxy_guard"), Some(reglas));
        assert!(fx.state.exists());
        assert!(fx.pidfile.exists());
        let _ = fs::remove_dir_all(&fx.base);
    }


    #[test]
    fn qa02_lockfile_no_se_trunca_y_conserva_exclusion_flock() {
        use std::os::unix::io::AsRawFd;
        let base = dir_temporal_u1a2("qa02-lock");
        let ruta = base.join("proxy-manager.lock");
        let ruta_s = ruta.to_str().unwrap();
        assert!(!ruta.exists());
        let f1 = abrir_archivo_bloqueo(ruta_s).unwrap();
        assert!(ruta.exists());
        drop(f1);
        fs::write(&ruta, b"contenido-previo\n").unwrap();
        let f1 = abrir_archivo_bloqueo(ruta_s).unwrap();
        assert_eq!(fs::read(&ruta).unwrap(), b"contenido-previo\n");
        assert_eq!(unsafe { libc::flock(f1.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        let f2 = abrir_archivo_bloqueo(ruta_s).unwrap();
        assert_ne!(unsafe { libc::flock(f2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        drop(f1);
        assert_eq!(unsafe { libc::flock(f2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        assert_eq!(fs::read(&ruta).unwrap(), b"contenido-previo\n");
        let _ = fs::remove_dir_all(&base);
    }


    struct MockRestoreNm {
        lista: std::sync::Mutex<Result<Vec<proxy_manager::core::nm::ConexionNm>, String>>,
        activas: std::sync::Mutex<Vec<proxy_manager::core::nm::ConexionActivaNm>>,
        llamadas: std::sync::Mutex<Vec<String>>,
        activar_error: std::sync::Mutex<Option<String>>,
        activar_no_activa: std::sync::Mutex<bool>,
    }
    impl MockRestoreNm {
        fn nueva(tipo: &str) -> Self {
            Self {
                lista: std::sync::Mutex::new(Ok(vec![proxy_manager::core::nm::ConexionNm {
                    uuid: "22222222-2222-2222-2222-222222222222".into(),
                    tipo: tipo.into(),
                    name: "PerfilUsuario".into(),
                }])),
                activas: std::sync::Mutex::new(Vec::new()),
                llamadas: std::sync::Mutex::new(Vec::new()),
                activar_error: std::sync::Mutex::new(None),
                activar_no_activa: std::sync::Mutex::new(false),
            }
        }
    }
    impl NmBackend for MockRestoreNm {
        fn listar(&self) -> Result<Vec<proxy_manager::core::nm::ConexionNm>, String> {
            self.llamadas.lock().unwrap().push("listar".into());
            self.lista.lock().unwrap().clone()
        }
        fn activas(&self) -> Result<Vec<proxy_manager::core::nm::ConexionActivaNm>, String> {
            self.llamadas.lock().unwrap().push("activas".into());
            Ok(self.activas.lock().unwrap().clone())
        }
        fn campo(&self, _: &str, _: &str) -> Result<String, String> { Ok(String::new()) }
        fn crear(&self, uuid: &str, _: &[String], _: Option<&SecretoWpa>) -> Result<(), String> {
            self.llamadas
                .lock()
                .unwrap()
                .push(format!("crear:{}", uuid));
            Ok(())
        }
        fn modificar_uuid(&self, _: &str, _: &[String]) -> Result<(), String> {
            self.llamadas.lock().unwrap().push("modificar".into()); Ok(())
        }
        fn activar_uuid(&self, uuid: &str, iface: Option<&str>, _ask: bool) -> Result<(), String> {
            self.llamadas.lock().unwrap().push(format!("activar:{}:{:?}", uuid, iface));
            if let Some(e) = self.activar_error.lock().unwrap().clone() { return Err(e); }
            if !*self.activar_no_activa.lock().unwrap() {
                self.activas.lock().unwrap().push(proxy_manager::core::nm::ConexionActivaNm {
                    uuid: uuid.into(), name: "PerfilUsuario".into(), device: iface.unwrap_or("").into(),
                });
            }
            Ok(())
        }
        fn desactivar_uuid(&self, _: &str) -> Result<(), String> {
            self.llamadas.lock().unwrap().push("desactivar".into()); Ok(())
        }
    }

    fn prev_eth_prueba(uuid: Option<&str>, tipo: &str, nombre_legacy: Option<&str>) -> EstadoEthernetRuntime {
        EstadoEthernetRuntime {
            ip_forward: "0".into(),
            prev_uuid: uuid.map(|s| s.to_string()),
            prev_tipo: tipo.into(),
            prev_iface: "eth0".into(),
            prev_nombre_legacy: nombre_legacy.map(|s| s.to_string()),
        }
    }

    #[test]
    fn stab02_restauracion_ethernet_previa_usa_uuid_y_conserva_errores() {
        let uuid = "22222222-2222-2222-2222-222222222222";
        let prev = prev_eth_prueba(Some(uuid), "ethernet", None);
        let mock = MockRestoreNm::nueva("ethernet");
        assert!(restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&prev)).is_ok());
        let llamadas = mock.llamadas.lock().unwrap().clone();
        assert_eq!(llamadas.iter().filter(|l| l.starts_with("activar:")).count(), 1);
        assert!(llamadas.iter().any(|l| l.starts_with(&format!("activar:{}:Some(\"eth0\")", uuid))));
        assert!(!llamadas.iter().any(|l| l == "modificar" || l == "crear" || l == "desactivar"));

        // UUID desaparecido: no activa y devuelve error.
        let mock = MockRestoreNm::nueva("ethernet");
        *mock.lista.lock().unwrap() = Ok(Vec::new());
        assert!(restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&prev)).unwrap_err().contains("no existe"));
        assert!(!mock.llamadas.lock().unwrap().iter().any(|l| l.starts_with("activar:")));

        // Tipo inesperado: no activa.
        let mock = MockRestoreNm::nueva("wifi");
        assert!(restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&prev)).unwrap_err().contains("tipo"));
        assert!(!mock.llamadas.lock().unwrap().iter().any(|l| l.starts_with("activar:")));

        // Error de consulta no se interpreta como ausencia.
        let mock = MockRestoreNm::nueva("ethernet");
        *mock.lista.lock().unwrap() = Err("nmcli fallo".into());
        assert!(restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&prev)).is_err());
        assert!(!mock.llamadas.lock().unwrap().iter().any(|l| l.starts_with("activar:")));

        // Fallo de activación y verificación posterior no confirmada.
        let mock = MockRestoreNm::nueva("ethernet");
        *mock.activar_error.lock().unwrap() = Some("up fallo".into());
        assert!(restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&prev)).unwrap_err().contains("up fallo"));
        let mock = MockRestoreNm::nueva("ethernet");
        *mock.activar_no_activa.lock().unwrap() = true;
        assert!(restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&prev)).unwrap_err().contains("no se pudo confirmar"));

        // Legacy solo con nombre: no usa nombre ni activa.
        let legacy = prev_eth_prueba(None, "", Some("PerfilUsuario"));
        let mock = MockRestoreNm::nueva("ethernet");
        let err = restaurar_perfil_previo_ethernet_con(&mock, "eth0", Some(&legacy)).unwrap_err();
        assert!(err.contains("legacy") && err.contains("manual"));
        assert!(mock.llamadas.lock().unwrap().iter().all(|l| l != "listar" && !l.starts_with("activar:")));
    }

    #[test]
    fn stab02_diagnostico_perfiles_es_solo_lectura() {
        let rec = proxy_manager::core::nm::RegistroPerfilNm {
            state: proxy_manager::core::nm::EstadoRegistroNm::Owned,
            role: RolPerfilNm::Hotspot,
            op_id: "a".repeat(32),
            uuid: "11111111-1111-1111-1111-111111111111".into(),
            name: "Proxy-Hotspot".into(),
            temp_name: String::new(),
            profile_type: "wifi".into(),
            interface: "wlan0".into(),
            fingerprint: "0".repeat(64),
        };
        let mock = MockRestoreNm::nueva("wifi");
        let _ = inspeccionar_perfil(
            &mock,
            RolPerfilNm::Hotspot,
            "Proxy-Hotspot",
            Ok(Some(rec)),
        );
        let llamadas = mock.llamadas.lock().unwrap();
        assert!(!llamadas.iter().any(|l| l == "crear" || l == "modificar" || l == "desactivar" || l.starts_with("activar:")));
    }

    #[test]
    fn est01a_generador_uuid_v4_bits_fuente_inyectada_parcial_e_interrupcion() {
        use proxy_manager::core::nm::validar_uuid_v4;
        let cero = uuid_v4_desde_bytes([0u8; 16]);
        assert_eq!(cero, "00000000-0000-4000-8000-000000000000");
        assert!(validar_uuid_v4(&cero));
        let ff = uuid_v4_desde_bytes([0xffu8; 16]);
        assert_eq!(ff, "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert!(validar_uuid_v4(&ff));

        let inyectado = generar_uuid_v4_con_lector(|buf| {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = i as u8;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            inyectado,
            uuid_v4_desde_bytes((0u8..16).collect::<Vec<_>>().try_into().unwrap())
        );
        let err = generar_uuid_v4_con_lector(|_| Err("getrandom fallo".into())).unwrap_err();
        assert!(err.contains("getrandom fallo"));

        // Lectura parcial + EINTR: se completa el buffer sin aceptar basura.
        let mut buf = [0u8; 16];
        let mut llamadas = 0usize;
        llenar_aleatorio_con_lector(&mut buf, |dest| {
            llamadas += 1;
            match llamadas {
                1 => Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                2 => {
                    let n = dest.len().min(5);
                    for b in &mut dest[..n] {
                        *b = 0xaa;
                    }
                    Ok(n)
                }
                3 => {
                    let n = dest.len().min(3);
                    for b in &mut dest[..n] {
                        *b = 0xbb;
                    }
                    Ok(n)
                }
                _ => {
                    let n = dest.len();
                    for b in &mut dest[..n] {
                        *b = 0xcc;
                    }
                    Ok(n)
                }
            }
        })
        .unwrap();
        assert_eq!(&buf[..5], &[0xaa; 5]);
        assert_eq!(&buf[5..8], &[0xbb; 3]);
        assert_eq!(&buf[8..], &[0xcc; 8]);
        assert_eq!(llamadas, 4);

        let mut b2 = [0u8; 16];
        assert!(llenar_aleatorio_con_lector(&mut b2, |_| Ok(0)).is_err());
        let mut b3 = [0u8; 16];
        let err = llenar_aleatorio_con_lector(&mut b3, |_| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denegado"))
        })
        .unwrap_err();
        assert!(err.contains("denegado"));

        let real1 = generar_uuid_v4().unwrap();
        let real2 = generar_uuid_v4().unwrap();
        assert!(validar_uuid_v4(&real1));
        assert!(validar_uuid_v4(&real2));
        assert_ne!(real1, real2);
    }

    #[test]
    fn est01a_backend_crea_con_uuid_y_configura_psk_por_stdio_sin_argv() {
        use std::os::unix::fs::PermissionsExt;
        let marker = "WPA_SECRET_MARKER_EST01A_BACKEND_42";
        let uuid = "66666666-6666-4666-8666-666666666666";
        let base = dir_temporal_u1a2("est01a-backend-fake");
        let log = base.join("calls.log");
        let stdin_path = base.join("stdin.txt");
        let script = base.join("fake-nmcli.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf 'CALL:%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"connection\" ] && [ \"$2\" = \"add\" ]; then exit 0; fi\ncat > '{}'\nexit 0\n",
                log.display(),
                stdin_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let secreto = SecretoWpa::nuevo(marker).unwrap();
        let args: Vec<String> = vec![
            "type".into(),
            "wifi".into(),
            "ifname".into(),
            "wlan0".into(),
            "con-name".into(),
            "pm-nm-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "autoconnect".into(),
            "no".into(),
            "ssid".into(),
            "P51-Proxy".into(),
            "802-11-wireless.mode".into(),
            "ap".into(),
            "ipv4.method".into(),
            "shared".into(),
            "ipv4.addresses".into(),
            "10.42.0.1/24".into(),
            "ipv6.method".into(),
            "disabled".into(),
            "wifi-sec.key-mgmt".into(),
            "wpa-psk".into(),
        ];
        crear_perfil_con_programa(script.to_str().unwrap(), uuid, &args, Some(&secreto)).unwrap();
        let calls = fs::read_to_string(&log).unwrap();
        let enviado = fs::read_to_string(&stdin_path).unwrap();
        assert!(calls.contains("CALL:connection add "));
        assert!(calls.contains(&format!("connection.uuid {}", uuid)));
        assert!(calls.contains(&format!("CALL:connection edit uuid {}", uuid)));
        assert!(!calls.contains(marker));
        assert!(!enviado.contains("CALL:"));
        assert!(enviado.contains(&format!("set 802-11-wireless-security.psk {}", marker)));
        assert!(enviado.contains("save\n"));
        assert!(!calls.contains("connection modify"));

        // Ethernet sin secreto: una unica llamada connection add con UUID.
        let _ = fs::remove_file(&log);
        let eth_args: Vec<String> = vec![
            "type".into(),
            "ethernet".into(),
            "ifname".into(),
            "eth0".into(),
            "con-name".into(),
            "pm-nm-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        ];
        crear_perfil_con_programa(script.to_str().unwrap(), uuid, &eth_args, None).unwrap();
        let calls_eth = fs::read_to_string(&log).unwrap();
        assert_eq!(calls_eth.lines().count(), 1);
        assert!(calls_eth.contains(&format!("connection.uuid {}", uuid)));
        assert!(!calls_eth.contains("connection edit"));

        // Fallo del editor tras crear el perfil no expone el secreto.
        fs::write(
            &script,
            format!("#!/bin/sh\nprintf 'CALL:%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"connection\" ] && [ \"$2\" = \"add\" ]; then exit 0; fi\nexit 2\n", log.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let err = crear_perfil_con_programa(script.to_str().unwrap(), uuid, &args, Some(&secreto))
            .unwrap_err();
        assert!(err.contains("codigo 2"));
        assert!(!err.contains(marker));
        let _ = fs::remove_dir_all(&base);
    }
}
