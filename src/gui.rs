// Interfaz grafica completa (egui/eframe) para proxy-manager.
use super::*;
use eframe::egui::{self, Color32, RichText};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Instant;

const GREEN_BG: Color32 = Color32::from_rgb(22, 78, 48);
const GREEN_FG: Color32 = Color32::from_rgb(180, 245, 200);
const RED_BG: Color32 = Color32::from_rgb(94, 32, 38);
const RED_FG: Color32 = Color32::from_rgb(255, 200, 200);
const AMBER_FG: Color32 = Color32::from_rgb(255, 228, 160);
const BLUE_FG: Color32 = Color32::from_rgb(190, 222, 255);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Proxy,
    Hotspot,
    Ethernet,
    Tools,
    Log,
    Settings,
    About,
}

#[derive(Clone, Default)]
struct ProxyInfo {
    ip: String,
    iface: String,
    gw: String,
    ipv6: String,
    route_added: String,
    udp_supported: bool,
}

#[derive(Clone, Default)]
struct Status {
    proxy_active: bool,
    proxy_info: Option<ProxyInfo>,
    killswitch: bool,
    route_tun: bool,
    dns_tun: bool,
    dot_active: bool,
    tun_exists: bool,
    tun_up: bool,
    tun2socks_installed: bool,
    tun2socks_path: String,
    tun2socks_version: String,
    hotspot_active: bool,
    hotspot_on_iface: bool,
    hotspot_error: Option<String>,
    ethernet_active: bool,
    ethernet_on_iface: bool,
    ethernet_error: Option<String>,
    ipv4_default: String,
    ipv6_default: String,
    ip_forward: String,
    saved_ip: Option<String>,
    hotspot_leases: String,
    ethernet_leases: String,
    clients: String,
    updated: String,
}

impl Status {
    fn gather(cfg: &mut Config) -> Self {
        let mut s = Status::default();
        s.proxy_active = proxy_activo(cfg);
        if let Some(st) = proxy_state_read() {
            s.proxy_info = Some(ProxyInfo {
                ip: st.ip,
                iface: st.upstream_iface,
                gw: st.upstream_gw,
                ipv6: st.ipv6,
                route_added: st.route_added,
                udp_supported: st.udp_supported == "1",
            });
        }
        s.killswitch = killswitch_activo();
        s.route_tun = ruta_por_tunel();
        let tun_dev = tun();
        let dns_status = text_cmd("resolvectl", &["status", tun_dev.as_str()]);
        s.dns_tun = dns_status.contains("1.1.1.1");
        s.dot_active = dns_status.contains("+DNSOverTLS");
        s.tun_exists = Path::new("/sys/class/net").join(&tun_dev).exists();
        s.tun_up = iface_is_up(&tun_dev);
        s.tun2socks_installed = buscar_tun2socks(cfg);
        s.tun2socks_path = cfg.tun2socks.clone();
        if s.tun2socks_installed {
            let out = Command::new("timeout")
                .arg("2")
                .arg(&cfg.tun2socks)
                .arg("--version")
                .output();
            s.tun2socks_version = out
                .map(|o| out_text(o).trim().to_string())
                .unwrap_or_default();
        }
        s.hotspot_active = hotspot_activo();
        s.hotspot_on_iface = hotspot_en_interfaz_correcta();
        s.hotspot_error = check_perfil_hotspot().err();
        s.ethernet_active = ethernet_activo();
        s.ethernet_on_iface = ethernet_en_interfaz_correcta();
        s.ethernet_error = check_perfil_ethernet().err();
        s.ipv4_default = text_cmd("ip", &["-4", "route", "show", "default"]).trim().to_string();
        s.ipv6_default = text_cmd("ip", &["-6", "route", "show", "default"]).trim().to_string();
        s.ip_forward = sysctl_get_ip_forward();
        s.saved_ip = read_first_line(SAVED_IP);
        let hot = hotspot_iface();
        let eth = ethernet_iface();
        s.hotspot_leases = fs::read_to_string(format!(
            "/var/lib/NetworkManager/dnsmasq-{}.leases",
            hot
        ))
        .unwrap_or_default();
        s.ethernet_leases = fs::read_to_string(format!(
            "/var/lib/NetworkManager/dnsmasq-{}.leases",
            eth
        ))
        .unwrap_or_default();
        if command_exists("iw") {
            s.clients = text_cmd("iw", &["dev", hot.as_str(), "station", "dump"]);
        } else {
            s.clients = "El comando iw no esta instalado.".to_string();
        }
        s.updated = time_hms();
        s
    }
}

fn time_hms() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Action,
    Tool,
}

struct JobResult {
    title: String,
    success: bool,
    output: String,
    kind: JobKind,
}

struct LogEntry {
    time: String,
    title: String,
    detail: String,
    success: bool,
}

pub struct ProxyApp {
    cfg: Config,
    status: Status,
    tab: Tab,
    edit_ip: String,
    edit_port: String,
    edit_user: String,
    edit_pass: String,
    edit_ethernet_iface: String,
    edit_hotspot_iface: String,
    edit_tun: String,
    edit_tun_address: String,
    edit_metric: String,
    edit_hotspot_ssid: String,
    edit_hotspot_network: String,
    edit_hotspot_conn: String,
    edit_ethernet_conn: String,
    edit_ethernet_address: String,
    edit_ethernet_network: String,
    edit_ethernet_dhcp_range: String,
    edit_killswitch_table: String,
    show_pass: bool,
    confirm_ethernet: bool,
    install_method: String,
    hotspot_password: String,
    host_input: String,
    url_input: String,
    auto_refresh: bool,
    refresh_secs: u64,
    last_refresh: Instant,
    dark: bool,
    job_rx: Option<Receiver<JobResult>>,
    job_running: Option<String>,
    activity: Vec<LogEntry>,
    last_msg: String,
    last_ok: Option<bool>,
    tool_output: String,
    tool_title: String,
    tool_success: Option<bool>,
    log_text: String,
    log_auto: bool,
    last_log_refresh: Instant,
    pending_adoption: Option<(String, String, String)>,
}

impl ProxyApp {
    fn new(cc: &eframe::CreationContext<'_>, cfg: Config) -> Self {
        apply_theme(&cc.egui_ctx, true);
        let edit_ip = cfg.proxy_ip.clone();
        let edit_port = cfg.proxy_port.to_string();
        let edit_user = cfg.proxy_user.clone();
        let edit_pass = cfg.proxy_pass.clone();
        let edit_ethernet_iface = if cfg.ethernet_iface.is_empty() {
            ethernet_iface()
        } else {
            cfg.ethernet_iface.clone()
        };
        let edit_hotspot_iface = if cfg.hotspot_iface.is_empty() {
            hotspot_iface()
        } else {
            cfg.hotspot_iface.clone()
        };
        let edit_tun = cfg.tun.clone();
        let edit_tun_address = cfg.tun_address.clone();
        let edit_metric = cfg.metric.to_string();
        let edit_hotspot_ssid = cfg.hotspot_ssid.clone();
        let edit_hotspot_network = cfg.hotspot_network.clone();
        let edit_hotspot_conn = cfg.hotspot_conn.clone();
        let edit_ethernet_conn = cfg.ethernet_conn.clone();
        let edit_ethernet_address = cfg.ethernet_address.clone();
        let edit_ethernet_network = cfg.ethernet_network.clone();
        let edit_ethernet_dhcp_range = cfg.ethernet_dhcp_range.clone();
        let edit_killswitch_table = cfg.killswitch_table.clone();
        let install_method = if cfg.proxy_user.is_empty()
            && cfg.proxy_ip == DEFAULT_PROXY_IP
        {
            "1".to_string()
        } else {
            "2".to_string()
        };
        let mut app = Self {
            cfg,
            status: Status::default(),
            tab: Tab::Dashboard,
            edit_ip,
            edit_port,
            edit_user,
            edit_pass,
            edit_ethernet_iface,
            edit_hotspot_iface,
            edit_tun,
            edit_tun_address,
            edit_metric,
            edit_hotspot_ssid,
            edit_hotspot_network,
            edit_hotspot_conn,
            edit_ethernet_conn,
            edit_ethernet_address,
            edit_ethernet_network,
            edit_ethernet_dhcp_range,
            edit_killswitch_table,
            show_pass: false,
            confirm_ethernet: false,
            install_method,
            hotspot_password: String::new(),
            host_input: "1.1.1.1".to_string(),
            url_input: "https://api.ipify.org".to_string(),
            auto_refresh: true,
            refresh_secs: 3,
            last_refresh: Instant::now(),
            dark: true,
            job_rx: None,
            job_running: None,
            activity: Vec::new(),
            last_msg: "Listo. Interfaz iniciada como root.".to_string(),
            last_ok: None,
            tool_output: String::new(),
            tool_title: String::new(),
            tool_success: None,
            log_text: String::new(),
            log_auto: true,
            last_log_refresh: Instant::now(),
            pending_adoption: None,
        };
        app.refresh_status();
        app.reload_log();
        app
    }

    fn refresh_status(&mut self) {
        self.status = Status::gather(&mut self.cfg);
        self.last_refresh = Instant::now();
    }

    fn load_edits_from_cfg(&mut self) {
        self.edit_ip = self.cfg.proxy_ip.clone();
        self.edit_port = self.cfg.proxy_port.to_string();
        self.edit_user = self.cfg.proxy_user.clone();
        self.edit_pass = self.cfg.proxy_pass.clone();
        self.edit_ethernet_iface = if self.cfg.ethernet_iface.is_empty() {
            ethernet_iface()
        } else {
            self.cfg.ethernet_iface.clone()
        };
        self.edit_hotspot_iface = if self.cfg.hotspot_iface.is_empty() {
            hotspot_iface()
        } else {
            self.cfg.hotspot_iface.clone()
        };
        self.edit_tun = self.cfg.tun.clone();
        self.edit_tun_address = self.cfg.tun_address.clone();
        self.edit_metric = self.cfg.metric.to_string();
        self.edit_hotspot_ssid = self.cfg.hotspot_ssid.clone();
        self.edit_hotspot_network = self.cfg.hotspot_network.clone();
        self.edit_hotspot_conn = self.cfg.hotspot_conn.clone();
        self.edit_ethernet_conn = self.cfg.ethernet_conn.clone();
        self.edit_ethernet_address = self.cfg.ethernet_address.clone();
        self.edit_ethernet_network = self.cfg.ethernet_network.clone();
        self.edit_ethernet_dhcp_range = self.cfg.ethernet_dhcp_range.clone();
        self.edit_killswitch_table = self.cfg.killswitch_table.clone();
    }

    fn reset_network_defaults(&mut self) {
        let d = Config::default();
        self.edit_tun = d.tun.clone();
        self.edit_tun_address = d.tun_address.clone();
        self.edit_metric = d.metric.to_string();
        self.edit_hotspot_ssid = d.hotspot_ssid.clone();
        self.edit_hotspot_network = d.hotspot_network.clone();
        self.edit_hotspot_conn = d.hotspot_conn.clone();
        self.edit_ethernet_conn = d.ethernet_conn.clone();
        self.edit_ethernet_address = d.ethernet_address.clone();
        self.edit_ethernet_network = d.ethernet_network.clone();
        self.edit_ethernet_dhcp_range = d.ethernet_dhcp_range.clone();
        self.edit_killswitch_table = d.killswitch_table.clone();
        self.cfg.tun = d.tun;
        self.cfg.tun_address = d.tun_address;
        self.cfg.metric = d.metric;
        self.cfg.hotspot_ssid = d.hotspot_ssid;
        self.cfg.hotspot_network = d.hotspot_network;
        self.cfg.hotspot_conn = d.hotspot_conn;
        self.cfg.ethernet_conn = d.ethernet_conn;
        self.cfg.ethernet_address = d.ethernet_address;
        self.cfg.ethernet_network = d.ethernet_network;
        self.cfg.ethernet_dhcp_range = d.ethernet_dhcp_range;
        self.cfg.killswitch_table = d.killswitch_table;
    }

    fn apply_network_edits(&mut self) -> Result<(), String> {
        let tun = self.edit_tun.trim().to_string();
        if !valid_iface(&tun) {
            return Err("Interfaz del tunel no valida (vacia, >15 bytes o caracteres no permitidos).".to_string());
        }
        let tun_address = self.edit_tun_address.trim().to_string();
        if !validar_cidr(&tun_address) {
            return Err("Direccion del tunel no valida (CIDR IPv4 o IPv6).".to_string());
        }
        let metric: u32 = self
            .edit_metric
            .trim()
            .parse()
            .map_err(|_| "Metrica de ruta no valida (numero entero u32).".to_string())?;
        let hotspot_ssid = self.edit_hotspot_ssid.clone();
        if !validar_ssid(&hotspot_ssid) {
            return Err("SSID del hotspot no valido (vacio, >32 bytes o caracteres de control).".to_string());
        }
        let hotspot_network = self.edit_hotspot_network.trim().to_string();
        if !validar_cidr_v4(&hotspot_network) {
            return Err("Red del hotspot no valida (IPv4/CIDR).".to_string());
        }
        let hotspot_conn = self.edit_hotspot_conn.clone();
        if !validar_perfil_nm(&hotspot_conn) {
            return Err("Nombre de perfil NetworkManager del hotspot no valido.".to_string());
        }
        let ethernet_conn = self.edit_ethernet_conn.clone();
        if !validar_perfil_nm(&ethernet_conn) {
            return Err("Nombre de perfil NetworkManager Ethernet no valido.".to_string());
        }
        let ethernet_address = self.edit_ethernet_address.trim().to_string();
        if !validar_cidr_v4(&ethernet_address) {
            return Err("Direccion Ethernet no valida (CIDR IPv4).".to_string());
        }
        let ethernet_network = self.edit_ethernet_network.trim().to_string();
        if !validar_cidr_v4(&ethernet_network) {
            return Err("Red Ethernet no valida (IPv4/CIDR).".to_string());
        }
        let ethernet_dhcp_range = self.edit_ethernet_dhcp_range.trim().to_string();
        if !validar_dhcp_range(&ethernet_dhcp_range) {
            return Err("Rango DHCP Ethernet no valido (dos IPv4 separadas por coma).".to_string());
        }
        let killswitch_table = self.edit_killswitch_table.trim().to_string();
        if !validar_nft_table(&killswitch_table) {
            return Err("Nombre de tabla nftables no valido (letras, digitos o _, empezando por letra o _).".to_string());
        }

        let prev_cfg = self.cfg.clone();
        self.cfg.tun = tun;
        self.cfg.tun_address = tun_address;
        self.cfg.metric = metric;
        self.cfg.hotspot_ssid = hotspot_ssid;
        self.cfg.hotspot_network = hotspot_network;
        self.cfg.hotspot_conn = hotspot_conn;
        self.cfg.ethernet_conn = ethernet_conn;
        self.cfg.ethernet_address = ethernet_address;
        self.cfg.ethernet_network = ethernet_network;
        self.cfg.ethernet_dhcp_range = ethernet_dhcp_range;
        self.cfg.killswitch_table = killswitch_table;
        self.cfg.apply_runtime();
        if let Err(e) = save_config(&self.cfg) {
            self.cfg = prev_cfg;
            self.cfg.apply_runtime();
            return Err(format!("No se pudo guardar {}: {}", CONFIG_FILE, e));
        }
        self.edit_tun = self.cfg.tun.clone();
        self.edit_tun_address = self.cfg.tun_address.clone();
        self.edit_metric = self.cfg.metric.to_string();
        self.edit_hotspot_ssid = self.cfg.hotspot_ssid.clone();
        self.edit_hotspot_network = self.cfg.hotspot_network.clone();
        self.edit_hotspot_conn = self.cfg.hotspot_conn.clone();
        self.edit_ethernet_conn = self.cfg.ethernet_conn.clone();
        self.edit_ethernet_address = self.cfg.ethernet_address.clone();
        self.edit_ethernet_network = self.cfg.ethernet_network.clone();
        self.edit_ethernet_dhcp_range = self.cfg.ethernet_dhcp_range.clone();
        self.edit_killswitch_table = self.cfg.killswitch_table.clone();
        Ok(())
    }

    fn edits_dirty(&self) -> bool {
        self.edit_ip.trim() != self.cfg.proxy_ip
            || self.edit_port.trim() != self.cfg.proxy_port.to_string()
            || self.edit_user != self.cfg.proxy_user
            || self.edit_pass != self.cfg.proxy_pass
    }

    fn apply_edits(&mut self, save: bool) -> Result<(), String> {
        let ip = self.edit_ip.trim().to_string();
        if !validar_ip(&ip) {
            return Err("Direccion IPv4 del proxy no valida.".to_string());
        }
        let port: u16 = self
            .edit_port
            .trim()
            .parse()
            .map_err(|_| "Puerto del proxy no valido (1-65535).".to_string())?;
        if port == 0 {
            return Err("Puerto del proxy no valido (1-65535).".to_string());
        }
        self.cfg.proxy_ip = ip;
        self.cfg.proxy_port = port;
        self.cfg.proxy_user = self.edit_user.trim().to_string();
        self.cfg.proxy_pass = self.edit_pass.clone();
        actualizar_proxy(&mut self.cfg);
        if save {
            save_config(&self.cfg).map_err(|e| format!("No se pudo guardar {}: {}", CONFIG_FILE, e))?;
        }
        Ok(())
    }

    fn prepare_edits(&mut self) -> bool {
        if self.edits_dirty() {
            match self.apply_edits(true) {
                Ok(()) => {
                    self.last_msg = format!("Configuracion guardada en {}.", CONFIG_FILE);
                    self.last_ok = Some(true);
                    self.refresh_status();
                    true
                }
                Err(e) => {
                    self.last_msg = e;
                    self.last_ok = Some(false);
                    false
                }
            }
        } else {
            true
        }
    }

    fn start_job(
        &mut self,
        ctx: &egui::Context,
        kind: JobKind,
        title: &str,
        program: String,
        args: Vec<String>,
        stdin_data: Option<Vec<u8>>,
    ) {
        if self.job_rx.is_some() {
            self.last_msg = format!(
                "Ya hay una tarea en curso: {}. Espera a que termine.",
                self.job_running.clone().unwrap_or_default()
            );
            self.last_ok = Some(false);
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.job_rx = Some(rx);
        self.job_running = Some(title.to_string());
        self.last_msg = format!("Ejecutando: {}...", title);
        self.last_ok = None;
        let title_s = title.to_string();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let result = if let Some(data) = stdin_data {
                let mut cmd = Command::new(&program);
                cmd.args(&args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                match cmd.spawn() {
                    Ok(mut child) => {
                        if let Some(mut stdin) = child.stdin.take() {
                            if let Err(e) = stdin.write_all(&data) {
                                let _ = child.kill();
                                let _ = child.wait();
                                Err(e)
                            } else {
                                drop(stdin);
                                child.wait_with_output()
                            }
                        } else {
                            let _ = child.kill();
                            let _ = child.wait();
                            Err(std::io::Error::new(
                                std::io::ErrorKind::Other,
                                "stdin no disponible",
                            ))
                        }
                    }
                    Err(e) => Err(e),
                }
            } else {
                Command::new(&program).args(&args).output()
            };
            let (success, output) = match result {
                Ok(o) => {
                    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
                    let err = String::from_utf8_lossy(&o.stderr);
                    if !err.trim().is_empty() {
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                        text.push_str(&err);
                    }
                    (o.status.success(), text.trim().to_string())
                }
                Err(e) => (false, format!("No se pudo ejecutar '{}': {}", program, e)),
            };
            let _ = tx.send(JobResult {
                title: title_s,
                success,
                output,
                kind,
            });
            repaint.request_repaint();
        });
    }

    fn run_action(
        &mut self,
        ctx: &egui::Context,
        title: &str,
        action: &str,
        extra_args: &[&str],
    ) {
        if !self.prepare_edits() {
            return;
        }
        let exe = current_exe().to_string_lossy().into_owned();
        let mut args = vec!["--internal-action".to_string(), action.to_string()];
        args.extend(extra_args.iter().map(|s| s.to_string()));
        self.start_job(ctx, JobKind::Action, title, exe, args, None);
    }

    fn run_action_secreto_wpa(
        &mut self,
        ctx: &egui::Context,
        title: &str,
        pwd: &str,
    ) {
        if !self.prepare_edits() {
            return;
        }
        let data = match serializar_secreto_wpa_stdin(pwd) {
            Ok(d) => d,
            Err(e) => {
                self.last_msg = e;
                self.last_ok = Some(false);
                return;
            }
        };
        let exe = current_exe().to_string_lossy().into_owned();
        let args = vec![
            "--internal-action".to_string(),
            "repair-hotspot".to_string(),
            "--secret-stdin".to_string(),
        ];
        self.start_job(ctx, JobKind::Action, title, exe, args, Some(data));
    }

    fn run_tool_internal(
        &mut self,
        ctx: &egui::Context,
        title: &str,
        action: &str,
        extra_args: &[&str],
    ) {
        let exe = current_exe().to_string_lossy().into_owned();
        let mut args = vec!["--internal-action".to_string(), action.to_string()];
        args.extend(extra_args.iter().map(|s| s.to_string()));
        self.start_job(ctx, JobKind::Tool, title, exe, args, None);
    }

    fn run_tool_internal_stdin(
        &mut self,
        ctx: &egui::Context,
        title: &str,
        action: &str,
        extra_args: &[&str],
        stdin_data: Vec<u8>,
    ) {
        let exe = current_exe().to_string_lossy().into_owned();
        let mut args = vec!["--internal-action".to_string(), action.to_string()];
        args.extend(extra_args.iter().map(|s| s.to_string()));
        self.start_job(ctx, JobKind::Tool, title, exe, args, Some(stdin_data));
    }

    fn run_tool(
        &mut self,
        ctx: &egui::Context,
        title: &str,
        program: &str,
        args: Vec<String>,
    ) {
        self.start_job(
            ctx,
            JobKind::Tool,
            title,
            program.to_string(),
            args,
            None,
        );
    }

    fn poll_job(&mut self, ctx: &egui::Context) {
        let mut disconnected = false;
        let recv = match &self.job_rx {
            Some(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    None
                }
            },
            None => None,
        };
        if let Some(res) = recv {
            self.job_rx = None;
            self.job_running = None;
            let detail = if res.output.is_empty() {
                if res.success {
                    "Completado.".to_string()
                } else {
                    "Fallo sin salida.".to_string()
                }
            } else {
                res.output.clone()
            };
            let summary = detail
                .lines()
                .last()
                .unwrap_or("")
                .trim()
                .to_string();
            self.last_msg = format!(
                "{}: {}",
                res.title,
                if summary.is_empty() {
                    if res.success { "OK" } else { "error" }
                } else {
                    summary.as_str()
                }
            );
            self.last_ok = Some(res.success);
            self.activity.push(LogEntry {
                time: time_hms(),
                title: res.title.clone(),
                detail,
                success: res.success,
            });
            if self.activity.len() > 300 {
                let excess = self.activity.len() - 300;
                self.activity.drain(0..excess);
            }
            match res.kind {
                JobKind::Action => {
                    if res.success && res.title == "Cargar IP" {
                        let mut fresh = Config::default();
                        load_config(&mut fresh);
                        fresh.apply_runtime();
                        actualizar_proxy(&mut fresh);
                        self.cfg = fresh;
                        self.load_edits_from_cfg();
                    }
                    self.refresh_status();
                }
                JobKind::Tool => {
                    self.tool_title = res.title;
                    self.tool_success = Some(res.success);
                    self.tool_output = if res.output.is_empty() {
                        if res.success {
                            "(sin salida)".to_string()
                        } else {
                            "(fallo sin salida)".to_string()
                        }
                    } else {
                        res.output
                    };
                }
            }
            self.reload_log();
            ctx.request_repaint();
        } else if disconnected {
            self.job_rx = None;
            self.job_running = None;
            self.last_msg = "La tarea en segundo plano se interrumpio.".to_string();
            self.last_ok = Some(false);
        }
    }

    fn reload_log(&mut self) {
        const MAX_BYTES: u64 = 256 * 1024;
        match leer_log_runtime(Some(MAX_BYTES)) {
            Ok(texto) => self.log_text = texto,
            Err(_) => self.log_text = String::new(),
        }
        self.last_log_refresh = Instant::now();
    }

    fn copy(&mut self, ctx: &egui::Context, text: &str, what: &str) {
        ctx.copy_text(text.to_string());
        self.last_msg = format!("{} copiado al portapapeles.", what);
        self.last_ok = Some(true);
    }

    fn diagnostics_text(&self) -> String {
        let cfg = &self.cfg;
        let s = &self.status;
        let mut o = String::new();
        o.push_str("===== PROXY MANAGER - DIAGNOSTICO =====\n");
        o.push_str(&format!("Fecha: {}\n", time_hms()));
        o.push_str(&format!(
            "Proxy configurado: {}:{}\n",
            cfg.proxy_ip,
            cfg.proxy_port
        ));
        o.push_str(&format!("Proxy activo: {}\n", yesno(s.proxy_active)));
        if let Some(p) = &s.proxy_info {
            o.push_str(&format!(
                "Estado: ip={} iface={} gw={} ipv6={} ruta_agregada={} udp_soportado={}\n",
                p.ip,
                p.iface,
                if p.gw.is_empty() { "-" } else { &p.gw },
                p.ipv6,
                p.route_added,
                yesno(p.udp_supported),
            ));
        }
        let tun_dev = tun();
        o.push_str(&format!("DoT activo: {}\n", yesno(s.dot_active)));
        o.push_str(&format!("Kill switch: {}\n", yesno(s.killswitch)));
        o.push_str(&format!("Ruta por {}: {}\n", tun_dev, yesno(s.route_tun)));
        o.push_str(&format!("DNS en {}: {}\n", tun_dev, yesno(s.dns_tun)));
        o.push_str(&format!("Interfaz {} existe/up: {}/{}\n", tun_dev, yesno(s.tun_exists), yesno(s.tun_up)));
        o.push_str(&format!(
            "tun2socks: {} ({}) {}\n",
            yesno(s.tun2socks_installed),
            s.tun2socks_path,
            s.tun2socks_version
        ));
        o.push_str(&format!(
            "Hotspot activo/en iface: {}/{}\n",
            yesno(s.hotspot_active),
            yesno(s.hotspot_on_iface)
        ));
        if let Some(e) = &s.hotspot_error {
            o.push_str(&format!("Perfil hotspot: ERROR: {}\n", e));
        } else {
            o.push_str("Perfil hotspot: OK\n");
        }
        o.push_str(&format!(
            "Ethernet activo/en iface: {}/{}\n",
            yesno(s.ethernet_active),
            yesno(s.ethernet_on_iface)
        ));
        if let Some(e) = &s.ethernet_error {
            o.push_str(&format!("Perfil Ethernet: ERROR: {}\n", e));
        } else {
            o.push_str("Perfil Ethernet: OK\n");
        }
        o.push_str(&format!("ip_forward: {}\n", s.ip_forward));
        o.push_str(&format!("IP guardada: {}\n", s.saved_ip.as_deref().unwrap_or("ninguna")));
        o.push_str(&format!("Rutas IPv4 default:\n{}\n", s.ipv4_default));
        o.push_str(&format!("Rutas IPv6 default:\n{}\n", s.ipv6_default));
        let table = killswitch_table();
        o.push_str(&format!("----- nft list table inet {} -----\n", table));
        o.push_str(&text_cmd("nft", &["list", "table", "inet", table.as_str()]));
        o.push_str(&format!("\n----- resolvectl status {} -----\n", tun_dev));
        o.push_str(&text_cmd("resolvectl", &["status", tun_dev.as_str()]));
        o.push_str("\n----- ip -4 route -----\n");
        o.push_str(&text_cmd("ip", &["-4", "route"]));
        o.push_str("\n----- ip -6 route -----\n");
        o.push_str(&text_cmd("ip", &["-6", "route"]));
        o.push_str("\n----- ip -br address -----\n");
        o.push_str(&text_cmd("ip", &["-br", "address"]));
        o.push_str("\n----- nmcli device status -----\n");
        o.push_str(&text_cmd("nmcli", &["device", "status"]));
        o.push_str("\n----- nmcli connection show --active -----\n");
        o.push_str(&text_cmd("nmcli", &["connection", "show", "--active"]));
        o.push_str("\n----- tun2socks --version -----\n");
        o.push_str(&s.tun2socks_version);
        o.push('\n');
        o
    }

    // ------------------------- Barra superior -------------------------
    fn ui_top(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("PROXY MANAGER").size(20.0).strong().color(BLUE_FG));
            ui.separator();
            ui.label(RichText::new("SOCKS5 + tun2socks + Kill Switch").color(Color32::from_gray(170)));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Salir").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if ui.button("Actualizar").clicked() {
                    self.refresh_status();
                    self.reload_log();
                    self.last_msg = format!("Estado actualizado ({}).", self.status.updated);
                    self.last_ok = Some(true);
                }
                ui.checkbox(&mut self.auto_refresh, "Auto");
                if self.auto_refresh {
                    egui::ComboBox::from_id_salt("refresh_secs")
                        .selected_text(format!("{}s", self.refresh_secs))
                        .width(48.0)
                        .show_ui(ui, |ui| {
                            for v in [1u64, 2, 3, 5, 10] {
                                ui.selectable_value(&mut self.refresh_secs, v, format!("{}s", v));
                            }
                        });
                }
                let theme_text = if self.dark { "Tema claro" } else { "Tema oscuro" };
                if ui.button(theme_text).clicked() {
                    self.dark = !self.dark;
                    apply_theme(ctx, self.dark);
                }
            });
        });
        ui.add_space(4.0);
        ui.separator();
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            chip(ui, "Proxy", self.status.proxy_active);
            chip(ui, "Kill switch", self.status.killswitch);
            chip(ui, &format!("Ruta {}", tun()), self.status.route_tun);
            chip(ui, "DNS tunel", self.status.dns_tun);
            chip(ui, "Hotspot", self.status.hotspot_active);
            chip(ui, "Ethernet", self.status.ethernet_active);
            chip(ui, "tun2socks", self.status.tun2socks_installed);
        });
        ui.add_space(4.0);
    }

    // ------------------------- Navegacion -------------------------
    fn ui_nav(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        ui.label(RichText::new("Navegacion").small().color(Color32::from_gray(150)));
        ui.add_space(4.0);
        let items = [
            (Tab::Dashboard, "Panel principal", "Inicio"),
            (Tab::Proxy, "Proxy SOCKS5", "Proxy"),
            (Tab::Hotspot, "Hotspot Wi-Fi", "WiFi"),
            (Tab::Ethernet, "Ethernet / Askey", "LAN"),
            (Tab::Tools, "Herramientas", "Tools"),
            (Tab::Log, "Registro y actividad", "Log"),
            (Tab::Settings, "Ajustes", "Config"),
            (Tab::About, "Ayuda / Acerca de", "Info"),
        ];
        for (tab, label, _tag) in items {
            let selected = self.tab == tab;
            let text = if selected {
                RichText::new(label).strong()
            } else {
                RichText::new(label)
            };
            if ui
                .add_sized([170.0, 30.0], egui::Button::new(text).selected(selected))
                .clicked()
            {
                self.tab = tab;
            }
        }
        ui.add_space(12.0);
        ui.separator();
        ui.add_space(8.0);
        if self.status.proxy_active {
            ui.colored_label(GREEN_FG, "Proxy activo");
        } else {
            ui.colored_label(Color32::from_gray(160), "Proxy desactivado");
        }
        if self.status.killswitch {
            ui.colored_label(GREEN_FG, "Proteccion activa");
        } else if self.status.proxy_active {
            ui.colored_label(AMBER_FG, "Sin kill switch!");
        } else {
            ui.colored_label(Color32::from_gray(140), "Sin proteccion");
        }
        ui.add_space(8.0);
        if ui.button("Activar proxy").clicked() {
            self.run_action(ui.ctx(), "Activar proxy", "activate-proxy", &[]);
        }
        if ui.button("Desactivar proxy").clicked() {
            self.run_action(ui.ctx(), "Desactivar proxy", "deactivate-proxy", &[]);
        }
        ui.add_space(8.0);
        if self.job_rx.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.colored_label(AMBER_FG, self.job_running.as_deref().unwrap_or("Trabajando...").to_string());
            });
        }
    }

    // ------------------------- Barra inferior -------------------------
    fn ui_bottom(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.job_rx.is_some() {
                ui.spinner();
                ui.label(format!("{}...", self.job_running.clone().unwrap_or_default()));
            } else {
                let color = match self.last_ok {
                    Some(true) => GREEN_FG,
                    Some(false) => RED_FG,
                    None => Color32::from_gray(190),
                };
                ui.colored_label(color, &self.last_msg);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("Actualizado: {}", self.status.updated))
                        .small()
                        .color(Color32::from_gray(150)),
                );
            });
        });
    }

    // ------------------------- Dashboard -------------------------
    fn ui_dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let s = self.status.clone();
        ui.heading("Panel principal");
        ui.label(
            RichText::new("Estado en tiempo real del tunel, la proteccion y los modos de comparticion.")
                .color(Color32::from_gray(170)),
        );
        ui.add_space(8.0);

        ui.columns(2, |cols| {
            // Tarjeta Proxy
            card(&mut cols[0], "Proxy SOCKS5", |ui| {
                ui.horizontal(|ui| {
                    big_state(ui, "ACTIVADO", s.proxy_active);
                    ui.label(format!("{}:{}", self.cfg.proxy_ip, self.cfg.proxy_port));
                });
                ui.add_space(4.0);
                kv(ui, "Proceso tun2socks", if s.proxy_active { "Activo y verificado" } else { "Inactivo" });
                kv(
                    ui,
                    "Kill switch",
                    if s.killswitch { "Activado" } else { "Desactivado" },
                );
                let tun_dev = tun();
                kv(ui, &format!("Ruta por {}", tun_dev), if s.route_tun { "Si" } else { "No" });
                kv(ui, "DNS por tunel", if s.dns_tun { "Si (1.1.1.1 / 8.8.8.8)" } else { "No" });
                kv(ui, "DoT activo", if s.dot_active { "Si" } else { "No" });
                kv(ui, &format!("Interfaz {}", tun_dev), if s.tun_up { "Up" } else if s.tun_exists { "Down" } else { "No existe" });
                if let Some(p) = &s.proxy_info {
                    kv(ui, "Interfaz fisica", &p.iface);
                    kv(ui, "Gateway", if p.gw.is_empty() { "-" } else { &p.gw });
                    kv(
                        ui,
                        "UDP ASSOCIATE",
                        if p.udp_supported {
                            "Soportado (DNS UDP/53)"
                        } else {
                            "No soportado (DNS DoT)"
                        },
                    );
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if s.proxy_active {
                        if ui.button("Desactivar proxy").clicked() {
                            self.run_action(ctx, "Desactivar proxy", "deactivate-proxy", &[]);
                        }
                        if ui.button("Verificar / reparar").clicked() {
                            self.run_action(ctx, "Verificar proxy", "activate-proxy", &[]);
                        }
                    } else if ui.button("Activar proxy").clicked() {
                        self.run_action(ctx, "Activar proxy", "activate-proxy", &[]);
                    }
                });
            });

            // Tarjeta proteccion / salud
            card(&mut cols[1], "Salud de la proteccion", |ui| {
                health_row(ui, "Kill switch nftables", s.killswitch);
                health_row(ui, &format!("Salida IPv4 por {}", tun()), s.route_tun);
                health_row(ui, "DNS del tunel configurado", s.dns_tun);
                health_row(ui, "IPv6 bloqueado fuera de loopback", s.killswitch);
                health_row(ui, "ip_forward IPv4", s.ip_forward == "1");
                health_row(ui, "tun2socks instalado", s.tun2socks_installed);
                if !s.ipv6_default.is_empty() {
                    ui.colored_label(AMBER_FG, "Aviso: existe ruta IPv6 predeterminada (bloqueada por el kill switch).");
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let diag = self.diagnostics_text();
                    if ui.button("Copiar diagnostico").clicked() {
                        self.copy(ctx, &diag, "Diagnostico");
                    }
                    if ui.button("Guardar diagnostico").clicked() {
                        let path = "/tmp/proxy-manager-diagnostico.txt";
                        match write_private(path, &diag) {
                            Ok(()) => {
                                self.last_msg = format!("Diagnostico guardado en {}", path);
                                self.last_ok = Some(true);
                            }
                            Err(e) => {
                                self.last_msg = format!("No se pudo guardar diagnostico: {}", e);
                                self.last_ok = Some(false);
                            }
                        }
                    }
                });
            });
        });

        ui.add_space(10.0);
        ui.columns(2, |cols| {
            // Hotspot
            card(&mut cols[0], "Hotspot Wi-Fi", |ui| {
                ui.horizontal(|ui| {
                    big_state(ui, "ACTIVADO", s.hotspot_active);
                    ui.label(format!("{} ({})", hotspot_ssid(), hotspot_iface()));
                });
                kv(ui, "Red", &hotspot_network());
                kv(ui, "Perfil", &hotspot_conn());
                match &s.hotspot_error {
                    Some(e) => {
                        ui.colored_label(RED_FG, format!("Perfil con problemas: {}", e));
                    }
                    None => {
                        ui.colored_label(GREEN_FG, "Perfil valido.");
                    }
                }
                if s.hotspot_active && !s.hotspot_on_iface {
                    ui.colored_label(AMBER_FG, "El perfil activo no esta sobre la interfaz esperada.");
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if s.hotspot_active {
                        if ui.button("Desactivar hotspot").clicked() {
                            self.run_action(ctx, "Desactivar hotspot", "deactivate-hotspot", &[]);
                        }
                    } else if ui
                        .add_enabled(s.proxy_active, egui::Button::new("Activar hotspot"))
                        .clicked()
                    {
                        self.run_action(ctx, "Activar hotspot", "activate-hotspot", &[]);
                    }
                    if ui.button("Ver detalle").clicked() {
                        self.tab = Tab::Hotspot;
                    }
                });
                if !s.proxy_active {
                    ui.label(RichText::new("Requiere proxy activo.").small().color(Color32::from_gray(150)));
                }
            });

            // Ethernet
            card(&mut cols[1], "Comparticion Ethernet (Askey)", |ui| {
                ui.horizontal(|ui| {
                    big_state(ui, "ACTIVADO", s.ethernet_active);
                    ui.label(format!("{} ({})", ethernet_conn(), ethernet_iface()));
                });
                kv(ui, "IP P51", &ethernet_address());
                kv(ui, "DHCP", &ethernet_dhcp_range());
                match &s.ethernet_error {
                    Some(e) => {
                        ui.colored_label(RED_FG, format!("Perfil con problemas: {}", e));
                    }
                    None => {
                        ui.colored_label(GREEN_FG, "Perfil valido.");
                    }
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if s.ethernet_active {
                        if ui.button("Desactivar Ethernet").clicked() {
                            self.run_action(ctx, "Desactivar Ethernet", "deactivate-ethernet", &[]);
                        }
                    } else if ui
                        .add_enabled(
                            s.proxy_active && !s.hotspot_active,
                            egui::Button::new("Activar Ethernet"),
                        )
                        .clicked()
                    {
                        self.tab = Tab::Ethernet;
                    }
                    if ui.button("Ver detalle").clicked() {
                        self.tab = Tab::Ethernet;
                    }
                });
            });
        });

        ui.add_space(10.0);
        card(ui, "Resumen rapido", |ui| {
            if let Some(ip) = &s.saved_ip {
                ui.label(format!("IP guardada: {}", ip));
            } else {
                ui.label("IP guardada: ninguna");
            }
            ui.label(format!(
                "tun2socks: {}",
                if s.tun2socks_installed {
                    format!("{} {}", s.tun2socks_path, s.tun2socks_version)
                } else {
                    "no instalado (pestana Proxy para instalarlo)".to_string()
                }
            ));
            ui.label(format!("Ruta IPv4: {}", s.ipv4_default.lines().next().unwrap_or("(sin ruta)")));
            let total_clients = if s.hotspot_active {
                s.clients.matches("Station ").count()
            } else {
                0
            };
            ui.label(format!("Clientes Wi-Fi detectados: {}", total_clients));
        });
    }

    // ------------------------- Proxy -------------------------
    fn ui_proxy(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let s = self.status.clone();
        ui.heading("Proxy SOCKS5 + tun2socks");
        ui.add_space(6.0);

        card(ui, "Servidor SOCKS5", |ui| {
            egui::Grid::new("proxy_grid")
                .num_columns(2)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    ui.label("IP del servidor");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_ip).desired_width(220.0));
                    ui.end_row();
                    ui.label("Puerto");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_port).desired_width(90.0));
                    ui.end_row();
                    ui.label("Usuario (opcional)");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_user).desired_width(220.0));
                    ui.end_row();
                    ui.label("Clave (opcional)");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.edit_pass)
                                .password(!self.show_pass)
                                .desired_width(220.0),
                        );
                        ui.checkbox(&mut self.show_pass, "Mostrar");
                    });
                    ui.end_row();
                });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Guardar configuracion").clicked() {
                    match self.apply_edits(true) {
                        Ok(()) => {
                            self.last_msg = format!("Configuracion guardada en {}.", CONFIG_FILE);
                            self.last_ok = Some(true);
                            self.refresh_status();
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
                if ui.button("Probar TCP").clicked() {
                    if self.prepare_edits() {
                        let ip = self.cfg.proxy_ip.clone();
                        let port = self.cfg.proxy_port.to_string();
                        self.run_tool_internal(ctx, "Prueba TCP al proxy", "probe-tcp", &[&ip, &port]);
                    }
                }
                if ui.button("Probar UDP ASSOCIATE").clicked() {
                    if self.prepare_edits() {
                        let ip = self.cfg.proxy_ip.clone();
                        let port = self.cfg.proxy_port.to_string();
                        self.run_tool_internal(
                            ctx,
                            "Prueba UDP al proxy",
                            "probe-udp",
                            &[&ip, &port],
                        );
                    }
                }
                if self.edits_dirty() {
                    ui.colored_label(AMBER_FG, "Cambios sin guardar");
                } else {
                    ui.colored_label(GREEN_FG, "Configuracion al dia");
                }
            });
            if !self.edit_user.is_empty() {
                ui.label(
                    RichText::new("Con autenticacion SOCKS5: las credenciales se guardan en un YAML privado (/run/proxy-manager/, root 0600) mientras tun2socks esta activo y se elimina al confirmar su terminacion. No es cifrado; no se pasan por argv.")
                        .small()
                        .color(Color32::from_gray(150)),
                );
            }
        });

        ui.add_space(8.0);
        card(ui, "Control del tunel", |ui| {
            ui.horizontal_wrapped(|ui| {
                if s.proxy_active {
                    if ui.button("Desactivar proxy").clicked() {
                        self.run_action(ctx, "Desactivar proxy", "deactivate-proxy", &[]);
                    }
                    if ui.button("Verificar / reparar").clicked() {
                        self.run_action(ctx, "Verificar proxy", "activate-proxy", &[]);
                    }
                } else if ui.button("Activar proxy (kill switch global)").clicked() {
                    self.run_action(ctx, "Activar proxy", "activate-proxy", &[]);
                }
                if ui.button("Estado completo").clicked() {
                    self.run_tool_internal(ctx, "Estado del proxy", "check-system", &[]);
                }
            });
            ui.add_space(6.0);
            kv(ui, "Estado", if s.proxy_active { "ACTIVO y verificado" } else { "DESACTIVADO / inconsistente" });
            kv(ui, "Kill switch", if s.killswitch { "ACTIVADO" } else { "DESACTIVADO" });
            kv(ui, "Ruta default IPv4", s.ipv4_default.lines().next().unwrap_or("(ninguna)"));
            kv(ui, "Ruta default IPv6", s.ipv6_default.lines().next().unwrap_or("(ninguna)"));
            if let Some(p) = &s.proxy_info {
                kv(ui, "IP en estado", &p.ip);
                kv(ui, "Interfaz upstream", &p.iface);
                kv(ui, "Gateway upstream", if p.gw.is_empty() { "-" } else { &p.gw });
                kv(ui, "Ruta /32 agregada", if p.route_added == "1" { "Si" } else { "No" });
                kv(ui, "IPv6 previo", &p.ipv6);
                kv(
                    ui,
                    "UDP ASSOCIATE",
                    if p.udp_supported {
                        "Soportado (DNS por UDP/53)"
                    } else {
                        "No soportado (DNS por DoT)"
                    },
                );
            }
            kv(ui, "DoT activo", if s.dot_active { "Si" } else { "No" });
        });

        ui.add_space(8.0);
        card(ui, "IP guardada", |ui| {
            ui.label(format!("Actual: {}", self.cfg.proxy_ip));
            ui.label(format!(
                "Guardada: {}",
                s.saved_ip.as_deref().unwrap_or("ninguna")
            ));
            ui.horizontal_wrapped(|ui| {
                if ui.button("Guardar IP actual").clicked() {
                    if self.prepare_edits() {
                        self.run_action(ctx, "Guardar IP", "save-ip", &[]);
                    }
                }
                if ui.button("Cargar IP guardada").clicked() {
                    self.run_action(ctx, "Cargar IP", "load-ip", &[]);
                    // Tras cargar se refresca la edicion en el siguiente polling.
                }
                if ui.button("Eliminar IP guardada").clicked() {
                    self.run_action(ctx, "Eliminar IP", "delete-ip", &[]);
                }
            });
        });

        ui.add_space(8.0);
        card(ui, "Instalador de tun2socks", |ui| {
            if s.tun2socks_installed {
                ui.colored_label(
                    GREEN_FG,
                    format!("Instalado: {} ({})", s.tun2socks_path, s.tun2socks_version),
                );
                ui.label("No se descargara ni reemplazara mientras exista.");
            } else {
                ui.colored_label(RED_FG, "tun2socks no instalado.");
                ui.label(format!("Destino: {}", TUN2SOCKS_DEFAULT));
                ui.label(format!("Version: {}  |  SHA-256 verificado", TUN2SOCKS_VERSION));
                ui.horizontal(|ui| {
                    ui.label("Metodo:");
                    ui.radio_value(&mut self.install_method, "1".to_string(), "Descarga directa");
                    ui.radio_value(&mut self.install_method, "2".to_string(), "Mediante SOCKS5");
                });
                if ui.button("Descargar e instalar tun2socks").clicked() {
                    let method = self.install_method.clone();
                    self.run_action(ctx, "Instalar tun2socks", "install-tun2socks", &[&method]);
                }
                ui.label(
                    RichText::new("Solo Linux x86_64. Requiere curl. Verifica SHA-256 y --version antes de instalar.")
                        .small()
                        .color(Color32::from_gray(150)),
                );
            }
        });
    }

    // ------------------------- Hotspot -------------------------
    fn ui_hotspot(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let s = self.status.clone();
        ui.heading("Hotspot Wi-Fi");
        ui.add_space(6.0);
        card(ui, "Estado del hotspot", |ui| {
            ui.horizontal(|ui| {
                big_state(ui, "ACTIVADO", s.hotspot_active);
                ui.label(format!("SSID: {}", hotspot_ssid()));
            });
            kv(ui, "Perfil NetworkManager", &hotspot_conn());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Interfaz").color(Color32::from_gray(165)));

                ui.add(
                    egui::TextEdit::singleline(&mut self.edit_hotspot_iface)
                        .desired_width(140.0),
                );

                if ui.button("Autodetectar").clicked() {
                    self.edit_hotspot_iface = detect_hotspot_iface()
                        .unwrap_or_else(|| HOTSPOT_IFACE.to_string());
                }

                if ui.button("Guardar y reparar perfil").clicked() {
                    let name = self.edit_hotspot_iface.trim().to_string();

                    if name.is_empty() {
                        self.cfg.hotspot_iface.clear();
                        reset_hotspot_iface();
                        self.edit_hotspot_iface = hotspot_iface();

                        let _ = save_config(&self.cfg);

                        self.last_msg = format!(
                            "Hotspot en autodeteccion: {}",
                            self.edit_hotspot_iface
                        );
                        self.last_ok = Some(true);
                    } else if !valid_iface(&name) {
                        self.last_msg = format!("Interfaz '{}' no valida.", name);
                        self.last_ok = Some(false);
                    } else {
                        self.cfg.hotspot_iface = name.clone();
                        set_hotspot_iface(&name);

                        match save_config(&self.cfg) {
                            Ok(()) => {
                                self.last_msg = format!(
                                    "Interfaz hotspot guardada: {}",
                                    name
                                );
                                self.last_ok = Some(true);

                                self.run_action(
                                    ctx,
                                    "Reparar perfil hotspot",
                                    "repair-hotspot",
                                    &[],
                                );
                            }
                            Err(e) => {
                                self.last_msg = format!("No se pudo guardar: {}", e);
                                self.last_ok = Some(false);
                            }
                        }
                    }
                }

                ui.label(
                    RichText::new(format!("en uso: {}", hotspot_iface()))
                        .small()
                        .color(Color32::from_gray(150)),
                );
            });
            kv(ui, "Subred", &hotspot_network());
            kv(ui, "Salida", &tun());
            kv(ui, "ip_forward", &s.ip_forward);
            kv(ui, "Kill switch", if s.killswitch { "ACTIVADO" } else { "DESACTIVADO" });
            match &s.hotspot_error {
                Some(e) => {
                    ui.colored_label(RED_FG, format!("Perfil: {}", e));
                }
                None => {
                    ui.colored_label(GREEN_FG, "Perfil hotspot valido.");
                }
            }
            if s.hotspot_active && !s.hotspot_on_iface {
                ui.colored_label(AMBER_FG, "El perfil activo esta en otra interfaz.");
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if s.hotspot_active {
                    if ui.button("Desactivar hotspot").clicked() {
                        self.run_action(ctx, "Desactivar hotspot", "deactivate-hotspot", &[]);
                    }
                } else if ui
                    .add_enabled(s.proxy_active, egui::Button::new("Activar hotspot"))
                    .clicked()
                {
                    self.run_action(ctx, "Activar hotspot", "activate-hotspot", &[]);
                }
                if ui.button("Validar perfil").clicked() {
                    self.run_action(ctx, "Validar hotspot", "validate-hotspot", &[]);
                }
            });
            if !s.proxy_active {
                ui.colored_label(AMBER_FG, "Primero activa y verifica el proxy tun2socks.");
            }
        });
        ui.add_space(8.0);
        card(ui, "Perfil / reparacion", |ui| {
            ui.label("Repara el perfil existente o crealo si no existe.");
            ui.horizontal(|ui| {
                ui.label("Clave WPA (solo si hay que crearlo):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.hotspot_password)
                        .password(true)
                        .desired_width(180.0),
                );
            });
            if ui.button("Crear / reparar perfil hotspot").clicked() {
                let pwd = self.hotspot_password.clone();
                self.hotspot_password.clear();
                if pwd.is_empty() {
                    self.run_action(ctx, "Reparar perfil hotspot", "repair-hotspot", &[]);
                } else {
                    self.run_action_secreto_wpa(ctx, "Reparar perfil hotspot", &pwd);
                }
            }
            ui.label(
                RichText::new(format!(
                    "Configura: AP, ipv4.method shared ({}), IPv6 disabled y autoconnect no.",
                    hotspot_gateway_cidr()
                ))
                .small()
                .color(Color32::from_gray(150)),
            );
        });
        ui.add_space(8.0);
        ui.columns(2, |cols| {
            card(&mut cols[0], "Clientes conectados", |ui| {
                if s.clients.trim().is_empty() || s.clients.contains("no esta instalado") {
                    ui.label(if s.clients.trim().is_empty() {
                        "No se detectan clientes."
                    } else {
                        s.clients.as_str()
                    });
                } else {
                    let mut any = false;
                    for line in s.clients.lines() {
                        if line.contains("Station ")
                            || line.contains("signal:")
                            || line.contains("connected time:")
                            || line.contains("rx bitrate:")
                            || line.contains("tx bitrate:")
                        {
                            ui.monospace(line.trim());
                            any = true;
                        }
                    }
                    if !any {
                        ui.label("No se detectan clientes.");
                    }
                }
            });
            card(&mut cols[1], "Concesiones DHCP", |ui| {
                leases_view(ui, &s.hotspot_leases);
            });
        });
    }

    // ------------------------- Ethernet -------------------------
    fn ui_ethernet(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let s = self.status.clone();
        ui.heading("Comparticion Ethernet hacia Askey");
        ui.add_space(6.0);
        card(ui, "Estado Ethernet", |ui| {
            ui.horizontal(|ui| {
                big_state(ui, "ACTIVADO", s.ethernet_active);
                ui.label(format!("Perfil: {}", ethernet_conn()));
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("Interfaz").color(Color32::from_gray(165)));

                ui.add(
                    egui::TextEdit::singleline(&mut self.edit_ethernet_iface)
                        .desired_width(140.0),
                );

                if ui.button("Autodetectar").clicked() {
                    self.edit_ethernet_iface = detect_ethernet_iface()
                        .unwrap_or_else(|| ETHERNET_IFACE.to_string());
                }

                if ui.button("Guardar y reparar perfil").clicked() {
                    let name = self.edit_ethernet_iface.trim().to_string();

                    if name.is_empty() {
                        self.cfg.ethernet_iface.clear();
                        reset_ethernet_iface();
                        self.edit_ethernet_iface = ethernet_iface();

                        let _ = save_config(&self.cfg);

                        self.last_msg = format!(
                            "Ethernet en autodeteccion: {}",
                            self.edit_ethernet_iface
                        );
                        self.last_ok = Some(true);
                    } else if !valid_iface(&name) {
                        self.last_msg = format!("Interfaz '{}' no valida.", name);
                        self.last_ok = Some(false);
                    } else {
                        self.cfg.ethernet_iface = name.clone();
                        set_ethernet_iface(&name);

                        match save_config(&self.cfg) {
                            Ok(()) => {
                                self.last_msg = format!(
                                    "Interfaz Ethernet guardada: {}",
                                    name
                                );
                                self.last_ok = Some(true);

                                self.run_action(
                                    ctx,
                                    "Reparar perfil Ethernet",
                                    "repair-ethernet",
                                    &[],
                                );
                            }
                            Err(e) => {
                                self.last_msg = format!("No se pudo guardar: {}", e);
                                self.last_ok = Some(false);
                            }
                        }
                    }
                }

                ui.label(
                    RichText::new(format!("en uso: {}", ethernet_iface()))
                        .small()
                        .color(Color32::from_gray(150)),
                );
            });
            let eth_addr = ethernet_address();
            kv(ui, "IP del P51", &eth_addr);
            kv(ui, "Rango DHCP", &ethernet_dhcp_range());
            kv(ui, "Red", &ethernet_network());
            kv(ui, "Gateway/DNS anunciado", &ipv4_sin_prefijo(&eth_addr));
            kv(ui, "ip_forward", &s.ip_forward);
            match &s.ethernet_error {
                Some(e) => {
                    ui.colored_label(RED_FG, format!("Perfil: {}", e));
                }
                None => {
                    ui.colored_label(GREEN_FG, "Perfil Ethernet valido.");
                }
            }
            if s.ethernet_active && !s.ethernet_on_iface {
                ui.colored_label(AMBER_FG, "El perfil activo esta en una interfaz inesperada.");
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if s.ethernet_active {
                    if ui.button("Desactivar Ethernet").clicked() {
                        self.run_action(ctx, "Desactivar Ethernet", "deactivate-ethernet", &[]);
                    }
                }
                if ui.button("Validar perfil").clicked() {
                    self.run_action(ctx, "Validar Ethernet", "validate-ethernet", &[]);
                }
                if ui.button("Crear / reparar perfil").clicked() {
                    self.run_action(ctx, "Reparar perfil Ethernet", "repair-ethernet", &[]);
                }
            });
        });
        ui.add_space(8.0);
        card(ui, "Activar comparticion Ethernet", |ui| {
            ui.colored_label(
                AMBER_FG,
                "IMPORTANTE: antes de continuar, ambos pools DHCP del Askey deben estar en Disable:",
            );
            ui.label("  Indice 0: TEF_IPTV");
            ui.label("  Indice 1: DHCP general");
            let eth_gw = gateway_cidr_de_red(&ethernet_network())
                .map(|g| ipv4_sin_prefijo(&g))
                .unwrap_or_else(|| "192.168.1.1".to_string());
            ui.label(format!(
                "Si alguno sigue activo, puede entregar gateway {} y evitar el tunel.",
                eth_gw
            ));
            ui.add_space(4.0);
            ui.checkbox(
                &mut self.confirm_ethernet,
                "Confirmo que ambos pools DHCP del Askey estan desactivados",
            );
            let can_activate = s.proxy_active
                && !s.hotspot_active
                && self.confirm_ethernet
                && !s.ethernet_active;
            if ui
                .add_enabled(can_activate, egui::Button::new("Activar comparticion Ethernet"))
                .clicked()
            {
                self.run_action(
                    ctx,
                    "Activar Ethernet",
                    "activate-ethernet",
                    &["DESACTIVADOS"],
                );
            }
            if !s.proxy_active {
                ui.label(RichText::new("Requiere proxy activo y verificado.").small().color(Color32::from_gray(150)));
            }
            if s.hotspot_active {
                ui.label(RichText::new("Desactiva antes el hotspot Wi-Fi.").small().color(Color32::from_gray(150)));
            }
            if !self.confirm_ethernet {
                ui.label(RichText::new("Marca la confirmacion para habilitar el boton.").small().color(Color32::from_gray(150)));
            }
        });
        ui.add_space(8.0);
        card(ui, "Concesiones DHCP Ethernet", |ui| {
            leases_view(ui, &s.ethernet_leases);
        });
    }

    // ------------------------- Herramientas -------------------------
    fn ui_tools(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Herramientas utiles");
        ui.label(RichText::new("Diagnostico, pruebas de red y utilidades del sistema.").color(Color32::from_gray(170)));
        ui.add_space(6.0);

        card(ui, "Pruebas de conectividad", |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("Probar TCP al proxy").clicked() {
                    if self.prepare_edits() {
                        let ip = self.cfg.proxy_ip.clone();
                        let port = self.cfg.proxy_port.to_string();
                        self.run_tool_internal(ctx, "Prueba TCP proxy", "probe-tcp", &[&ip, &port]);
                    }
                }
                if ui.button("Comprobar sistema y dependencias").clicked() {
                    self.run_tool_internal(ctx, "Comprobacion del sistema", "check-system", &[]);
                }
                if ui.button("Estado completo del gestor").clicked() {
                    let mut lines = String::new();
                    lines.push_str(&format!("Proxy activo: {}\n", yesno(self.status.proxy_active)));
                    lines.push_str(&format!("Kill switch: {}\n", yesno(self.status.killswitch)));
                    lines.push_str(&format!("Ruta {}: {}\n", tun(), yesno(self.status.route_tun)));
                    lines.push_str(&format!("DNS tunel: {}\n", yesno(self.status.dns_tun)));
                    lines.push_str(&format!("Hotspot: {}\n", yesno(self.status.hotspot_active)));
                    lines.push_str(&format!("Ethernet: {}\n", yesno(self.status.ethernet_active)));
                    lines.push_str(&self.status.ipv4_default);
                    lines.push_str(&self.status.ipv6_default);
                    self.tool_title = "Estado del gestor".to_string();
                    self.tool_success = Some(true);
                    self.tool_output = lines;
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Host / IP:");
                ui.add(egui::TextEdit::singleline(&mut self.host_input).desired_width(160.0));
                if ui.button("Ping").clicked() {
                    let host = self.host_input.trim().to_string();
                    if host.is_empty() {
                        self.last_msg = "Indica un host o IP.".to_string();
                        self.last_ok = Some(false);
                    } else {
                        self.run_tool(
                            ctx,
                            "Ping",
                            "ping",
                            vec!["-c".into(), "3".into(), "-W".into(), "2".into(), host],
                        );
                    }
                }
                if ui.button("Resolver DNS").clicked() {
                    let host = self.host_input.trim().to_string();
                    if host.is_empty() {
                        self.last_msg = "Indica un host o IP.".to_string();
                        self.last_ok = Some(false);
                    } else {
                        self.run_tool(
                            ctx,
                            "Resolucion DNS",
                            "getent",
                            vec!["hosts".into(), host],
                        );
                    }
                }
                if ui.button("Probar puerto HTTP 80").clicked() {
                    let host = self.host_input.trim().to_string();
                    if host.is_empty() {
                        self.last_msg = "Indica un host o IP.".to_string();
                        self.last_ok = Some(false);
                    } else {
                        self.run_tool_internal(ctx, "Prueba TCP 80", "probe-tcp", &[&host, "80"]);
                    }
                }
            });
        });
        ui.add_space(8.0);
        card(ui, "IP publica y pruebas HTTP", |ui| {
            ui.horizontal(|ui| {
                ui.label("URL:");
                ui.add(egui::TextEdit::singleline(&mut self.url_input).desired_width(300.0));
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button("IP publica directa").clicked() {
                    self.run_tool(
                        ctx,
                        "IP publica directa",
                        "curl",
                        args_curl_directos(&[
                            "-sS",
                            "--max-time",
                            "8",
                            "https://api.ipify.org",
                        ]),
                    );
                }
                if ui.button("IP publica via proxy").clicked() {
                    if self.prepare_edits() {
                        match serializar_solicitud_curl_proxy(
                            &self.cfg.proxy_ip,
                            self.cfg.proxy_port,
                            &self.cfg.proxy_user,
                            &self.cfg.proxy_pass,
                        ) {
                            Ok(solicitud) => {
                                self.run_tool_internal_stdin(
                                    ctx,
                                    "IP publica via proxy",
                                    "curl-public-ip-proxy",
                                    &[],
                                    solicitud,
                                );
                            }
                            Err(e) => {
                                self.last_msg = e;
                                self.last_ok = Some(false);
                            }
                        }
                    }
                }
                if ui.button("Descargar URL").clicked() {
                    let url = self.url_input.trim().to_string();
                    if url.is_empty() {
                        self.last_msg = "Indica una URL.".to_string();
                        self.last_ok = Some(false);
                    } else {
                        self.run_tool(
                            ctx,
                            "Descarga HTTP",
                            "curl",
                            args_curl_directos(&[
                                "-sS",
                                "-I",
                                "--max-time",
                                "10",
                                url.as_str(),
                            ]),
                        );
                    }
                }
            });
        });
        ui.add_space(8.0);
        card(ui, "Inspeccion del sistema", |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("Rutas IPv4").clicked() {
                    self.run_tool(ctx, "Rutas IPv4", "ip", vec!["-4".into(), "route".into()]);
                }
                if ui.button("Rutas IPv6").clicked() {
                    self.run_tool(ctx, "Rutas IPv6", "ip", vec!["-6".into(), "route".into()]);
                }
                if ui.button("Direcciones").clicked() {
                    self.run_tool(ctx, "Direcciones", "ip", vec!["-br".into(), "address".into()]);
                }
                if ui.button("Reglas nftables").clicked() {
                    self.run_tool(
                        ctx,
                        "Tabla kill switch",
                        "nft",
                        vec!["list".into(), "table".into(), "inet".into(), killswitch_table()],
                    );
                }
                if ui.button("resolvectl").clicked() {
                    self.run_tool(ctx, "resolvectl", "resolvectl", vec!["status".into(), tun()]);
                }
                if ui.button("nmcli dispositivos").clicked() {
                    self.run_tool(ctx, "nmcli devices", "nmcli", vec!["device".into(), "status".into()]);
                }
                if ui.button("nmcli conexiones").clicked() {
                    self.run_tool(
                        ctx,
                        "nmcli connections",
                        "nmcli",
                        vec!["connection".into(), "show".into()],
                    );
                }
                if ui.button("Puertos escuchando").clicked() {
                    self.run_tool(ctx, "Puertos", "ss", vec!["-lntup".into()]);
                }
                if ui.button("Vecinos ARP").clicked() {
                    self.run_tool(ctx, "Vecinos", "ip", vec!["neigh".into()]);
                }
            });
        });
        ui.add_space(8.0);
        card(ui, "Salida de la ultima herramienta", |ui| {
            ui.horizontal(|ui| {
                if !self.tool_title.is_empty() {
                    let color = match self.tool_success {
                        Some(true) => GREEN_FG,
                        Some(false) => RED_FG,
                        None => Color32::from_gray(190),
                    };
                    ui.colored_label(color, &self.tool_title);
                    if ui.button("Copiar salida").clicked() {
                        let t = self.tool_output.clone();
                        self.copy(ctx, &t, "Salida");
                    }
                } else {
                    ui.label("Ejecuta una herramienta para ver la salida aqui.");
                }
                if self.job_rx.is_some() {
                    ui.spinner();
                }
            });
            if !self.tool_output.is_empty() {
                ui.separator();
                egui::ScrollArea::both().max_height(280.0).show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&self.tool_output).monospace())
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                });
            }
        });
        ui.add_space(8.0);
        card(ui, "Perfiles NetworkManager", |ui| {
            ui.label("Si los perfiles no existen o son incorrectos, crealos/reparalos desde aqui.");
            ui.horizontal_wrapped(|ui| {
                if ui.button("Reparar perfil Ethernet").clicked() {
                    self.run_action(ctx, "Reparar perfil Ethernet", "repair-ethernet", &[]);
                }
                if ui.button("Reparar perfil hotspot").clicked() {
                    self.run_action(ctx, "Reparar perfil hotspot", "repair-hotspot", &[]);
                }
                if ui.button("Adoptar perfil hotspot legacy").clicked() {
                    match preview_adopcion_hotspot() {
                        Ok(c) => {
                            let detalle = format!(
                                "Rol: hotspot\nUUID: {}\nNombre: {}\nTipo: {}\nInterfaz: {}\nValidacion: correcta\n\nAdvertencia: el perfil pasara a ser administrado por Proxy Manager. No se modificaran sus propiedades. La adopcion solo registra propiedad para futuras reparaciones o activaciones verificadas.",
                                c.uuid, c.name, c.profile_type, c.interface
                            );
                            self.pending_adoption = Some(("hotspot".to_string(), c.uuid, detalle));
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
                if ui.button("Adoptar perfil Ethernet legacy").clicked() {
                    match preview_adopcion_ethernet() {
                        Ok(c) => {
                            let detalle = format!(
                                "Rol: ethernet\nUUID: {}\nNombre: {}\nTipo: {}\nInterfaz: {}\nValidacion: correcta\n\nAdvertencia: el perfil pasara a ser administrado por Proxy Manager. No se modificaran sus propiedades. La adopcion solo registra propiedad para futuras reparaciones o activaciones verificadas.",
                                c.uuid, c.name, c.profile_type, c.interface
                            );
                            self.pending_adoption = Some(("ethernet".to_string(), c.uuid, detalle));
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
            });
        });
    }

    // ------------------------- Log -------------------------
    fn ui_log(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Registro y actividad");
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            card(&mut cols[0], "Actividad de la interfaz", |ui| {
                if ui.button("Limpiar historial").clicked() {
                    self.activity.clear();
                }
                ui.separator();
                egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                    if self.activity.is_empty() {
                        ui.label("Sin actividad todavia.");
                    }
                    for entry in self.activity.iter().rev() {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(&entry.time);
                            let color = if entry.success { GREEN_FG } else { RED_FG };
                            ui.colored_label(color, if entry.success { "OK" } else { "ERROR" });
                            ui.label(RichText::new(&entry.title).strong());
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(&entry.detail).monospace().small(),
                            )
                            .wrap(),
                        );
                        ui.separator();
                    }
                });
            });
            card(&mut cols[1], "Log de tun2socks", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.log_auto, "Auto-actualizar");
                    if ui.button("Actualizar log").clicked() {
                        self.reload_log();
                    }
                    if ui.button("Copiar log").clicked() {
                        let t = self.log_text.clone();
                        self.copy(ctx, &t, "Log");
                    }
                    if ui.button("Vaciar log").clicked() {
                        match truncar_log_runtime() {
                            Ok(()) => {
                                self.log_text.clear();
                                self.last_msg = "Log vaciado.".to_string();
                                self.last_ok = Some(true);
                            }
                            Err(e) => {
                                self.last_msg = format!("No se pudo vaciar el log: {}", e);
                                self.last_ok = Some(false);
                            }
                        }
                    }
                });
                ui.label(RichText::new(LOG).small().monospace().color(Color32::from_gray(150)));
                ui.separator();
                egui::ScrollArea::both().max_height(420.0).show(ui, |ui| {
                    if self.log_text.is_empty() {
                        ui.label("(log vacio o inexistente)");
                    } else {
                        ui.add(
                            egui::Label::new(RichText::new(&self.log_text).monospace().small())
                                .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    }
                });
            });
        });
        ui.add_space(8.0);
        card(ui, "Diagnostico completo", |ui| {
            let diag = self.diagnostics_text();
            egui::ScrollArea::both().max_height(240.0).show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(&diag).monospace().small())
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button("Copiar diagnostico").clicked() {
                    self.copy(ctx, &diag, "Diagnostico");
                }
                if ui.button("Guardar en /tmp").clicked() {
                    let path = "/tmp/proxy-manager-diagnostico.txt";
                    match write_private(path, &diag) {
                        Ok(()) => {
                            self.last_msg = format!("Diagnostico guardado en {}.", path);
                            self.last_ok = Some(true);
                        }
                        Err(e) => {
                            self.last_msg = format!("Error guardando diagnostico: {}", e);
                            self.last_ok = Some(false);
                        }
                    }
                }
            });
        });
    }

    // ------------------------- Ajustes -------------------------
    fn ui_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Ajustes");
        ui.add_space(6.0);
        card(ui, "Configuracion del proxy", |ui| {
            ui.label(format!(
                "Archivo de configuracion persistente: {} (permisos 600)",
                CONFIG_FILE
            ));
            egui::Grid::new("settings_grid")
                .num_columns(2)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    ui.label("IP SOCKS5");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_ip).desired_width(220.0));
                    ui.end_row();
                    ui.label("Puerto SOCKS5");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_port).desired_width(90.0));
                    ui.end_row();
                    ui.label("Usuario");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_user).desired_width(220.0));
                    ui.end_row();
                    ui.label("Clave");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.edit_pass)
                                .password(!self.show_pass)
                                .desired_width(220.0),
                        );
                        ui.checkbox(&mut self.show_pass, "Mostrar");
                    });
                    ui.end_row();
                });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Guardar configuracion").clicked() {
                    match self.apply_edits(true) {
                        Ok(()) => {
                            self.last_msg = format!("Configuracion guardada en {}.", CONFIG_FILE);
                            self.last_ok = Some(true);
                            self.refresh_status();
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
                if ui.button("Restaurar valores por defecto").clicked() {
                    self.edit_ip = DEFAULT_PROXY_IP.to_string();
                    self.edit_port = PROXY_PORT.to_string();
                    self.edit_user.clear();
                    self.edit_pass.clear();
                    self.edit_ethernet_iface = detect_ethernet_iface()
                        .unwrap_or_else(|| ETHERNET_IFACE.to_string());
                    self.edit_hotspot_iface = detect_hotspot_iface()
                        .unwrap_or_else(|| HOTSPOT_IFACE.to_string());
                    self.cfg.ethernet_iface.clear();
                    self.cfg.hotspot_iface.clear();
                    self.reset_network_defaults();
                    self.cfg.apply_runtime();
                    match self.apply_edits(true) {
                        Ok(()) => {
                            self.load_edits_from_cfg();
                            self.last_msg = "Valores por defecto restaurados y guardados.".to_string();
                            self.last_ok = Some(true);
                            self.refresh_status();
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
            });
            ui.label(
                RichText::new("Los cambios se aplican a los comandos ejecutados desde la GUI (se guardan antes de cada accion).")
                    .small()
                    .color(Color32::from_gray(150)),
            );
        });
        ui.add_space(8.0);
        card(ui, "Configuracion de red avanzada", |ui| {
            ui.label(RichText::new("Grupo Tunel").strong());
            egui::Grid::new("net_tunnel_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Interfaz del tunel");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_tun).desired_width(220.0));
                    ui.end_row();
                    ui.label("Direccion del tunel (CIDR)");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_tun_address).desired_width(220.0));
                    ui.end_row();
                    ui.label("Metrica de ruta");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_metric).desired_width(90.0));
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label(RichText::new("Grupo Hotspot").strong());
            egui::Grid::new("net_hotspot_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label("SSID");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_hotspot_ssid).desired_width(220.0));
                    ui.end_row();
                    ui.label("Red (CIDR)");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_hotspot_network).desired_width(220.0));
                    ui.end_row();
                    ui.label("Perfil NetworkManager");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_hotspot_conn).desired_width(220.0));
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label(RichText::new("Grupo Ethernet").strong());
            egui::Grid::new("net_ethernet_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Perfil NetworkManager");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_ethernet_conn).desired_width(220.0));
                    ui.end_row();
                    ui.label("Direccion IP (CIDR)");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_ethernet_address).desired_width(220.0));
                    ui.end_row();
                    ui.label("Red (CIDR)");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_ethernet_network).desired_width(220.0));
                    ui.end_row();
                    ui.label("Rango DHCP");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_ethernet_dhcp_range).desired_width(220.0));
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label(RichText::new("Grupo Firewall").strong());
            egui::Grid::new("net_firewall_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Tabla nftables");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_killswitch_table).desired_width(220.0));
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Guardar configuracion de red").clicked() {
                    match self.apply_network_edits() {
                        Ok(()) => {
                            self.last_msg = format!("Configuracion de red guardada en {}.", CONFIG_FILE);
                            self.last_ok = Some(true);
                            self.refresh_status();
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
                if ui.button("Restaurar red por defecto").clicked() {
                    self.reset_network_defaults();
                    match self.apply_network_edits() {
                        Ok(()) => {
                            self.last_msg = "Configuracion de red por defecto restaurada y guardada.".to_string();
                            self.last_ok = Some(true);
                            self.refresh_status();
                        }
                        Err(e) => {
                            self.last_msg = e;
                            self.last_ok = Some(false);
                        }
                    }
                }
            });
            ui.label(
                RichText::new("Se validan todos los campos antes de aplicar y guardar; un valor invalido no modifica la configuracion.")
                    .small()
                    .color(Color32::from_gray(150)),
            );
        });
        ui.add_space(8.0);
        card(ui, "Comportamiento de la interfaz", |ui| {
            ui.checkbox(&mut self.auto_refresh, "Actualizar estado automaticamente");
            ui.horizontal(|ui| {
                ui.label("Intervalo:");
                ui.add(egui::Slider::new(&mut self.refresh_secs, 1..=30).suffix(" s"));
            });
            ui.checkbox(&mut self.log_auto, "Actualizar log automaticamente en la pestana Registro");
            ui.horizontal(|ui| {
                ui.label("Tema:");
                if ui.button("Oscuro").clicked() {
                    self.dark = true;
                    apply_theme(ctx, true);
                }
                if ui.button("Claro").clicked() {
                    self.dark = false;
                    apply_theme(ctx, false);
                }
            });
        });
        ui.add_space(8.0);
        card(ui, "Rutas y archivos", |ui| {
            let killswitch = killswitch_table();
            let hotspot = hotspot_iface();
            let ethernet = ethernet_iface();
            egui::Grid::new("paths_grid")
                .num_columns(2)
                .spacing([14.0, 4.0])
                .show(ui, |ui| {
                    for (k, v) in [
                        ("Configuracion", CONFIG_FILE),
                        ("Estado proxy", STATE),
                        ("PID tun2socks", PIDFILE),
                        ("Log", LOG),
                        ("IP guardada", SAVED_IP),
                        ("Estado hotspot", HOTSPOT_STATE),
                        ("Estado Ethernet", ETHERNET_STATE),
                        ("Bloqueo", LOCKFILE),
                        ("Tabla nftables", killswitch.as_str()),
                        ("tun2socks", self.status.tun2socks_path.as_str()),
                    ] {
                        ui.label(RichText::new(k).color(Color32::from_gray(170)));
                        ui.monospace(v);
                        ui.end_row();
                    }
                    ui.label(RichText::new("Interfaz del tunel").color(Color32::from_gray(170)));
                    ui.monospace(tun());
                    ui.end_row();
                    ui.label(RichText::new("Interfaz hotspot").color(Color32::from_gray(170)));
                    ui.monospace(&hotspot);
                    ui.end_row();
                    ui.label(RichText::new("Interfaz Ethernet").color(Color32::from_gray(170)));
                    ui.monospace(&ethernet);
                    ui.end_row();
                });
            ui.label(
                RichText::new(format!(
                    "Configuracion de red: tunel en {} ({}), hotspot en {} ({}), Ethernet en {} ({}).",
                    tun(),
                    tun_address(),
                    hotspot,
                    hotspot_network(),
                    ethernet,
                    ethernet_network()
                ))
                .small()
                .color(Color32::from_gray(150)),
            );
        });
        ui.add_space(8.0);
        card(ui, "Zona de riesgo", |ui| {
            ui.colored_label(
                AMBER_FG,
                "Desactivar el proxy restaura la red normal y retira el kill switch.",
            );
            if ui.button("Desactivar proxy y restaurar red").clicked() {
                self.run_action(ctx, "Desactivar proxy", "deactivate-proxy", &[]);
            }
        });
    }

    fn ui_about(&mut self, ui: &mut egui::Ui, _ctx: &egui::Context) {
        ui.heading("Ayuda / Acerca de");
        ui.add_space(6.0);
        card(ui, "Proxy Manager 2.x (Rust + egui)", |ui| {
            ui.label("Gestor unificado de SOCKS5 + tun2socks + hotspot Wi-Fi + Ethernet compartido.");
            ui.label(format!(
                "Proteccion fail-closed: el host solo sale por {}; clientes solo IPv4 hacia {}.",
                tun(),
                tun()
            ));
            ui.label("IPv6 bloqueado fuera de loopback; DNS del tunel via systemd-resolved.");
        });
        ui.add_space(8.0);
        card(ui, "Flujo recomendado", |ui| {
            ui.label("1. Configura IP/puerto/usuario del proxy en Proxy o Ajustes y guarda.");
            ui.label("2. Instala tun2socks si no esta instalado (pestana Proxy).");
            ui.label("3. Pulsa 'Activar proxy'. Se instala el kill switch antes de cambiar la ruta.");
            ui.label("4. Opcional: activa hotspot Wi-Fi o comparticion Ethernet.");
            ui.label("5. Usa Herramientas para diagnostico y Registro para revisar el log.");
        });
        ui.add_space(8.0);
        card(ui, "Seguridad", |ui| {
            ui.label("La GUI se ejecuta como root mediante sudo o pkexec.");
            ui.label("Las acciones se lanzan como procesos internos y no se solapan con el menu CLI.");
            ui.label("El archivo de configuracion se guarda con permisos 600.");
        });
        ui.add_space(8.0);
        card(ui, "Modo terminal", |ui| {
            ui.label("Ejecuta 'proxy-manager --cli' para usar el menu clasico de terminal.");
        });
    }
}

impl eframe::App for ProxyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_job(&ctx);
        let now = Instant::now();
        if self.auto_refresh && now.duration_since(self.last_refresh).as_secs() >= self.refresh_secs {
            self.refresh_status();
        }
        if self.log_auto
            && self.tab == Tab::Log
            && now.duration_since(self.last_log_refresh).as_secs() >= 1
        {
            self.reload_log();
        }
        if self.job_rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(150));
        } else if self.auto_refresh {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        egui::Panel::top("top_panel").show(ui, |ui| {
            self.ui_top(ui, &ctx);
        });
        egui::Panel::bottom("bottom_panel").show(ui, |ui| {
            self.ui_bottom(ui);
        });
        egui::Panel::left("nav_panel")
            .resizable(false)
            .exact_size(196.0)
            .show(ui, |ui| {
                self.ui_nav(ui);
            });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| match self.tab {
                    Tab::Dashboard => self.ui_dashboard(ui, &ctx),
                    Tab::Proxy => self.ui_proxy(ui, &ctx),
                    Tab::Hotspot => self.ui_hotspot(ui, &ctx),
                    Tab::Ethernet => self.ui_ethernet(ui, &ctx),
                    Tab::Tools => self.ui_tools(ui, &ctx),
                    Tab::Log => self.ui_log(ui, &ctx),
                    Tab::Settings => self.ui_settings(ui, &ctx),
                    Tab::About => self.ui_about(ui, &ctx),
                });
        });
        if let Some((rol, uuid, detalle)) = self.pending_adoption.clone() {
            let mut confirmar = false;
            let mut cancelar = false;
            egui::Window::new("Confirmar adopcion de perfil legacy")
                .collapsible(false)
                .resizable(false)
                .show(&ctx, |ui| {
                    ui.label(egui::RichText::new(detalle.clone()).monospace());
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancelar").clicked() {
                            cancelar = true;
                        }
                        if ui.button("Confirmar adopcion del UUID mostrado").clicked() {
                            confirmar = true;
                        }
                    });
                });
            if cancelar {
                self.pending_adoption = None;
                self.last_msg = "Adopcion cancelada.".to_string();
                self.last_ok = Some(false);
            } else if confirmar {
                let ok = if rol == "hotspot" {
                    adoptar_hotspot_confirmado(&uuid)
                } else {
                    adoptar_ethernet_confirmado(&uuid)
                };
                self.pending_adoption = None;
                self.last_msg = if ok {
                    format!("Perfil {} adoptado (UUID {}).", rol, uuid)
                } else {
                    format!("No se pudo adoptar el perfil {} (UUID {}).", rol, uuid)
                };
                self.last_ok = Some(ok);
                self.refresh_status();
            }
        }
    }
}

// ------------------------- Helpers visuales -------------------------
fn apply_theme(ctx: &egui::Context, dark: bool) {
    let theme = if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    let mut visuals = if dark {
        let mut v = egui::Visuals::dark();
        v.panel_fill = Color32::from_rgb(19, 22, 29);
        v.window_fill = Color32::from_rgb(25, 29, 38);
        v.extreme_bg_color = Color32::from_rgb(12, 14, 19);
        v.faint_bg_color = Color32::from_rgb(30, 35, 46);
        v.selection.bg_fill = Color32::from_rgb(37, 99, 235);
        v
    } else {
        let mut v = egui::Visuals::light();
        v.selection.bg_fill = Color32::from_rgb(37, 99, 235);
        v
    };
    visuals.widgets.inactive.corner_radius = 6.into();
    visuals.widgets.hovered.corner_radius = 6.into();
    visuals.widgets.active.corner_radius = 6.into();
    ctx.set_theme(theme);
    ctx.set_visuals_of(theme, visuals);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
    });
}

fn yesno(b: bool) -> &'static str {
    if b { "si" } else { "no" }
}

fn chip(ui: &mut egui::Ui, label: &str, active: bool) {
    let (bg, fg) = if active {
        (GREEN_BG, GREEN_FG)
    } else {
        (Color32::from_rgb(48, 52, 62), Color32::from_rgb(190, 195, 205))
    };
    egui::Frame::new()
        .fill(bg)
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(format!("{}: {}", label, if active { "ON" } else { "OFF" })).color(fg).strong().size(12.0));
        });
}

fn big_state(ui: &mut egui::Ui, text: &str, active: bool) {
    let (bg, fg) = if active { (GREEN_BG, GREEN_FG) } else { (RED_BG, RED_FG) };
    egui::Frame::new()
        .fill(bg)
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).strong());
        });
}

fn kv(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(key).color(Color32::from_gray(165)));
        ui.label(RichText::new(value).strong());
    });
}

fn health_row(ui: &mut egui::Ui, label: &str, ok: bool) {
    ui.horizontal(|ui| {
        let (bg, fg, txt) = if ok {
            (GREEN_BG, GREEN_FG, "OK")
        } else {
            (RED_BG, RED_FG, "FALLO")
        };
        egui::Frame::new()
            .fill(bg)
            .corner_radius(6)
            .inner_margin(egui::Margin::symmetric(7, 2))
            .show(ui, |ui| {
                ui.label(RichText::new(txt).color(fg).strong().size(11.0));
            });
        ui.label(label);
    });
}

fn card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    let fill = if ui.visuals().dark_mode {
        Color32::from_rgb(27, 31, 41)
    } else {
        Color32::from_rgb(248, 249, 252)
    };
    let stroke = if ui.visuals().dark_mode {
        egui::Stroke::new(1.0_f32, Color32::from_rgb(45, 51, 65))
    } else {
        egui::Stroke::new(1.0_f32, Color32::from_rgb(210, 215, 225))
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(10)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).size(16.0).strong());
            ui.add_space(2.0);
            ui.separator();
            ui.add_space(4.0);
            add(ui);
        });
}

fn leases_view(ui: &mut egui::Ui, leases: &str) {
    if leases.trim().is_empty() {
        ui.label("No se encontro el archivo de concesiones DHCP o esta vacio.");
        return;
    }
    egui::ScrollArea::both().max_height(180.0).show(ui, |ui| {
        ui.add(
            egui::Label::new(
                RichText::new("Vence              MAC                IP              Nombre  Cliente-ID\n")
                    .monospace()
                    .strong()
                    .small(),
            )
            .wrap_mode(egui::TextWrapMode::Extend),
        );
        for line in leases.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let text = if parts.len() >= 4 {
                format!(
                    "{:<18} {:<18} {:<15} {:<8} {}",
                    parts[0],
                    parts[1],
                    parts[2],
                    parts[3],
                    parts.get(4).copied().unwrap_or("")
                )
            } else {
                line.to_string()
            };
            ui.add(
                egui::Label::new(RichText::new(text).monospace().small())
                    .wrap_mode(egui::TextWrapMode::Extend),
            );
        }
    });
}

// ------------------------- Punto de entrada GUI -------------------------
fn launch_gui(cfg: Config) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 820.0])
            .with_min_inner_size([900.0, 600.0])
            .with_app_id("proxy-manager")
            .with_title("Proxy Manager - SOCKS5 + tun2socks"),
        ..Default::default()
    };
    eframe::run_native(
        "Proxy Manager - SOCKS5 + tun2socks",
        options,
        Box::new(move |cc| Ok(Box::new(ProxyApp::new(cc, cfg)))),
    )
    .map_err(|e| format!("{}", e))
}

pub fn run_gui(cfg: Config) -> Result<(), String> {
    match launch_gui(cfg.clone()) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if env::var_os("WAYLAND_DISPLAY").is_some() {
                eprintln!(
                    "No se pudo iniciar con Wayland ({}); reintentando con X11...",
                    first_err
                );
                env::remove_var("WAYLAND_DISPLAY");
                launch_gui(cfg)
            } else {
                Err(first_err)
            }
        }
    }
}
