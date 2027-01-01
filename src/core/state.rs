// Estado runtime compartido y modelo/parseo del estado persistente del proxy.
// No lee ni escribe archivos ni consulta interfaces o procesos.

use std::sync::RwLock;

use crate::core::config::{
    validar_ip, DEFAULT_ETHERNET_ADDRESS, DEFAULT_ETHERNET_CONN, DEFAULT_ETHERNET_DHCP_RANGE,
    DEFAULT_ETHERNET_NETWORK, DEFAULT_HOTSPOT_CONN, DEFAULT_HOTSPOT_NETWORK,
    DEFAULT_HOTSPOT_SSID, DEFAULT_KILLSWITCH_TABLE, DEFAULT_METRIC, DEFAULT_TUN,
    DEFAULT_TUN_ADDRESS, PROXY_PORT,
};
use crate::core::interfaces::valid_iface;

struct RuntimeSettings {
    eth_iface: RwLock<String>,
    hot_iface: RwLock<String>,
    tun: RwLock<String>,
    tun_address: RwLock<String>,
    metric: RwLock<u32>,
    hotspot_ssid: RwLock<String>,
    hotspot_network: RwLock<String>,
    hotspot_conn: RwLock<String>,
    ethernet_conn: RwLock<String>,
    ethernet_address: RwLock<String>,
    ethernet_network: RwLock<String>,
    ethernet_dhcp_range: RwLock<String>,
    killswitch_table: RwLock<String>,
    proxy_port: RwLock<u16>,
}

impl RuntimeSettings {
    #[cfg(test)]
    fn new() -> Self {
        Self {
            eth_iface: RwLock::new(String::new()),
            hot_iface: RwLock::new(String::new()),
            tun: RwLock::new(String::new()),
            tun_address: RwLock::new(String::new()),
            metric: RwLock::new(DEFAULT_METRIC),
            hotspot_ssid: RwLock::new(String::new()),
            hotspot_network: RwLock::new(String::new()),
            hotspot_conn: RwLock::new(String::new()),
            ethernet_conn: RwLock::new(String::new()),
            ethernet_address: RwLock::new(String::new()),
            ethernet_network: RwLock::new(String::new()),
            ethernet_dhcp_range: RwLock::new(String::new()),
            killswitch_table: RwLock::new(String::new()),
            proxy_port: RwLock::new(PROXY_PORT),
        }
    }

    fn ethernet_iface_override(&self) -> Option<String> {
        let g = self.eth_iface.read().unwrap();
        if g.is_empty() {
            None
        } else {
            Some(g.clone())
        }
    }

    fn hotspot_iface_override(&self) -> Option<String> {
        let g = self.hot_iface.read().unwrap();
        if g.is_empty() {
            None
        } else {
            Some(g.clone())
        }
    }

    fn ethernet_iface_con_autodeteccion<F: FnOnce() -> String>(&self, detectar: F) -> String {
        let mut g = self.eth_iface.write().unwrap();
        if g.is_empty() {
            *g = detectar();
        }
        g.clone()
    }

    fn hotspot_iface_con_autodeteccion<F: FnOnce() -> String>(&self, detectar: F) -> String {
        let mut g = self.hot_iface.write().unwrap();
        if g.is_empty() {
            *g = detectar();
        }
        g.clone()
    }

    fn set_ethernet_iface(&self, name: &str) {
        *self.eth_iface.write().unwrap() = name.to_string();
    }

    fn set_hotspot_iface(&self, name: &str) {
        *self.hot_iface.write().unwrap() = name.to_string();
    }

    fn reset_ethernet_iface(&self) {
        *self.eth_iface.write().unwrap() = String::new();
    }

    fn reset_hotspot_iface(&self) {
        *self.hot_iface.write().unwrap() = String::new();
    }

    fn tun(&self) -> String {
        let g = self.tun.read().unwrap();
        if g.is_empty() {
            DEFAULT_TUN.to_string()
        } else {
            g.clone()
        }
    }

    fn set_tun(&self, name: &str) {
        *self.tun.write().unwrap() = name.to_string();
    }

    fn reset_tun(&self) {
        *self.tun.write().unwrap() = DEFAULT_TUN.to_string();
    }

    fn tun_address(&self) -> String {
        let g = self.tun_address.read().unwrap();
        if g.is_empty() {
            DEFAULT_TUN_ADDRESS.to_string()
        } else {
            g.clone()
        }
    }

    fn set_tun_address(&self, value: &str) {
        *self.tun_address.write().unwrap() = value.to_string();
    }

    fn reset_tun_address(&self) {
        *self.tun_address.write().unwrap() = DEFAULT_TUN_ADDRESS.to_string();
    }

    fn metric(&self) -> u32 {
        *self.metric.read().unwrap()
    }

    fn set_metric(&self, value: u32) {
        *self.metric.write().unwrap() = value;
    }

    fn reset_metric(&self) {
        *self.metric.write().unwrap() = DEFAULT_METRIC;
    }

    fn hotspot_ssid(&self) -> String {
        let g = self.hotspot_ssid.read().unwrap();
        if g.is_empty() {
            DEFAULT_HOTSPOT_SSID.to_string()
        } else {
            g.clone()
        }
    }

    fn set_hotspot_ssid(&self, value: &str) {
        *self.hotspot_ssid.write().unwrap() = value.to_string();
    }

    fn reset_hotspot_ssid(&self) {
        *self.hotspot_ssid.write().unwrap() = DEFAULT_HOTSPOT_SSID.to_string();
    }

    fn hotspot_network(&self) -> String {
        let g = self.hotspot_network.read().unwrap();
        if g.is_empty() {
            DEFAULT_HOTSPOT_NETWORK.to_string()
        } else {
            g.clone()
        }
    }

    fn set_hotspot_network(&self, value: &str) {
        *self.hotspot_network.write().unwrap() = value.to_string();
    }

    fn reset_hotspot_network(&self) {
        *self.hotspot_network.write().unwrap() = DEFAULT_HOTSPOT_NETWORK.to_string();
    }

    fn hotspot_conn(&self) -> String {
        let g = self.hotspot_conn.read().unwrap();
        if g.is_empty() {
            DEFAULT_HOTSPOT_CONN.to_string()
        } else {
            g.clone()
        }
    }

    fn set_hotspot_conn(&self, value: &str) {
        *self.hotspot_conn.write().unwrap() = value.to_string();
    }

    fn reset_hotspot_conn(&self) {
        *self.hotspot_conn.write().unwrap() = DEFAULT_HOTSPOT_CONN.to_string();
    }

    fn ethernet_conn(&self) -> String {
        let g = self.ethernet_conn.read().unwrap();
        if g.is_empty() {
            DEFAULT_ETHERNET_CONN.to_string()
        } else {
            g.clone()
        }
    }

    fn set_ethernet_conn(&self, value: &str) {
        *self.ethernet_conn.write().unwrap() = value.to_string();
    }

    fn reset_ethernet_conn(&self) {
        *self.ethernet_conn.write().unwrap() = DEFAULT_ETHERNET_CONN.to_string();
    }

    fn ethernet_address(&self) -> String {
        let g = self.ethernet_address.read().unwrap();
        if g.is_empty() {
            DEFAULT_ETHERNET_ADDRESS.to_string()
        } else {
            g.clone()
        }
    }

    fn set_ethernet_address(&self, value: &str) {
        *self.ethernet_address.write().unwrap() = value.to_string();
    }

    fn reset_ethernet_address(&self) {
        *self.ethernet_address.write().unwrap() = DEFAULT_ETHERNET_ADDRESS.to_string();
    }

    fn ethernet_network(&self) -> String {
        let g = self.ethernet_network.read().unwrap();
        if g.is_empty() {
            DEFAULT_ETHERNET_NETWORK.to_string()
        } else {
            g.clone()
        }
    }

    fn set_ethernet_network(&self, value: &str) {
        *self.ethernet_network.write().unwrap() = value.to_string();
    }

    fn reset_ethernet_network(&self) {
        *self.ethernet_network.write().unwrap() = DEFAULT_ETHERNET_NETWORK.to_string();
    }

    fn ethernet_dhcp_range(&self) -> String {
        let g = self.ethernet_dhcp_range.read().unwrap();
        if g.is_empty() {
            DEFAULT_ETHERNET_DHCP_RANGE.to_string()
        } else {
            g.clone()
        }
    }

    fn set_ethernet_dhcp_range(&self, value: &str) {
        *self.ethernet_dhcp_range.write().unwrap() = value.to_string();
    }

    fn reset_ethernet_dhcp_range(&self) {
        *self.ethernet_dhcp_range.write().unwrap() = DEFAULT_ETHERNET_DHCP_RANGE.to_string();
    }

    fn killswitch_table(&self) -> String {
        let g = self.killswitch_table.read().unwrap();
        if g.is_empty() {
            DEFAULT_KILLSWITCH_TABLE.to_string()
        } else {
            g.clone()
        }
    }

    fn set_killswitch_table(&self, value: &str) {
        *self.killswitch_table.write().unwrap() = value.to_string();
    }

    fn reset_killswitch_table(&self) {
        *self.killswitch_table.write().unwrap() = DEFAULT_KILLSWITCH_TABLE.to_string();
    }

    fn proxy_port_runtime(&self) -> u16 {
        *self.proxy_port.read().unwrap()
    }

    fn set_proxy_port_runtime(&self, value: u16) {
        if value > 0 {
            *self.proxy_port.write().unwrap() = value;
        }
    }
}

static RUNTIME: RuntimeSettings = RuntimeSettings {
    eth_iface: RwLock::new(String::new()),
    hot_iface: RwLock::new(String::new()),
    tun: RwLock::new(String::new()),
    tun_address: RwLock::new(String::new()),
    metric: RwLock::new(DEFAULT_METRIC),
    hotspot_ssid: RwLock::new(String::new()),
    hotspot_network: RwLock::new(String::new()),
    hotspot_conn: RwLock::new(String::new()),
    ethernet_conn: RwLock::new(String::new()),
    ethernet_address: RwLock::new(String::new()),
    ethernet_network: RwLock::new(String::new()),
    ethernet_dhcp_range: RwLock::new(String::new()),
    killswitch_table: RwLock::new(String::new()),
    proxy_port: RwLock::new(PROXY_PORT),
};

pub fn ethernet_iface_override() -> Option<String> {
    RUNTIME.ethernet_iface_override()
}

pub fn hotspot_iface_override() -> Option<String> {
    RUNTIME.hotspot_iface_override()
}

pub fn ethernet_iface_con_autodeteccion<F: FnOnce() -> String>(detectar: F) -> String {
    RUNTIME.ethernet_iface_con_autodeteccion(detectar)
}

pub fn hotspot_iface_con_autodeteccion<F: FnOnce() -> String>(detectar: F) -> String {
    RUNTIME.hotspot_iface_con_autodeteccion(detectar)
}

pub fn set_ethernet_iface(name: &str) {
    RUNTIME.set_ethernet_iface(name);
}

pub fn set_hotspot_iface(name: &str) {
    RUNTIME.set_hotspot_iface(name);
}

pub fn reset_ethernet_iface() {
    RUNTIME.reset_ethernet_iface();
}

pub fn reset_hotspot_iface() {
    RUNTIME.reset_hotspot_iface();
}

pub fn tun() -> String {
    RUNTIME.tun()
}

pub fn set_tun(name: &str) {
    RUNTIME.set_tun(name);
}

pub fn reset_tun() {
    RUNTIME.reset_tun();
}

pub fn tun_address() -> String {
    RUNTIME.tun_address()
}

pub fn set_tun_address(value: &str) {
    RUNTIME.set_tun_address(value);
}

pub fn reset_tun_address() {
    RUNTIME.reset_tun_address();
}

pub fn metric() -> u32 {
    RUNTIME.metric()
}

pub fn set_metric(value: u32) {
    RUNTIME.set_metric(value);
}

pub fn reset_metric() {
    RUNTIME.reset_metric();
}

pub fn hotspot_ssid() -> String {
    RUNTIME.hotspot_ssid()
}

pub fn set_hotspot_ssid(value: &str) {
    RUNTIME.set_hotspot_ssid(value);
}

pub fn reset_hotspot_ssid() {
    RUNTIME.reset_hotspot_ssid();
}

pub fn hotspot_network() -> String {
    RUNTIME.hotspot_network()
}

pub fn set_hotspot_network(value: &str) {
    RUNTIME.set_hotspot_network(value);
}

pub fn reset_hotspot_network() {
    RUNTIME.reset_hotspot_network();
}

pub fn hotspot_conn() -> String {
    RUNTIME.hotspot_conn()
}

pub fn set_hotspot_conn(value: &str) {
    RUNTIME.set_hotspot_conn(value);
}

pub fn reset_hotspot_conn() {
    RUNTIME.reset_hotspot_conn();
}

pub fn ethernet_conn() -> String {
    RUNTIME.ethernet_conn()
}

pub fn set_ethernet_conn(value: &str) {
    RUNTIME.set_ethernet_conn(value);
}

pub fn reset_ethernet_conn() {
    RUNTIME.reset_ethernet_conn();
}

pub fn ethernet_address() -> String {
    RUNTIME.ethernet_address()
}

pub fn set_ethernet_address(value: &str) {
    RUNTIME.set_ethernet_address(value);
}

pub fn reset_ethernet_address() {
    RUNTIME.reset_ethernet_address();
}

pub fn ethernet_network() -> String {
    RUNTIME.ethernet_network()
}

pub fn set_ethernet_network(value: &str) {
    RUNTIME.set_ethernet_network(value);
}

pub fn reset_ethernet_network() {
    RUNTIME.reset_ethernet_network();
}

pub fn ethernet_dhcp_range() -> String {
    RUNTIME.ethernet_dhcp_range()
}

pub fn set_ethernet_dhcp_range(value: &str) {
    RUNTIME.set_ethernet_dhcp_range(value);
}

pub fn reset_ethernet_dhcp_range() {
    RUNTIME.reset_ethernet_dhcp_range();
}

pub fn killswitch_table() -> String {
    RUNTIME.killswitch_table()
}

pub fn set_killswitch_table(value: &str) {
    RUNTIME.set_killswitch_table(value);
}

pub fn reset_killswitch_table() {
    RUNTIME.reset_killswitch_table();
}

pub fn proxy_port_runtime() -> u16 {
    RUNTIME.proxy_port_runtime()
}

pub fn set_proxy_port_runtime(value: u16) {
    RUNTIME.set_proxy_port_runtime(value);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyState {
    pub ip: String,
    pub upstream_iface: String,
    pub upstream_gw: String,
    pub ipv6: String,
    pub route_added: String,
    pub udp_supported: String,
    pub proxy_port: Option<u16>,
}

pub fn parse_proxy_state(content: &str) -> Option<ProxyState> {
    let tokens: Vec<&str> = content.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    if tokens[0] == "v2" {
        if tokens.len() != 8 {
            return None;
        }
        let ip = tokens[1].to_string();
        let iface = tokens[2].to_string();
        if ip.is_empty() || iface.is_empty() {
            return None;
        }
        let gw = if tokens[3] == "-" {
            String::new()
        } else {
            tokens[3].to_string()
        };
        let ipv6 = tokens[4].to_string();
        let route_added = tokens[5].to_string();
        let udp_supported = tokens[6].to_string();
        let port: u16 = tokens[7].parse().ok()?;
        if port == 0 || ipv6.is_empty() || route_added.is_empty() || udp_supported.is_empty() {
            return None;
        }
        return Some(ProxyState {
            ip,
            upstream_iface: iface,
            upstream_gw: gw,
            ipv6,
            route_added,
            udp_supported,
            proxy_port: Some(port),
        });
    }
    // Formato heredado de 5 o 6 campos sin identidad de puerto.
    let mut it = content.split_whitespace();
    let ip = it.next()?.to_string();
    let iface = it.next()?.to_string();
    if ip.is_empty() || iface.is_empty() {
        return None;
    }
    let gw_raw = it.next().unwrap_or("-");
    let gw = if gw_raw == "-" {
        String::new()
    } else {
        gw_raw.to_string()
    };
    let ipv6 = it.next().filter(|s| !s.is_empty()).unwrap_or("0").to_string();
    let route_added = it.next().filter(|s| !s.is_empty()).unwrap_or("1").to_string();
    // Sin puerto persistido no se puede confirmar la capacidad UDP del endpoint.
    let _legacy_udp = it.next();
    Some(ProxyState {
        ip,
        upstream_iface: iface,
        upstream_gw: gw,
        ipv6,
        route_added,
        udp_supported: "0".to_string(),
        proxy_port: None,
    })
}

pub fn serializar_proxy_state(st: &ProxyState) -> String {
    let gw_state = if st.upstream_gw.is_empty() {
        "-"
    } else {
        st.upstream_gw.as_str()
    };
    let port = st.proxy_port.unwrap_or_default();
    format!(
        "v2 {} {} {} {} {} {} {}
",
        st.ip, st.upstream_iface, gw_state, st.ipv6, st.route_added, st.udp_supported, port
    )
}

pub fn udp_soportado_para_endpoint(estado: &ProxyState, proxy_ip: &str, proxy_port: u16) -> bool {
    estado.ip == proxy_ip
        && estado.proxy_port == Some(proxy_port)
        && estado.udp_supported == "1"
}

pub fn validar_estado_proxy(st: &ProxyState, tun_dev: &str) -> Result<(), String> {
    if !validar_ip(&st.ip) {
        return Err(format!(
            "IP del servidor SOCKS5 invalida en el estado: '{}'",
            st.ip
        ));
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
    if matches!(st.proxy_port, Some(0)) {
        return Err("puerto SOCKS5 invalido en el estado".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn estado_prueba() -> ProxyState {
        ProxyState {
            ip: "10.221.171.82".to_string(),
            upstream_iface: "wlp4s0".to_string(),
            upstream_gw: "192.168.1.1".to_string(),
            ipv6: "0".to_string(),
            route_added: "1".to_string(),
            udp_supported: "1".to_string(),
            proxy_port: Some(1080),
        }
    }

    #[test]
    fn runtime_settings_conserva_defaults_setters_resets_y_puerto() {
        let rt = RuntimeSettings::new();
        assert_eq!(rt.ethernet_iface_override(), None);
        assert_eq!(rt.hotspot_iface_override(), None);
        assert_eq!(rt.tun(), "tun0");
        assert_eq!(rt.tun_address(), "198.18.0.1/15");
        assert_eq!(rt.metric(), 1);
        assert_eq!(rt.hotspot_ssid(), "P51-Proxy");
        assert_eq!(rt.hotspot_network(), "10.42.0.0/24");
        assert_eq!(rt.hotspot_conn(), "Proxy-Hotspot");
        assert_eq!(rt.ethernet_conn(), "Proxy-Ethernet");
        assert_eq!(rt.ethernet_address(), "192.168.1.2/24");
        assert_eq!(rt.ethernet_network(), "192.168.1.0/24");
        assert_eq!(rt.ethernet_dhcp_range(), "192.168.1.117,192.168.1.254");
        assert_eq!(rt.killswitch_table(), "p51_proxy_guard");
        assert_eq!(rt.proxy_port_runtime(), 1080);

        rt.set_tun("tun7");
        assert_eq!(rt.tun(), "tun7");
        rt.reset_tun();
        assert_eq!(rt.tun(), "tun0");
        rt.set_tun("");
        assert_eq!(rt.tun(), "tun0");

        rt.set_tun_address("198.19.0.1/15");
        assert_eq!(rt.tun_address(), "198.19.0.1/15");
        rt.reset_tun_address();
        assert_eq!(rt.tun_address(), "198.18.0.1/15");

        rt.set_metric(9);
        assert_eq!(rt.metric(), 9);
        rt.reset_metric();
        assert_eq!(rt.metric(), 1);

        rt.set_hotspot_ssid("SSID-X");
        assert_eq!(rt.hotspot_ssid(), "SSID-X");
        rt.reset_hotspot_ssid();
        assert_eq!(rt.hotspot_ssid(), "P51-Proxy");

        rt.set_hotspot_network("10.50.0.0/24");
        rt.set_hotspot_conn("Perfil-Hot");
        rt.set_ethernet_conn("Perfil-Eth");
        rt.set_ethernet_address("192.168.9.2/24");
        rt.set_ethernet_network("192.168.9.0/24");
        rt.set_ethernet_dhcp_range("192.168.9.10,192.168.9.20");
        rt.set_killswitch_table("tabla_propia");
        assert_eq!(rt.hotspot_network(), "10.50.0.0/24");
        assert_eq!(rt.hotspot_conn(), "Perfil-Hot");
        assert_eq!(rt.ethernet_conn(), "Perfil-Eth");
        assert_eq!(rt.ethernet_address(), "192.168.9.2/24");
        assert_eq!(rt.ethernet_network(), "192.168.9.0/24");
        assert_eq!(rt.ethernet_dhcp_range(), "192.168.9.10,192.168.9.20");
        assert_eq!(rt.killswitch_table(), "tabla_propia");
        rt.reset_hotspot_network();
        rt.reset_hotspot_conn();
        rt.reset_ethernet_conn();
        rt.reset_ethernet_address();
        rt.reset_ethernet_network();
        rt.reset_ethernet_dhcp_range();
        rt.reset_killswitch_table();
        assert_eq!(rt.hotspot_network(), "10.42.0.0/24");
        assert_eq!(rt.hotspot_conn(), "Proxy-Hotspot");
        assert_eq!(rt.ethernet_conn(), "Proxy-Ethernet");
        assert_eq!(rt.ethernet_address(), "192.168.1.2/24");
        assert_eq!(rt.ethernet_network(), "192.168.1.0/24");
        assert_eq!(rt.ethernet_dhcp_range(), "192.168.1.117,192.168.1.254");
        assert_eq!(rt.killswitch_table(), "p51_proxy_guard");

        rt.set_proxy_port_runtime(1081);
        assert_eq!(rt.proxy_port_runtime(), 1081);
        rt.set_proxy_port_runtime(0);
        assert_eq!(rt.proxy_port_runtime(), 1081);
    }

    #[test]
    fn runtime_settings_interfaces_y_autodeteccion_separadas() {
        let rt = RuntimeSettings::new();
        let mut llamadas = 0;
        let nombre = rt.ethernet_iface_con_autodeteccion(|| {
            llamadas += 1;
            "eth0".to_string()
        });
        assert_eq!(nombre, "eth0");
        assert_eq!(llamadas, 1);
        assert_eq!(rt.ethernet_iface_override(), Some("eth0".to_string()));
        assert_eq!(
            rt.ethernet_iface_con_autodeteccion(|| {
                llamadas += 1;
                "eth1".to_string()
            }),
            "eth0"
        );
        assert_eq!(llamadas, 1);
        rt.set_ethernet_iface("eth9");
        assert_eq!(rt.ethernet_iface_override(), Some("eth9".to_string()));
        rt.reset_ethernet_iface();
        assert_eq!(rt.ethernet_iface_override(), None);

        let hotspot = rt.hotspot_iface_con_autodeteccion(|| "wlan0".to_string());
        assert_eq!(hotspot, "wlan0");
        assert_eq!(rt.hotspot_iface_override(), Some("wlan0".to_string()));
        rt.set_hotspot_iface("wlan9");
        assert_eq!(rt.hotspot_iface_override(), Some("wlan9".to_string()));
        rt.reset_hotspot_iface();
        assert_eq!(rt.hotspot_iface_override(), None);
    }

    #[test]
    fn proxy_state_parsea_actual_legacy_y_campos_por_defecto() {
        let actual = parse_proxy_state("v2 10.221.171.82 wlp4s0 192.168.1.1 0 1 1 1080\n").unwrap();
        assert_eq!(actual, estado_prueba());

        let legacy = parse_proxy_state("10.221.171.82 wlp4s0 192.168.1.1 0 1\n").unwrap();
        assert_eq!(legacy.ip, "10.221.171.82");
        assert_eq!(legacy.upstream_iface, "wlp4s0");
        assert_eq!(legacy.upstream_gw, "192.168.1.1");
        assert_eq!(legacy.ipv6, "0");
        assert_eq!(legacy.route_added, "1");
        assert_eq!(legacy.udp_supported, "0");

        let minimo = parse_proxy_state("10.221.171.82 wlp4s0\n").unwrap();
        assert_eq!(minimo.upstream_gw, "");
        assert_eq!(minimo.ipv6, "0");
        assert_eq!(minimo.route_added, "1");
        assert_eq!(minimo.udp_supported, "0");

        let gw_guion = parse_proxy_state("10.221.171.82 wlp4s0 - 1 0 1\n").unwrap();
        assert_eq!(gw_guion.upstream_gw, "");
        let extras = parse_proxy_state("  10.221.171.82   wlp4s0 - 1 0 1 extra1 extra2  \n").unwrap();
        assert_eq!(extras, gw_guion);

        assert!(parse_proxy_state("").is_none());
        assert!(parse_proxy_state("   \n").is_none());
        assert!(parse_proxy_state("10.221.171.82\n").is_none());
        assert!(parse_proxy_state("10.221.171.82 wlp4s0 -\n").is_some());
        assert!(parse_proxy_state("v2 10.221.171.82 wlp4s0 - 0 1 1\n").is_none());
        assert!(parse_proxy_state("v2 10.221.171.82 wlp4s0 - 0 1 1 0\n").is_none());
        assert!(parse_proxy_state("v2 10.221.171.82 wlp4s0 - 0 1 1 x\n").is_none());
        assert!(parse_proxy_state("v2 10.221.171.82 wlp4s0 - 0 1 1 1080 extra\n").is_none());
    }

    #[test]
    fn proxy_state_serializa_exactamente_y_roundtrip() {
        let st = estado_prueba();
        let texto = serializar_proxy_state(&st);
        assert_eq!(texto, "v2 10.221.171.82 wlp4s0 192.168.1.1 0 1 1 1080\n");
        assert_eq!(parse_proxy_state(&texto).unwrap(), st);

        let mut sin_gw = st.clone();
        sin_gw.upstream_gw = String::new();
        let texto_sin_gw = serializar_proxy_state(&sin_gw);
        assert_eq!(texto_sin_gw, "v2 10.221.171.82 wlp4s0 - 0 1 1 1080\n");
        assert_eq!(parse_proxy_state(&texto_sin_gw).unwrap(), sin_gw);

        let legacy = ProxyState {
            udp_supported: "0".to_string(),
            ..sin_gw
        };
        let texto_legacy = serializar_proxy_state(&legacy);
        assert_eq!(texto_legacy, "v2 10.221.171.82 wlp4s0 - 0 1 0 1080\n");
        assert_eq!(parse_proxy_state(&texto_legacy).unwrap(), legacy);
    }

    #[test]
    fn proxy_state_validacion_conserva_reglas_y_mensajes() {
        let st = estado_prueba();
        assert_eq!(validar_estado_proxy(&st, "tun0"), Ok(()));

        let mut ip_mala = st.clone();
        ip_mala.ip = "no-ip".to_string();
        assert_eq!(
            validar_estado_proxy(&ip_mala, "tun0"),
            Err("IP del servidor SOCKS5 invalida en el estado: 'no-ip'".to_string())
        );

        let mut iface_mala = st.clone();
        iface_mala.upstream_iface = "wlan/0".to_string();
        assert_eq!(
            validar_estado_proxy(&iface_mala, "tun0"),
            Err("interfaz upstream invalida en el estado: 'wlan/0'".to_string())
        );

        let mut coincide_tun = st.clone();
        coincide_tun.upstream_iface = "tun0".to_string();
        assert_eq!(
            validar_estado_proxy(&coincide_tun, "tun0"),
            Err("el upstream registrado coincide con la interfaz del tunel 'tun0'".to_string())
        );

        let mut ambas = st;
        ambas.ip = "no-ip".to_string();
        ambas.upstream_iface = "tun0".to_string();
        assert!(validar_estado_proxy(&ambas, "tun0")
            .unwrap_err()
            .starts_with("IP del servidor"));
    }

    #[test]
    fn udp_soportado_solo_coincide_si_el_endpoint_actual_coincide() {
        let mut st = ProxyState {
            ip: "10.221.171.82".into(),
            upstream_iface: "wlp4s0".into(),
            upstream_gw: "192.168.1.1".into(),
            ipv6: "0".into(),
            route_added: "1".into(),
            udp_supported: "1".into(),
            proxy_port: Some(1080),
        };
        assert!(udp_soportado_para_endpoint(&st, "10.221.171.82", 1080));
        assert!(!udp_soportado_para_endpoint(&st, "10.221.171.82", 2080));
        assert!(!udp_soportado_para_endpoint(&st, "10.221.171.99", 1080));
        st.udp_supported = "0".into();
        assert!(!udp_soportado_para_endpoint(&st, "10.221.171.82", 1080));
        let legacy = parse_proxy_state("10.221.171.82 wlp4s0 192.168.1.1 0 1 1\n").unwrap();
        assert_eq!(legacy.proxy_port, None);
        assert!(!udp_soportado_para_endpoint(&legacy, "10.221.171.82", 1080));
    }


}
