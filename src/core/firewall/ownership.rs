// Modelo, formato persistente (schema 2) y validacion semantica del registro
// de propiedad nftables. No accede a archivos ni al sistema; la persistencia y
// la propiedad verificable de tablas reales permanecen en main.rs.

use crate::core::config::{validar_cidr_v4, validar_ip, validar_nft_table};
use crate::core::interfaces::valid_iface;
use super::rules::{construir_spec_killswitch, KillswitchSpec, NftRoles};

pub const NFT_OWNER_SCHEMA: u32 = 2;
pub const NFT_OWNER_CHAIN_PREFIX: &str = "pm_owner_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoInstalacionNft {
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
pub struct NftOwnership {
    pub schema: u32,
    pub state: EstadoInstalacionNft,
    pub installation_id: String,
    pub family: String,
    pub table: String,
    pub owner_chain: String,
    pub tun: String,
    pub upstream: String,
    pub proxy_ip: String,
    pub proxy_port: u16,
    pub hotspot_iface: String,
    pub hotspot_network: String,
    pub ethernet_iface: String,
    pub ethernet_network: String,
}

impl NftOwnership {
    pub fn con_estado(&self, state: EstadoInstalacionNft) -> Self {
        let mut rec = self.clone();
        rec.state = state;
        rec
    }

    pub fn spec(&self) -> Result<KillswitchSpec, String> {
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

    pub fn validar_campos_basicos(&self) -> Result<(), String> {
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
}

pub fn es_hex_minusculas(s: &str, len: usize) -> bool {
    s.len() == len && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

pub fn cadena_propietario_valida(chain: &str) -> bool {
    match chain.strip_prefix(NFT_OWNER_CHAIN_PREFIX) {
        Some(token) => es_hex_minusculas(token, 32),
        None => false,
    }
}

pub fn serializar_registro_propietario(rec: &NftOwnership) -> String {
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

pub fn parse_registro_propietario(content: &str) -> Result<NftOwnership, String> {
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
            "table" => set_campo!(table, v.to_string(), "table"),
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
    Ok(NftOwnership {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registro_prueba(state: EstadoInstalacionNft, token: char) -> NftOwnership {
        NftOwnership {
            schema: NFT_OWNER_SCHEMA,
            state,
            installation_id: "0123456789abcdef0123456789abcdef".to_string(),
            family: "inet".to_string(),
            table: "p51_proxy_guard".to_string(),
            owner_chain: format!("{}{}", NFT_OWNER_CHAIN_PREFIX, token.to_string().repeat(32)),
            tun: "tun0".to_string(),
            upstream: "wwan0".to_string(),
            proxy_ip: "10.221.171.82".to_string(),
            proxy_port: 1080,
            hotspot_iface: "wlan0".to_string(),
            hotspot_network: "10.42.0.0/24".to_string(),
            ethernet_iface: "eth0".to_string(),
            ethernet_network: "192.168.1.0/24".to_string(),
        }
    }

    #[test]
    fn registro_propiedad_serializa_parsea_y_rechaza_formato_invalido() {
        let rec = registro_prueba(EstadoInstalacionNft::Owned, 'a');
        let texto = serializar_registro_propietario(&rec);
        assert_eq!(parse_registro_propietario(&texto).unwrap(), rec);
        let prep = rec.con_estado(EstadoInstalacionNft::Preparing);
        let texto_prep = serializar_registro_propietario(&prep);
        assert_eq!(parse_registro_propietario(&texto_prep).unwrap(), prep);

        let mut malos = vec![
            String::new(),
            texto.replace("schema=2", "schema=1"),
            texto.replace("schema=2", "schema=3"),
            texto.replace("schema=2", "schema=x"),
            texto.replace("state=owned", "state=unknown"),
            texto.replace(
                "installation_id=0123456789abcdef0123456789abcdef",
                "installation_id=XYZ",
            ),
            texto.replace("family=inet", "family=ip"),
            texto.replace("proxy_port=1080", "proxy_port=0"),
            texto.replace("proxy_port=1080", "proxy_port=70000"),
            format!("{}table=otra\n", texto),
            texto.replace("state=owned\n", ""),
            format!("{}extra=1\n", texto),
            texto.replace("owner_chain=pm_owner_", "owner_chain=otro_"),
        ];
        let sin_owner = texto
            .lines()
            .filter(|l| !l.starts_with("owner_chain="))
            .collect::<Vec<_>>()
            .join("\n");
        malos.push(sin_owner);
        malos.push("schema=2\nstate=owned\nlinea_sin_igual\n".to_string());
        malos.push(texto.replace("table=p51_proxy_guard", "table=p51_proxy_guard\0inyectado"));
        malos.push(texto.replace("state=owned\n", "state=owned\nstate=preparing\n"));
        for malo in malos {
            assert!(parse_registro_propietario(&malo).is_err(), "acepto {:?}", malo);
        }
        assert!(parse_registro_propietario(&texto.replace("schema=2", "schema=1"))
            .unwrap_err()
            .contains("conserva"));
    }

    #[test]
    fn registro_propiedad_serializado_exacto_orden_y_sin_credenciales() {
        let rec = registro_prueba(EstadoInstalacionNft::Owned, 'b');
        let texto = serializar_registro_propietario(&rec);
        assert_eq!(
            texto,
            "schema=2\nstate=owned\ninstallation_id=0123456789abcdef0123456789abcdef\nfamily=inet\ntable=p51_proxy_guard\nowner_chain=pm_owner_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\ntun=tun0\nupstream=wwan0\nproxy_ip=10.221.171.82\nproxy_port=1080\nhotspot_iface=wlan0\nhotspot_network=10.42.0.0/24\nethernet_iface=eth0\nethernet_network=192.168.1.0/24\n"
        );
        assert!(!texto.contains("SOCKS_USER_MARKER"));
        assert!(!texto.contains("SOCKS_PASSWORD_MARKER"));
        assert_eq!(texto.lines().count(), 14);
        let claves: Vec<&str> = texto
            .lines()
            .map(|l| l.split_once('=').unwrap().0)
            .collect();
        assert_eq!(
            claves,
            vec![
                "schema",
                "state",
                "installation_id",
                "family",
                "table",
                "owner_chain",
                "tun",
                "upstream",
                "proxy_ip",
                "proxy_port",
                "hotspot_iface",
                "hotspot_network",
                "ethernet_iface",
                "ethernet_network",
            ]
        );
        assert_eq!(
            serializar_registro_propietario(&rec.con_estado(EstadoInstalacionNft::Preparing))
                .lines()
                .nth(1),
            Some("state=preparing")
        );
    }
}
