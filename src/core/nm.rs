// Modelo puro de propiedad de perfiles NetworkManager.
// No ejecuta nmcli, no lee archivos y no modifica el sistema.

use sha2::{Digest, Sha256};

use crate::core::config::validar_perfil_nm;
use crate::core::interfaces::valid_iface;

pub const NM_OWNER_SCHEMA: u32 = 1;
pub const NM_TEMP_PREFIX: &str = "pm-nm-";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RolPerfilNm {
    Hotspot,
    Ethernet,
}

impl RolPerfilNm {
    pub fn como_texto(self) -> &'static str {
        match self {
            RolPerfilNm::Hotspot => "hotspot",
            RolPerfilNm::Ethernet => "ethernet",
        }
    }

    pub fn tipo_esperado(self) -> &'static str {
        match self {
            RolPerfilNm::Hotspot => "wifi",
            RolPerfilNm::Ethernet => "ethernet",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "hotspot" => Ok(RolPerfilNm::Hotspot),
            "ethernet" => Ok(RolPerfilNm::Ethernet),
            otro => Err(format!("rol de perfil NetworkManager desconocido: {}", otro)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoRegistroNm {
    Creating,
    Preparing,
    Owned,
}

impl EstadoRegistroNm {
    pub fn como_texto(self) -> &'static str {
        match self {
            EstadoRegistroNm::Creating => "creating",
            EstadoRegistroNm::Preparing => "preparing",
            EstadoRegistroNm::Owned => "owned",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "creating" => Ok(EstadoRegistroNm::Creating),
            "preparing" => Ok(EstadoRegistroNm::Preparing),
            "owned" => Ok(EstadoRegistroNm::Owned),
            otro => Err(format!("estado de registro NetworkManager desconocido: {}", otro)),
        }
    }
}

pub fn validar_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (i, c) in s.chars().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != '-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() || c.is_ascii_uppercase() {
                    return false;
                }
            }
        }
    }
    true
}

pub fn validar_op_id(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn validar_huella(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn normalizar_tipo_nm(tipo: &str) -> String {
    match tipo.trim() {
        "802-11-wireless" | "wifi" => "wifi".to_string(),
        "802-3-ethernet" | "ethernet" => "ethernet".to_string(),
        otro => otro.to_ascii_lowercase(),
    }
}

pub fn nombre_temporal(op_id: &str) -> String {
    format!("{}{}", NM_TEMP_PREFIX, op_id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistroPerfilNm {
    pub state: EstadoRegistroNm,
    pub role: RolPerfilNm,
    pub op_id: String,
    pub uuid: String,
    pub name: String,
    pub temp_name: String,
    pub profile_type: String,
    pub interface: String,
    pub fingerprint: String,
}

impl RegistroPerfilNm {
    pub fn validar(&self) -> Result<(), String> {
        if !validar_op_id(&self.op_id) {
            return Err("op_id invalido en registro NetworkManager".to_string());
        }
        if !validar_perfil_nm(&self.name) {
            return Err("nombre de perfil invalido en registro NetworkManager".to_string());
        }
        if !valid_iface(&self.interface) {
            return Err("interfaz invalida en registro NetworkManager".to_string());
        }
        let tipo_esperado = self.role.tipo_esperado();
        if self.profile_type != tipo_esperado {
            return Err(format!(
                "tipo de perfil '{}' no corresponde al rol '{}' (se esperaba '{}')",
                self.profile_type,
                self.role.como_texto(),
                tipo_esperado
            ));
        }
        match self.state {
            EstadoRegistroNm::Creating => {
                if !self.uuid.is_empty() {
                    return Err("registro creating no debe tener UUID".to_string());
                }
                if !self.temp_name.starts_with(NM_TEMP_PREFIX)
                    || !validar_perfil_nm(&self.temp_name)
                    || self.temp_name == self.name
                    || self.temp_name.chars().any(|c| c.is_whitespace())
                {
                    return Err("nombre temporal invalido en registro creating".to_string());
                }
                if !self.fingerprint.is_empty() {
                    return Err("registro creating no debe tener huella".to_string());
                }
            }
            EstadoRegistroNm::Preparing => {
                if !validar_uuid(&self.uuid) {
                    return Err("UUID invalido en registro preparing".to_string());
                }
                if !self.temp_name.is_empty()
                    && (!self.temp_name.starts_with(NM_TEMP_PREFIX)
                        || !validar_perfil_nm(&self.temp_name))
                {
                    return Err("nombre temporal invalido en registro preparing".to_string());
                }
                if !self.fingerprint.is_empty() && !validar_huella(&self.fingerprint) {
                    return Err("huella invalida en registro preparing".to_string());
                }
            }
            EstadoRegistroNm::Owned => {
                if !validar_uuid(&self.uuid) {
                    return Err("UUID invalido en registro owned".to_string());
                }
                if !self.temp_name.is_empty() {
                    return Err("registro owned no debe conservar nombre temporal".to_string());
                }
                if !validar_huella(&self.fingerprint) {
                    return Err("huella invalida en registro owned".to_string());
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegistroPropiedadNm {
    pub schema: u32,
    pub perfiles: Vec<RegistroPerfilNm>,
}

impl RegistroPropiedadNm {
    pub fn nuevo() -> Self {
        Self {
            schema: NM_OWNER_SCHEMA,
            perfiles: Vec::new(),
        }
    }

    pub fn obtener(&self, role: RolPerfilNm) -> Option<&RegistroPerfilNm> {
        self.perfiles.iter().find(|r| r.role == role)
    }

    pub fn con_perfil(&self, rec: RegistroPerfilNm) -> Self {
        let mut out = self.clone();
        out.perfiles.retain(|r| r.role != rec.role);
        out.perfiles.push(rec);
        out.perfiles.sort_by_key(|r| r.role);
        out
    }

    pub fn sin_perfil(&self, role: RolPerfilNm) -> Self {
        let mut out = self.clone();
        out.perfiles.retain(|r| r.role != role);
        out
    }

    pub fn validar(&self) -> Result<(), String> {
        if self.schema != NM_OWNER_SCHEMA {
            return Err(format!(
                "schema de registro NetworkManager no soportado: {} (se esperaba {})",
                self.schema, NM_OWNER_SCHEMA
            ));
        }
        let mut roles = Vec::new();
        let mut uuids = Vec::new();
        let mut op_ids = Vec::new();
        for rec in &self.perfiles {
            rec.validar()?;
            if roles.contains(&rec.role) {
                return Err(format!(
                    "rol duplicado en registro NetworkManager: {}",
                    rec.role.como_texto()
                ));
            }
            roles.push(rec.role);
            if !uuids.contains(&rec.op_id) {
                op_ids.push(rec.op_id.clone());
            } else {
                return Err("op_id duplicado en registro NetworkManager".to_string());
            }
            if !rec.uuid.is_empty() {
                if uuids.contains(&rec.uuid) {
                    return Err("UUID duplicado en registro NetworkManager".to_string());
                }
                uuids.push(rec.uuid.clone());
            }
        }
        Ok(())
    }
}

fn valor_registro_valido(v: &str) -> bool {
    !v.chars().any(|c| c.is_control())
}

pub fn serializar_registro_propiedad_nm(reg: &RegistroPropiedadNm) -> Result<String, String> {
    reg.validar()?;
    let mut out = format!("schema={}\n", reg.schema);
    let mut perfiles: Vec<&RegistroPerfilNm> = reg.perfiles.iter().collect();
    perfiles.sort_by_key(|r| r.role);
    for rec in perfiles {
        let p = rec.role.como_texto();
        for (k, v) in [
            ("state", rec.state.como_texto().to_string()),
            ("op_id", rec.op_id.clone()),
            ("uuid", rec.uuid.clone()),
            ("name", rec.name.clone()),
            ("temp_name", rec.temp_name.clone()),
            ("type", rec.profile_type.clone()),
            ("interface", rec.interface.clone()),
            ("fingerprint", rec.fingerprint.clone()),
        ] {
            if !valor_registro_valido(&v) {
                return Err(format!(
                    "valor con caracteres de control en registro NetworkManager ({} {})",
                    p, k
                ));
            }
            out.push_str(&format!("{}.{}={}\n", p, k, v));
        }
    }
    Ok(out)
}

pub fn parse_registro_propiedad_nm(contenido: &str) -> Result<RegistroPropiedadNm, String> {
    if contenido.len() > 16 * 1024 {
        return Err("registro NetworkManager demasiado grande".to_string());
    }
    let mut schema: Option<u32> = None;
    let mut campos: std::collections::BTreeMap<String, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    for line in contenido.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| "linea sin '=' en el registro NetworkManager".to_string())?;
        let k = k.trim();
        let v = v.trim();
        if !valor_registro_valido(v) {
            return Err("valor con caracteres de control en registro NetworkManager".to_string());
        }
        if k == "schema" {
            if schema.is_some() {
                return Err("schema duplicado en registro NetworkManager".to_string());
            }
            let parsed: u32 = v
                .parse()
                .map_err(|_| "schema invalido en registro NetworkManager".to_string())?;
            schema = Some(parsed);
            continue;
        }
        let (rol_s, campo) = k
            .split_once('.')
            .ok_or_else(|| format!("campo desconocido en registro NetworkManager: {}", k))?;
        RolPerfilNm::parse(rol_s)?;
        if !matches!(
            campo,
            "state"
                | "op_id"
                | "uuid"
                | "name"
                | "temp_name"
                | "type"
                | "interface"
                | "fingerprint"
        ) {
            return Err(format!(
                "campo desconocido en registro NetworkManager: {}",
                k
            ));
        }
        let entry = campos.entry(rol_s.to_string()).or_default();
        if entry.iter().any(|(c, _)| c == campo) {
            return Err(format!("campo duplicado en registro NetworkManager: {}", k));
        }
        entry.push((campo.to_string(), v.to_string()));
    }
    let schema =
        schema.ok_or_else(|| "falta schema en el registro NetworkManager".to_string())?;
    if schema != NM_OWNER_SCHEMA {
        return Err(format!(
            "schema de registro NetworkManager no soportado: {} (se esperaba {})",
            schema, NM_OWNER_SCHEMA
        ));
    }
    let mut perfiles = Vec::new();
    for (rol_s, valores) in campos {
        let role = RolPerfilNm::parse(&rol_s)?;
        let get = |nombre: &str| -> Result<String, String> {
            valores
                .iter()
                .find(|(c, _)| c == nombre)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| {
                    format!(
                        "falta {}.{} en el registro NetworkManager",
                        rol_s, nombre
                    )
                })
        };
        let rec = RegistroPerfilNm {
            state: EstadoRegistroNm::parse(&get("state")?)?,
            role,
            op_id: get("op_id")?,
            uuid: get("uuid")?,
            name: get("name")?,
            temp_name: get("temp_name")?,
            profile_type: get("type")?,
            interface: get("interface")?,
            fingerprint: get("fingerprint")?,
        };
        rec.validar()?;
        perfiles.push(rec);
    }
    perfiles.sort_by_key(|r| r.role);
    let reg = RegistroPropiedadNm { schema, perfiles };
    reg.validar()?;
    Ok(reg)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConexionNm {
    pub uuid: String,
    pub tipo: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConexionActivaNm {
    pub uuid: String,
    pub name: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PropiedadesGestionadas {
    pub interface: String,
    pub conn_type: String,
    pub autoconnect: String,
    pub mode: String,
    pub ssid: String,
    pub ipv4_method: String,
    pub ipv4_addresses: String,
    pub shared_dhcp_range: String,
    pub ipv4_never_default: String,
    pub ipv6_method: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfilNmObservado {
    pub uuid: String,
    pub name: String,
    pub conn_type: String,
    pub properties: PropiedadesGestionadas,
}

fn agregar_campo_huella(h: &mut Sha256, campo: &str) {
    h.update((campo.len() as u64).to_le_bytes());
    h.update(campo.as_bytes());
}

pub fn huella_propiedades(role: RolPerfilNm, p: &PropiedadesGestionadas) -> String {
    let mut h = Sha256::new();
    agregar_campo_huella(&mut h, "v1");
    agregar_campo_huella(&mut h, role.como_texto());
    agregar_campo_huella(&mut h, &p.interface);
    agregar_campo_huella(&mut h, &p.autoconnect);
    agregar_campo_huella(&mut h, &p.ipv4_method);
    agregar_campo_huella(&mut h, &p.ipv4_addresses);
    agregar_campo_huella(&mut h, &p.ipv6_method);
    match role {
        RolPerfilNm::Hotspot => {
            agregar_campo_huella(&mut h, &p.mode);
            agregar_campo_huella(&mut h, &p.ssid);
        }
        RolPerfilNm::Ethernet => {
            agregar_campo_huella(&mut h, &p.shared_dhcp_range);
            agregar_campo_huella(&mut h, &p.ipv4_never_default);
        }
    }
    format!("{:x}", h.finalize())
}

pub fn motivos_deriva(
    rec: &RegistroPerfilNm,
    obs: &PerfilNmObservado,
) -> Vec<String> {
    let mut motivos = Vec::new();
    if obs.uuid != rec.uuid {
        motivos.push(format!(
            "UUID observado '{}' distinto del registrado '{}'",
            obs.uuid, rec.uuid
        ));
    }
    if obs.name != rec.name {
        motivos.push(format!(
            "nombre observado '{}' distinto del registrado '{}'",
            obs.name, rec.name
        ));
    }
    let tipo_obs = normalizar_tipo_nm(&obs.conn_type);
    if tipo_obs != rec.profile_type {
        motivos.push(format!(
            "tipo observado '{}' distinto del registrado '{}'",
            tipo_obs, rec.profile_type
        ));
    }
    if obs.properties.interface != rec.interface {
        motivos.push(format!(
            "interfaz observada '{}' distinta de la registrada '{}'",
            obs.properties.interface, rec.interface
        ));
    }
    let huella = huella_propiedades(rec.role, &obs.properties);
    if !rec.fingerprint.is_empty() && huella != rec.fingerprint {
        motivos.push("propiedades administradas modificadas respecto al registro".to_string());
    }
    motivos
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoPropiedadNm {
    Propio(PerfilNmObservado),
    PropioConDeriva {
        observado: PerfilNmObservado,
        motivos: Vec<String>,
    },
    Ajeno {
        uuid: String,
        motivo: String,
    },
    Legacy {
        uuid: String,
        motivo: String,
    },
    Ausente,
    Desaparecido,
    Indeterminado { motivo: String },
}

pub fn evaluar_propiedad_nm(
    role: RolPerfilNm,
    registro: Result<Option<&RegistroPerfilNm>, String>,
    observado: Result<Option<&PerfilNmObservado>, String>,
    listado: Result<&[ConexionNm], String>,
    nombre_deseado: &str,
) -> ResultadoPropiedadNm {
    let rec = match registro {
        Err(e) => return ResultadoPropiedadNm::Indeterminado { motivo: e },
        Ok(r) => r,
    };
    let lista = match listado {
        Err(e) => return ResultadoPropiedadNm::Indeterminado { motivo: e },
        Ok(l) => l,
    };
    if let Some(rec) = rec {
        if rec.role != role {
            return ResultadoPropiedadNm::Indeterminado {
                motivo: "el registro corresponde a otro rol".to_string(),
            };
        }
        let obs = match observado {
            Err(e) => return ResultadoPropiedadNm::Indeterminado { motivo: e },
            Ok(None) => return ResultadoPropiedadNm::Desaparecido,
            Ok(Some(o)) => o,
        };
        let motivos = motivos_deriva(rec, obs);
        if motivos.is_empty() {
            ResultadoPropiedadNm::Propio(obs.clone())
        } else {
            ResultadoPropiedadNm::PropioConDeriva {
                observado: obs.clone(),
                motivos,
            }
        }
    } else {
        let mut candidatos: Vec<&ConexionNm> = lista
            .iter()
            .filter(|c| c.name == nombre_deseado && c.tipo == role.tipo_esperado())
            .collect();
        candidatos.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        candidatos.dedup_by(|a, b| a.uuid == b.uuid);
        match candidatos.len() {
            0 => ResultadoPropiedadNm::Ausente,
            1 => ResultadoPropiedadNm::Legacy {
                uuid: candidatos[0].uuid.clone(),
                motivo: "existe un perfil sin registro de propiedad".to_string(),
            },
            _ => ResultadoPropiedadNm::Indeterminado {
                motivo: "varios perfiles coinciden con el nombre esperado".to_string(),
            },
        }
    }
}

fn unescape_terse(s: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(':') => out.push(':'),
                Some('\\') => out.push('\\'),
                Some(otro) => {
                    out.push('\\');
                    out.push(otro);
                }
                None => return Err("escape incompleto en salida terse de nmcli".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn parse_terse_fields(linea: &str) -> Result<Vec<String>, String> {
    let mut campos = Vec::new();
    let mut actual = String::new();
    let mut chars = linea.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(':') => actual.push(':'),
                Some('\\') => actual.push('\\'),
                Some(otro) => {
                    actual.push('\\');
                    actual.push(otro);
                }
                None => return Err("escape incompleto en salida terse de nmcli".to_string()),
            },
            ':' => {
                campos.push(actual);
                actual = String::new();
            }
            otro => actual.push(otro),
        }
    }
    campos.push(actual);
    Ok(campos)
}

pub fn parse_listado_conexiones(texto: &str) -> Result<Vec<ConexionNm>, String> {
    let mut out = Vec::new();
    for (idx, line) in texto.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let campos = parse_terse_fields(line)
            .map_err(|e| format!("linea {} de connection show invalida: {}", idx + 1, e))?;
        if campos.len() != 3 {
            return Err(format!(
                "linea {} de connection show con {} campos (se esperaban 3)",
                idx + 1,
                campos.len()
            ));
        }
        if !validar_uuid(&campos[0]) {
            return Err(format!(
                "UUID invalido en linea {} de connection show",
                idx + 1
            ));
        }
        if campos[1].trim().is_empty() || campos[2].is_empty() {
            return Err(format!(
                "campos incompletos en linea {} de connection show",
                idx + 1
            ));
        }
        out.push(ConexionNm {
            uuid: campos[0].clone(),
            tipo: normalizar_tipo_nm(&campos[1]),
            name: campos[2].clone(),
        });
    }
    Ok(out)
}

pub fn parse_conexiones_activas(texto: &str) -> Result<Vec<ConexionActivaNm>, String> {
    let mut out = Vec::new();
    for (idx, line) in texto.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let campos = parse_terse_fields(line).map_err(|e| {
            format!(
                "linea {} de connection show --active invalida: {}",
                idx + 1,
                e
            )
        })?;
        if campos.len() != 3 {
            return Err(format!(
                "linea {} de connection show --active con {} campos (se esperaban 3)",
                idx + 1,
                campos.len()
            ));
        }
        if !validar_uuid(&campos[0]) {
            return Err(format!(
                "UUID invalido en linea {} de connection show --active",
                idx + 1
            ));
        }
        out.push(ConexionActivaNm {
            uuid: campos[0].clone(),
            name: campos[1].clone(),
            device: campos[2].clone(),
        });
    }
    Ok(out)
}

pub fn parse_valor_terse(texto: &str) -> Result<String, String> {
    let mut lineas: Vec<&str> = texto.lines().collect();
    if lineas.len() > 1 {
        return Err("valor de campo nmcli con varias lineas".to_string());
    }
    let linea = lineas.pop().unwrap_or("");
    unescape_terse(linea)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(n: char) -> String {
        let h = n.to_string().repeat(32);
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    fn props_hotspot() -> PropiedadesGestionadas {
        PropiedadesGestionadas {
            interface: "wlan0".to_string(),
            conn_type: "wifi".to_string(),
            autoconnect: "no".to_string(),
            mode: "ap".to_string(),
            ssid: "P51-Proxy".to_string(),
            ipv4_method: "shared".to_string(),
            ipv4_addresses: "10.42.0.1/24".to_string(),
            shared_dhcp_range: String::new(),
            ipv4_never_default: String::new(),
            ipv6_method: "disabled".to_string(),
        }
    }

    fn rec_owned() -> RegistroPerfilNm {
        let p = props_hotspot();
        RegistroPerfilNm {
            state: EstadoRegistroNm::Owned,
            role: RolPerfilNm::Hotspot,
            op_id: "a".repeat(32),
            uuid: uuid('1'),
            name: "Proxy-Hotspot".to_string(),
            temp_name: String::new(),
            profile_type: "wifi".to_string(),
            interface: "wlan0".to_string(),
            fingerprint: huella_propiedades(RolPerfilNm::Hotspot, &p),
        }
    }

    fn obs_de(rec: &RegistroPerfilNm) -> PerfilNmObservado {
        PerfilNmObservado {
            uuid: rec.uuid.clone(),
            name: rec.name.clone(),
            conn_type: rec.profile_type.clone(),
            properties: props_hotspot(),
        }
    }

    #[test]
    fn uuid_op_id_y_huella_validan_formato() {
        assert!(validar_uuid(&uuid('a')));
        assert!(!validar_uuid(""));
        assert!(!validar_uuid("1234"));
        assert!(!validar_uuid(&uuid('a').to_uppercase()));
        assert!(!validar_uuid(&uuid('a').replace('-', "x")));
        assert!(validar_op_id(&"a".repeat(32)));
        assert!(!validar_op_id("abc"));
        assert!(!validar_op_id(&"A".repeat(32)));
        assert!(validar_huella(&"0".repeat(64)));
        assert!(!validar_huella("zz"));
    }

    #[test]
    fn roles_y_estados_desconocidos_fallan() {
        assert_eq!(RolPerfilNm::parse("hotspot"), Ok(RolPerfilNm::Hotspot));
        assert_eq!(RolPerfilNm::parse("ethernet"), Ok(RolPerfilNm::Ethernet));
        assert!(RolPerfilNm::parse("otro").is_err());
        assert_eq!(EstadoRegistroNm::parse("creating"), Ok(EstadoRegistroNm::Creating));
        assert_eq!(EstadoRegistroNm::parse("preparing"), Ok(EstadoRegistroNm::Preparing));
        assert_eq!(EstadoRegistroNm::parse("owned"), Ok(EstadoRegistroNm::Owned));
        assert!(EstadoRegistroNm::parse("unknown").is_err());
    }

    #[test]
    fn registro_se_serializa_parsea_y_es_determinista() {
        let reg = RegistroPropiedadNm::nuevo().con_perfil(rec_owned());
        let texto = serializar_registro_propiedad_nm(&reg).unwrap();
        assert_eq!(parse_registro_propiedad_nm(&texto).unwrap(), reg);
        let mut con_dos = reg.clone();
        let mut eth = rec_owned();
        eth.role = RolPerfilNm::Ethernet;
        eth.profile_type = "ethernet".to_string();
        eth.name = "Proxy-Ethernet".to_string();
        eth.interface = "eth0".to_string();
        eth.uuid = uuid('2');
        eth.op_id = "b".repeat(32);
        let props = PropiedadesGestionadas {
            interface: "eth0".to_string(),
            conn_type: "ethernet".to_string(),
            autoconnect: "no".to_string(),
            mode: String::new(),
            ssid: String::new(),
            ipv4_method: "shared".to_string(),
            ipv4_addresses: "192.168.1.2/24".to_string(),
            shared_dhcp_range: "192.168.1.117,192.168.1.254".to_string(),
            ipv4_never_default: "yes".to_string(),
            ipv6_method: "disabled".to_string(),
        };
        eth.fingerprint = huella_propiedades(RolPerfilNm::Ethernet, &props);
        con_dos = con_dos.con_perfil(eth);
        let texto2 = serializar_registro_propiedad_nm(&con_dos).unwrap();
        assert!(texto2.find("hotspot.state").unwrap() < texto2.find("ethernet.state").unwrap());
        assert_eq!(parse_registro_propiedad_nm(&texto2).unwrap(), con_dos);
    }

    #[test]
    fn registro_rechaza_schema_campos_duplicados_y_estados_incompatibles() {
        let reg = RegistroPropiedadNm::nuevo().con_perfil(rec_owned());
        let texto = serializar_registro_propiedad_nm(&reg).unwrap();
        assert!(parse_registro_propiedad_nm(&texto.replace("schema=1", "schema=2")).is_err());
        assert!(parse_registro_propiedad_nm(&texto.replace("schema=1", "schema=x")).is_err());
        assert!(parse_registro_propiedad_nm(&texto.replace("state=owned", "state=bad")).is_err());
        assert!(parse_registro_propiedad_nm(&texto.replace("type=wifi", "type=ethernet")).is_err());
        assert!(parse_registro_propiedad_nm(&format!("{}hotspot.uuid={}\n", texto, uuid('3'))).is_err());
        assert!(parse_registro_propiedad_nm(&format!("{}extra=1\n", texto)).is_err());
        assert!(parse_registro_propiedad_nm(&format!("{}hotspot.extra=1\n", texto)).is_err());
        assert!(parse_registro_propiedad_nm(&texto.replace("op_id=", "op_id=ZZ")).is_err());
        assert!(parse_registro_propiedad_nm(&format!("{}hotspot.state=owned\n", texto)).is_err());
    }

    #[test]
    fn registro_creating_y_preparing_validan_campos() {
        let mut rec = rec_owned();
        rec.state = EstadoRegistroNm::Creating;
        rec.uuid.clear();
        rec.fingerprint.clear();
        rec.temp_name = format!("{}{}", NM_TEMP_PREFIX, rec.op_id);
        assert!(rec.validar().is_ok());
        let mut malo = rec.clone();
        malo.temp_name = "Proxy-Hotspot".to_string();
        assert!(malo.validar().is_err());
        let mut prep = rec_owned();
        prep.state = EstadoRegistroNm::Preparing;
        assert!(prep.validar().is_ok());
        prep.uuid = "invalido".to_string();
        assert!(prep.validar().is_err());
        let mut owned = rec_owned();
        owned.temp_name = "pm-nm-temp".to_string();
        assert!(owned.validar().is_err());
        owned.temp_name.clear();
        owned.fingerprint.clear();
        assert!(owned.validar().is_err());
    }

    #[test]
    fn registro_rechaza_roles_o_uuid_duplicados_en_memoria() {
        let mut reg = RegistroPropiedadNm::nuevo().con_perfil(rec_owned());
        let mut dup = rec_owned();
        dup.op_id = "c".repeat(32);
        reg.perfiles.push(dup);
        assert!(reg.validar().is_err());
        let mut reg2 = RegistroPropiedadNm::nuevo().con_perfil(rec_owned());
        let mut eth = rec_owned();
        eth.role = RolPerfilNm::Ethernet;
        eth.profile_type = "ethernet".to_string();
        eth.op_id = "d".repeat(32);
        reg2.perfiles.push(eth);
        assert!(reg2.validar().is_err());
    }

    #[test]
    fn evaluacion_distingue_propio_deriva_ajeno_legacy_ausente_desaparecido_e_indeterminado() {
        let rec = rec_owned();
        let obs = obs_de(&rec);
        let lista = vec![ConexionNm {
            uuid: rec.uuid.clone(),
            tipo: "wifi".to_string(),
            name: rec.name.clone(),
        }];
        assert!(matches!(
            evaluar_propiedad_nm(
                RolPerfilNm::Hotspot,
                Ok(Some(&rec)),
                Ok(Some(&obs)),
                Ok(&lista),
                "Proxy-Hotspot"
            ),
            ResultadoPropiedadNm::Propio(_)
        ));

        let mut cambiado = obs.clone();
        cambiado.name = "Otro-Nombre".to_string();
        match evaluar_propiedad_nm(
            RolPerfilNm::Hotspot,
            Ok(Some(&rec)),
            Ok(Some(&cambiado)),
            Ok(&lista),
            "Proxy-Hotspot",
        ) {
            ResultadoPropiedadNm::PropioConDeriva { motivos, .. } => {
                assert!(motivos.iter().any(|m| m.contains("nombre")));
            }
            otro => panic!("se esperaba deriva, obtenido {:?}", otro),
        }

        let mut props = props_hotspot();
        props.ssid = "Otro".to_string();
        let mut obs2 = obs.clone();
        obs2.properties = props;
        match evaluar_propiedad_nm(
            RolPerfilNm::Hotspot,
            Ok(Some(&rec)),
            Ok(Some(&obs2)),
            Ok(&lista),
            "Proxy-Hotspot",
        ) {
            ResultadoPropiedadNm::PropioConDeriva { motivos, .. } => {
                assert!(motivos.iter().any(|m| m.contains("propiedades")));
            }
            otro => panic!("se esperaba deriva de propiedades, obtenido {:?}", otro),
        }

        assert!(matches!(
            evaluar_propiedad_nm(
                RolPerfilNm::Hotspot,
                Ok(Some(&rec)),
                Ok(None),
                Ok(&lista),
                "Proxy-Hotspot"
            ),
            ResultadoPropiedadNm::Desaparecido
        ));

        match evaluar_propiedad_nm(
            RolPerfilNm::Hotspot,
            Ok(None),
            Ok(None),
            Ok(&lista),
            "Proxy-Hotspot",
        ) {
            ResultadoPropiedadNm::Legacy { uuid, .. } => assert_eq!(uuid, rec.uuid),
            otro => panic!("se esperaba legacy, obtenido {:?}", otro),
        }

        let vacia: Vec<ConexionNm> = Vec::new();
        assert_eq!(
            evaluar_propiedad_nm(
                RolPerfilNm::Hotspot,
                Ok(None),
                Ok(None),
                Ok(&vacia),
                "Proxy-Hotspot"
            ),
            ResultadoPropiedadNm::Ausente
        );
        assert!(matches!(
            evaluar_propiedad_nm(
                RolPerfilNm::Hotspot,
                Ok(None),
                Ok(None),
                Ok(&[ConexionNm {
                    uuid: uuid('4'),
                    tipo: "wifi".to_string(),
                    name: "Proxy-Hotspot".to_string()
                },
                ConexionNm {
                    uuid: uuid('5'),
                    tipo: "wifi".to_string(),
                    name: "Proxy-Hotspot".to_string()
                }]),
                "Proxy-Hotspot"
            ),
            ResultadoPropiedadNm::Indeterminado { .. }
        ));
        assert!(matches!(
            evaluar_propiedad_nm(
                RolPerfilNm::Hotspot,
                Err("corrupto".to_string()),
                Ok(None),
                Ok(&vacia),
                "Proxy-Hotspot"
            ),
            ResultadoPropiedadNm::Indeterminado { .. }
        ));
        assert!(matches!(
            evaluar_propiedad_nm(
                RolPerfilNm::Hotspot,
                Ok(None),
                Ok(None),
                Err("error nmcli".to_string()),
                "Proxy-Hotspot"
            ),
            ResultadoPropiedadNm::Indeterminado { .. }
        ));
    }

    #[test]
    fn huella_no_incluye_secretos_y_depende_de_propiedades() {
        let p = props_hotspot();
        let h1 = huella_propiedades(RolPerfilNm::Hotspot, &p);
        let mut p2 = p.clone();
        p2.ssid = "Otro".to_string();
        assert_ne!(h1, huella_propiedades(RolPerfilNm::Hotspot, &p2));
        let eth = PropiedadesGestionadas::default();
        let he = huella_propiedades(RolPerfilNm::Ethernet, &eth);
        assert_ne!(h1, he);
    }

    #[test]
    fn parser_terse_soporta_escapes_vacios_y_errores() {
        assert_eq!(
            parse_terse_fields(&format!("{}:wifi:Proxy\\:Hot", uuid('1'))).unwrap(),
            vec![uuid('1'), "wifi".to_string(), "Proxy:Hot".to_string()]
        );
        assert_eq!(
            parse_terse_fields(&format!("{}:802-11-wireless:a\\\\b", uuid('1'))).unwrap(),
            vec![uuid('1'), "802-11-wireless".to_string(), "a\\b".to_string()]
        );
        assert!(parse_terse_fields(&format!("{}:wifi:\\", uuid('1'))).is_err());
        assert_eq!(parse_valor_terse("").unwrap(), "");
        assert_eq!(parse_valor_terse("shared\n").unwrap(), "shared");
        assert_eq!(parse_valor_terse("a\\:b\n").unwrap(), "a:b");
        assert!(parse_valor_terse("a\nb\n").is_err());
    }

    #[test]
    fn parseo_listado_y_activas_distingue_tipos_y_rechaza_salida_invalida() {
        let texto = format!(
            "{}:802-11-wireless:Proxy\\:Hotspot\n{}:802-3-ethernet:Proxy-Ethernet\n",
            uuid('1'),
            uuid('2')
        );
        let lista = parse_listado_conexiones(&texto).unwrap();
        assert_eq!(lista.len(), 2);
        assert_eq!(lista[0].tipo, "wifi");
        assert_eq!(lista[0].name, "Proxy:Hotspot");
        assert_eq!(lista[1].tipo, "ethernet");
        assert!(parse_listado_conexiones("").unwrap().is_empty());
        assert!(parse_listado_conexiones("basura").is_err());
        assert!(parse_listado_conexiones(&format!("{}:wifi\n", uuid('1'))).is_err());
        assert!(parse_listado_conexiones("no-uuid:wifi:nombre\n").is_err());
        assert!(parse_listado_conexiones(&format!("{}:wifi:\n", uuid('1'))).is_err());

        let activas = format!("{}:Proxy-Hotspot:wlan0\n", uuid('1'));
        let a = parse_conexiones_activas(&activas).unwrap();
        assert_eq!(a[0].device, "wlan0");
        assert_eq!(a[0].name, "Proxy-Hotspot");
        assert!(parse_conexiones_activas("").unwrap().is_empty());
        assert!(parse_conexiones_activas(&format!("{}:x:wlan0:extra\n", uuid('1'))).is_err());
        assert!(parse_conexiones_activas("malo:x:wlan0\n").is_err());
    }

    #[test]
    fn nombre_temporal_es_reconocible() {
        let op = "a".repeat(32);
        let n = nombre_temporal(&op);
        assert!(n.starts_with(NM_TEMP_PREFIX));
        assert!(validar_perfil_nm(&n));
    }
}
