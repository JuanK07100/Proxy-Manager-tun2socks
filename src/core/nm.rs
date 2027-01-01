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
            otro => Err(format!(
                "rol de perfil NetworkManager desconocido: {}",
                otro
            )),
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
            otro => Err(format!(
                "estado de registro NetworkManager desconocido: {}",
                otro
            )),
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

pub fn validar_uuid_v4(s: &str) -> bool {
    if !validar_uuid(s) {
        return false;
    }
    let b = s.as_bytes();
    b[14] == b'4' && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

pub fn validar_op_id(s: &str) -> bool {
    (16..=64).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn validar_huella(s: &str) -> bool {
    s.len() == 64
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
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
                if !self.temp_name.starts_with(NM_TEMP_PREFIX)
                    || !validar_perfil_nm(&self.temp_name)
                    || self.temp_name == self.name
                    || self.temp_name.chars().any(|c| c.is_whitespace())
                {
                    return Err("nombre temporal invalido en registro creating".to_string());
                }
                if self.uuid.is_empty() && self.fingerprint.is_empty() {
                    // Registro creating legacy: se conserva para diagnostico manual.
                } else {
                    if !validar_uuid(&self.uuid) {
                        return Err("UUID invalido en registro creating".to_string());
                    }
                    if !validar_huella(&self.fingerprint) {
                        return Err("huella invalida en registro creating".to_string());
                    }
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

    pub fn es_creating_legacy(&self) -> bool {
        self.state == EstadoRegistroNm::Creating
            && self.uuid.is_empty()
            && self.fingerprint.is_empty()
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
    let schema = schema.ok_or_else(|| "falta schema en el registro NetworkManager".to_string())?;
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
                .ok_or_else(|| format!("falta {}.{} en el registro NetworkManager", rol_s, nombre))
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

pub fn motivos_deriva(rec: &RegistroPerfilNm, obs: &PerfilNmObservado) -> Vec<String> {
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
    Indeterminado {
        motivo: String,
    },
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

#[derive(Clone, PartialEq, Eq)]
pub struct SecretoWpa(String);

impl SecretoWpa {
    pub fn nuevo(valor: &str) -> Result<Self, String> {
        let bytes = valor.as_bytes();
        let hex64 = bytes.len() == 64 && bytes.iter().all(|b| b.is_ascii_hexdigit());
        let passphrase =
            (8..=63).contains(&bytes.len()) && bytes.iter().all(|b| (32..=126).contains(b));
        if !hex64 && !passphrase {
            return Err("Clave WPA invalida: se esperaba passphrase ASCII de 8 a 63 caracteres o clave hexadecimal de 64.".to_string());
        }
        Ok(Self(valor.to_string()))
    }
    pub fn exponer(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretoWpa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretoWpa(<redactado>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstadoPsk {
    Present,
    Absent,
    Indeterminate(String),
}

pub fn evaluar_estado_psk(estado: &EstadoPsk) -> Result<(), String> {
    match estado {
        EstadoPsk::Present => Ok(()),
        EstadoPsk::Absent => {
            Err("la PSK WPA no esta presente en el perfil; estado preparing conservado".to_string())
        }
        EstadoPsk::Indeterminate(motivo) => Err(format!(
            "no se pudo confirmar la PSK WPA en el perfil ({}); estado preparing conservado",
            motivo
        )),
    }
}

pub trait NmBackend {
    fn listar(&self) -> Result<Vec<ConexionNm>, String>;
    fn activas(&self) -> Result<Vec<ConexionActivaNm>, String>;
    fn campo(&self, uuid: &str, campo: &str) -> Result<String, String>;
    fn crear(
        &self,
        uuid: &str,
        args: &[String],
        secreto_wpa: Option<&SecretoWpa>,
    ) -> Result<(), String>;
    fn verificar_psk_establecida(&self, _uuid: &str) -> EstadoPsk {
        EstadoPsk::Indeterminate("backend sin verificacion de PSK".to_string())
    }
    fn configurar_psk_uuid(&self, _uuid: &str, _secreto: &SecretoWpa) -> Result<(), String> {
        Err("backend sin configuracion segura de PSK".to_string())
    }
    fn modificar_uuid(&self, uuid: &str, args: &[String]) -> Result<(), String>;
    fn activar_uuid(&self, uuid: &str, iface: Option<&str>, ask: bool) -> Result<(), String>;
    fn desactivar_uuid(&self, uuid: &str) -> Result<(), String>;
}

pub trait NmRegistry {
    fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String>;
    fn escribir(
        &self,
        nuevo: &RegistroPropiedadNm,
        esperado: Option<&RegistroPropiedadNm>,
    ) -> Result<(), String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstadoActivoNm {
    Activo { device: String },
    Inactivo,
}

pub fn estado_activo_uuid(backend: &dyn NmBackend, uuid: &str) -> Result<EstadoActivoNm, String> {
    if !validar_uuid(uuid) {
        return Err("UUID invalido para consultar estado activo".to_string());
    }
    let activas = backend.activas()?;
    let mut encontradas: Vec<&ConexionActivaNm> =
        activas.iter().filter(|a| a.uuid == uuid).collect();
    if encontradas.len() > 1 {
        return Err("varias conexiones activas con el mismo UUID".to_string());
    }
    match encontradas.pop() {
        Some(a) => Ok(EstadoActivoNm::Activo {
            device: a.device.clone(),
        }),
        None => Ok(EstadoActivoNm::Inactivo),
    }
}

pub fn leer_perfil_por_uuid(
    backend: &dyn NmBackend,
    uuid: &str,
) -> Result<Option<PerfilNmObservado>, String> {
    if !validar_uuid(uuid) {
        return Err("UUID invalido para consultar perfil".to_string());
    }
    let lista = backend.listar()?;
    let coincidencias: Vec<&ConexionNm> = lista.iter().filter(|c| c.uuid == uuid).collect();
    if coincidencias.len() > 1 {
        return Err("varias conexiones con el mismo UUID en NetworkManager".to_string());
    }
    let conexion = match coincidencias.first() {
        Some(c) => *c,
        None => return Ok(None),
    };
    let get = |campo: &str| -> Result<String, String> {
        backend
            .campo(uuid, campo)
            .map_err(|e| format!("no se pudo consultar {} de '{}': {}", campo, uuid, e))
    };
    let properties = PropiedadesGestionadas {
        interface: get("connection.interface-name")?,
        conn_type: conexion.tipo.clone(),
        autoconnect: get("connection.autoconnect")?,
        mode: get("802-11-wireless.mode")?,
        ssid: get("802-11-wireless.ssid")?,
        ipv4_method: get("ipv4.method")?,
        ipv4_addresses: get("ipv4.addresses")?,
        shared_dhcp_range: get("ipv4.shared-dhcp-range")?,
        ipv4_never_default: get("ipv4.never-default")?,
        ipv6_method: get("ipv6.method")?,
    };
    if conexion.name.is_empty() || properties.interface.is_empty() {
        return Err("perfil NetworkManager con identidad incompleta".to_string());
    }
    if !valid_iface(&properties.interface) {
        return Err("interfaz invalida en perfil NetworkManager".to_string());
    }
    Ok(Some(PerfilNmObservado {
        uuid: conexion.uuid.clone(),
        name: conexion.name.clone(),
        conn_type: conexion.tipo.clone(),
        properties,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspeccionPerfilNm {
    Propio(RegistroPerfilNm, PerfilNmObservado),
    PropioConDeriva(RegistroPerfilNm, PerfilNmObservado, Vec<String>),
    Pendiente(RegistroPerfilNm),
    Desaparecido(RegistroPerfilNm),
    Legacy {
        uuid: String,
        name: String,
    },
    AjenoNombre {
        uuid: String,
        tipo: String,
        motivo: String,
    },
    Ausente,
    Indeterminado {
        motivo: String,
    },
}

pub fn inspeccionar_perfil(
    backend: &dyn NmBackend,
    role: RolPerfilNm,
    nombre_deseado: &str,
    registro: Result<Option<RegistroPerfilNm>, String>,
) -> InspeccionPerfilNm {
    let rec = match registro {
        Err(e) => return InspeccionPerfilNm::Indeterminado { motivo: e },
        Ok(None) => None,
        Ok(Some(r)) => {
            if let Err(e) = r.validar() {
                return InspeccionPerfilNm::Indeterminado { motivo: e };
            }
            if r.role != role {
                return InspeccionPerfilNm::Indeterminado {
                    motivo: "el registro pertenece a otro rol".to_string(),
                };
            }
            Some(r)
        }
    };
    if let Some(rec) = rec {
        if matches!(
            rec.state,
            EstadoRegistroNm::Creating | EstadoRegistroNm::Preparing
        ) {
            return InspeccionPerfilNm::Pendiente(rec);
        }
        let obs = match leer_perfil_por_uuid(backend, &rec.uuid) {
            Err(e) => return InspeccionPerfilNm::Indeterminado { motivo: e },
            Ok(None) => return InspeccionPerfilNm::Desaparecido(rec),
            Ok(Some(o)) => o,
        };
        let motivos = motivos_deriva(&rec, &obs);
        if motivos.is_empty() {
            return InspeccionPerfilNm::Propio(rec, obs);
        }
        return InspeccionPerfilNm::PropioConDeriva(rec, obs, motivos);
    }
    let lista = match backend.listar() {
        Ok(l) => l,
        Err(e) => return InspeccionPerfilNm::Indeterminado { motivo: e },
    };
    let mut candidatos: Vec<&ConexionNm> =
        lista.iter().filter(|c| c.name == nombre_deseado).collect();
    candidatos.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    candidatos.dedup_by(|a, b| a.uuid == b.uuid);
    match candidatos.len() {
        0 => InspeccionPerfilNm::Ausente,
        1 => {
            let c = candidatos[0];
            if c.tipo == role.tipo_esperado() {
                InspeccionPerfilNm::Legacy {
                    uuid: c.uuid.clone(),
                    name: c.name.clone(),
                }
            } else {
                InspeccionPerfilNm::AjenoNombre {
                    uuid: c.uuid.clone(),
                    tipo: c.tipo.clone(),
                    motivo: format!(
                        "el perfil '{}' tiene tipo '{}' y no '{}'",
                        c.name,
                        c.tipo,
                        role.tipo_esperado()
                    ),
                }
            }
        }
        _ => InspeccionPerfilNm::Indeterminado {
            motivo: "varios perfiles coinciden con el nombre esperado".to_string(),
        },
    }
}

#[derive(Debug, Clone)]
pub struct SolicitudPerfil {
    pub role: RolPerfilNm,
    pub name: String,
    pub interface: String,
    pub properties: PropiedadesGestionadas,
    pub add_args: Vec<String>,
    pub modify_args: Vec<String>,
}

pub const NM_TEMP_PLACEHOLDER: &str = "__PM_NM_TEMP_NAME__";

impl SolicitudPerfil {
    pub fn validar(&self) -> Result<(), String> {
        if !validar_perfil_nm(&self.name) {
            return Err("nombre de perfil deseado invalido".to_string());
        }
        if !valid_iface(&self.interface) {
            return Err("interfaz de perfil deseada invalida".to_string());
        }
        if self.properties.interface != self.interface {
            return Err("propiedades deseadas no coinciden con la interfaz".to_string());
        }
        if self.properties.conn_type != self.role.tipo_esperado() {
            return Err("propiedades deseadas no coinciden con el tipo de rol".to_string());
        }
        if !self.add_args.iter().any(|a| a == NM_TEMP_PLACEHOLDER) {
            return Err("argumentos de creacion sin nombre temporal".to_string());
        }
        if self.modify_args.is_empty() {
            return Err("argumentos de modificacion vacios".to_string());
        }
        let prohibidos = [
            "wifi-sec.psk",
            "802-11-wireless-security.psk",
            "wifi.psk",
            "wifi-sec.psk-flags",
        ];
        if self
            .add_args
            .iter()
            .chain(self.modify_args.iter())
            .any(|a| prohibidos.iter().any(|p| a == p))
        {
            return Err("los argumentos de perfil no deben contener la clave WPA".to_string());
        }
        Ok(())
    }

    pub fn huella_deseada(&self) -> String {
        huella_propiedades(self.role, &self.properties)
    }

    pub fn verificar_observado(&self, obs: &PerfilNmObservado) -> Result<(), String> {
        if obs.name != self.name {
            return Err(format!(
                "perfil resultante con nombre '{}' (esperado '{}')",
                obs.name, self.name
            ));
        }
        if obs.conn_type != self.role.tipo_esperado() {
            return Err("tipo de perfil resultante incorrecto".to_string());
        }
        if obs.properties.interface != self.interface {
            return Err("interfaz del perfil resultante incorrecta".to_string());
        }
        if huella_propiedades(self.role, &obs.properties) != self.huella_deseada() {
            return Err(
                "propiedades del perfil resultante no coinciden con la solicitud".to_string(),
            );
        }
        Ok(())
    }
}

fn args_con_nombre_temporal(args: &[String], temp_name: &str) -> Vec<String> {
    args.iter()
        .map(|a| {
            if a == NM_TEMP_PLACEHOLDER {
                temp_name.to_string()
            } else {
                a.clone()
            }
        })
        .collect()
}

fn registro_con_perfil(actual: &RegistroPropiedadNm, rec: RegistroPerfilNm) -> RegistroPropiedadNm {
    actual.con_perfil(rec)
}

fn rec_owned_desde(
    solicitud: &SolicitudPerfil,
    uuid: &str,
    op_id: &str,
    obs: &PerfilNmObservado,
) -> RegistroPerfilNm {
    RegistroPerfilNm {
        state: EstadoRegistroNm::Owned,
        role: solicitud.role,
        op_id: op_id.to_string(),
        uuid: uuid.to_string(),
        name: solicitud.name.clone(),
        temp_name: String::new(),
        profile_type: solicitud.role.tipo_esperado().to_string(),
        interface: solicitud.interface.clone(),
        fingerprint: huella_propiedades(solicitud.role, &obs.properties),
    }
}

pub fn crear_perfil_gestionado(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
    op_id: &str,
    uuid_previsto: &str,
) -> Result<RegistroPerfilNm, String> {
    crear_perfil_gestionado_con_secreto(backend, store, solicitud, None, op_id, uuid_previsto)
}

pub fn crear_perfil_gestionado_con_secreto(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
    secreto_wpa: Option<&SecretoWpa>,
    op_id: &str,
    uuid_previsto: &str,
) -> Result<RegistroPerfilNm, String> {
    solicitud.validar()?;
    if !validar_op_id(op_id) {
        return Err("op_id invalido para crear perfil".to_string());
    }
    if !validar_uuid(uuid_previsto) {
        return Err("UUID previsto invalido para crear perfil".to_string());
    }
    let reg_actual = store.leer()?;
    if let Some(previo) = reg_actual.as_ref().and_then(|r| r.obtener(solicitud.role)) {
        return Err(format!(
            "ya existe un registro NetworkManager para el rol {} en estado {}",
            solicitud.role.como_texto(),
            previo.state.como_texto()
        ));
    }
    if let Some(previo) = reg_actual.as_ref().and_then(|r| {
        r.perfiles
            .iter()
            .find(|p| !p.uuid.is_empty() && p.uuid == uuid_previsto)
    }) {
        return Err(format!(
            "el UUID previsto {} ya esta registrado para el rol {}",
            uuid_previsto,
            previo.role.como_texto()
        ));
    }
    let temp_name = nombre_temporal(op_id);
    let lista = backend.listar()?;
    if lista
        .iter()
        .any(|c| c.name == solicitud.name || c.name == temp_name)
    {
        return Err(format!(
            "conflicto de nombre: ya existe un perfil NetworkManager llamado '{}' o '{}'; no se modifica",
            solicitud.name, temp_name
        ));
    }
    if lista.iter().any(|c| c.uuid == uuid_previsto) {
        return Err(format!(
            "conflicto de UUID: ya existe un perfil NetworkManager con UUID {}; no se modifica",
            uuid_previsto
        ));
    }
    let base = reg_actual
        .clone()
        .unwrap_or_else(RegistroPropiedadNm::nuevo);
    let rec_creating = RegistroPerfilNm {
        state: EstadoRegistroNm::Creating,
        role: solicitud.role,
        op_id: op_id.to_string(),
        uuid: uuid_previsto.to_string(),
        name: solicitud.name.clone(),
        temp_name: temp_name.clone(),
        profile_type: solicitud.role.tipo_esperado().to_string(),
        interface: solicitud.interface.clone(),
        fingerprint: solicitud.huella_deseada(),
    };
    rec_creating.validar()?;
    let reg_creating = registro_con_perfil(&base, rec_creating.clone());
    store.escribir(&reg_creating, reg_actual.as_ref())?;

    let args = args_con_nombre_temporal(&solicitud.add_args, &temp_name);
    backend
        .crear(uuid_previsto, &args, secreto_wpa)
        .map_err(|e| {
            format!(
                "no se pudo crear el perfil con UUID {}; se conserva estado creating pendiente: {}",
                uuid_previsto, e
            )
        })?;

    let obs_creado = leer_perfil_por_uuid(backend, uuid_previsto)
        .map_err(|e| {
            format!(
                "no se pudo confirmar la creacion por UUID; estado creating conservado: {}",
                e
            )
        })?
        .ok_or_else(|| {
            format!(
                "el perfil no aparece por UUID {} tras la creacion; estado creating conservado",
                uuid_previsto
            )
        })?;
    verificar_creado_creating(&rec_creating, &obs_creado).map_err(|e| {
        format!(
            "perfil creado no verificado por UUID ({}); estado creating conservado",
            e
        )
    })?;

    let rec_preparing = RegistroPerfilNm {
        state: EstadoRegistroNm::Preparing,
        ..rec_creating.clone()
    };
    rec_preparing.validar()?;
    let reg_preparing = registro_con_perfil(&reg_creating, rec_preparing.clone());
    store.escribir(&reg_preparing, Some(&reg_creating))?;

    backend
        .modificar_uuid(uuid_previsto, &solicitud.modify_args)
        .map_err(|e| {
            format!(
                "no se pudo configurar el perfil por UUID; estado preparing conservado: {}",
                e
            )
        })?;
    let obs = leer_perfil_por_uuid(backend, uuid_previsto)
        .map_err(|e| {
            format!(
                "no se pudo verificar el perfil por UUID; estado preparing conservado: {}",
                e
            )
        })?
        .ok_or_else(|| {
            "perfil desaparecio tras crearlo; estado preparing conservado".to_string()
        })?;
    solicitud.verificar_observado(&obs).map_err(|e| {
        format!(
            "perfil creado no verificado ({}); estado preparing conservado",
            e
        )
    })?;
    if solicitud.role == RolPerfilNm::Hotspot {
        evaluar_estado_psk(&backend.verificar_psk_establecida(uuid_previsto))?;
    }
    let rec_owned = rec_owned_desde(solicitud, uuid_previsto, op_id, &obs);
    let reg_owned = registro_con_perfil(&reg_preparing, rec_owned.clone());
    store.escribir(&reg_owned, Some(&reg_preparing))?;
    Ok(rec_owned)
}

fn verificar_identidad_base_nm(
    rec: &RegistroPerfilNm,
    obs: &PerfilNmObservado,
) -> Result<(), String> {
    if obs.uuid != rec.uuid {
        return Err(format!(
            "UUID observado '{}' distinto del registrado '{}'",
            obs.uuid, rec.uuid
        ));
    }
    let tipo_obs = normalizar_tipo_nm(&obs.conn_type);
    if tipo_obs != rec.profile_type {
        return Err(format!(
            "tipo observado '{}' distinto del esperado '{}'",
            tipo_obs, rec.profile_type
        ));
    }
    if obs.properties.interface != rec.interface {
        return Err(format!(
            "interfaz observada '{}' distinta de la esperada '{}'",
            obs.properties.interface, rec.interface
        ));
    }
    if !rec.fingerprint.is_empty() {
        let huella = huella_propiedades(rec.role, &obs.properties);
        if huella != rec.fingerprint {
            return Err(
                "propiedades administradas no coinciden con la huella registrada".to_string(),
            );
        }
    }
    Ok(())
}

fn verificar_creado_creating(
    rec: &RegistroPerfilNm,
    obs: &PerfilNmObservado,
) -> Result<(), String> {
    if rec.state != EstadoRegistroNm::Creating {
        return Err("el registro no esta en estado creating".to_string());
    }
    if rec.uuid.is_empty() || rec.fingerprint.is_empty() {
        return Err("registro creating legacy sin UUID o huella verificable".to_string());
    }
    if obs.name != rec.temp_name {
        return Err(format!(
            "nombre observado '{}' distinto del nombre temporal '{}'",
            obs.name, rec.temp_name
        ));
    }
    verificar_identidad_base_nm(rec, obs)
}

fn verificar_preparing_observado(
    rec: &RegistroPerfilNm,
    obs: &PerfilNmObservado,
) -> Result<(), String> {
    if rec.state != EstadoRegistroNm::Preparing {
        return Err("el registro no esta en estado preparing".to_string());
    }
    if rec.uuid.is_empty() {
        return Err("registro preparing sin UUID".to_string());
    }
    let nombre_ok = if rec.temp_name.is_empty() {
        obs.name == rec.name
    } else {
        obs.name == rec.temp_name || obs.name == rec.name
    };
    if !nombre_ok {
        return Err(format!(
            "nombre observado '{}' distinto del esperado '{}' o '{}'",
            obs.name, rec.temp_name, rec.name
        ));
    }
    verificar_identidad_base_nm(rec, obs)
}

pub fn reparar_perfil_gestionado(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
    confirmar_deriva: bool,
) -> Result<RegistroPerfilNm, String> {
    solicitud.validar()?;
    let reg_actual = store.leer()?;
    let reg = reg_actual
        .as_ref()
        .ok_or_else(|| "no existe registro de propiedad".to_string())?;
    let rec = reg.obtener(solicitud.role).cloned().ok_or_else(|| {
        format!(
            "no existe registro de propiedad para {}",
            solicitud.role.como_texto()
        )
    })?;
    rec.validar()?;
    match rec.state {
        EstadoRegistroNm::Creating | EstadoRegistroNm::Preparing => {
            return Err(format!(
            "el perfil tiene una operacion pendiente ({}); use la recuperacion antes de reparar",
            rec.state.como_texto()
        ))
        }
        EstadoRegistroNm::Owned => {}
    }
    let obs = leer_perfil_por_uuid(backend, &rec.uuid)
        .map_err(|e| format!("no se pudo consultar el perfil registrado: {}", e))?;
    let obs = obs.ok_or_else(|| {
        format!(
            "el UUID registrado {} no existe en NetworkManager; registro conservado",
            rec.uuid
        )
    })?;
    let motivos = motivos_deriva(&rec, &obs);
    if !motivos.is_empty() && !confirmar_deriva {
        return Err(format!(
            "el perfil {} con UUID {} presenta deriva externa ({}); reparacion explicita requerida",
            rec.name,
            rec.uuid,
            motivos.join("; ")
        ));
    }
    backend
        .modificar_uuid(&rec.uuid, &solicitud.modify_args)
        .map_err(|e| format!("no se pudo modificar el perfil verificado por UUID: {}", e))?;
    let obs2 = leer_perfil_por_uuid(backend, &rec.uuid)
        .map_err(|e| format!("no se pudo verificar el perfil tras reparar: {}", e))?
        .ok_or_else(|| "perfil desaparecio tras reparar; registro conservado".to_string())?;
    solicitud
        .verificar_observado(&obs2)
        .map_err(|e| format!("perfil reparado no verificado ({}); registro conservado", e))?;
    if solicitud.role == RolPerfilNm::Hotspot {
        evaluar_estado_psk(&backend.verificar_psk_establecida(&rec.uuid))?;
    }
    let nuevo_rec = rec_owned_desde(solicitud, &rec.uuid, &rec.op_id, &obs2);
    let reg_nuevo = registro_con_perfil(reg, nuevo_rec.clone());
    store.escribir(&reg_nuevo, reg_actual.as_ref())?;
    Ok(nuevo_rec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdopcionLegacy {
    pub uuid: String,
    pub role: RolPerfilNm,
    pub name: String,
    pub profile_type: String,
    pub interface: String,
    pub observado: PerfilNmObservado,
}

pub fn preparar_adopcion_legacy(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
) -> Result<AdopcionLegacy, String> {
    solicitud.validar()?;
    let reg = store.leer()?;
    if let Some(reg) = reg.as_ref() {
        if reg.obtener(solicitud.role).is_some() {
            return Err(format!(
                "ya existe un registro de propiedad para {}",
                solicitud.role.como_texto()
            ));
        }
    }
    let lista = backend.listar()?;
    let mut cands: Vec<&ConexionNm> = lista.iter().filter(|c| c.name == solicitud.name).collect();
    cands.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    cands.dedup_by(|a, b| a.uuid == b.uuid);
    if cands.len() != 1 {
        return Err(format!(
            "se requiere exactamente un perfil legacy con nombre '{}' (encontrados {})",
            solicitud.name,
            cands.len()
        ));
    }
    let cand = cands[0];
    if cand.tipo != solicitud.role.tipo_esperado() {
        return Err(format!(
            "el perfil '{}' tiene tipo '{}' y no '{}'",
            cand.name,
            cand.tipo,
            solicitud.role.tipo_esperado()
        ));
    }
    let obs = leer_perfil_por_uuid(backend, &cand.uuid)?
        .ok_or_else(|| "el perfil candidato desaparecio durante la consulta".to_string())?;
    solicitud
        .verificar_observado(&obs)
        .map_err(|e| format!("el perfil no es valido para adopcion sin reparacion: {}", e))?;
    Ok(AdopcionLegacy {
        uuid: cand.uuid.clone(),
        role: solicitud.role,
        name: obs.name.clone(),
        profile_type: obs.conn_type.clone(),
        interface: obs.properties.interface.clone(),
        observado: obs,
    })
}

pub fn adoptar_perfil_legacy(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
    uuid_esperado: &str,
    op_id: &str,
    confirmado: bool,
) -> Result<RegistroPerfilNm, String> {
    if !confirmado {
        return Err("la adopcion requiere confirmacion explicita del usuario".to_string());
    }
    if !validar_uuid(uuid_esperado) {
        return Err("UUID invalido para adopcion".to_string());
    }
    if !validar_op_id(op_id) {
        return Err("op_id invalido para adopcion".to_string());
    }
    let reg_actual = store.leer()?;
    let cand = preparar_adopcion_legacy(backend, store, solicitud)?;
    if cand.uuid != uuid_esperado {
        return Err(format!(
            "el UUID del perfil cambio entre visualizacion y confirmacion (esperado {}, actual {})",
            uuid_esperado, cand.uuid
        ));
    }
    let obs2 = leer_perfil_por_uuid(backend, uuid_esperado)?
        .ok_or_else(|| "el perfil desaparecio antes de registrar la adopcion".to_string())?;
    if obs2.uuid != uuid_esperado {
        return Err("UUID del perfil cambio antes de registrar la adopcion".to_string());
    }
    solicitud
        .verificar_observado(&obs2)
        .map_err(|e| format!("el perfil cambio antes de registrar la adopcion: {}", e))?;
    if motivos_deriva(
        &rec_owned_desde(solicitud, uuid_esperado, op_id, &obs2),
        &cand.observado,
    )
    .iter()
    .any(|m| m.contains("propiedades") || m.contains("nombre") || m.contains("interfaz"))
    {
        return Err("el perfil cambio entre la primera y la segunda verificacion".to_string());
    }
    if solicitud.role == RolPerfilNm::Hotspot {
        evaluar_estado_psk(&backend.verificar_psk_establecida(uuid_esperado))?;
    }
    let rec = rec_owned_desde(solicitud, uuid_esperado, op_id, &obs2);
    rec.validar()?;
    let base = reg_actual
        .clone()
        .unwrap_or_else(RegistroPropiedadNm::nuevo);
    let nuevo = base.con_perfil(rec.clone());
    store.escribir(&nuevo, reg_actual.as_ref())?;
    Ok(rec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecuperacionNm {
    SinPendiente,
    CreatingSinPerfilLimpiado,
    CreatingAPreparing(RegistroPerfilNm),
    Completado(RegistroPerfilNm),
}

pub fn recuperar_perfil_pendiente(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
) -> Result<RecuperacionNm, String> {
    recuperar_perfil_pendiente_con_secreto(backend, store, solicitud, None)
}

pub fn recuperar_perfil_pendiente_con_secreto(
    backend: &dyn NmBackend,
    store: &dyn NmRegistry,
    solicitud: &SolicitudPerfil,
    secreto_wpa: Option<&SecretoWpa>,
) -> Result<RecuperacionNm, String> {
    solicitud.validar()?;
    let reg_actual = store.leer()?;
    let reg = match reg_actual.as_ref() {
        Some(r) => r,
        None => return Ok(RecuperacionNm::SinPendiente),
    };
    let rec = match reg.obtener(solicitud.role) {
        Some(r) => r.clone(),
        None => return Ok(RecuperacionNm::SinPendiente),
    };
    rec.validar()?;
    match rec.state {
        EstadoRegistroNm::Owned => Ok(RecuperacionNm::SinPendiente),
        EstadoRegistroNm::Creating => {
            if rec.es_creating_legacy() {
                return Err(
                    "registro creating legacy sin UUID; conservado para diagnostico y recuperacion manual; no se busca el perfil por nombre"
                        .to_string(),
                );
            }
            let obs = match leer_perfil_por_uuid(backend, &rec.uuid) {
                Err(e) => {
                    return Err(format!(
                        "no se pudo consultar el UUID creating {}: {}; registro conservado",
                        rec.uuid, e
                    ))
                }
                Ok(None) => {
                    let reg_sin = reg.sin_perfil(solicitud.role);
                    store.escribir(&reg_sin, reg_actual.as_ref()).map_err(|e| {
                        format!(
                            "ausencia de UUID {} confirmada, pero no se pudo limpiar el registro creating: {}",
                            rec.uuid, e
                        )
                    })?;
                    return Ok(RecuperacionNm::CreatingSinPerfilLimpiado);
                }
                Ok(Some(o)) => o,
            };
            verificar_creado_creating(&rec, &obs).map_err(|e| {
                format!(
                    "perfil con UUID {} no verificado ({}); registro creating conservado",
                    rec.uuid, e
                )
            })?;
            let prep = RegistroPerfilNm {
                state: EstadoRegistroNm::Preparing,
                ..rec.clone()
            };
            prep.validar()?;
            let reg_prep = registro_con_perfil(reg, prep.clone());
            store
                .escribir(&reg_prep, reg_actual.as_ref())
                .map_err(|e| {
                    format!(
                        "no se pudo persistir la transicion creating a preparing: {}",
                        e
                    )
                })?;
            Ok(RecuperacionNm::CreatingAPreparing(prep))
        }
        EstadoRegistroNm::Preparing => {
            if rec.uuid.is_empty() {
                return Err("registro preparing sin UUID; registro conservado".to_string());
            }
            let obs_previo = match leer_perfil_por_uuid(backend, &rec.uuid) {
                Err(e) => {
                    return Err(format!(
                        "no se pudo consultar UUID preparing {}: {}; registro conservado",
                        rec.uuid, e
                    ))
                }
                Ok(None) => {
                    return Err(
                        "UUID registrado en preparing no existe; registro conservado sin buscar por nombre"
                            .to_string(),
                    )
                }
                Ok(Some(o)) => o,
            };
            verificar_preparing_observado(&rec, &obs_previo).map_err(|e| {
                format!(
                    "perfil preparing con UUID {} no verificado ({}); registro conservado",
                    rec.uuid, e
                )
            })?;
            backend
                .modificar_uuid(&rec.uuid, &solicitud.modify_args)
                .map_err(|e| format!("no se pudo completar preparing por UUID: {}", e))?;
            let obs2 = leer_perfil_por_uuid(backend, &rec.uuid)
                .map_err(|e| format!("no se pudo verificar preparing tras modificar: {}", e))?
                .ok_or_else(|| "perfil desaparecio completando preparing".to_string())?;
            solicitud.verificar_observado(&obs2).map_err(|e| {
                format!(
                    "verificacion preparing fallida ({}); registro conservado",
                    e
                )
            })?;
            if solicitud.role == RolPerfilNm::Hotspot {
                let mut estado = backend.verificar_psk_establecida(&rec.uuid);
                if matches!(estado, EstadoPsk::Absent) {
                    if let Some(secreto) = secreto_wpa {
                        backend
                            .configurar_psk_uuid(&rec.uuid, secreto)
                            .map_err(|e| {
                                format!(
                                    "no se pudo configurar PSK por UUID; estado preparing conservado: {}",
                                    e
                                )
                            })?;
                        estado = backend.verificar_psk_establecida(&rec.uuid);
                    }
                }
                evaluar_estado_psk(&estado)?;
            }
            let owned = rec_owned_desde(solicitud, &rec.uuid, &rec.op_id, &obs2);
            let reg_owned = registro_con_perfil(reg, owned.clone());
            store
                .escribir(&reg_owned, reg_actual.as_ref())
                .map_err(|e| {
                    format!(
                        "no se pudo persistir preparing a owned; estado preparing conservado: {}",
                        e
                    )
                })?;
            Ok(RecuperacionNm::Completado(owned))
        }
    }
}

pub fn verificar_owned_para_operacion(
    backend: &dyn NmBackend,
    registro: Result<Option<RegistroPerfilNm>, String>,
    role: RolPerfilNm,
) -> Result<(RegistroPerfilNm, PerfilNmObservado), String> {
    let rec = registro?
        .ok_or_else(|| format!("no existe registro de propiedad para {}", role.como_texto()))?;
    rec.validar()?;
    if rec.role != role {
        return Err("el registro de propiedad corresponde a otro rol".to_string());
    }
    if rec.state != EstadoRegistroNm::Owned {
        return Err(format!(
            "el registro esta en estado pendiente {}; recuperacion requerida",
            rec.state.como_texto()
        ));
    }
    let obs = leer_perfil_por_uuid(backend, &rec.uuid)?
        .ok_or_else(|| format!("el UUID registrado {} no existe", rec.uuid))?;
    let motivos = motivos_deriva(&rec, &obs);
    if !motivos.is_empty() {
        return Err(format!(
            "perfil propio modificado externamente: {}",
            motivos.join("; ")
        ));
    }
    Ok((rec, obs))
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
        assert_eq!(
            EstadoRegistroNm::parse("creating"),
            Ok(EstadoRegistroNm::Creating)
        );
        assert_eq!(
            EstadoRegistroNm::parse("preparing"),
            Ok(EstadoRegistroNm::Preparing)
        );
        assert_eq!(
            EstadoRegistroNm::parse("owned"),
            Ok(EstadoRegistroNm::Owned)
        );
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
        assert!(
            parse_registro_propiedad_nm(&format!("{}hotspot.uuid={}\n", texto, uuid('3'))).is_err()
        );
        assert!(parse_registro_propiedad_nm(&format!("{}extra=1\n", texto)).is_err());
        assert!(parse_registro_propiedad_nm(&format!("{}hotspot.extra=1\n", texto)).is_err());
        assert!(parse_registro_propiedad_nm(&texto.replace("op_id=", "op_id=ZZ")).is_err());
        assert!(parse_registro_propiedad_nm(&format!("{}hotspot.state=owned\n", texto)).is_err());
    }

    #[test]
    fn registro_creating_y_preparing_validan_campos() {
        let mut rec = rec_owned();
        rec.state = EstadoRegistroNm::Creating;
        rec.temp_name = format!("{}{}", NM_TEMP_PREFIX, rec.op_id);
        assert!(rec.validar().is_ok());
        assert!(!rec.es_creating_legacy());
        let mut legacy = rec.clone();
        legacy.uuid.clear();
        legacy.fingerprint.clear();
        assert!(legacy.validar().is_ok());
        assert!(legacy.es_creating_legacy());
        let mut medio = rec.clone();
        medio.fingerprint.clear();
        assert!(medio.validar().is_err());
        let mut medio2 = rec.clone();
        medio2.uuid.clear();
        assert!(medio2.validar().is_err());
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
                Ok(&[
                    ConexionNm {
                        uuid: uuid('4'),
                        tipo: "wifi".to_string(),
                        name: "Proxy-Hotspot".to_string()
                    },
                    ConexionNm {
                        uuid: uuid('5'),
                        tipo: "wifi".to_string(),
                        name: "Proxy-Hotspot".to_string()
                    }
                ]),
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

    #[derive(Default)]
    struct MockNm {
        lista: std::sync::Mutex<Vec<ConexionNm>>,
        activas: std::sync::Mutex<Vec<ConexionActivaNm>>,
        campos: std::sync::Mutex<std::collections::HashMap<String, String>>,
        campos_por_uuid: std::sync::Mutex<
            std::collections::HashMap<String, std::collections::HashMap<String, String>>,
        >,
        llamadas: std::sync::Mutex<Vec<String>>,
        fallo_listar: std::sync::Mutex<bool>,
        fallo_crear_sin_efecto: std::sync::Mutex<Option<String>>,
        respuesta_perdida_crear: std::sync::Mutex<Option<String>>,
        estado_psk: std::sync::Mutex<Option<EstadoPsk>>,
        psk_por_uuid: std::sync::Mutex<std::collections::HashMap<String, EstadoPsk>>,
        resultado_configurar_psk: std::sync::Mutex<Option<EstadoPsk>>,
        fallo_configurar_psk: std::sync::Mutex<Option<String>>,
    }

    fn nombre_campo_nm(
        key: &str,
        valor: &str,
        props: &mut std::collections::HashMap<String, String>,
    ) {
        let campo = match key {
            "ifname" | "connection.interface-name" => "connection.interface-name",
            "autoconnect" | "connection.autoconnect" => "connection.autoconnect",
            "ssid" | "802-11-wireless.ssid" => "802-11-wireless.ssid",
            "802-11-wireless.mode" | "wifi.mode" => "802-11-wireless.mode",
            "ipv4.method" => "ipv4.method",
            "ipv4.addresses" => "ipv4.addresses",
            "ipv4.shared-dhcp-range" => "ipv4.shared-dhcp-range",
            "ipv4.never-default" => "ipv4.never-default",
            "ipv6.method" => "ipv6.method",
            _ => return,
        };
        props.insert(campo.to_string(), valor.to_string());
    }

    impl NmBackend for MockNm {
        fn listar(&self) -> Result<Vec<ConexionNm>, String> {
            if *self.fallo_listar.lock().unwrap() {
                return Err("error simulado".to_string());
            }
            Ok(self.lista.lock().unwrap().clone())
        }
        fn activas(&self) -> Result<Vec<ConexionActivaNm>, String> {
            Ok(self.activas.lock().unwrap().clone())
        }
        fn campo(&self, uuid: &str, campo: &str) -> Result<String, String> {
            if let Some(props) = self.campos_por_uuid.lock().unwrap().get(uuid) {
                if let Some(v) = props.get(campo) {
                    return Ok(v.clone());
                }
            }
            Ok(self
                .campos
                .lock()
                .unwrap()
                .get(campo)
                .cloned()
                .unwrap_or_default())
        }
        fn crear(
            &self,
            uuid: &str,
            args: &[String],
            secreto_wpa: Option<&SecretoWpa>,
        ) -> Result<(), String> {
            self.llamadas.lock().unwrap().push(format!(
                "crear uuid={} secreto={} {:?}",
                uuid,
                if secreto_wpa.is_some() { "si" } else { "no" },
                args
            ));
            if let Some(e) = self.fallo_crear_sin_efecto.lock().unwrap().clone() {
                return Err(e);
            }
            let mut tipo = String::new();
            let mut nombre = String::new();
            let mut props = std::collections::HashMap::new();
            let mut i = 0;
            while i + 1 < args.len() {
                let k = args[i].as_str();
                let v = args[i + 1].as_str();
                match k {
                    "type" => tipo = v.to_string(),
                    "con-name" => nombre = v.to_string(),
                    _ => nombre_campo_nm(k, v, &mut props),
                }
                i += 2;
            }
            self.campos_por_uuid
                .lock()
                .unwrap()
                .insert(uuid.to_string(), props);
            self.lista.lock().unwrap().push(ConexionNm {
                uuid: uuid.to_string(),
                tipo: normalizar_tipo_nm(&tipo),
                name: nombre,
            });
            if let Some(e) = self.respuesta_perdida_crear.lock().unwrap().clone() {
                return Err(e);
            }
            Ok(())
        }
        fn modificar_uuid(&self, uuid: &str, args: &[String]) -> Result<(), String> {
            self.llamadas
                .lock()
                .unwrap()
                .push(format!("modificar {} {:?}", uuid, args));
            if let Some(pos) = args.iter().position(|a| a == "connection.id") {
                if let Some(nombre) = args.get(pos + 1) {
                    for c in self.lista.lock().unwrap().iter_mut() {
                        if c.uuid == uuid {
                            c.name = nombre.clone();
                        }
                    }
                }
            }
            Ok(())
        }
        fn verificar_psk_establecida(&self, uuid: &str) -> EstadoPsk {
            self.llamadas
                .lock()
                .unwrap()
                .push(format!("verificar_psk {}", uuid));
            if let Some(e) = self.psk_por_uuid.lock().unwrap().get(uuid).cloned() {
                return e;
            }
            self.estado_psk
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| EstadoPsk::Indeterminate("mock sin estado psk".into()))
        }
        fn configurar_psk_uuid(&self, uuid: &str, secreto: &SecretoWpa) -> Result<(), String> {
            self.llamadas.lock().unwrap().push(format!(
                "configurar_psk uuid={} secreto_presente={}",
                uuid,
                if secreto.exponer().is_empty() {
                    "no"
                } else {
                    "si"
                }
            ));
            if let Some(e) = self.fallo_configurar_psk.lock().unwrap().clone() {
                return Err(e);
            }
            let estado = self
                .resultado_configurar_psk
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(EstadoPsk::Present);
            self.psk_por_uuid
                .lock()
                .unwrap()
                .insert(uuid.to_string(), estado);
            Ok(())
        }
        fn activar_uuid(&self, uuid: &str, iface: Option<&str>, ask: bool) -> Result<(), String> {
            self.llamadas
                .lock()
                .unwrap()
                .push(format!("activar {} {:?} {}", uuid, iface, ask));
            Ok(())
        }
        fn desactivar_uuid(&self, uuid: &str) -> Result<(), String> {
            self.llamadas
                .lock()
                .unwrap()
                .push(format!("desactivar {}", uuid));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemStore {
        reg: std::sync::Mutex<Option<RegistroPropiedadNm>>,
    }

    impl NmRegistry for MemStore {
        fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
            Ok(self.reg.lock().unwrap().clone())
        }
        fn escribir(
            &self,
            nuevo: &RegistroPropiedadNm,
            esperado: Option<&RegistroPropiedadNm>,
        ) -> Result<(), String> {
            let mut g = self.reg.lock().unwrap();
            if g.as_ref() != esperado {
                return Err("cambio concurrente".to_string());
            }
            *g = Some(nuevo.clone());
            Ok(())
        }
    }

    fn mock_con_hotspot(rec: &RegistroPerfilNm, p: &PropiedadesGestionadas) -> MockNm {
        let m = MockNm::default();
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: rec.uuid.clone(),
            tipo: "wifi".to_string(),
            name: rec.name.clone(),
        });
        let mut c = m.campos.lock().unwrap();
        c.insert("connection.interface-name".into(), p.interface.clone());
        c.insert("connection.autoconnect".into(), p.autoconnect.clone());
        c.insert("802-11-wireless.mode".into(), p.mode.clone());
        c.insert("802-11-wireless.ssid".into(), p.ssid.clone());
        c.insert("ipv4.method".into(), p.ipv4_method.clone());
        c.insert("ipv4.addresses".into(), p.ipv4_addresses.clone());
        c.insert("ipv4.shared-dhcp-range".into(), p.shared_dhcp_range.clone());
        c.insert("ipv4.never-default".into(), p.ipv4_never_default.clone());
        c.insert("ipv6.method".into(), p.ipv6_method.clone());
        drop(c);
        m
    }

    #[test]
    fn adaptador_inspecciona_propio_deriva_legacy_y_errores() {
        let rec = rec_owned();
        let p = props_hotspot();
        let m = mock_con_hotspot(&rec, &p);
        assert!(matches!(
            inspeccionar_perfil(
                &m,
                RolPerfilNm::Hotspot,
                "Proxy-Hotspot",
                Ok(Some(rec.clone()))
            ),
            InspeccionPerfilNm::Propio(_, _)
        ));
        let mut mal = p.clone();
        mal.ssid = "Otro".into();
        let m2 = mock_con_hotspot(&rec, &mal);
        assert!(matches!(
            inspeccionar_perfil(
                &m2,
                RolPerfilNm::Hotspot,
                "Proxy-Hotspot",
                Ok(Some(rec.clone()))
            ),
            InspeccionPerfilNm::PropioConDeriva(_, _, _)
        ));
        let m3 = mock_con_hotspot(&rec, &p);
        m3.lista.lock().unwrap().clear();
        assert!(matches!(
            inspeccionar_perfil(
                &m3,
                RolPerfilNm::Hotspot,
                "Proxy-Hotspot",
                Ok(Some(rec.clone()))
            ),
            InspeccionPerfilNm::Desaparecido(_)
        ));
        assert!(matches!(
            inspeccionar_perfil(&m, RolPerfilNm::Hotspot, "Proxy-Hotspot", Ok(None)),
            InspeccionPerfilNm::Legacy { .. }
        ));
        *m.fallo_listar.lock().unwrap() = true;
        assert!(matches!(
            inspeccionar_perfil(&m, RolPerfilNm::Hotspot, "Proxy-Hotspot", Ok(None)),
            InspeccionPerfilNm::Indeterminado { .. }
        ));
        assert!(matches!(
            inspeccionar_perfil(
                &m,
                RolPerfilNm::Hotspot,
                "Proxy-Hotspot",
                Err("corrupto".into())
            ),
            InspeccionPerfilNm::Indeterminado { .. }
        ));
    }

    #[test]
    fn adaptador_estado_activo_exige_uuid_y_rechaza_ambiguos() {
        let m = MockNm::default();
        assert_eq!(
            estado_activo_uuid(&m, &uuid('1')).unwrap(),
            EstadoActivoNm::Inactivo
        );
        m.activas.lock().unwrap().push(ConexionActivaNm {
            uuid: uuid('1'),
            name: "Proxy-Hotspot".into(),
            device: "wlan0".into(),
        });
        assert_eq!(
            estado_activo_uuid(&m, &uuid('1')).unwrap(),
            EstadoActivoNm::Activo {
                device: "wlan0".into()
            }
        );
        m.activas.lock().unwrap().push(ConexionActivaNm {
            uuid: uuid('1'),
            name: "Proxy-Hotspot".into(),
            device: "wlan1".into(),
        });
        assert!(estado_activo_uuid(&m, &uuid('1')).is_err());
        assert!(estado_activo_uuid(&m, "no-uuid").is_err());
    }

    #[test]
    fn creating_legacy_sin_uuid_no_se_recupera_por_nombre_y_se_conserva() {
        let p = props_hotspot();
        let rec_base = rec_owned();
        let m = MockNm::default();
        let store = MemStore::default();
        let solicitud = SolicitudPerfil {
            role: RolPerfilNm::Hotspot,
            name: "Proxy-Hotspot".into(),
            interface: "wlan0".into(),
            properties: p,
            add_args: vec![
                "type".into(),
                "wifi".into(),
                "con-name".into(),
                NM_TEMP_PLACEHOLDER.into(),
                "ifname".into(),
                "wlan0".into(),
            ],
            modify_args: vec!["connection.id".into(), "Proxy-Hotspot".into()],
        };
        let mut legacy = rec_base.clone();
        legacy.state = EstadoRegistroNm::Creating;
        legacy.uuid.clear();
        legacy.fingerprint.clear();
        legacy.temp_name = nombre_temporal(&legacy.op_id);
        let reg = RegistroPropiedadNm::nuevo().con_perfil(legacy.clone());
        *store.reg.lock().unwrap() = Some(reg.clone());
        let temp = legacy.temp_name.clone();
        *m.lista.lock().unwrap() = vec![ConexionNm {
            uuid: uuid('8'),
            tipo: "wifi".into(),
            name: temp,
        }];
        let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
        assert!(err.contains("legacy") && err.contains("conservado"));
        assert_eq!(store.leer().unwrap().unwrap(), reg);
        assert!(m.llamadas.lock().unwrap().is_empty());
        assert!(recuperar_perfil_pendiente(&m, &store, &solicitud).is_err());
        assert_eq!(store.leer().unwrap().unwrap(), reg);
    }

    #[test]
    fn recuperacion_preparing_completa_por_uuid_y_es_idempotente() {
        let p = props_hotspot();
        let rec_base = rec_owned();
        let uuid_n = rec_base.uuid.clone();
        let m = mock_con_hotspot(&rec_base, &p);
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
        let mut prep = rec_base.clone();
        prep.state = EstadoRegistroNm::Preparing;
        prep.temp_name = nombre_temporal(&prep.op_id);
        let store = MemStore::default();
        *store.reg.lock().unwrap() = Some(RegistroPropiedadNm::nuevo().con_perfil(prep));
        let solicitud = SolicitudPerfil {
            role: RolPerfilNm::Hotspot,
            name: "Proxy-Hotspot".into(),
            interface: "wlan0".into(),
            properties: p.clone(),
            add_args: vec![
                "type".into(),
                "wifi".into(),
                "con-name".into(),
                NM_TEMP_PLACEHOLDER.into(),
            ],
            modify_args: vec!["connection.id".into(), "Proxy-Hotspot".into()],
        };
        let res = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap();
        assert!(matches!(res, RecuperacionNm::Completado(_)));
        assert_eq!(
            store
                .leer()
                .unwrap()
                .unwrap()
                .obtener(RolPerfilNm::Hotspot)
                .unwrap()
                .state,
            EstadoRegistroNm::Owned
        );
        assert!(m
            .llamadas
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("modificar") && l.contains(&uuid_n)));
        // Segundo intento: no pending, sin nuevas llamadas.
        let antes = m.llamadas.lock().unwrap().len();
        assert_eq!(
            recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap(),
            RecuperacionNm::SinPendiente
        );
        assert_eq!(m.llamadas.lock().unwrap().len(), antes);
    }

    #[test]
    fn perfil_ajeno_legacy_indeterminado_y_deriva_no_ejecutan_modificaciones() {
        let p = props_hotspot();
        let sol = SolicitudPerfil {
            role: RolPerfilNm::Hotspot,
            name: "Proxy-Hotspot".into(),
            interface: "wlan0".into(),
            properties: p.clone(),
            add_args: vec!["con-name".into(), NM_TEMP_PLACEHOLDER.into()],
            modify_args: vec!["connection.id".into(), "Proxy-Hotspot".into()],
        };
        // Nombre ocupado por perfil ajeno: no crear ni modificar.
        let m = MockNm::default();
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: uuid('9'),
            tipo: "wifi".into(),
            name: "Proxy-Hotspot".into(),
        });
        let store = MemStore::default();
        assert!(crear_perfil_gestionado(&m, &store, &sol, &"a".repeat(32), &uuid('6')).is_err());
        assert!(m.llamadas.lock().unwrap().is_empty());
        assert!(
            inspeccionar_perfil(&m, RolPerfilNm::Hotspot, "Proxy-Hotspot", Ok(None)).eq(
                &InspeccionPerfilNm::Legacy {
                    uuid: uuid('9'),
                    name: "Proxy-Hotspot".into()
                }
            )
        );

        // Error de consulta: indeterminado, sin llamadas de escritura.
        *m.fallo_listar.lock().unwrap() = true;
        assert!(crear_perfil_gestionado(&m, &store, &sol, &"a".repeat(32), &uuid('6')).is_err());
        assert!(m.llamadas.lock().unwrap().is_empty());
        assert!(matches!(
            inspeccionar_perfil(&m, RolPerfilNm::Hotspot, "Proxy-Hotspot", Ok(None)),
            InspeccionPerfilNm::Indeterminado { .. }
        ));

        // Deriva externa sin confirmacion: no modificar.
        let rec = rec_owned();
        let m2 = mock_con_hotspot(&rec, &p);
        let mut params = p.clone();
        params.ssid = "Cambiado".into();
        *m2.campos
            .lock()
            .unwrap()
            .entry("802-11-wireless.ssid".into())
            .or_default() = "Cambiado".into();
        let store2 = MemStore::default();
        *store2.reg.lock().unwrap() = Some(RegistroPropiedadNm::nuevo().con_perfil(rec.clone()));
        assert!(reparar_perfil_gestionado(&m2, &store2, &sol, false).is_err());
        assert!(m2.llamadas.lock().unwrap().is_empty());
        assert!(matches!(m2.activar_uuid(&rec.uuid, None, false), Ok(()))); // operacion directa permitida solo si se invoca con UUID verificado externamente
        let _ = params;
    }

    #[test]
    fn ethernet_ajeno_y_uuid_desaparecido_no_permiten_modificar() {
        let props = PropiedadesGestionadas {
            interface: "eth0".into(),
            conn_type: "ethernet".into(),
            autoconnect: "no".into(),
            mode: String::new(),
            ssid: String::new(),
            ipv4_method: "shared".into(),
            ipv4_addresses: "192.168.1.2/24".into(),
            shared_dhcp_range: "192.168.1.117,192.168.1.254".into(),
            ipv4_never_default: "yes".into(),
            ipv6_method: "disabled".into(),
        };
        let sol = SolicitudPerfil {
            role: RolPerfilNm::Ethernet,
            name: "Proxy-Ethernet".into(),
            interface: "eth0".into(),
            properties: props.clone(),
            add_args: vec![
                "type".into(),
                "ethernet".into(),
                "con-name".into(),
                NM_TEMP_PLACEHOLDER.into(),
            ],
            modify_args: vec!["connection.id".into(), "Proxy-Ethernet".into()],
        };
        let m = MockNm::default();
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: uuid('8'),
            tipo: "ethernet".into(),
            name: "Proxy-Ethernet".into(),
        });
        let store = MemStore::default();
        assert!(crear_perfil_gestionado(&m, &store, &sol, &"b".repeat(32), &uuid('6')).is_err());
        assert!(m.llamadas.lock().unwrap().is_empty());

        let rec = RegistroPerfilNm {
            state: EstadoRegistroNm::Owned,
            role: RolPerfilNm::Ethernet,
            op_id: "c".repeat(32),
            uuid: uuid('7'),
            name: "Proxy-Ethernet".into(),
            temp_name: String::new(),
            profile_type: "ethernet".into(),
            interface: "eth0".into(),
            fingerprint: huella_propiedades(RolPerfilNm::Ethernet, &props),
        };
        *store.reg.lock().unwrap() = Some(RegistroPropiedadNm::nuevo().con_perfil(rec.clone()));
        let m2 = MockNm::default();
        assert!(reparar_perfil_gestionado(&m2, &store, &sol, true).is_err());
        assert!(m2.llamadas.lock().unwrap().is_empty());
        assert!(matches!(
            inspeccionar_perfil(&m2, RolPerfilNm::Ethernet, "Proxy-Ethernet", Ok(Some(rec))),
            InspeccionPerfilNm::Desaparecido(_)
        ));
    }

    #[test]
    fn adopcion_legacy_exige_confirmacion_uuid_revalidado_y_no_modifica() {
        let p = props_hotspot();
        let sol = SolicitudPerfil {
            role: RolPerfilNm::Hotspot,
            name: "Proxy-Hotspot".into(),
            interface: "wlan0".into(),
            properties: p.clone(),
            add_args: vec!["con-name".into(), NM_TEMP_PLACEHOLDER.into()],
            modify_args: vec!["connection.id".into(), "Proxy-Hotspot".into()],
        };
        let rec_base = rec_owned();
        let uuid_n = rec_base.uuid.clone();
        let m = mock_con_hotspot(&rec_base, &p);
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
        let store = MemStore::default();
        let cand = preparar_adopcion_legacy(&m, &store, &sol).unwrap();
        assert_eq!(cand.uuid, uuid_n);
        assert!(m.llamadas.lock().unwrap().is_empty());
        // Sin confirmacion no adopta.
        assert!(adoptar_perfil_legacy(&m, &store, &sol, &uuid_n, &"a".repeat(32), false).is_err());
        assert!(store.leer().unwrap().is_none());
        // UUID distinto no adopta.
        assert!(
            adoptar_perfil_legacy(&m, &store, &sol, &uuid('9'), &"a".repeat(32), true).is_err()
        );
        assert!(store.leer().unwrap().is_none());
        // Confirmada: registra owned sin modificar propiedades.
        let rec = adoptar_perfil_legacy(&m, &store, &sol, &uuid_n, &"a".repeat(32), true).unwrap();
        assert_eq!(rec.state, EstadoRegistroNm::Owned);
        {
            let llamadas = m.llamadas.lock().unwrap();
            assert_eq!(llamadas.len(), 1);
            assert_eq!(llamadas[0], format!("verificar_psk {}", uuid_n));
            assert!(llamadas.iter().all(|l| !l.contains("crear")
                && !l.contains("modificar")
                && !l.contains("configurar_psk")));
        }
        // Sin PSK Present no se adopta ni se escribe owned.
        let m_sin_psk = mock_con_hotspot(&rec_base, &p);
        *m_sin_psk.estado_psk.lock().unwrap() = Some(EstadoPsk::Absent);
        let store_sin_psk = MemStore::default();
        assert!(adoptar_perfil_legacy(
            &m_sin_psk,
            &store_sin_psk,
            &sol,
            &uuid_n,
            &"a".repeat(32),
            true
        )
        .is_err());
        assert!(store_sin_psk.leer().unwrap().is_none());
        *m_sin_psk.estado_psk.lock().unwrap() =
            Some(EstadoPsk::Indeterminate("dbus timeout".into()));
        assert!(adoptar_perfil_legacy(
            &m_sin_psk,
            &store_sin_psk,
            &sol,
            &uuid_n,
            &"a".repeat(32),
            true
        )
        .is_err());
        assert!(store_sin_psk.leer().unwrap().is_none());
        // Repeticion idempotente rechazada por registro existente.
        assert!(adoptar_perfil_legacy(&m, &store, &sol, &uuid_n, &"b".repeat(32), true).is_err());
        // Perfil invalido no se adopta.
        let p2 = PropiedadesGestionadas {
            mode: "infrastructure".into(),
            ..p.clone()
        };
        let rec2 = RegistroPerfilNm {
            fingerprint: huella_propiedades(RolPerfilNm::Hotspot, &p2),
            ..rec_base.clone()
        };
        let m2 = mock_con_hotspot(&rec2, &p2);
        let s2 = MemStore::default();
        assert!(preparar_adopcion_legacy(&m2, &s2, &sol).is_err());
        // Duplicado ambiguo rechazado.
        let m3 = mock_con_hotspot(&rec_base, &p);
        m3.lista.lock().unwrap().push(ConexionNm {
            uuid: uuid('8'),
            tipo: "wifi".into(),
            name: "Proxy-Hotspot".into(),
        });
        assert!(preparar_adopcion_legacy(&m3, &MemStore::default(), &sol).is_err());
        // Error de consulta rechazado.
        *m3.fallo_listar.lock().unwrap() = true;
        assert!(preparar_adopcion_legacy(&m3, &MemStore::default(), &sol).is_err());
        // Fallo de persistencia no deja registro.
        *m3.fallo_listar.lock().unwrap() = false;
        struct StoreFalla;
        impl NmRegistry for StoreFalla {
            fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
                Ok(None)
            }
            fn escribir(
                &self,
                _: &RegistroPropiedadNm,
                _: Option<&RegistroPropiedadNm>,
            ) -> Result<(), String> {
                Err("fallo persistencia".into())
            }
        }
        assert!(
            adoptar_perfil_legacy(&m, &StoreFalla, &sol, &uuid_n, &"d".repeat(32), true).is_err()
        );
        // Registro corrupto no autoriza.
        struct StoreCorrupto;
        impl NmRegistry for StoreCorrupto {
            fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
                Err("registro corrupto".into())
            }
            fn escribir(
                &self,
                _: &RegistroPropiedadNm,
                _: Option<&RegistroPropiedadNm>,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        assert!(preparar_adopcion_legacy(&m, &StoreCorrupto, &sol).is_err());
    }

    #[test]
    fn solicitud_rechaza_psk_en_argumentos_y_crear_pasa_secreto_por_canal_separado() {
        let marker = "WPA_SECRET_MARKER_SEC01_7F39";
        let p = props_hotspot();
        let mut sol = SolicitudPerfil {
            role: RolPerfilNm::Hotspot,
            name: "Proxy-Hotspot".into(),
            interface: "wlan0".into(),
            properties: p,
            add_args: vec![
                "type".into(),
                "wifi".into(),
                "con-name".into(),
                NM_TEMP_PLACEHOLDER.into(),
                "wifi-sec.psk".into(),
                marker.into(),
            ],
            modify_args: vec!["connection.id".into(), "Proxy-Hotspot".into()],
        };
        assert!(sol.validar().unwrap_err().contains("clave WPA"));
        sol.add_args.retain(|a| a != "wifi-sec.psk" && a != marker);
        sol.modify_args = vec!["connection.id".into(), "Proxy-Hotspot".into()];
        let m = MockNm::default();
        let store = MemStore::default();
        let sec = SecretoWpa::nuevo(marker).unwrap();
        let _ = crear_perfil_gestionado_con_secreto(
            &m,
            &store,
            &sol,
            Some(&sec),
            &"a".repeat(32),
            &uuid('6'),
        );
        let llamadas = m.llamadas.lock().unwrap();
        assert!(llamadas.iter().any(|l| {
            l.contains(&format!("crear uuid={}", uuid('6')))
                && l.contains("secreto=si")
                && !l.contains(marker)
        }));
        assert!(llamadas.iter().all(|l| !l.contains(marker)));
        let texto = serializar_registro_propiedad_nm(
            &store
                .leer()
                .unwrap()
                .unwrap_or_else(RegistroPropiedadNm::nuevo),
        )
        .unwrap();
        assert!(!texto.contains(marker));
    }

    fn uuid_v4(n: char) -> String {
        let mut b = uuid(n).into_bytes();
        b[14] = b'4';
        b[19] = b'8';
        String::from_utf8(b).unwrap()
    }

    fn props_ethernet() -> PropiedadesGestionadas {
        PropiedadesGestionadas {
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
        }
    }

    fn solicitud_ethernet_prueba() -> SolicitudPerfil {
        SolicitudPerfil {
            role: RolPerfilNm::Ethernet,
            name: "Proxy-Ethernet".into(),
            interface: "eth0".into(),
            properties: props_ethernet(),
            add_args: vec![
                "type".into(),
                "ethernet".into(),
                "ifname".into(),
                "eth0".into(),
                "con-name".into(),
                NM_TEMP_PLACEHOLDER.into(),
                "autoconnect".into(),
                "no".into(),
                "ipv4.method".into(),
                "shared".into(),
                "ipv4.addresses".into(),
                "192.168.1.2/24".into(),
                "ipv4.shared-dhcp-range".into(),
                "192.168.1.117,192.168.1.254".into(),
                "ipv4.never-default".into(),
                "yes".into(),
                "ipv6.method".into(),
                "disabled".into(),
            ],
            modify_args: vec!["connection.id".into(), "Proxy-Ethernet".into()],
        }
    }

    fn solicitud_hotspot_prueba() -> SolicitudPerfil {
        SolicitudPerfil {
            role: RolPerfilNm::Hotspot,
            name: "Proxy-Hotspot".into(),
            interface: "wlan0".into(),
            properties: props_hotspot(),
            add_args: vec![
                "type".into(),
                "wifi".into(),
                "ifname".into(),
                "wlan0".into(),
                "con-name".into(),
                NM_TEMP_PLACEHOLDER.into(),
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
            ],
            modify_args: vec!["connection.id".into(), "Proxy-Hotspot".into()],
        }
    }

    fn insertar_campos_mock(m: &MockNm, uuid: &str, p: &PropiedadesGestionadas) {
        let mut c = std::collections::HashMap::new();
        c.insert("connection.interface-name".into(), p.interface.clone());
        c.insert("connection.autoconnect".into(), p.autoconnect.clone());
        c.insert("802-11-wireless.mode".into(), p.mode.clone());
        c.insert("802-11-wireless.ssid".into(), p.ssid.clone());
        c.insert("ipv4.method".into(), p.ipv4_method.clone());
        c.insert("ipv4.addresses".into(), p.ipv4_addresses.clone());
        c.insert("ipv4.shared-dhcp-range".into(), p.shared_dhcp_range.clone());
        c.insert("ipv4.never-default".into(), p.ipv4_never_default.clone());
        c.insert("ipv6.method".into(), p.ipv6_method.clone());
        m.campos_por_uuid
            .lock()
            .unwrap()
            .insert(uuid.to_string(), c);
    }

    fn mock_con_creado(rec: &RegistroPerfilNm, p: &PropiedadesGestionadas, name: &str) -> MockNm {
        let m = MockNm::default();
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: rec.uuid.clone(),
            tipo: rec.profile_type.clone(),
            name: name.to_string(),
        });
        insertar_campos_mock(&m, &rec.uuid, p);
        m
    }

    fn rec_creating_nuevo(sol: &SolicitudPerfil, u: &str, op_id: &str) -> RegistroPerfilNm {
        RegistroPerfilNm {
            state: EstadoRegistroNm::Creating,
            role: sol.role,
            op_id: op_id.to_string(),
            uuid: u.to_string(),
            name: sol.name.clone(),
            temp_name: nombre_temporal(op_id),
            profile_type: sol.role.tipo_esperado().to_string(),
            interface: sol.interface.clone(),
            fingerprint: sol.huella_deseada(),
        }
    }

    #[test]
    fn uuid_v4_valida_bits_y_creacion_rechaza_uuid_invalido_o_colision() {
        assert!(validar_uuid_v4(&uuid_v4('a')));
        assert!(!validar_uuid_v4(&uuid('a')));
        assert!(!validar_uuid_v4("invalido"));
        let sol = solicitud_ethernet_prueba();
        let m = MockNm::default();
        let store = MemStore::default();
        assert!(crear_perfil_gestionado(&m, &store, &sol, &"a".repeat(32), "malo").is_err());
        assert!(m.llamadas.lock().unwrap().is_empty());

        let u = uuid_v4('3');
        let reg = RegistroPropiedadNm::nuevo().con_perfil(rec_owned());
        *store.reg.lock().unwrap() = Some(reg);
        assert!(
            crear_perfil_gestionado(&m, &store, &sol, &"a".repeat(32), &rec_owned().uuid).is_err()
        );
        assert!(m.llamadas.lock().unwrap().is_empty());
        assert_eq!(store.leer().unwrap().unwrap().perfiles.len(), 1);

        let store2 = MemStore::default();
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: u.clone(),
            tipo: "ethernet".into(),
            name: "PerfilAjeno".into(),
        });
        let err = crear_perfil_gestionado(&m, &store2, &sol, &"a".repeat(32), &u).unwrap_err();
        assert!(err.contains("conflicto de UUID"));
        assert!(m.llamadas.lock().unwrap().is_empty());
        assert!(store2.leer().unwrap().is_none());
    }

    #[test]
    fn creacion_persiste_creating_con_uuid_y_huella_antes_de_crear_y_fallo_escritura_no_crea() {
        struct StoreFalla;
        impl NmRegistry for StoreFalla {
            fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
                Ok(None)
            }
            fn escribir(
                &self,
                _: &RegistroPropiedadNm,
                _: Option<&RegistroPropiedadNm>,
            ) -> Result<(), String> {
                Err("fallo de persistencia simulado".into())
            }
        }
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('4');
        let m = MockNm::default();
        let err = crear_perfil_gestionado(&m, &StoreFalla, &sol, &"a".repeat(32), &u).unwrap_err();
        assert!(err.contains("fallo de persistencia"));
        assert!(m.llamadas.lock().unwrap().is_empty());
        assert!(m.lista.lock().unwrap().is_empty());

        let m2 = MockNm::default();
        let store = MemStore::default();
        *m2.respuesta_perdida_crear.lock().unwrap() = Some("timeout simulado".into());
        let err = crear_perfil_gestionado(&m2, &store, &sol, &"a".repeat(32), &u).unwrap_err();
        assert!(err.contains("creating"));
        let reg = store.leer().unwrap().unwrap();
        let rec = reg.obtener(RolPerfilNm::Ethernet).unwrap();
        assert_eq!(rec.state, EstadoRegistroNm::Creating);
        assert_eq!(rec.uuid, u);
        assert_eq!(rec.fingerprint, sol.huella_deseada());
        assert_eq!(rec.temp_name, nombre_temporal(&"a".repeat(32)));
        assert_eq!(m2.lista.lock().unwrap().len(), 1);
        assert_eq!(m2.lista.lock().unwrap()[0].uuid, u);
    }

    #[test]
    fn creacion_ethernet_usa_uuid_previsto_y_queda_owned_tras_verificar() {
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('5');
        let op = "b".repeat(32);
        let m = MockNm::default();
        let store = MemStore::default();
        let rec = crear_perfil_gestionado(&m, &store, &sol, &op, &u).unwrap();
        assert_eq!(rec.state, EstadoRegistroNm::Owned);
        assert_eq!(rec.uuid, u);
        assert_eq!(m.lista.lock().unwrap().len(), 1);
        assert_eq!(m.lista.lock().unwrap()[0].uuid, u);
        let llamadas = m.llamadas.lock().unwrap();
        assert!(llamadas
            .iter()
            .any(|l| l.contains(&format!("crear uuid={}", u))));
        assert!(llamadas
            .iter()
            .any(|l| l.contains(&format!("modificar {}", u))));
        assert_eq!(
            store
                .leer()
                .unwrap()
                .unwrap()
                .obtener(RolPerfilNm::Ethernet)
                .unwrap()
                .state,
            EstadoRegistroNm::Owned
        );
    }

    #[test]
    fn creacion_hotspot_con_secreto_usa_uuid_no_expone_psk_y_conserva_preparing_si_falta() {
        let sol = solicitud_hotspot_prueba();
        let marker = "WPA_SECRET_MARKER_EST01A_9C2F";
        let sec = SecretoWpa::nuevo(marker).unwrap();
        let u = uuid_v4('6');
        let op = "c".repeat(32);
        let m = MockNm::default();
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
        let store = MemStore::default();
        let rec =
            crear_perfil_gestionado_con_secreto(&m, &store, &sol, Some(&sec), &op, &u).unwrap();
        assert_eq!(rec.state, EstadoRegistroNm::Owned);
        assert_eq!(rec.uuid, u);
        let llamadas = m.llamadas.lock().unwrap();
        assert!(llamadas
            .iter()
            .any(|l| l.contains(&format!("crear uuid={}", u)) && l.contains("secreto=si")));
        assert!(llamadas.iter().all(|l| !l.contains(marker)));
        drop(llamadas);
        let texto = serializar_registro_propiedad_nm(&store.leer().unwrap().unwrap()).unwrap();
        assert!(!texto.contains(marker));

        let m2 = MockNm::default();
        *m2.estado_psk.lock().unwrap() = Some(EstadoPsk::Absent);
        let store2 = MemStore::default();
        let err =
            crear_perfil_gestionado_con_secreto(&m2, &store2, &sol, Some(&sec), &op, &uuid_v4('7'))
                .unwrap_err();
        assert!(err.contains("PSK") && err.contains("preparing"));
        let reg2 = store2.leer().unwrap().unwrap();
        let rec2 = reg2.obtener(RolPerfilNm::Hotspot).unwrap();
        assert_eq!(rec2.state, EstadoRegistroNm::Preparing);
        assert_eq!(rec2.uuid, uuid_v4('7'));
        assert!(!serializar_registro_propiedad_nm(&reg2)
            .unwrap()
            .contains(marker));
    }

    #[test]
    fn respuesta_perdida_crea_por_uuid_y_recuperacion_no_duplica_ni_salta_verificacion() {
        for rol in [RolPerfilNm::Ethernet, RolPerfilNm::Hotspot] {
            let (sol, p) = if rol == RolPerfilNm::Ethernet {
                (solicitud_ethernet_prueba(), props_ethernet())
            } else {
                (solicitud_hotspot_prueba(), props_hotspot())
            };
            let u = uuid_v4(if rol == RolPerfilNm::Ethernet {
                '8'
            } else {
                '9'
            });
            let op = if rol == RolPerfilNm::Ethernet {
                "d".repeat(32)
            } else {
                "e".repeat(32)
            };
            let m = MockNm::default();
            if rol == RolPerfilNm::Hotspot {
                *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
            }
            *m.respuesta_perdida_crear.lock().unwrap() = Some("respuesta perdida".into());
            let store = MemStore::default();
            assert!(crear_perfil_gestionado(&m, &store, &sol, &op, &u).is_err());
            let reg = store.leer().unwrap().unwrap();
            let rec = reg.obtener(rol).unwrap().clone();
            assert_eq!(rec.state, EstadoRegistroNm::Creating);
            assert_eq!(rec.uuid, u);
            assert_eq!(m.lista.lock().unwrap().len(), 1);
            m.llamadas.lock().unwrap().clear();
            let res = recuperar_perfil_pendiente(&m, &store, &sol).unwrap();
            match res {
                RecuperacionNm::CreatingAPreparing(rec_prep) => {
                    assert_eq!(rec_prep.state, EstadoRegistroNm::Preparing);
                    assert_eq!(rec_prep.uuid, u);
                }
                otro => panic!("se esperaba CreatingAPreparing, obtenido {:?}", otro),
            }
            assert_eq!(
                store.leer().unwrap().unwrap().obtener(rol).unwrap().state,
                EstadoRegistroNm::Preparing
            );
            assert_eq!(m.lista.lock().unwrap().len(), 1);
            assert!(!m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("crear")));
            assert!(m.llamadas.lock().unwrap().is_empty());

            // Segunda recuperacion: prepara por UUID (modifica una vez) y queda owned.
            let res2 = recuperar_perfil_pendiente(&m, &store, &sol).unwrap();
            assert!(matches!(res2, RecuperacionNm::Completado(_)));
            assert_eq!(
                store.leer().unwrap().unwrap().obtener(rol).unwrap().state,
                EstadoRegistroNm::Owned
            );
            assert_eq!(m.lista.lock().unwrap().len(), 1);
            let mods = m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.starts_with("modificar"))
                .count();
            assert_eq!(mods, 1);
            // Tercera recuperacion: sin pendiente, sin nuevas llamadas.
            let antes = m.llamadas.lock().unwrap().len();
            assert_eq!(
                recuperar_perfil_pendiente(&m, &store, &sol).unwrap(),
                RecuperacionNm::SinPendiente
            );
            assert_eq!(m.llamadas.lock().unwrap().len(), antes);
            // Verificacion directa de la huella esperada del mock.
            let _ = p;
        }
    }

    #[test]
    fn ausencia_confirmada_limpia_creating_y_error_de_consulta_conserva() {
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('a');
        let op = "f".repeat(32);
        let rec = rec_creating_nuevo(&sol, &u, &op);
        let reg = RegistroPropiedadNm::nuevo().con_perfil(rec.clone());
        let store = MemStore::default();
        *store.reg.lock().unwrap() = Some(reg.clone());
        let m = MockNm::default();
        m.fallo_listar.lock().unwrap().clone_from(&true);
        let err = recuperar_perfil_pendiente(&m, &store, &sol).unwrap_err();
        assert!(err.contains("no se pudo consultar") && err.contains("conservado"));
        assert_eq!(store.leer().unwrap().unwrap(), reg);

        *m.fallo_listar.lock().unwrap() = false;
        let res = recuperar_perfil_pendiente(&m, &store, &sol).unwrap();
        assert_eq!(res, RecuperacionNm::CreatingSinPerfilLimpiado);
        assert!(store
            .leer()
            .unwrap()
            .unwrap()
            .obtener(RolPerfilNm::Ethernet)
            .is_none());
        assert_eq!(
            recuperar_perfil_pendiente(&m, &store, &sol).unwrap(),
            RecuperacionNm::SinPendiente
        );
        assert!(!m
            .llamadas
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("crear")));
        assert!(m.lista.lock().unwrap().is_empty());

        // Carrera: si el registro cambia antes de limpiar, no se borra.
        struct StoreCarrera {
            inicial: RegistroPropiedadNm,
        }
        impl NmRegistry for StoreCarrera {
            fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
                Ok(Some(self.inicial.clone()))
            }
            fn escribir(
                &self,
                _: &RegistroPropiedadNm,
                _: Option<&RegistroPropiedadNm>,
            ) -> Result<(), String> {
                Err("cambio concurrente".into())
            }
        }
        let sc = StoreCarrera {
            inicial: reg.clone(),
        };
        let m2 = MockNm::default();
        let err = recuperar_perfil_pendiente(&m2, &sc, &sol).unwrap_err();
        assert!(err.contains("cambio concurrente"));
    }

    #[test]
    fn recuperacion_creating_rechaza_discrepancias_y_no_adopta_por_nombre() {
        let sol = solicitud_hotspot_prueba();
        let u = uuid_v4('b');
        let op = "1".repeat(32);
        let rec = rec_creating_nuevo(&sol, &u, &op);
        let reg = RegistroPropiedadNm::nuevo().con_perfil(rec.clone());
        let p = props_hotspot();

        for etiqueta in ["tipo", "interfaz", "huella", "nombre"] {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg.clone());
            let m = mock_con_creado(&rec, &p, &rec.temp_name);
            match etiqueta {
                "tipo" => m.lista.lock().unwrap()[0].tipo = "ethernet".into(),
                "interfaz" => {
                    m.campos_por_uuid
                        .lock()
                        .unwrap()
                        .get_mut(&uuid_v4('b'))
                        .unwrap()
                        .insert("connection.interface-name".into(), "wlan1".into());
                }
                "huella" => {
                    m.campos_por_uuid
                        .lock()
                        .unwrap()
                        .get_mut(&uuid_v4('b'))
                        .unwrap()
                        .insert("802-11-wireless.ssid".into(), "OtroSSID".into());
                }
                "nombre" => m.lista.lock().unwrap()[0].name = "NombreCambiado".into(),
                _ => unreachable!(),
            }
            let err = recuperar_perfil_pendiente(&m, &store, &sol).unwrap_err();
            assert!(err.contains("conservado"), "caso {}: {}", etiqueta, err);
            assert_eq!(store.leer().unwrap().unwrap(), reg, "caso {}", etiqueta);
            assert!(m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("crear") && !l.starts_with("modificar")));
        }

        // Mismo nombre temporal con UUID distinto: ausencia del UUID propio,
        // se limpia el registro propio y el perfil ajeno permanece intacto.
        let store = MemStore::default();
        *store.reg.lock().unwrap() = Some(reg.clone());
        let m = MockNm::default();
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: uuid_v4('c'),
            tipo: "wifi".into(),
            name: rec.temp_name.clone(),
        });
        insertar_campos_mock(&m, &uuid_v4('c'), &p);
        assert_eq!(
            recuperar_perfil_pendiente(&m, &store, &sol).unwrap(),
            RecuperacionNm::CreatingSinPerfilLimpiado
        );
        assert_eq!(m.lista.lock().unwrap().len(), 1);
        assert_eq!(m.lista.lock().unwrap()[0].uuid, uuid_v4('c'));
        assert!(m
            .llamadas
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("crear") && !l.starts_with("modificar")));

        // Varios perfiles con el mismo nombre temporal: el UUID propio decide,
        // los demas no se modifican ni eliminan.
        let store = MemStore::default();
        *store.reg.lock().unwrap() = Some(reg.clone());
        let m = mock_con_creado(&rec, &p, &rec.temp_name);
        m.lista.lock().unwrap().push(ConexionNm {
            uuid: uuid_v4('d'),
            tipo: "wifi".into(),
            name: rec.temp_name.clone(),
        });
        insertar_campos_mock(&m, &uuid_v4('d'), &p);
        match recuperar_perfil_pendiente(&m, &store, &sol).unwrap() {
            RecuperacionNm::CreatingAPreparing(rec2) => assert_eq!(rec2.uuid, u),
            otro => panic!("se esperaba CreatingAPreparing, obtenido {:?}", otro),
        }
        assert_eq!(m.lista.lock().unwrap().len(), 2);
        assert!(m
            .llamadas
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("crear") && !l.starts_with("modificar")));
    }

    #[test]
    fn verificacion_creado_creating_detecta_uuid_distinto_y_registro_invalido() {
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('e');
        let rec = rec_creating_nuevo(&sol, &u, &"2".repeat(32));
        let mut obs = PerfilNmObservado {
            uuid: u.clone(),
            name: rec.temp_name.clone(),
            conn_type: "ethernet".into(),
            properties: props_ethernet(),
        };
        assert!(verificar_creado_creating(&rec, &obs).is_ok());
        obs.uuid = uuid_v4('f');
        assert!(verificar_creado_creating(&rec, &obs).is_err());
        obs.uuid = u;
        obs.properties.ipv4_never_default.clear();
        assert!(verificar_creado_creating(&rec, &obs).is_err());
        let mut legacy = rec.clone();
        legacy.uuid.clear();
        legacy.fingerprint.clear();
        assert!(verificar_creado_creating(&legacy, &obs).is_err());
    }

    #[test]
    fn registro_creating_nuevo_legacy_y_roundtrip_sin_cambio_de_esquema() {
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('1');
        let nuevo = rec_creating_nuevo(&sol, &u, &"3".repeat(32));
        let reg = RegistroPropiedadNm::nuevo().con_perfil(nuevo.clone());
        let texto = serializar_registro_propiedad_nm(&reg).unwrap();
        assert!(texto.contains("schema=1"));
        assert_eq!(parse_registro_propiedad_nm(&texto).unwrap(), reg);

        let mut legacy = nuevo.clone();
        legacy.uuid.clear();
        legacy.fingerprint.clear();
        let reg_l = RegistroPropiedadNm::nuevo().con_perfil(legacy);
        let texto_l = serializar_registro_propiedad_nm(&reg_l).unwrap();
        assert_eq!(parse_registro_propiedad_nm(&texto_l).unwrap(), reg_l);

        let reg_prep = RegistroPropiedadNm::nuevo().con_perfil(RegistroPerfilNm {
            state: EstadoRegistroNm::Preparing,
            ..nuevo.clone()
        });
        assert_eq!(
            parse_registro_propiedad_nm(&serializar_registro_propiedad_nm(&reg_prep).unwrap())
                .unwrap(),
            reg_prep
        );
        let reg_owned = RegistroPropiedadNm::nuevo().con_perfil(rec_owned());
        assert_eq!(
            parse_registro_propiedad_nm(&serializar_registro_propiedad_nm(&reg_owned).unwrap())
                .unwrap(),
            reg_owned
        );

        let mut malo = nuevo.clone();
        malo.uuid = "invalido".into();
        assert!(malo.validar().is_err());
        malo = nuevo.clone();
        malo.fingerprint = "zz".into();
        assert!(malo.validar().is_err());
        malo = nuevo.clone();
        malo.fingerprint.clear();
        assert!(malo.validar().is_err());
        malo = nuevo.clone();
        malo.uuid.clear();
        assert!(malo.validar().is_err());
        let mut mal_texto = texto.clone();
        mal_texto = mal_texto.replace(&format!("uuid={}", u), "uuid=invalido");
        assert!(parse_registro_propiedad_nm(&mal_texto).is_err());
        assert!(parse_registro_propiedad_nm(&texto.replace("schema=1", "schema=2")).is_err());
    }

    #[test]
    fn recuperacion_creating_conserva_si_falla_persistencia_de_preparing_y_reintenta() {
        struct StoreFallaUnaVez {
            reg: std::sync::Mutex<Option<RegistroPropiedadNm>>,
            fallar: std::sync::atomic::AtomicBool,
        }
        impl NmRegistry for StoreFallaUnaVez {
            fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
                Ok(self.reg.lock().unwrap().clone())
            }
            fn escribir(
                &self,
                nuevo: &RegistroPropiedadNm,
                esperado: Option<&RegistroPropiedadNm>,
            ) -> Result<(), String> {
                if self.fallar.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err("fsync fallido".into());
                }
                let mut g = self.reg.lock().unwrap();
                if g.as_ref() != esperado {
                    return Err("cambio concurrente".into());
                }
                *g = Some(nuevo.clone());
                Ok(())
            }
        }
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('2');
        let rec = rec_creating_nuevo(&sol, &u, &"4".repeat(32));
        let store = StoreFallaUnaVez {
            reg: std::sync::Mutex::new(Some(RegistroPropiedadNm::nuevo().con_perfil(rec.clone()))),
            fallar: std::sync::atomic::AtomicBool::new(true),
        };
        let m = mock_con_creado(&rec, &props_ethernet(), &rec.temp_name);
        let err = recuperar_perfil_pendiente(&m, &store, &sol).unwrap_err();
        assert!(err.contains("fsync fallido"));
        assert_eq!(
            store
                .leer()
                .unwrap()
                .unwrap()
                .obtener(RolPerfilNm::Ethernet)
                .unwrap()
                .state,
            EstadoRegistroNm::Creating
        );
        match recuperar_perfil_pendiente(&m, &store, &sol).unwrap() {
            RecuperacionNm::CreatingAPreparing(r) => assert_eq!(r.uuid, u),
            otro => panic!("se esperaba CreatingAPreparing, obtenido {:?}", otro),
        }
    }

    #[test]
    fn est01b_recuperacion_preparing_hotspot_exige_psk_present_y_conserva_pendiente() {
        let p = props_hotspot();
        let rec_base = rec_owned();
        let mut prep = rec_base.clone();
        prep.state = EstadoRegistroNm::Preparing;
        prep.temp_name = nombre_temporal(&prep.op_id);
        let reg_prep = RegistroPropiedadNm::nuevo().con_perfil(prep.clone());
        let solicitud = solicitud_hotspot_prueba();

        // Present: verifica y completa a owned; repeticion idempotente.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Present);
            match recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap() {
                RecuperacionNm::Completado(r) => assert_eq!(r.state, EstadoRegistroNm::Owned),
                otro => panic!("se esperaba Completado, obtenido {:?}", otro),
            }
            assert_eq!(
                store
                    .leer()
                    .unwrap()
                    .unwrap()
                    .obtener(RolPerfilNm::Hotspot)
                    .unwrap()
                    .state,
                EstadoRegistroNm::Owned
            );
            assert_eq!(m.lista.lock().unwrap().len(), 1);
            let llamadas = m.llamadas.lock().unwrap().clone();
            assert!(llamadas
                .iter()
                .any(|l| l == &format!("verificar_psk {}", prep.uuid)));
            assert!(llamadas
                .iter()
                .all(|l| !l.starts_with("crear") && !l.starts_with("configurar_psk")));
            let antes = m.llamadas.lock().unwrap().len();
            assert_eq!(
                recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap(),
                RecuperacionNm::SinPendiente
            );
            assert_eq!(m.llamadas.lock().unwrap().len(), antes);
        }

        // Absent: conserva preparing; repeticion idempotente; luego Present completa.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Absent);
            let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(err.contains("PSK") && err.contains("preparing"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            let err2 = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(err2.contains("PSK") && err2.contains("preparing"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            assert_eq!(m.lista.lock().unwrap().len(), 1);
            assert!(m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("configurar_psk")));
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Present);
            assert!(matches!(
                recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap(),
                RecuperacionNm::Completado(_)
            ));
            assert_eq!(m.lista.lock().unwrap().len(), 1);
        }

        // Indeterminate (D-Bus, timeout, permisos): conserva preparing.
        for motivo in [
            "dbus timeout",
            "permisos insuficientes",
            "respuesta malformada",
        ] {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Indeterminate(motivo.into()));
            let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(err.contains("no se pudo confirmar la PSK") && err.contains("preparing"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            assert_eq!(m.lista.lock().unwrap().len(), 1);
        }

        // PSK Present solo para otro UUID: no confirma el perfil actual.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            let otro = uuid_v4('9');
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(otro.clone(), EstadoPsk::Present);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Absent);
            let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(err.contains("PSK") && err.contains("preparing"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            let llamadas = m.llamadas.lock().unwrap();
            assert!(llamadas
                .iter()
                .any(|l| l == &format!("verificar_psk {}", prep.uuid)));
            assert!(!llamadas.iter().any(|l| l.contains(&otro)));
        }
    }

    #[test]
    fn est01b_recuperacion_preparing_rechaza_identidad_y_conserva_ante_errores() {
        let p = props_hotspot();
        let mut prep = rec_owned();
        prep.state = EstadoRegistroNm::Preparing;
        prep.temp_name = nombre_temporal(&prep.op_id);
        let reg_prep = RegistroPropiedadNm::nuevo().con_perfil(prep.clone());
        let solicitud = solicitud_hotspot_prueba();

        // Discrepancias de identidad/configuracion/nombre: no modifica ni owned.
        for etiqueta in ["tipo", "interfaz", "huella", "nombre"] {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Present);
            match etiqueta {
                "tipo" => m.lista.lock().unwrap()[0].tipo = "ethernet".into(),
                "interfaz" => {
                    m.campos_por_uuid
                        .lock()
                        .unwrap()
                        .get_mut(&prep.uuid)
                        .unwrap()
                        .insert("connection.interface-name".into(), "wlan1".into());
                }
                "huella" => {
                    m.campos_por_uuid
                        .lock()
                        .unwrap()
                        .get_mut(&prep.uuid)
                        .unwrap()
                        .insert("802-11-wireless.ssid".into(), "OtroSSID".into());
                }
                "nombre" => m.lista.lock().unwrap()[0].name = "NombreAjeno".into(),
                _ => unreachable!(),
            }
            let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(
                err.contains("no verificado") && err.contains("conservado"),
                "{}: {}",
                etiqueta,
                err
            );
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            assert!(m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("modificar") && !l.starts_with("crear")));
            assert!(m.lista.lock().unwrap().len() == 1);
        }

        // UUID ausente o error de consulta: conserva sin buscar por nombre.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            // Mismo nombre temporal pero UUID ajeno.
            m.lista.lock().unwrap()[0].uuid = uuid_v4('8');
            let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(err.contains("no existe") && err.contains("conservado"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            assert!(m.llamadas.lock().unwrap().is_empty());

            *m.fallo_listar.lock().unwrap() = true;
            let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
            assert!(err.contains("no se pudo consultar") && err.contains("conservado"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
        }

        // Cambio concurrente al escribir owned: conserva preparing y reintenta.
        struct StoreCarreraUnaVez {
            reg: std::sync::Mutex<Option<RegistroPropiedadNm>>,
            fallar: std::sync::atomic::AtomicBool,
        }
        impl NmRegistry for StoreCarreraUnaVez {
            fn leer(&self) -> Result<Option<RegistroPropiedadNm>, String> {
                Ok(self.reg.lock().unwrap().clone())
            }
            fn escribir(
                &self,
                nuevo: &RegistroPropiedadNm,
                esperado: Option<&RegistroPropiedadNm>,
            ) -> Result<(), String> {
                if self.fallar.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err("cambio concurrente".into());
                }
                let mut g = self.reg.lock().unwrap();
                if g.as_ref() != esperado {
                    return Err("cambio concurrente".into());
                }
                *g = Some(nuevo.clone());
                Ok(())
            }
        }
        let store = StoreCarreraUnaVez {
            reg: std::sync::Mutex::new(Some(reg_prep.clone())),
            fallar: std::sync::atomic::AtomicBool::new(true),
        };
        let m = mock_con_creado(&prep, &p, &prep.temp_name);
        m.psk_por_uuid
            .lock()
            .unwrap()
            .insert(prep.uuid.clone(), EstadoPsk::Present);
        let err = recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap_err();
        assert!(err.contains("cambio concurrente") && err.contains("preparing"));
        assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
        assert!(matches!(
            recuperar_perfil_pendiente(&m, &store, &solicitud).unwrap(),
            RecuperacionNm::Completado(_)
        ));
    }

    #[test]
    fn est01b_recuperacion_preparing_configura_psk_con_secreto_y_reverifica() {
        let p = props_hotspot();
        let mut prep = rec_owned();
        prep.state = EstadoRegistroNm::Preparing;
        prep.temp_name = nombre_temporal(&prep.op_id);
        let reg_prep = RegistroPropiedadNm::nuevo().con_perfil(prep.clone());
        let solicitud = solicitud_hotspot_prueba();
        let marker = "WPA_SECRET_MARKER_EST01B_7A11";
        let sec = SecretoWpa::nuevo(marker).unwrap();
        assert!(!format!("{:?}", sec).contains(marker));

        // Absent + secreto en memoria: configura por UUID, reverifica Present y owned.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Absent);
            match recuperar_perfil_pendiente_con_secreto(&m, &store, &solicitud, Some(&sec))
                .unwrap()
            {
                RecuperacionNm::Completado(r) => assert_eq!(r.state, EstadoRegistroNm::Owned),
                otro => panic!("se esperaba Completado, obtenido {:?}", otro),
            }
            let llamadas = m.llamadas.lock().unwrap().clone();
            assert!(llamadas
                .iter()
                .any(|l| l == &format!("configurar_psk uuid={} secreto_presente=si", prep.uuid)));
            assert_eq!(
                llamadas
                    .iter()
                    .filter(|l| l.as_str() == format!("verificar_psk {}", prep.uuid))
                    .count(),
                2
            );
            assert!(llamadas.iter().all(|l| !l.contains(marker)));
            let texto = serializar_registro_propiedad_nm(&store.leer().unwrap().unwrap()).unwrap();
            assert!(!texto.contains(marker));
        }

        // Fallo de configuracion: conserva preparing y no expone el secreto.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Absent);
            *m.fallo_configurar_psk.lock().unwrap() = Some("stdin fallo".into());
            let err = recuperar_perfil_pendiente_con_secreto(&m, &store, &solicitud, Some(&sec))
                .unwrap_err();
            assert!(err.contains("no se pudo configurar PSK") && err.contains("preparing"));
            assert!(!err.contains(marker));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            assert!(m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.contains(marker)));
        }

        // Configuracion aplicada pero reverificacion Absent/Indeterminate: conserva.
        for resultado in [
            EstadoPsk::Absent,
            EstadoPsk::Indeterminate("dbus timeout".into()),
        ] {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid
                .lock()
                .unwrap()
                .insert(prep.uuid.clone(), EstadoPsk::Absent);
            *m.resultado_configurar_psk.lock().unwrap() = Some(resultado);
            let err = recuperar_perfil_pendiente_con_secreto(&m, &store, &solicitud, Some(&sec))
                .unwrap_err();
            assert!(err.contains("preparing"));
            assert!(!err.contains(marker));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
            let llamadas = m.llamadas.lock().unwrap();
            assert!(llamadas.iter().any(|l| l.starts_with("configurar_psk")));
            assert_eq!(
                llamadas
                    .iter()
                    .filter(|l| l.as_str().starts_with("verificar_psk"))
                    .count(),
                2
            );
        }

        // Indeterminate inicial: no intenta configurar ni reconstruir el secreto.
        {
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_prep.clone());
            let m = mock_con_creado(&prep, &p, &prep.temp_name);
            m.psk_por_uuid.lock().unwrap().insert(
                prep.uuid.clone(),
                EstadoPsk::Indeterminate("dbus caido".into()),
            );
            let err = recuperar_perfil_pendiente_con_secreto(&m, &store, &solicitud, Some(&sec))
                .unwrap_err();
            assert!(err.contains("no se pudo confirmar la PSK") && err.contains("preparing"));
            assert!(!err.contains(marker));
            assert!(m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("configurar_psk")));
            assert_eq!(store.leer().unwrap().unwrap(), reg_prep);
        }
    }

    #[test]
    fn est01b_recuperacion_preparing_ethernet_no_requiere_psk() {
        let sol = solicitud_ethernet_prueba();
        let u = uuid_v4('7');
        let op = "5".repeat(32);
        let mut prep = rec_creating_nuevo(&sol, &u, &op);
        prep.state = EstadoRegistroNm::Preparing;
        let reg_prep = RegistroPropiedadNm::nuevo().con_perfil(prep.clone());
        let store = MemStore::default();
        *store.reg.lock().unwrap() = Some(reg_prep.clone());
        let m = mock_con_creado(&prep, &props_ethernet(), &prep.temp_name);
        // El mock devuelve Indeterminate por defecto si se consulta PSK.
        match recuperar_perfil_pendiente(&m, &store, &sol).unwrap() {
            RecuperacionNm::Completado(r) => assert_eq!(r.state, EstadoRegistroNm::Owned),
            otro => panic!("se esperaba Completado, obtenido {:?}", otro),
        }
        let llamadas = m.llamadas.lock().unwrap().clone();
        assert!(llamadas
            .iter()
            .all(|l| !l.starts_with("verificar_psk") && !l.starts_with("configurar_psk")));
        assert_eq!(m.lista.lock().unwrap().len(), 1);

        // Discrepancia de fingerprint en Ethernet: conserva preparing sin modificar.
        prep.fingerprint = "0".repeat(64);
        let reg_malo = RegistroPropiedadNm::nuevo().con_perfil(prep.clone());
        let store2 = MemStore::default();
        *store2.reg.lock().unwrap() = Some(reg_malo.clone());
        let m2 = mock_con_creado(&prep, &props_ethernet(), &prep.temp_name);
        let err = recuperar_perfil_pendiente(&m2, &store2, &sol).unwrap_err();
        assert!(err.contains("no verificado") && err.contains("conservado"));
        assert_eq!(store2.leer().unwrap().unwrap(), reg_malo);
        assert!(m2.llamadas.lock().unwrap().is_empty());
    }

    #[test]
    fn est01b_creacion_reparacion_hotspot_no_escriben_owned_sin_psk_present() {
        let p = props_hotspot();
        let sol = solicitud_hotspot_prueba();
        for estado in [
            EstadoPsk::Absent,
            EstadoPsk::Indeterminate("dbus error".into()),
        ] {
            // Creacion (sin secreto): queda preparing, nunca owned.
            let u = uuid_v4('6');
            let m = MockNm::default();
            *m.estado_psk.lock().unwrap() = Some(estado.clone());
            let store = MemStore::default();
            let err = crear_perfil_gestionado(&m, &store, &sol, &"7".repeat(32), &u).unwrap_err();
            assert!(err.contains("preparing"));
            let reg = store.leer().unwrap().unwrap();
            assert_eq!(
                reg.obtener(RolPerfilNm::Hotspot).unwrap().state,
                EstadoRegistroNm::Preparing
            );
            assert_eq!(m.lista.lock().unwrap().len(), 1);
        }

        // Reparacion de perfil owned hotspot: no reescribe owned sin Present.
        let rec = rec_owned();
        let reg_owned = RegistroPropiedadNm::nuevo().con_perfil(rec.clone());
        for estado in [
            EstadoPsk::Absent,
            EstadoPsk::Indeterminate("dbus error".into()),
        ] {
            let m = mock_con_hotspot(&rec, &p);
            *m.estado_psk.lock().unwrap() = Some(estado);
            let store = MemStore::default();
            *store.reg.lock().unwrap() = Some(reg_owned.clone());
            let err = reparar_perfil_gestionado(&m, &store, &sol, false).unwrap_err();
            assert!(err.contains("preparing"));
            assert_eq!(store.leer().unwrap().unwrap(), reg_owned);
            assert!(m
                .llamadas
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("configurar_psk")));
        }
        let m_ok = mock_con_hotspot(&rec, &p);
        *m_ok.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
        let store_ok = MemStore::default();
        *store_ok.reg.lock().unwrap() = Some(reg_owned.clone());
        assert!(reparar_perfil_gestionado(&m_ok, &store_ok, &sol, false).is_ok());
    }

    #[test]
    fn est01b_preparing_legacy_sin_temp_name_se_recupera_por_uuid() {
        let p = props_hotspot();
        let mut prep = rec_owned();
        prep.state = EstadoRegistroNm::Preparing;
        prep.temp_name.clear();
        let reg_prep = RegistroPropiedadNm::nuevo().con_perfil(prep.clone());
        let store = MemStore::default();
        *store.reg.lock().unwrap() = Some(reg_prep);
        let m = mock_con_hotspot(&prep, &p);
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
        let sol = solicitud_hotspot_prueba();
        match recuperar_perfil_pendiente(&m, &store, &sol).unwrap() {
            RecuperacionNm::Completado(r) => assert_eq!(r.uuid, prep.uuid),
            otro => panic!("se esperaba Completado, obtenido {:?}", otro),
        }
    }

    #[test]
    fn evaluacion_psk_solo_acepta_presente_y_mantiene_preparing_ante_ausente_o_indeterminado() {
        assert!(evaluar_estado_psk(&EstadoPsk::Present).is_ok());
        assert!(evaluar_estado_psk(&EstadoPsk::Absent)
            .unwrap_err()
            .contains("preparing"));
        assert!(
            evaluar_estado_psk(&EstadoPsk::Indeterminate("error dbus".into()))
                .unwrap_err()
                .contains("preparing")
        );
        let m = MockNm::default();
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Absent);
        assert_eq!(m.verificar_psk_establecida(&uuid('1')), EstadoPsk::Absent);
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Indeterminate("timeout".into()));
        assert!(matches!(
            m.verificar_psk_establecida(&uuid('1')),
            EstadoPsk::Indeterminate(_)
        ));
        *m.estado_psk.lock().unwrap() = Some(EstadoPsk::Present);
        assert_eq!(m.verificar_psk_establecida(&uuid('1')), EstadoPsk::Present);
    }
}
