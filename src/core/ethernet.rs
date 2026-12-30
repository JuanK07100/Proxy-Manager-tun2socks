// Validacion pura de perfiles NetworkManager para comparticion Ethernet.
// No ejecuta nmcli ni modifica perfiles o interfaces.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetProfile {
    pub interface: String,
    pub ipv4_method: String,
    pub ipv4_addresses: String,
    pub ipv4_shared_dhcp_range: String,
    pub ipv6_method: String,
    pub ipv4_never_default: String,
    pub autoconnect: String,
}

pub fn normalize_dhcp_range(s: &str) -> String {
    s.split(',')
        .map(|p| p.trim())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn validar_perfil_ethernet(
    perfil: &EthernetProfile,
    iface_esperada: &str,
    conn: &str,
    address_esperada: &str,
    dhcp_range_esperado: &str,
) -> Result<(), String> {
    if !perfil.interface.is_empty() && perfil.interface != iface_esperada {
        return Err(format!(
            "El perfil '{}' esta ligado a '{}', no a '{}'.",
            conn, perfil.interface, iface_esperada
        ));
    }
    if perfil.ipv4_method != "shared" {
        return Err("El perfil Ethernet debe usar ipv4.method shared.".to_string());
    }
    if perfil.ipv4_addresses != address_esperada {
        return Err(format!(
            "Direccion incorrecta en {}: '{}' (esperada: {}).",
            conn, perfil.ipv4_addresses, address_esperada
        ));
    }
    if normalize_dhcp_range(&perfil.ipv4_shared_dhcp_range)
        != normalize_dhcp_range(dhcp_range_esperado)
    {
        return Err(format!(
            "Rango DHCP incorrecto: '{}' (esperado: {}).",
            perfil.ipv4_shared_dhcp_range, dhcp_range_esperado
        ));
    }
    if perfil.ipv6_method != "disabled" {
        return Err("El perfil Ethernet debe tener IPv6 desactivado.".to_string());
    }
    if perfil.autoconnect != "no" {
        return Err("El perfil debe mantener connection.autoconnect=no para evitar compartir sin el kill switch.".to_string());
    }
    match perfil.ipv4_never_default.as_str() {
        "yes" | "si" | "sí" | "true" | "1" => Ok(()),
        _ => Err("El perfil debe tener ipv4.never-default=yes.".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perfil_valido() -> EthernetProfile {
        EthernetProfile {
            interface: "eth0".to_string(),
            ipv4_method: "shared".to_string(),
            ipv4_addresses: "192.168.1.2/24".to_string(),
            ipv4_shared_dhcp_range: "192.168.1.117,192.168.1.254".to_string(),
            ipv6_method: "disabled".to_string(),
            ipv4_never_default: "yes".to_string(),
            autoconnect: "no".to_string(),
        }
    }

    fn validar(perfil: &EthernetProfile) -> Result<(), String> {
        validar_perfil_ethernet(
            perfil,
            "eth0",
            "Proxy-Ethernet",
            "192.168.1.2/24",
            "192.168.1.117,192.168.1.254",
        )
    }

    #[test]
    fn normalize_dhcp_range_conserva_espacios_y_orden_sin_ordenar() {
        assert_eq!(
            normalize_dhcp_range(" 192.168.1.117 , 192.168.1.254 "),
            "192.168.1.117,192.168.1.254"
        );
        assert_eq!(
            normalize_dhcp_range("192.168.1.254,192.168.1.117"),
            "192.168.1.254,192.168.1.117"
        );
        assert_eq!(normalize_dhcp_range(""), "");
        assert_eq!(normalize_dhcp_range("a,b,c"), "a,b,c");
    }

    #[test]
    fn validar_ethernet_acepta_interfaz_vacia_y_never_default_validos() {
        assert_eq!(validar(&perfil_valido()), Ok(()));
        let mut vacio = perfil_valido();
        vacio.interface.clear();
        assert_eq!(validar(&vacio), Ok(()));
        for valor in ["yes", "si", "sí", "true", "1"] {
            let mut perfil = perfil_valido();
            perfil.ipv4_never_default = valor.to_string();
            assert_eq!(validar(&perfil), Ok(()), "valor valido rechazado: {}", valor);
        }
        let mut espacios = perfil_valido();
        espacios.ipv4_shared_dhcp_range = " 192.168.1.117 , 192.168.1.254 ".to_string();
        assert_eq!(validar(&espacios), Ok(()));
    }

    #[test]
    fn validar_ethernet_conserva_orden_mensajes_y_rechazos() {
        let mut perfil = perfil_valido();
        perfil.interface = "eth9".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "El perfil 'Proxy-Ethernet' esta ligado a 'eth9', no a 'eth0'."
        );

        let mut perfil = perfil_valido();
        perfil.ipv4_method = "manual".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "El perfil Ethernet debe usar ipv4.method shared."
        );

        let mut perfil = perfil_valido();
        perfil.ipv4_addresses = "192.168.9.2/24".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "Direccion incorrecta en Proxy-Ethernet: '192.168.9.2/24' (esperada: 192.168.1.2/24)."
        );

        let mut perfil = perfil_valido();
        perfil.ipv4_shared_dhcp_range = "192.168.1.10,192.168.1.20".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "Rango DHCP incorrecto: '192.168.1.10,192.168.1.20' (esperado: 192.168.1.117,192.168.1.254)."
        );

        let mut perfil = perfil_valido();
        perfil.ipv6_method = "auto".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "El perfil Ethernet debe tener IPv6 desactivado."
        );

        let mut perfil = perfil_valido();
        perfil.autoconnect = "yes".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "El perfil debe mantener connection.autoconnect=no para evitar compartir sin el kill switch."
        );

        let mut perfil = perfil_valido();
        perfil.ipv4_never_default = "no".to_string();
        assert_eq!(
            validar(&perfil).unwrap_err(),
            "El perfil debe tener ipv4.never-default=yes."
        );

        let perfil = EthernetProfile {
            interface: "eth9".to_string(),
            ipv4_method: "manual".to_string(),
            ipv4_addresses: String::new(),
            ipv4_shared_dhcp_range: String::new(),
            ipv6_method: "auto".to_string(),
            ipv4_never_default: "no".to_string(),
            autoconnect: "yes".to_string(),
        };
        assert!(validar(&perfil).unwrap_err().starts_with("El perfil 'Proxy-Ethernet' esta ligado"));
    }
}
