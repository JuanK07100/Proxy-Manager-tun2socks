// Validacion pura de perfiles NetworkManager para hotspot Wi-Fi.
// No ejecuta nmcli ni modifica perfiles o interfaces.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotspotProfile {
    pub interface: String,
    pub mode: String,
    pub ipv4_method: String,
    pub ipv6_method: String,
}

pub fn validar_perfil_hotspot(
    perfil: &HotspotProfile,
    iface_esperada: &str,
    conn: &str,
) -> Result<(), String> {
    if !perfil.interface.is_empty() && perfil.interface != iface_esperada {
        return Err(format!(
            "El perfil usa '{}', pero la interfaz hotspot configurada es '{}'.",
            perfil.interface, iface_esperada
        ));
    }
    if perfil.mode != "ap" {
        return Err("El perfil no esta configurado en modo AP.".to_string());
    }
    if perfil.ipv4_method != "shared" {
        return Err("El perfil debe utilizar ipv4.method shared.".to_string());
    }
    if perfil.ipv6_method != "disabled" {
        return Err(format!(
            "El perfil debe tener ipv6.method disabled. Corrigelo con: sudo nmcli connection modify '{}' ipv6.method disabled",
            conn
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perfil_valido() -> HotspotProfile {
        HotspotProfile {
            interface: "wlan0".to_string(),
            mode: "ap".to_string(),
            ipv4_method: "shared".to_string(),
            ipv6_method: "disabled".to_string(),
        }
    }

    #[test]
    fn validar_hotspot_acepta_perfil_correcto_e_interfaz_vacia() {
        assert_eq!(
            validar_perfil_hotspot(&perfil_valido(), "wlan0", "Proxy-Hotspot"),
            Ok(())
        );
        let mut vacio = perfil_valido();
        vacio.interface.clear();
        assert_eq!(
            validar_perfil_hotspot(&vacio, "wlan0", "Proxy-Hotspot"),
            Ok(())
        );
    }

    #[test]
    fn validar_hotspot_conserva_orden_mensajes_y_rechazos() {
        let mut perfil = perfil_valido();
        perfil.interface = "wlan9".to_string();
        assert_eq!(
            validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot").unwrap_err(),
            "El perfil usa 'wlan9', pero la interfaz hotspot configurada es 'wlan0'."
        );

        let mut perfil = perfil_valido();
        perfil.mode = "infrastructure".to_string();
        assert_eq!(
            validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot").unwrap_err(),
            "El perfil no esta configurado en modo AP."
        );

        let mut perfil = perfil_valido();
        perfil.ipv4_method = "manual".to_string();
        assert_eq!(
            validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot").unwrap_err(),
            "El perfil debe utilizar ipv4.method shared."
        );

        let mut perfil = perfil_valido();
        perfil.ipv6_method = "auto".to_string();
        assert_eq!(
            validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot").unwrap_err(),
            "El perfil debe tener ipv6.method disabled. Corrigelo con: sudo nmcli connection modify 'Proxy-Hotspot' ipv6.method disabled"
        );

        // Con varios campos invalidos prevalece el primero en el orden actual.
        let perfil = HotspotProfile {
            interface: "wlan9".to_string(),
            mode: "infrastructure".to_string(),
            ipv4_method: "manual".to_string(),
            ipv6_method: "auto".to_string(),
        };
        assert!(validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot")
            .unwrap_err()
            .starts_with("El perfil usa"));
        let perfil = HotspotProfile {
            interface: String::new(),
            mode: "infrastructure".to_string(),
            ipv4_method: "manual".to_string(),
            ipv6_method: "auto".to_string(),
        };
        assert_eq!(
            validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot").unwrap_err(),
            "El perfil no esta configurado en modo AP."
        );
        let perfil = HotspotProfile {
            interface: String::new(),
            mode: "ap".to_string(),
            ipv4_method: "manual".to_string(),
            ipv6_method: "auto".to_string(),
        };
        assert_eq!(
            validar_perfil_hotspot(&perfil, "wlan0", "Proxy-Hotspot").unwrap_err(),
            "El perfil debe utilizar ipv4.method shared."
        );
    }
}
