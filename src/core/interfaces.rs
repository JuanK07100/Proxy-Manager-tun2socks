// Logica pura de validacion, clasificacion y seleccion de interfaces de red.
// No lee /sys, no ejecuta comandos y no modifica interfaces.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipoInterfaz {
    Ethernet,
    Wifi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtributosInterfaz {
    pub tiene_device: bool,
    pub wireless: bool,
    pub phy80211: bool,
    pub tipo_ethernet: bool,
    pub operstate_up: bool,
    pub carrier_up: bool,
}

impl AtributosInterfaz {
    pub fn clasificar(&self) -> Option<TipoInterfaz> {
        if !self.tiene_device {
            return None;
        }
        if self.wireless || self.phy80211 {
            Some(TipoInterfaz::Wifi)
        } else if self.tipo_ethernet {
            Some(TipoInterfaz::Ethernet)
        } else {
            None
        }
    }

    pub fn prioridad(&self) -> u8 {
        match (self.operstate_up, self.carrier_up) {
            (true, true) => 0,
            (true, false) => 1,
            _ => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatoInterfaz {
    pub nombre: String,
    pub atributos: AtributosInterfaz,
}

pub fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

pub fn seleccionar_interfaz(
    candidatos: &[CandidatoInterfaz],
    tipo: TipoInterfaz,
) -> Option<String> {
    let mut elegibles: Vec<&CandidatoInterfaz> = candidatos
        .iter()
        .filter(|c| c.atributos.clasificar() == Some(tipo))
        .collect();
    // Orden estable por prioridad; ante empate se conserva el orden observado.
    elegibles.sort_by_key(|c| c.atributos.prioridad());
    elegibles.first().map(|c| c.nombre.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(
        tiene_device: bool,
        wireless: bool,
        phy80211: bool,
        tipo_ethernet: bool,
        operstate_up: bool,
        carrier_up: bool,
    ) -> AtributosInterfaz {
        AtributosInterfaz {
            tiene_device,
            wireless,
            phy80211,
            tipo_ethernet,
            operstate_up,
            carrier_up,
        }
    }

    fn candidato(nombre: &str, atributos: AtributosInterfaz) -> CandidatoInterfaz {
        CandidatoInterfaz {
            nombre: nombre.to_string(),
            atributos,
        }
    }

    #[test]
    fn valid_iface_conserva_reglas_y_limites() {
        for valido in [
            "eth0",
            "wlp4s0",
            "enp0s31f6",
            "a_b.c:d-e",
            "123456789012345",
        ] {
            assert!(valid_iface(valido), "rechazo valido {:?}", valido);
        }
        for malo in [
            "",
            "1234567890123456",
            "eth 0",
            "tun/0",
            "eth\t0",
            "eth\n0",
            "ñandu",
            "eth@0",
        ] {
            assert!(!valid_iface(malo), "acepto invalido {:?}", malo);
        }
    }

    #[test]
    fn atributos_clasifican_ethernet_wifi_y_excluyen_no_elegibles() {
        let eth = attrs(true, false, false, true, true, true);
        assert_eq!(eth.clasificar(), Some(TipoInterfaz::Ethernet));
        let wifi_wireless = attrs(true, true, false, false, true, true);
        assert_eq!(wifi_wireless.clasificar(), Some(TipoInterfaz::Wifi));
        let wifi_phy = attrs(true, false, true, true, true, true);
        assert_eq!(wifi_phy.clasificar(), Some(TipoInterfaz::Wifi));

        // Sin dispositivo fisico no es elegible aunque declare tipo Wi-Fi.
        assert_eq!(attrs(false, true, false, true, true, true).clasificar(), None);
        // Ethernet requiere type 1.
        assert_eq!(attrs(true, false, false, false, true, true).clasificar(), None);
        // Wi-Fi no requiere type 1.
        assert_eq!(attrs(true, true, false, false, true, true).clasificar(), Some(TipoInterfaz::Wifi));
    }

    #[test]
    fn prioridad_conserva_operstate_y_carrier() {
        assert_eq!(attrs(true, false, false, true, true, true).prioridad(), 0);
        assert_eq!(attrs(true, false, false, true, true, false).prioridad(), 1);
        assert_eq!(attrs(true, false, false, true, false, true).prioridad(), 2);
        assert_eq!(attrs(true, false, false, true, false, false).prioridad(), 2);
    }

    #[test]
    fn seleccion_filtra_por_tipo_prioriza_y_conserva_empates() {
        assert_eq!(seleccionar_interfaz(&[], TipoInterfaz::Ethernet), None);

        let candidatos = vec![
            candidato("wlan9", attrs(true, true, false, false, true, true)),
            candidato("enp9", attrs(true, false, false, true, false, false)),
            candidato("enp1", attrs(true, false, false, true, true, false)),
            candidato("enp0", attrs(true, false, false, true, true, true)),
            candidato("virt0", attrs(false, false, false, true, true, true)),
            candidato("wlan1", attrs(true, true, false, false, true, true)),
        ];
        assert_eq!(
            seleccionar_interfaz(&candidatos, TipoInterfaz::Ethernet),
            Some("enp0".to_string())
        );
        // Empate de prioridad (wlan9 antes que wlan1): conserva orden observado.
        assert_eq!(
            seleccionar_interfaz(&candidatos, TipoInterfaz::Wifi),
            Some("wlan9".to_string())
        );

        let solo_prioridad_baja = vec![
            candidato("enp1", attrs(true, false, false, true, true, false)),
            candidato("enp2", attrs(true, false, false, true, true, true)),
        ];
        assert_eq!(
            seleccionar_interfaz(&solo_prioridad_baja, TipoInterfaz::Ethernet),
            Some("enp2".to_string())
        );

        let sin_elegibles = vec![
            candidato("virt0", attrs(false, false, false, true, true, true)),
            candidato("wlan0", attrs(true, true, false, false, true, true)),
        ];
        assert_eq!(
            seleccionar_interfaz(&sin_elegibles, TipoInterfaz::Ethernet),
            None
        );
        assert_eq!(
            seleccionar_interfaz(&sin_elegibles, TipoInterfaz::Wifi),
            Some("wlan0".to_string())
        );
    }
}
