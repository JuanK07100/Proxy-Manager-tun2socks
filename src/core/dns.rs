// Planificacion y evaluacion logica de DNS del tunel.
// No ejecuta resolvectl ni modifica systemd-resolved.

pub const DNS_SERVIDORES: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
pub const DNS_DOMINIO_ENRUTAMIENTO: &str = "~.";
pub const DNS_DEFAULT_ROUTE: &str = "yes";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTunnelPlan {
    pub servidores: [&'static str; 2],
    pub dominio: &'static str,
    pub default_route: &'static str,
    pub solicitar_dot: bool,
}

pub fn planificar_dns_tunel(udp_supported: bool) -> DnsTunnelPlan {
    DnsTunnelPlan {
        servidores: DNS_SERVIDORES,
        dominio: DNS_DOMINIO_ENRUTAMIENTO,
        default_route: DNS_DEFAULT_ROUTE,
        solicitar_dot: !udp_supported,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsEstadoResolved {
    pub dns_configurado: bool,
    pub dot_activo: bool,
}

pub fn evaluar_estado_resolved(salida: &str) -> DnsEstadoResolved {
    DnsEstadoResolved {
        dns_configurado: salida.contains("1.1.1.1"),
        dot_activo: salida.contains("+DNSOverTLS"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTransport {
    DotTcp853,
    Udp53,
    Tcp53Fallback,
}

impl DnsTransport {
    pub fn como_texto(self) -> &'static str {
        match self {
            DnsTransport::DotTcp853 => "DoT/TCP853",
            DnsTransport::Udp53 => "UDP/53 nativo",
            DnsTransport::Tcp53Fallback => "TCP/53 fallback (lento)",
        }
    }
}

pub fn transporte_dns_efectivo(udp_supported: bool, dot_activo: bool) -> DnsTransport {
    if dot_activo {
        DnsTransport::DotTcp853
    } else if udp_supported {
        DnsTransport::Udp53
    } else {
        DnsTransport::Tcp53Fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_dns_conserva_servidores_dominio_y_dot_segun_udp() {
        let udp = planificar_dns_tunel(true);
        assert_eq!(udp.servidores, ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(udp.dominio, "~.");
        assert_eq!(udp.default_route, "yes");
        assert!(!udp.solicitar_dot);

        let sin_udp = planificar_dns_tunel(false);
        assert_eq!(sin_udp.servidores, ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(sin_udp.dominio, "~.");
        assert_eq!(sin_udp.default_route, "yes");
        assert!(sin_udp.solicitar_dot);
    }

    #[test]
    fn evaluar_resolved_detecta_servidor_y_dot_con_semantica_actual() {
        let completo = evaluar_estado_resolved(
            "Link 7 (tun0)\nCurrent DNS Server: 1.1.1.1\nDNSOverTLS: +DNSOverTLS",
        );
        assert!(completo.dns_configurado);
        assert!(completo.dot_activo);

        let sin_dot = evaluar_estado_resolved("Current DNS Server: 1.1.1.1\nDNSOverTLS: -");
        assert!(sin_dot.dns_configurado);
        assert!(!sin_dot.dot_activo);

        let sin_servidor = evaluar_estado_resolved("Link 7 (tun0)\nDNSOverTLS: +DNSOverTLS");
        assert!(!sin_servidor.dns_configurado);
        assert!(sin_servidor.dot_activo);

        let vacio = evaluar_estado_resolved("");
        assert!(!vacio.dns_configurado);
        assert!(!vacio.dot_activo);

        let parcial = evaluar_estado_resolved("1.1.1.1");
        assert!(parcial.dns_configurado);
        assert!(!parcial.dot_activo);
    }

    #[test]
    fn transporte_efectivo_prioriza_dot_sobre_udp_y_tcp_fallback() {
        assert_eq!(
            transporte_dns_efectivo(true, true),
            DnsTransport::DotTcp853
        );
        assert_eq!(
            transporte_dns_efectivo(false, true),
            DnsTransport::DotTcp853
        );
        assert_eq!(transporte_dns_efectivo(true, false), DnsTransport::Udp53);
        assert_eq!(
            transporte_dns_efectivo(false, false),
            DnsTransport::Tcp53Fallback
        );
        assert_eq!(DnsTransport::DotTcp853.como_texto(), "DoT/TCP853");
        assert_eq!(DnsTransport::Udp53.como_texto(), "UDP/53 nativo");
        assert_eq!(
            DnsTransport::Tcp53Fallback.como_texto(),
            "TCP/53 fallback (lento)"
        );
    }
}
