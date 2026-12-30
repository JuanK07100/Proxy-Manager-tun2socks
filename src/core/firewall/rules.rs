// Generacion pura de reglas nftables del kill switch y aislamiento de clientes.
// No ejecuta nft ni consulta el sistema; recibe una especificacion explicita.

use crate::core::config::{validar_cidr_v4, validar_ip, validar_nft_table};
use crate::core::interfaces::valid_iface;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClienteNft {
    pub iface: String,
    pub network: String,
    pub es_ethernet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillswitchSpec {
    pub table: String,
    pub tun: String,
    pub upstream: String,
    pub proxy_ip: String,
    pub proxy_port: u16,
    pub clientes: Vec<ClienteNft>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftRoles {
    pub table: String,
    pub tun: String,
    pub proxy_port: u16,
    pub hotspot_iface: String,
    pub hotspot_network: String,
    pub ethernet_iface: String,
    pub ethernet_network: String,
}

pub fn construir_clientes_nft(
    upstream: &str,
    hot_iface: &str,
    hot_net: &str,
    eth_iface: &str,
    eth_net: &str,
) -> Result<Vec<ClienteNft>, String> {
    if !valid_iface(upstream) {
        return Err("interfaz upstream no valida".to_string());
    }
    if !valid_iface(hot_iface) {
        return Err(format!("interfaz hotspot no valida: '{}'", hot_iface));
    }
    if !valid_iface(eth_iface) {
        return Err(format!("interfaz Ethernet no valida: '{}'", eth_iface));
    }
    if !validar_cidr_v4(hot_net) {
        return Err(format!("red del hotspot no valida: '{}'", hot_net));
    }
    if !validar_cidr_v4(eth_net) {
        return Err(format!("red Ethernet no valida: '{}'", eth_net));
    }

    let entradas = [(hot_iface, hot_net, false), (eth_iface, eth_net, true)];
    let mut clientes: Vec<ClienteNft> = Vec::new();
    for (iface, net, es_ethernet) in entradas {
        if iface == upstream {
            continue;
        }
        if let Some(existente) = clientes.iter_mut().find(|c| c.iface == iface) {
            if existente.network != net {
                return Err(format!(
                    "la interfaz '{}' esta configurada con redes incompatibles: {} y {}",
                    iface, existente.network, net
                ));
            }
            existente.es_ethernet = existente.es_ethernet || es_ethernet;
        } else {
            clientes.push(ClienteNft {
                iface: iface.to_string(),
                network: net.to_string(),
                es_ethernet,
            });
        }
    }
    Ok(clientes)
}

pub fn construir_spec_killswitch(
    roles: &NftRoles,
    upstream: &str,
    proxy_ip: &str,
) -> Result<KillswitchSpec, String> {
    if !validar_nft_table(&roles.table) {
        return Err("tabla nftables no valida para el kill switch".to_string());
    }
    if !valid_iface(&roles.tun) {
        return Err("interfaz del tunel no valida".to_string());
    }
    if !valid_iface(upstream) {
        return Err("interfaz upstream no valida".to_string());
    }
    if !validar_ip(proxy_ip) {
        return Err("IP SOCKS5 no valida para el kill switch".to_string());
    }
    if roles.proxy_port == 0 {
        return Err("puerto SOCKS5 no valido para el kill switch".to_string());
    }
    let clientes = construir_clientes_nft(
        upstream,
        &roles.hotspot_iface,
        &roles.hotspot_network,
        &roles.ethernet_iface,
        &roles.ethernet_network,
    )?;
    Ok(KillswitchSpec {
        table: roles.table.clone(),
        tun: roles.tun.clone(),
        upstream: upstream.to_string(),
        proxy_ip: proxy_ip.to_string(),
        proxy_port: roles.proxy_port,
        clientes,
    })
}

pub fn generar_reglas_nft(spec: &KillswitchSpec) -> String {
    let mut out = String::new();
    out.push_str(&format!("table inet {} {{\n", spec.table));

    out.push_str("    chain output_guard {\n");
    out.push_str("        type filter hook output priority -5; policy accept;\n");
    out.push_str("        oifname \"lo\" counter accept\n");
    out.push_str("        meta nfproto ipv6 counter drop\n");
    out.push_str(&format!(
        "        oifname \"{}\" counter accept\n",
        spec.tun
    ));
    for c in &spec.clientes {
        out.push_str(&format!(
            "        # LAN permitida en la interfaz de clientes {}.\n",
            c.iface
        ));
        out.push_str(&format!(
            "        oifname \"{}\" ip daddr {} counter accept\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        oifname \"{}\" udp sport 67 udp dport 68 counter accept\n",
            c.iface
        ));
        if c.es_ethernet {
            out.push_str(&format!(
                "        oifname \"{}\" udp sport 68 udp dport 67 counter accept\n",
                c.iface
            ));
        }
    }
    out.push_str(
        "        # Unico trafico externo permitido al host: SOCKS5 por el upstream y DHCPv4.\n",
    );
    out.push_str(&format!(
        "        oifname \"{}\" ip daddr {} tcp dport {} counter accept\n",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    ));
    out.push_str(&format!(
        "        oifname \"{}\" ip daddr {} udp dport {} counter accept\n",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    ));
    out.push_str(&format!(
        "        oifname \"{}\" udp sport 68 udp dport 67 counter accept\n",
        spec.upstream
    ));
    out.push_str("        counter drop\n");
    out.push_str("    }\n");

    out.push_str("    chain forward_guard {\n");
    out.push_str("        type filter hook forward priority -5; policy drop;\n");
    for c in &spec.clientes {
        out.push_str(&format!(
            "        # Clientes en {}: solo IPv4 de {} hacia el tunel.\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" meta nfproto ipv6 counter drop\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr != {} counter drop\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" counter accept\n",
            c.iface, spec.tun
        ));
        out.push_str(&format!("        iifname \"{}\" counter drop\n", c.iface));
        out.push_str(&format!(
            "        # Retorno del tunel hacia {}: solo conexiones establecidas/relacionadas de {}.\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" ct state established,related ip daddr {} counter accept\n",
            spec.tun, c.iface, c.network
        ));
    }
    out.push_str("    }\n");

    out.push_str("    chain input_guard {\n");
    out.push_str("        type filter hook input priority filter - 5; policy accept;\n");
    for c in &spec.clientes {
        out.push_str(&format!(
            "        # Clientes en {}: aislar servicios del host sin romper DHCP/DNS.\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" meta nfproto ipv6 counter drop\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" udp sport 68 udp dport 67 counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" udp sport 67 udp dport 68 counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ct state established,related counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" icmp type echo-request counter accept\n",
            c.iface
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr != {} counter drop\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr {} udp dport 53 counter accept\n",
            c.iface, c.network
        ));
        out.push_str(&format!(
            "        iifname \"{}\" ip saddr {} tcp dport 53 counter accept\n",
            c.iface, c.network
        ));
        out.push_str(&format!("        iifname \"{}\" counter drop\n", c.iface));
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::firewall::validar_reglas_killswitch;

    fn spec_dos_clientes() -> KillswitchSpec {
        KillswitchSpec {
            table: "p51_proxy_guard".to_string(),
            tun: "tun0".to_string(),
            upstream: "wwan0".to_string(),
            proxy_ip: "10.221.171.82".to_string(),
            proxy_port: 1080,
            clientes: vec![
                ClienteNft {
                    iface: "wlan0".to_string(),
                    network: "10.42.0.0/24".to_string(),
                    es_ethernet: false,
                },
                ClienteNft {
                    iface: "eth0".to_string(),
                    network: "192.168.1.0/24".to_string(),
                    es_ethernet: true,
                },
            ],
        }
    }

    struct PaqueteForward<'a> {
        iifname: Option<&'a str>,
        oifname: Option<&'a str>,
        nfproto: &'a str,
        saddr: &'a str,
        daddr: &'a str,
        establecido: bool,
        relacionado: bool,
    }

    fn cadena_de(rules: &str, nombre: &str) -> String {
        let inicio = rules
            .find(&format!("chain {} {{", nombre))
            .expect("cadena no encontrada");
        let resto = &rules[inicio..];
        let fin = resto.find("\n    }\n").unwrap_or(resto.len());
        resto[..fin].to_string()
    }

    fn ip_en_cidr(ip: &str, cidr: &str) -> bool {
        let (red, prefijo) = match cidr.split_once('/') {
            Some(v) => v,
            None => return false,
        };
        let prefijo: u32 = match prefijo.parse() {
            Ok(p) if p <= 32 => p,
            _ => return false,
        };
        let ip: u32 = match ip.parse::<std::net::Ipv4Addr>() {
            Ok(a) => u32::from(a),
            Err(_) => return false,
        };
        let red: u32 = match red.parse::<std::net::Ipv4Addr>() {
            Ok(a) => u32::from(a),
            Err(_) => return false,
        };
        let mascara = if prefijo == 0 {
            0
        } else {
            u32::MAX << (32 - prefijo)
        };
        (ip & mascara) == (red & mascara)
    }

    fn evaluar_forward(rules: &str, p: &PaqueteForward) -> &'static str {
        let cadena = cadena_de(rules, "forward_guard");
        let mut politica = "drop";
        for raw in cadena.lines().map(str::trim) {
            if raw.is_empty() || raw.starts_with('#') || raw.starts_with("chain ") {
                continue;
            }
            if raw.starts_with("type ") {
                politica = if raw.contains("policy accept;") {
                    "accept"
                } else {
                    "drop"
                };
                continue;
            }
            let toks: Vec<&str> = raw.split_whitespace().collect();
            let mut ok = true;
            let mut veredicto = None;
            let mut i = 0;
            while i < toks.len() {
                match toks[i] {
                    "iifname" if i + 1 < toks.len() => {
                        if p.iifname != Some(toks[i + 1].trim_matches('"')) {
                            ok = false;
                        }
                        i += 2;
                    }
                    "oifname" if i + 1 < toks.len() => {
                        if p.oifname != Some(toks[i + 1].trim_matches('"')) {
                            ok = false;
                        }
                        i += 2;
                    }
                    "meta" if toks.get(i + 1) == Some(&"nfproto") && i + 2 < toks.len() => {
                        if p.nfproto != toks[i + 2] {
                            ok = false;
                        }
                        i += 3;
                    }
                    "ip" if toks.get(i + 1) == Some(&"saddr")
                        && toks.get(i + 2) == Some(&"!=")
                        && i + 3 < toks.len() =>
                    {
                        if ip_en_cidr(p.saddr, toks[i + 3]) {
                            ok = false;
                        }
                        i += 4;
                    }
                    "ip" if toks.get(i + 1) == Some(&"daddr") && i + 2 < toks.len() => {
                        if !ip_en_cidr(p.daddr, toks[i + 2]) {
                            ok = false;
                        }
                        i += 3;
                    }
                    "ct" if toks.get(i + 1) == Some(&"state") => {
                        if !(p.establecido || p.relacionado) {
                            ok = false;
                        }
                        i += 3;
                    }
                    "accept" => {
                        veredicto = Some("accept");
                        i += 1;
                    }
                    "drop" => {
                        veredicto = Some("drop");
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if ok {
                return veredicto.unwrap_or(politica);
            }
        }
        politica
    }

    fn paquete<'a>(
        iifname: Option<&'a str>,
        oifname: Option<&'a str>,
        nfproto: &'a str,
        saddr: &'a str,
        daddr: &'a str,
        establecido: bool,
    ) -> PaqueteForward<'a> {
        PaqueteForward {
            iifname,
            oifname,
            nfproto,
            saddr,
            daddr,
            establecido,
            relacionado: false,
        }
    }

    #[test]
    fn generar_reglas_nft_es_determinista_y_coincide_con_fixture() {
        let spec = spec_dos_clientes();
        let rules = generar_reglas_nft(&spec);
        assert_eq!(rules, generar_reglas_nft(&spec));
        assert_eq!(
            rules,
            r#"table inet p51_proxy_guard {
    chain output_guard {
        type filter hook output priority -5; policy accept;
        oifname "lo" counter accept
        meta nfproto ipv6 counter drop
        oifname "tun0" counter accept
        # LAN permitida en la interfaz de clientes wlan0.
        oifname "wlan0" ip daddr 10.42.0.0/24 counter accept
        oifname "wlan0" udp sport 67 udp dport 68 counter accept
        # LAN permitida en la interfaz de clientes eth0.
        oifname "eth0" ip daddr 192.168.1.0/24 counter accept
        oifname "eth0" udp sport 67 udp dport 68 counter accept
        oifname "eth0" udp sport 68 udp dport 67 counter accept
        # Unico trafico externo permitido al host: SOCKS5 por el upstream y DHCPv4.
        oifname "wwan0" ip daddr 10.221.171.82 tcp dport 1080 counter accept
        oifname "wwan0" ip daddr 10.221.171.82 udp dport 1080 counter accept
        oifname "wwan0" udp sport 68 udp dport 67 counter accept
        counter drop
    }
    chain forward_guard {
        type filter hook forward priority -5; policy drop;
        # Clientes en wlan0: solo IPv4 de 10.42.0.0/24 hacia el tunel.
        iifname "wlan0" meta nfproto ipv6 counter drop
        iifname "wlan0" ip saddr != 10.42.0.0/24 counter drop
        iifname "wlan0" oifname "tun0" counter accept
        iifname "wlan0" counter drop
        # Retorno del tunel hacia wlan0: solo conexiones establecidas/relacionadas de 10.42.0.0/24.
        iifname "tun0" oifname "wlan0" ct state established,related ip daddr 10.42.0.0/24 counter accept
        # Clientes en eth0: solo IPv4 de 192.168.1.0/24 hacia el tunel.
        iifname "eth0" meta nfproto ipv6 counter drop
        iifname "eth0" ip saddr != 192.168.1.0/24 counter drop
        iifname "eth0" oifname "tun0" counter accept
        iifname "eth0" counter drop
        # Retorno del tunel hacia eth0: solo conexiones establecidas/relacionadas de 192.168.1.0/24.
        iifname "tun0" oifname "eth0" ct state established,related ip daddr 192.168.1.0/24 counter accept
    }
    chain input_guard {
        type filter hook input priority filter - 5; policy accept;
        # Clientes en wlan0: aislar servicios del host sin romper DHCP/DNS.
        iifname "wlan0" meta nfproto ipv6 counter drop
        iifname "wlan0" udp sport 68 udp dport 67 counter accept
        iifname "wlan0" udp sport 67 udp dport 68 counter accept
        iifname "wlan0" ct state established,related counter accept
        iifname "wlan0" icmp type echo-request counter accept
        iifname "wlan0" ip saddr != 10.42.0.0/24 counter drop
        iifname "wlan0" ip saddr 10.42.0.0/24 udp dport 53 counter accept
        iifname "wlan0" ip saddr 10.42.0.0/24 tcp dport 53 counter accept
        iifname "wlan0" counter drop
        # Clientes en eth0: aislar servicios del host sin romper DHCP/DNS.
        iifname "eth0" meta nfproto ipv6 counter drop
        iifname "eth0" udp sport 68 udp dport 67 counter accept
        iifname "eth0" udp sport 67 udp dport 68 counter accept
        iifname "eth0" ct state established,related counter accept
        iifname "eth0" icmp type echo-request counter accept
        iifname "eth0" ip saddr != 192.168.1.0/24 counter drop
        iifname "eth0" ip saddr 192.168.1.0/24 udp dport 53 counter accept
        iifname "eth0" ip saddr 192.168.1.0/24 tcp dport 53 counter accept
        iifname "eth0" counter drop
    }
}
"#
        );
    }

    #[test]
    fn generar_reglas_nft_sin_clientes_no_emite_aislamiento() {
        let spec = KillswitchSpec {
            table: "p51_proxy_guard".to_string(),
            tun: "tun0".to_string(),
            upstream: "wwan0".to_string(),
            proxy_ip: "10.221.171.82".to_string(),
            proxy_port: 1080,
            clientes: Vec::new(),
        };
        let rules = generar_reglas_nft(&spec);
        assert_eq!(rules, generar_reglas_nft(&spec));
        assert!(!rules.contains("iifname"));
        assert!(!rules.contains("udp dport 53"));
        assert!(!rules.contains("wlan0"));
        let chains: Vec<&str> = rules
            .lines()
            .filter(|l| l.trim_start().starts_with("chain "))
            .collect();
        assert_eq!(
            chains,
            vec![
                "    chain output_guard {",
                "    chain forward_guard {",
                "    chain input_guard {",
            ]
        );
        assert!(rules
            .contains("oifname \"wwan0\" ip daddr 10.221.171.82 tcp dport 1080 counter accept"));
        assert!(rules
            .contains("oifname \"wwan0\" ip daddr 10.221.171.82 udp dport 1080 counter accept"));
        assert_eq!(rules.matches("    chain ").count(), 3);
        assert!(cadena_de(&rules, "forward_guard")
            .contains("type filter hook forward priority -5; policy drop;"));
        let p = paquete(
            Some("docker0"),
            Some("wwan0"),
            "ipv4",
            "172.17.0.2",
            "1.1.1.1",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &p), "drop");
    }

    #[test]
    fn forward_policy_drop_permite_solo_flujos_legitimos() {
        let spec = spec_dos_clientes();
        let rules = generar_reglas_nft(&spec);
        assert!(cadena_de(&rules, "forward_guard")
            .contains("type filter hook forward priority -5; policy drop;"));

        let hotspot = paquete(
            Some("wlan0"),
            Some("tun0"),
            "ipv4",
            "10.42.0.5",
            "1.1.1.1",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &hotspot), "accept");

        let ethernet = paquete(
            Some("eth0"),
            Some("tun0"),
            "ipv4",
            "192.168.1.50",
            "1.1.1.1",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &ethernet), "accept");

        let retorno_hotspot = paquete(
            Some("tun0"),
            Some("wlan0"),
            "ipv4",
            "1.1.1.1",
            "10.42.0.5",
            true,
        );
        assert_eq!(evaluar_forward(&rules, &retorno_hotspot), "accept");

        let retorno_ethernet = paquete(
            Some("tun0"),
            Some("eth0"),
            "ipv4",
            "1.1.1.1",
            "192.168.1.50",
            true,
        );
        assert_eq!(evaluar_forward(&rules, &retorno_ethernet), "accept");

        let retorno_no_establecido = paquete(
            Some("tun0"),
            Some("wlan0"),
            "ipv4",
            "1.1.1.1",
            "10.42.0.5",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &retorno_no_establecido), "drop");

        let retorno_red_ajena = paquete(
            Some("tun0"),
            Some("wlan0"),
            "ipv4",
            "1.1.1.1",
            "10.43.0.5",
            true,
        );
        assert_eq!(evaluar_forward(&rules, &retorno_red_ajena), "drop");

        let tun_a_upstream = paquete(
            Some("tun0"),
            Some("wwan0"),
            "ipv4",
            "1.1.1.1",
            "8.8.8.8",
            true,
        );
        assert_eq!(evaluar_forward(&rules, &tun_a_upstream), "drop");

        let directo_upstream = paquete(
            Some("wlan0"),
            Some("wwan0"),
            "ipv4",
            "10.42.0.5",
            "1.1.1.1",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &directo_upstream), "drop");

        let origen_ajeno = paquete(
            Some("wlan0"),
            Some("tun0"),
            "ipv4",
            "10.43.0.5",
            "1.1.1.1",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &origen_ajeno), "drop");

        let ipv6_cliente = paquete(
            Some("wlan0"),
            Some("tun0"),
            "ipv6",
            "10.42.0.5",
            "1.1.1.1",
            false,
        );
        assert_eq!(evaluar_forward(&rules, &ipv6_cliente), "drop");

        let upstream_entrante = paquete(
            Some("wwan0"),
            Some("wlan0"),
            "ipv4",
            "1.1.1.1",
            "10.42.0.5",
            true,
        );
        assert_eq!(evaluar_forward(&rules, &upstream_entrante), "drop");
    }

    #[test]
    fn forward_policy_drop_bloquea_interfaces_no_contempladas() {
        let spec = spec_dos_clientes();
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let forward = cadena_de(&rules, "forward_guard");
        assert!(!forward.contains("veth"));
        assert!(!forward.contains("docker0"));
        assert!(!forward.contains("virbr0"));

        for (iif, saddr) in [
            ("veth1234", "172.17.0.2"),
            ("docker0", "172.17.0.2"),
            ("virbr0", "192.168.122.10"),
            ("br-desconocida", "10.99.0.2"),
            ("eth1", "10.99.1.2"),
        ] {
            let hacia_upstream = paquete(Some(iif), Some("wwan0"), "ipv4", saddr, "1.1.1.1", false);
            assert_eq!(
                evaluar_forward(&rules, &hacia_upstream),
                "drop",
                "{} no debe reenviar directo al upstream",
                iif
            );
            let hacia_tun = paquete(Some(iif), Some("tun0"), "ipv4", saddr, "1.1.1.1", false);
            assert_eq!(
                evaluar_forward(&rules, &hacia_tun),
                "drop",
                "{} no debe obtener acceso por omision",
                iif
            );
            let retorno = paquete(Some("tun0"), Some(iif), "ipv4", "1.1.1.1", saddr, true);
            assert_eq!(
                evaluar_forward(&rules, &retorno),
                "drop",
                "retorno hacia {} no contemplada debe descartarse",
                iif
            );
        }
    }
}
