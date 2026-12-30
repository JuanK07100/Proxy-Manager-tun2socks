// Generacion pura de reglas nftables del kill switch y aislamiento de clientes.
// No ejecuta nft ni consulta el sistema; recibe una especificacion explicita.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ClienteNft {
    pub(super) iface: String,
    pub(super) network: String,
    pub(super) es_ethernet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KillswitchSpec {
    pub(super) table: String,
    pub(super) tun: String,
    pub(super) upstream: String,
    pub(super) proxy_ip: String,
    pub(super) proxy_port: u16,
    pub(super) clientes: Vec<ClienteNft>,
}

pub(super) fn generar_reglas_nft(spec: &KillswitchSpec) -> String {
    let mut out = String::new();
    out.push_str(&format!("table inet {} {{\n", spec.table));

    out.push_str("    chain output_guard {\n");
    out.push_str("        type filter hook output priority -5; policy accept;\n");
    out.push_str("        oifname \"lo\" counter accept\n");
    out.push_str("        meta nfproto ipv6 counter drop\n");
    out.push_str(&format!("        oifname \"{}\" counter accept\n", spec.tun));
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
    out.push_str("        type filter hook forward priority -5; policy accept;\n");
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
        type filter hook forward priority -5; policy accept;
        # Clientes en wlan0: solo IPv4 de 10.42.0.0/24 hacia el tunel.
        iifname "wlan0" meta nfproto ipv6 counter drop
        iifname "wlan0" ip saddr != 10.42.0.0/24 counter drop
        iifname "wlan0" oifname "tun0" counter accept
        iifname "wlan0" counter drop
        # Clientes en eth0: solo IPv4 de 192.168.1.0/24 hacia el tunel.
        iifname "eth0" meta nfproto ipv6 counter drop
        iifname "eth0" ip saddr != 192.168.1.0/24 counter drop
        iifname "eth0" oifname "tun0" counter accept
        iifname "eth0" counter drop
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
        assert!(rules.contains(
            "oifname \"wwan0\" ip daddr 10.221.171.82 tcp dport 1080 counter accept"
        ));
        assert!(rules.contains(
            "oifname \"wwan0\" ip daddr 10.221.171.82 udp dport 1080 counter accept"
        ));
        assert_eq!(rules.matches("    chain ").count(), 3);
    }
}
