// Interpretacion pura de datos de identidad de procesos Linux.
// No lee /proc, no ejecuta comandos ni envia senales.

// Extrae starttime (campo 22 de /proc/<pid>/stat) del texto recibido.
// El nombre del proceso entre parentesis puede contener espacios y parentesis;
// se toma el ultimo ") " como delimitador antes de los campos restantes.
pub(super) fn parse_start_ticks(stat: &str) -> Option<String> {
    let idx = stat.rfind(") ")?;
    let tail = &stat[idx + 2..];
    let fields: Vec<&str> = tail.split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    Some(fields[19].to_string())
}

pub(super) fn parse_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub(super) fn cmdline_usa_config(args: &[String], ruta: &str) -> bool {
    args.windows(2)
        .any(|w| w[0] == "--config" && w[1] == ruta)
        || args.iter().any(|a| a == &format!("--config={}", ruta))
}

pub(super) fn cmdline_usa_legacy(args: &[String], tun_actual: &str) -> bool {
    args.iter().any(|a| a == "--proxy")
        && args
            .windows(2)
            .any(|w| w[0] == "--device" && w[1] == tun_actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat_con_campos(comm: &str, campos: &[&str]) -> String {
        format!("123 ({}) {}", comm, campos.join(" "))
    }

    #[test]
    fn parse_start_ticks_extrae_campo_22_y_rechaza_incompletos() {
        let mut campos: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        campos[19] = "987654".to_string();
        let refs: Vec<&str> = campos.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            parse_start_ticks(&stat_con_campos("tun2socks", &refs)),
            Some("987654".to_string())
        );

        // El comm puede contener parentesis y espacios, incluso la secuencia ") ".
        assert_eq!(
            parse_start_ticks(&stat_con_campos("a) b (c d)", &refs)),
            Some("987654".to_string())
        );

        // Campos extra despues del 22 no desplazan el indice.
        let mut con_extra = refs.clone();
        con_extra.push("extra");
        con_extra.push("mas");
        assert_eq!(
            parse_start_ticks(&stat_con_campos("tun2socks", &con_extra)),
            Some("987654".to_string())
        );

        let incompletos: Vec<&str> = campos[..19].iter().map(|s| s.as_str()).collect();
        assert!(parse_start_ticks(&stat_con_campos("tun2socks", &incompletos)).is_none());
        assert!(parse_start_ticks("123 (sin delimitador) S 1 2 3").is_none());
        assert!(parse_start_ticks("").is_none());
    }

    #[test]
    fn parse_cmdline_separa_nul_y_descarta_vacios() {
        assert_eq!(
            parse_cmdline(b"tun2socks\0--config\0/run/proxy-manager/proxy-manager-1.yaml\0"),
            vec![
                "tun2socks".to_string(),
                "--config".to_string(),
                "/run/proxy-manager/proxy-manager-1.yaml".to_string(),
            ]
        );
        assert!(parse_cmdline(b"").is_empty());
        assert!(parse_cmdline(b"\0\0").is_empty());
        assert_eq!(
            parse_cmdline(b"a\0\0b\0"),
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn cmdline_reconoce_config_yaml_y_rechaza_rutas_distintas() {
        let ruta = "/run/proxy-manager/proxy-manager-123-1-0.yaml";
        let args = vec![
            "/usr/local/bin/tun2socks".to_string(),
            "--config".to_string(),
            ruta.to_string(),
        ];
        assert!(cmdline_usa_config(&args, ruta));
        assert!(!cmdline_usa_config(
            &args,
            "/run/proxy-manager/proxy-manager-123-1-1.yaml"
        ));
        let eq = vec![format!("--config={}", ruta)];
        assert!(cmdline_usa_config(&eq, ruta));
        assert!(!cmdline_usa_config(
            &["tun2socks".to_string(), "--config".to_string()],
            ruta
        ));
        assert!(!cmdline_usa_config(
            &["--config".to_string(), "/otra/ruta.yaml".to_string()],
            ruta
        ));
        let legacy = vec![
            "tun2socks".to_string(),
            "--device".to_string(),
            "tun0".to_string(),
            "--proxy".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ];
        assert!(!cmdline_usa_config(&legacy, ruta));
    }

    #[test]
    fn cmdline_legacy_exige_device_coincidente_y_proxy() {
        let base = vec![
            "tun2socks".to_string(),
            "--device".to_string(),
            "tun0".to_string(),
            "--proxy".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ];
        assert!(cmdline_usa_legacy(&base, "tun0"));
        assert!(!cmdline_usa_legacy(&base, "tun1"));
        assert!(!cmdline_usa_legacy(&base[..3], "tun0"));
        let sin_proxy = vec![
            "tun2socks".to_string(),
            "--device".to_string(),
            "tun0".to_string(),
        ];
        assert!(!cmdline_usa_legacy(&sin_proxy, "tun0"));
        let solo_proxy = vec![
            "tun2socks".to_string(),
            "--proxy".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ];
        assert!(!cmdline_usa_legacy(&solo_proxy, "tun0"));
    }
}
