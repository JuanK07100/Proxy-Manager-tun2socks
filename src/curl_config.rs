// Serializacion y escapado puro de configuracion para curl.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CurlConfigOption {
    Proxy,
    ProxyUser,
}

impl CurlConfigOption {
    fn nombre(self) -> &'static str {
        match self {
            CurlConfigOption::Proxy => "proxy",
            CurlConfigOption::ProxyUser => "proxy-user",
        }
    }
}

fn escapar_valor_curl_config(valor: &str) -> Result<String, String> {
    if valor.is_empty() {
        return Err("El valor de configuracion de curl no puede estar vacio.".to_string());
    }
    let mut out = String::with_capacity(valor.len());
    for c in valor.chars() {
        if c == '\0' || c == '\r' || c == '\n' || c.is_control() {
            return Err(
                "El valor de configuracion de curl contiene caracteres de control no permitidos."
                    .to_string(),
            );
        }
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    Ok(out)
}

pub(crate) fn serializar_curl_config(
    opciones: &[(CurlConfigOption, &str)],
) -> Result<String, String> {
    let mut out = String::new();
    for (idx, (opt, valor)) in opciones.iter().enumerate() {
        if opciones[..idx].iter().any(|(previa, _)| previa == opt) {
            return Err("Opcion de configuracion de curl duplicada.".to_string());
        }
        let escapado = escapar_valor_curl_config(valor)?;
        out.push_str(opt.nombre());
        out.push_str(" = \"");
        out.push_str(&escapado);
        out.push_str("\"\n");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_config_serializa_escapa_y_rechaza_controles() {
        let config = serializar_curl_config(&[
            (CurlConfigOption::Proxy, "socks5h://127.0.0.1:1080"),
            (
                CurlConfigOption::ProxyUser,
                "SOCKS_USER_MARKER:p a\"s\\s#;:@ñ",
            ),
        ])
        .unwrap();
        assert_eq!(
            config,
            "proxy = \"socks5h://127.0.0.1:1080\"\nproxy-user = \"SOCKS_USER_MARKER:p a\\\"s\\\\s#;:@ñ\"\n"
        );

        for bad in ["\0", "\r", "\n", "\t", "\x01", "\x7f"] {
            let valor = format!("SOCKS_USER_MARKER:SOCKS_PASSWORD_MARKER{}", bad);
            let err = serializar_curl_config(&[(CurlConfigOption::ProxyUser, valor.as_str())])
                .unwrap_err();
            assert!(!err.contains("SOCKS_USER_MARKER"));
            assert!(!err.contains("SOCKS_PASSWORD_MARKER"));
        }

        let err = serializar_curl_config(&[
            (CurlConfigOption::Proxy, "socks5h://127.0.0.1:1"),
            (CurlConfigOption::Proxy, "socks5h://127.0.0.1:2"),
        ])
        .unwrap_err();
        assert!(!err.contains("socks5h"));
    }
}
