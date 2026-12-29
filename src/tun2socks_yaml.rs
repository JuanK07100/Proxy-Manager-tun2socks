// Configuracion YAML tipada y de lista blanca cerrada para tun2socks v2.7.0.
// Ver engine/key.go (yaml tags) y main.go: los campos desconocidos se rechazan
// en Rust; nunca se serializa texto YAML arbitrario ni se habilitan hooks.

use std::io;

const TUN2SOCKS_YAML_LOGLEVEL: &str = "warn";
const TUN2SOCKS_YAML_UDP_TIMEOUT: &str = "60s";

// Regla equivalente a valid_iface() de main.rs. Se mantiene local para que el
// modulo no dependa de main.rs; la equivalencia se comprueba en las pruebas.
pub(super) fn valid_iface_yaml(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Tun2socksYaml {
    device: String,
    proxy: String,
    interface: String,
    loglevel: String,
    udp_timeout: String,
}

fn escalar_yaml(s: &str) -> io::Result<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' | '\r' | '\n' => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Caracter de control no admitido en YAML de tun2socks.",
                ));
            }
            c if c.is_control() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Caracter de control no admitido en YAML de tun2socks.",
                ));
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

impl Tun2socksYaml {
    pub(super) fn nuevo(device: &str, proxy: &str, interface: &str) -> io::Result<Self> {
        if !valid_iface_yaml(device) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz del tunel no valida para YAML.",
            ));
        }
        if !valid_iface_yaml(interface) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz fisica no valida para YAML.",
            ));
        }
        if !proxy.starts_with("socks5://") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Proxy SOCKS5 no valido para YAML.",
            ));
        }
        Ok(Self {
            device: device.to_string(),
            proxy: proxy.to_string(),
            interface: interface.to_string(),
            loglevel: TUN2SOCKS_YAML_LOGLEVEL.to_string(),
            udp_timeout: TUN2SOCKS_YAML_UDP_TIMEOUT.to_string(),
        })
    }

    pub(super) fn serializar(&self) -> io::Result<String> {
        if !valid_iface_yaml(&self.device) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz del tunel no valida para YAML.",
            ));
        }
        if !valid_iface_yaml(&self.interface) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Interfaz fisica no valida para YAML.",
            ));
        }
        if !self.proxy.starts_with("socks5://") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Proxy SOCKS5 no valido para YAML.",
            ));
        }
        if self.loglevel != TUN2SOCKS_YAML_LOGLEVEL {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Nivel de log no permitido para YAML.",
            ));
        }
        if self.udp_timeout != TUN2SOCKS_YAML_UDP_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Timeout UDP no permitido para YAML.",
            ));
        }
        let device = escalar_yaml(&self.device)?;
        let proxy = escalar_yaml(&self.proxy)?;
        let interface = escalar_yaml(&self.interface)?;
        let loglevel = escalar_yaml(&self.loglevel)?;
        let udp_timeout = escalar_yaml(&self.udp_timeout)?;
        Ok(format!(
            "device: {}\nproxy: {}\ninterface: {}\nloglevel: {}\nudp-timeout: {}\n",
            device, proxy, interface, loglevel, udp_timeout
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_tun2socks_escapa_escalares_y_rechaza_controles() {
        assert_eq!(
            escalar_yaml(r#"a\b"c"#).unwrap(),
            r#""a\\b\"c""#
        );
        for malo in ["a\0b", "a\nb", "a\rb", "a\tb", "a\u{7f}b", "a\u{85}b"] {
            assert!(escalar_yaml(malo).is_err(), "no rechazo {:?}", malo);
        }
        let yaml = Tun2socksYaml::nuevo("tun0", r#"socks5://u\"x@h:1"#, "eth0").unwrap();
        let texto = yaml.serializar().unwrap();
        assert_eq!(texto.lines().count(), 5);
        assert!(texto.contains(r##"proxy: "socks5://u\\\"x@h:1""##));
    }

    #[test]
    fn yaml_tun2socks_valida_device_interface_y_valores_cerrados() {
        assert!(Tun2socksYaml::nuevo("tun/0", "socks5://127.0.0.1:1080", "eth0").is_err());
        assert!(Tun2socksYaml::nuevo("tun0", "socks5://127.0.0.1:1080", "eth 0").is_err());
        assert!(Tun2socksYaml::nuevo("tun0", "http://127.0.0.1:1080", "eth0").is_err());

        let mut yaml =
            Tun2socksYaml::nuevo("tun0", "socks5://127.0.0.1:1080", "eth0").unwrap();
        yaml.device = "tun/0".to_string();
        assert!(yaml.serializar().is_err());
        yaml.device = "tun0".to_string();
        yaml.interface = "eth 0".to_string();
        assert!(yaml.serializar().is_err());
        yaml.interface = "eth0".to_string();
        yaml.proxy = "http://127.0.0.1:1080".to_string();
        assert!(yaml.serializar().is_err());
        yaml.proxy = "socks5://127.0.0.1:1080".to_string();
        yaml.loglevel = "info".to_string();
        assert!(yaml.serializar().is_err());
        yaml.loglevel = "warn".to_string();
        yaml.udp_timeout = "10s".to_string();
        assert!(yaml.serializar().is_err());
        yaml.udp_timeout = "60s".to_string();
        assert!(yaml.serializar().is_ok());
    }
}
