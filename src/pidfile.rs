// Formato y parseo sintactico del PIDFILE de tun2socks.
// No realiza operaciones sobre archivos, /proc ni procesos.

const TUN2SOCKS_YAML_PREFIX: &str = "proxy-manager-";
const TUN2SOCKS_YAML_SUFFIX: &str = ".yaml";

// Regla equivalente a validar_basename_yaml() de main.rs. Se mantiene local
// para que el modulo no dependa de main.rs; la equivalencia se comprueba en
// las pruebas.
pub(super) fn validar_basename_yaml_pidfile(nombre: &str) -> bool {
    if nombre.is_empty() || nombre.len() > 255 || nombre.contains("..") {
        return false;
    }
    if !nombre.starts_with(TUN2SOCKS_YAML_PREFIX) || !nombre.ends_with(TUN2SOCKS_YAML_SUFFIX) {
        return false;
    }
    nombre
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PidFileInfo {
    pub(super) pid: i32,
    pub(super) start_ticks: String,
    pub(super) config: Option<String>,
}

pub(super) fn parse_pidfile(content: &str) -> Option<PidFileInfo> {
    let mut it = content.split_whitespace();
    let pid = it.next()?.parse::<i32>().ok().filter(|p| *p > 0)?;
    let start_ticks = it.next().unwrap_or("").to_string();
    let mut config = None;
    for token in it {
        let value = token.strip_prefix("config=")?;
        if config.is_some() || !validar_basename_yaml_pidfile(value) {
            return None;
        }
        config = Some(value.to_string());
    }
    Some(PidFileInfo {
        pid,
        start_ticks,
        config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidfile_parsea_legacy_y_config_sin_romper_formato() {
        let legacy = parse_pidfile("123 456\n").unwrap();
        assert_eq!(legacy.pid, 123);
        assert_eq!(legacy.start_ticks, "456");
        assert!(legacy.config.is_none());

        let solo_pid = parse_pidfile("123\n").unwrap();
        assert_eq!(solo_pid.pid, 123);
        assert_eq!(solo_pid.start_ticks, "");
        assert!(solo_pid.config.is_none());

        let nuevo =
            parse_pidfile("123 456 config=proxy-manager-123-1-0.yaml\n").unwrap();
        assert_eq!(nuevo.pid, 123);
        assert_eq!(nuevo.start_ticks, "456");
        assert_eq!(
            nuevo.config.as_deref(),
            Some("proxy-manager-123-1-0.yaml")
        );

        for malo in [
            "0 456\n",
            "abc 456\n",
            "123 456 config=../x.yaml\n",
            "123 456 config=/run/proxy-manager/proxy-manager-1.yaml\n",
            "123 456 config=proxy-manager-1.yaml extra\n",
            "123 456 config=proxy-manager-1.yaml config=proxy-manager-2.yaml\n",
            "123 456 foo=bar\n",
        ] {
            assert!(parse_pidfile(malo).is_none(), "acepto {:?}", malo);
        }
    }
}
