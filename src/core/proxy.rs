// Interpretacion pura de rutas y comprobacion de coherencia del upstream.
// No ejecuta comandos del sistema; recibe la salida mediante closures.

use crate::core::config::validar_ip;
use crate::core::interfaces::valid_iface;
use crate::core::state::{validar_estado_proxy, ProxyState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RutaUpstream {
    pub iface: String,
    pub gw: String,
}

pub fn token_after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let mut it = s.split_whitespace();
    while let Some(t) = it.next() {
        if t == key {
            return it.next();
        }
    }
    None
}

fn parse_ruta_upstream(salida: &str, tun_dev: &str) -> Result<RutaUpstream, String> {
    let line = salida
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "la consulta de ruta no devolvio datos".to_string())?;
    let dev = token_after(line, "dev")
        .ok_or_else(|| "la ruta no indica interfaz de salida".to_string())?;
    if !valid_iface(dev) {
        return Err(format!("interfaz de salida no valida: '{}'", dev));
    }
    if dev == tun_dev {
        return Err(format!("la ruta utiliza la interfaz del tunel '{}'", tun_dev));
    }
    let gw = token_after(line, "via").unwrap_or("").to_string();
    Ok(RutaUpstream {
        iface: dev.to_string(),
        gw,
    })
}

pub fn ruta_upstream_para_ip_con<F>(
    proxy_ip: &str,
    tun_dev: &str,
    mut ejecutar: F,
) -> Result<RutaUpstream, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    if !validar_ip(proxy_ip) {
        return Err(format!("IP SOCKS5 no valida: '{}'", proxy_ip));
    }
    if !valid_iface(tun_dev) {
        return Err("interfaz del tunel no valida".to_string());
    }
    let salida = ejecutar(&["-4", "route", "get", proxy_ip])
        .map_err(|e| format!("no se pudo consultar la ruta hacia {}: {}", proxy_ip, e))?;
    parse_ruta_upstream(&salida, tun_dev)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpstreamComprobacion {
    Coincide,
    Discrepancia { registrado: String, actual: String },
    Indeterminado {
        registrado: Option<String>,
        motivo: String,
    },
}

fn comprobar_upstream_con<F>(
    estado: Option<&ProxyState>,
    tun_dev: &str,
    mut ejecutar: F,
) -> UpstreamComprobacion
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    let st = match estado {
        Some(s) => s,
        None => {
            return UpstreamComprobacion::Indeterminado {
                registrado: None,
                motivo: "estado persistente ausente o incompleto".to_string(),
            }
        }
    };
    if let Err(e) = validar_estado_proxy(st, tun_dev) {
        return UpstreamComprobacion::Indeterminado {
            registrado: Some(st.upstream_iface.clone()),
            motivo: e,
        };
    }
    match ruta_upstream_para_ip_con(&st.ip, tun_dev, &mut ejecutar) {
        Ok(ruta) => {
            if ruta.iface == st.upstream_iface {
                UpstreamComprobacion::Coincide
            } else {
                UpstreamComprobacion::Discrepancia {
                    registrado: st.upstream_iface.clone(),
                    actual: ruta.iface,
                }
            }
        }
        Err(e) => UpstreamComprobacion::Indeterminado {
            registrado: Some(st.upstream_iface.clone()),
            motivo: e,
        },
    }
}

pub fn comprobar_upstream_para_comparticion_con<F>(
    estado: Option<&ProxyState>,
    iface_comparticion: &str,
    tun_dev: &str,
    mut ejecutar: F,
) -> Result<String, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    if !valid_iface(iface_comparticion) {
        return Err(format!(
            "Interfaz de comparticion no valida: '{}'.",
            iface_comparticion
        ));
    }
    match comprobar_upstream_con(estado, tun_dev, &mut ejecutar) {
        UpstreamComprobacion::Coincide => {}
        UpstreamComprobacion::Discrepancia { registrado, actual } => {
            return Err(format!(
                "No se compartira: el upstream registrado '{}' no coincide con el actual '{}'.",
                registrado, actual
            ));
        }
        UpstreamComprobacion::Indeterminado { registrado, motivo } => {
            return Err(match registrado {
                Some(r) => format!(
                    "No se compartira: upstream indeterminado (registrado '{}'): {}.",
                    r, motivo
                ),
                None => format!("No se compartira: upstream indeterminado: {}.", motivo),
            });
        }
    }
    let registrado = estado
        .map(|s| s.upstream_iface.as_str())
        .unwrap_or("");
    if iface_comparticion == registrado {
        return Err(format!(
            "No se puede compartir por '{}': es la interfaz upstream del proxy.",
            iface_comparticion
        ));
    }
    Ok(registrado.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ruta_falsa(dev: &str) -> Result<String, String> {
        Ok(format!(
            "10.221.171.82 dev {} via 192.168.1.1 src 192.168.1.2 uid 0\n    cache\n",
            dev
        ))
    }

    fn estado_proxy_prueba(upstream: &str, ip: &str) -> ProxyState {
        ProxyState {
            ip: ip.to_string(),
            upstream_iface: upstream.to_string(),
            upstream_gw: "192.168.1.1".to_string(),
            ipv6: "0".to_string(),
            route_added: "1".to_string(),
            udp_supported: "1".to_string(),
            proxy_port: Some(1080),
        }
    }

    #[test]
    fn upstream_se_detecta_por_ruta_al_socks5_no_por_ruta_por_defecto_tun() {
        let mut args_vistos: Vec<Vec<String>> = Vec::new();
        let res = ruta_upstream_para_ip_con("10.221.171.82", "tun0", |args| {
            args_vistos.push(args.iter().map(|s| s.to_string()).collect());
            if args.contains(&"1.1.1.1") {
                ruta_falsa("tun0")
            } else {
                ruta_falsa("wlp4s0")
            }
        })
        .unwrap();
        assert_eq!(res.iface, "wlp4s0");
        assert_eq!(res.gw, "192.168.1.1");
        assert_eq!(
            args_vistos,
            vec![vec![
                "-4".to_string(),
                "route".to_string(),
                "get".to_string(),
                "10.221.171.82".to_string()
            ]]
        );
        assert!(!args_vistos[0].iter().any(|a| a == "1.1.1.1"));
        assert!(parse_ruta_upstream("1.1.1.1 dev tun0 src 198.18.0.1\n", "tun0").is_err());
    }

    #[test]
    fn comparticion_sobre_upstream_se_rechaza_antes_de_efectos() {
        let st = estado_proxy_prueba("wlp4s0", "10.221.171.82");
        let mut efectos: Vec<&str> = Vec::new();
        let resultado: Result<(), String> = (|| {
            comprobar_upstream_para_comparticion_con(
                Some(&st),
                "wlp4s0",
                "tun0",
                |_| ruta_falsa("wlp4s0"),
            )?;
            efectos.push("nmcli connection up");
            efectos.push("sysctl -w net.ipv4.ip_forward=1");
            Ok(())
        })();
        let err = resultado.unwrap_err();
        assert!(err.contains("interfaz upstream"));
        assert!(efectos.is_empty());

        let err = comprobar_upstream_para_comparticion_con(
            Some(&st),
            "eth0",
            "tun0",
            |_| ruta_falsa("eth0"),
        )
        .unwrap_err();
        assert!(err.contains("wlp4s0"));
        assert!(err.contains("eth0"));

        let err = comprobar_upstream_para_comparticion_con(
            Some(&st),
            "eth0",
            "tun0",
            |_| Err("sin ruta".to_string()),
        )
        .unwrap_err();
        assert!(err.contains("indeterminado"));

        let err = comprobar_upstream_para_comparticion_con(
            Some(&st),
            "eth/0",
            "tun0",
            |_| ruta_falsa("wlp4s0"),
        )
        .unwrap_err();
        assert!(err.contains("Interfaz de comparticion no valida"));

        // La IP invalida del estado ya se rechaza antes de compartir.
        let st_malo = estado_proxy_prueba("wlp4s0", "no-es-ip");
        assert!(comprobar_upstream_para_comparticion_con(
            Some(&st_malo),
            "eth0",
            "tun0",
            |_| ruta_falsa("wlp4s0")
        )
        .is_err());

        // Interfaz de comparticion distinta del upstream y ruta coincidente.
        assert_eq!(
            comprobar_upstream_para_comparticion_con(
                Some(&st),
                "eth0",
                "tun0",
                |_| ruta_falsa("wlp4s0")
            ),
            Ok("wlp4s0".to_string())
        );
    }

    #[test]
    fn parse_ruta_upstream_interpreta_primera_linea_y_rechaza_invalidos() {
        let ruta = parse_ruta_upstream(
            "\n   \n10.0.0.1 dev wlp4s0 via 192.168.1.1 src 192.168.1.2\n",
            "tun0",
        )
        .unwrap();
        assert_eq!(ruta.iface, "wlp4s0");
        assert_eq!(ruta.gw, "192.168.1.1");

        let sin_via = parse_ruta_upstream("10.0.0.1 dev eth0 src 192.168.1.2\n", "tun0").unwrap();
        assert_eq!(sin_via.iface, "eth0");
        assert_eq!(sin_via.gw, "");

        assert_eq!(
            parse_ruta_upstream("", "tun0").unwrap_err(),
            "la consulta de ruta no devolvio datos"
        );
        assert_eq!(
            parse_ruta_upstream("10.0.0.1 via 192.168.1.1\n", "tun0").unwrap_err(),
            "la ruta no indica interfaz de salida"
        );
        assert_eq!(
            parse_ruta_upstream("10.0.0.1 dev wlan/0\n", "tun0").unwrap_err(),
            "interfaz de salida no valida: 'wlan/0'"
        );
        assert_eq!(
            parse_ruta_upstream("10.0.0.1 dev tun0\n", "tun0").unwrap_err(),
            "la ruta utiliza la interfaz del tunel 'tun0'"
        );
    }

    #[test]
    fn ruta_upstream_para_ip_con_valida_entradas_y_conserva_error() {
        assert_eq!(
            ruta_upstream_para_ip_con("no-es-ip", "tun0", |_| ruta_falsa("eth0")).unwrap_err(),
            "IP SOCKS5 no valida: 'no-es-ip'"
        );
        assert_eq!(
            ruta_upstream_para_ip_con("10.0.0.1", "tun/0", |_| ruta_falsa("eth0")).unwrap_err(),
            "interfaz del tunel no valida"
        );
        let mut llamado = false;
        let err = ruta_upstream_para_ip_con("10.0.0.1", "tun0", |_| {
            llamado = true;
            Err("fallo simulado".to_string())
        })
        .unwrap_err();
        assert!(llamado);
        assert_eq!(err, "no se pudo consultar la ruta hacia 10.0.0.1: fallo simulado");
    }

    #[test]
    fn comprobar_upstream_con_distingue_coincidencia_discrepancia_e_indeterminado() {
        let st = estado_proxy_prueba("wlp4s0", "10.221.171.82");
        assert_eq!(
            comprobar_upstream_con(Some(&st), "tun0", |_| ruta_falsa("wlp4s0")),
            UpstreamComprobacion::Coincide
        );
        assert_eq!(
            comprobar_upstream_con(Some(&st), "tun0", |_| ruta_falsa("wlan0")),
            UpstreamComprobacion::Discrepancia {
                registrado: "wlp4s0".to_string(),
                actual: "wlan0".to_string()
            }
        );
        assert_eq!(
            comprobar_upstream_con(None, "tun0", |_| ruta_falsa("wlp4s0")),
            UpstreamComprobacion::Indeterminado {
                registrado: None,
                motivo: "estado persistente ausente o incompleto".to_string()
            }
        );
        let st_malo = estado_proxy_prueba("tun0", "10.221.171.82");
        assert_eq!(
            comprobar_upstream_con(Some(&st_malo), "tun0", |_| ruta_falsa("wlp4s0")),
            UpstreamComprobacion::Indeterminado {
                registrado: Some("tun0".to_string()),
                motivo: "el upstream registrado coincide con la interfaz del tunel 'tun0'"
                    .to_string()
            }
        );
        assert!(matches!(
            comprobar_upstream_con(Some(&st), "tun0", |_| Err("sin ruta".to_string())),
            UpstreamComprobacion::Indeterminado { registrado: Some(_), .. }
        ));
    }
}
