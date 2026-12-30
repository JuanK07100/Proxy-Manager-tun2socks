// Construccion de URI y operaciones de conectividad/negociacion SOCKS5.
// No registra credenciales ni la URI completa.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::time::Duration;

use super::config::{percent_encode, Config};

pub fn construir_proxy_socks5(cfg: &Config) -> String {
    if !cfg.proxy_user.is_empty() {
        format!(
            "socks5://{}:{}@{}:{}",
            percent_encode(&cfg.proxy_user),
            percent_encode(&cfg.proxy_pass),
            cfg.proxy_ip,
            cfg.proxy_port
        )
    } else {
        format!("socks5://{}:{}", cfg.proxy_ip, cfg.proxy_port)
    }
}

pub fn probar_proxy_tcp(cfg: &Config) -> bool {
    let ip = match Ipv4Addr::from_str(&cfg.proxy_ip) {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    let addr = SocketAddr::from((ip, cfg.proxy_port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok()
}

pub fn probar_proxy_udp(cfg: &Config) -> Result<bool, String> {
    let ip = Ipv4Addr::from_str(&cfg.proxy_ip)
        .map_err(|_| format!("IP del proxy no valida: {}", cfg.proxy_ip))?;
    let addr = SocketAddr::from((ip, cfg.proxy_port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("TCP al proxy fallo: {}", e))?;

    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Method negotiation (SOCKS5, RFC 1928).
    let methods: Vec<u8> = if !cfg.proxy_user.is_empty() {
        vec![0x00, 0x02]
    } else {
        vec![0x00]
    };

    let mut req = Vec::with_capacity(2 + methods.len());
    req.push(0x05);
    req.push(methods.len() as u8);
    req.extend_from_slice(&methods);

    stream
        .write_all(&req)
        .map_err(|e| format!("method negotiation write: {}", e))?;

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("method negotiation read: {}", e))?;

    if resp[0] != 0x05 {
        return Err(format!("SOCKS version invalida: 0x{:02x}", resp[0]));
    }

    if resp[1] == 0xFF {
        return Err("El proxy rechazo todos los metodos de autenticacion".to_string());
    }

    let chosen_method = resp[1];
    if !methods.contains(&chosen_method) {
        return Err(format!(
            "El proxy eligio un metodo no ofrecido: 0x{:02x}",
            chosen_method
        ));
    }

    // Autenticacion usuario/password si el proxy la solicita.
    if chosen_method == 0x02 {
        let user = cfg.proxy_user.as_bytes();
        let pass = cfg.proxy_pass.as_bytes();

        if user.len() > 255 || pass.len() > 255 {
            return Err("Credenciales demasiado largas (>255 bytes)".to_string());
        }

        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(0x01);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);

        stream
            .write_all(&auth)
            .map_err(|e| format!("auth write: {}", e))?;

        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .map_err(|e| format!("auth read: {}", e))?;

        if auth_resp[0] != 0x01 {
            return Err(format!(
                "SOCKS auth version invalida: 0x{:02x}",
                auth_resp[0]
            ));
        }

        if auth_resp[1] != 0x00 {
            return Err(format!("Auth rechazada: status=0x{:02x}", auth_resp[1]));
        }
    } else if chosen_method != 0x00 {
        return Err(format!(
            "Metodo de auth inesperado: 0x{:02x}",
            chosen_method
        ));
    }

    // UDP ASSOCIATE con DST.ADDR=0.0.0.0 y DST.PORT=0.
    let udp_req: [u8; 10] = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    stream
        .write_all(&udp_req)
        .map_err(|e| format!("UDP ASSOCIATE write: {}", e))?;

    // Leer VER y REP del reply.
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .map_err(|e| format!("UDP ASSOCIATE read: {}", e))?;

    if reply[0] != 0x05 {
        return Err(format!(
            "SOCKS version invalida en reply: 0x{:02x}",
            reply[0]
        ));
    }

    match reply[1] {
        0x00 => {
            // Validar RSV, ATYP y el resto de BND.ADDR/BND.PORT antes de
            // considerar que el proxy soporta UDP ASSOCIATE.
            let mut hdr = [0u8; 2];
            stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("UDP ASSOCIATE reply header read: {}", e))?;
            if hdr[0] != 0x00 {
                return Err(format!(
                    "UDP ASSOCIATE reply con RSV invalido: 0x{:02x}",
                    hdr[0]
                ));
            }
            match hdr[1] {
                0x01 => {
                    let mut rest = [0u8; 6];
                    stream
                        .read_exact(&mut rest)
                        .map_err(|e| format!("UDP ASSOCIATE reply IPv4 incompleto: {}", e))?;
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream
                        .read_exact(&mut len)
                        .map_err(|e| format!("UDP ASSOCIATE reply dominio incompleto: {}", e))?;
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    stream
                        .read_exact(&mut rest)
                        .map_err(|e| format!("UDP ASSOCIATE reply dominio incompleto: {}", e))?;
                }
                0x04 => {
                    let mut rest = [0u8; 18];
                    stream
                        .read_exact(&mut rest)
                        .map_err(|e| format!("UDP ASSOCIATE reply IPv6 incompleto: {}", e))?;
                }
                atyp => {
                    return Err(format!(
                        "UDP ASSOCIATE reply con ATYP invalido: 0x{:02x}",
                        atyp
                    ));
                }
            }
            Ok(true)
        }
        0x07 => Ok(false),
        rep => Err(format!("UDP ASSOCIATE rechazado: REP=0x{:02x}", rep)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    fn cfg_proxy(user: &str, pass: &str) -> Config {
        let mut cfg = Config::default();
        cfg.proxy_ip = "127.0.0.1".to_string();
        cfg.proxy_user = user.to_string();
        cfg.proxy_pass = pass.to_string();
        cfg
    }

    fn leer_exacto(stream: &mut TcpStream, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).unwrap();
        buf
    }

    fn leer_metodos(stream: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
        let head = leer_exacto(stream, 2);
        let methods = leer_exacto(stream, head[1] as usize);
        (head, methods)
    }

    fn leer_udp_associate(stream: &mut TcpStream) -> Vec<u8> {
        leer_exacto(stream, 10)
    }

    fn spawn_server<F>(handler: F) -> (u16, JoinHandle<()>)
    where
        F: FnOnce(&mut TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            handler(&mut stream);
        });
        (port, handle)
    }

    #[test]
    fn construir_proxy_socks5_conserva_formato_y_codificacion() {
        let mut cfg = cfg_proxy("", "");
        cfg.proxy_port = 1080;
        assert_eq!(
            construir_proxy_socks5(&cfg),
            "socks5://127.0.0.1:1080"
        );

        cfg.proxy_pass = "clave-sin-usuario".to_string();
        assert_eq!(
            construir_proxy_socks5(&cfg),
            "socks5://127.0.0.1:1080"
        );

        cfg.proxy_user = "us er@x".to_string();
        cfg.proxy_pass = "p:a/ss#?ñ".to_string();
        cfg.proxy_port = 1081;
        assert_eq!(
            construir_proxy_socks5(&cfg),
            "socks5://us%20er%40x:p%3Aa%2Fss%23%3F%C3%B1@127.0.0.1:1081"
        );

        cfg.proxy_user = "usuario".to_string();
        cfg.proxy_pass.clear();
        cfg.proxy_ip = "203.0.113.5".to_string();
        cfg.proxy_port = 2080;
        assert_eq!(
            construir_proxy_socks5(&cfg),
            "socks5://usuario:@203.0.113.5:2080"
        );
    }

    #[test]
    fn probar_proxy_tcp_usa_timeout_y_resultado_booleano() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut cfg = cfg_proxy("", "");
        cfg.proxy_port = port;
        assert!(probar_proxy_tcp(&cfg));

        drop(listener);
        assert!(!probar_proxy_tcp(&cfg));

        cfg.proxy_ip = "no-es-ip".to_string();
        assert!(!probar_proxy_tcp(&cfg));
    }

    #[test]
    fn udp_sin_auth_acepta_respuestas_ipv4_dominio_e_ipv6() {
        let respuestas: Vec<Vec<u8>> = vec![
            vec![5, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38],
            vec![5, 0, 0, 3, 3, b'a', b'b', b'c', 0x04, 0x38],
            {
                let mut r = vec![5, 0, 0, 4];
                r.extend_from_slice(&[0u8; 16]);
                r.extend_from_slice(&[0x04, 0x38]);
                r
            },
        ];
        for respuesta in respuestas {
            let (port, handle) = spawn_server(move |stream| {
                let (head, methods) = leer_metodos(stream);
                assert_eq!(head, vec![5, 1]);
                assert_eq!(methods, vec![0]);
                stream.write_all(&[5, 0]).unwrap();
                assert_eq!(
                    leer_udp_associate(stream),
                    vec![5, 3, 0, 1, 0, 0, 0, 0, 0, 0]
                );
                stream.write_all(&respuesta).unwrap();
            });
            let mut cfg = cfg_proxy("", "");
            cfg.proxy_port = port;
            assert_eq!(probar_proxy_udp(&cfg), Ok(true));
            handle.join().unwrap();
        }
    }

    #[test]
    fn udp_con_auth_envia_credenciales_y_rechaza_errores_sin_filtrarlas() {
        let usuario = "SOCKS_USER_MARKER";
        let clave = "SOCKS_PASSWORD_MARKER p:a";
        let (port, handle) = spawn_server(move |stream| {
            let (head, methods) = leer_metodos(stream);
            assert_eq!(head, vec![5, 2]);
            assert_eq!(methods, vec![0, 2]);
            stream.write_all(&[5, 2]).unwrap();
            let ver_ulen = leer_exacto(stream, 2);
            assert_eq!(ver_ulen[0], 1);
            let user = leer_exacto(stream, ver_ulen[1] as usize);
            let plen = leer_exacto(stream, 1);
            let pass = leer_exacto(stream, plen[0] as usize);
            assert_eq!(user, usuario.as_bytes());
            assert_eq!(pass, clave.as_bytes());
            stream.write_all(&[1, 0]).unwrap();
            assert_eq!(
                leer_udp_associate(stream),
                vec![5, 3, 0, 1, 0, 0, 0, 0, 0, 0]
            );
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38]).unwrap();
        });
        let mut cfg = cfg_proxy(usuario, clave);
        cfg.proxy_port = port;
        assert_eq!(probar_proxy_udp(&cfg), Ok(true));
        handle.join().unwrap();

        let (port, handle) = spawn_server(move |stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 2]).unwrap();
            let _ = leer_exacto(stream, 2);
            stream.write_all(&[1, 1]).unwrap();
        });
        cfg.proxy_port = port;
        let err = probar_proxy_udp(&cfg).unwrap_err();
        assert_eq!(err, "Auth rechazada: status=0x01");
        assert!(!err.contains(usuario));
        assert!(!err.contains(clave));
        handle.join().unwrap();

        let (port, handle) = spawn_server(move |stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 2]).unwrap();
        });
        let mut cfg_largo = cfg_proxy(&format!("{}{}", usuario, "u".repeat(240)), clave);
        cfg_largo.proxy_port = port;
        let err = probar_proxy_udp(&cfg_largo).unwrap_err();
        assert_eq!(err, "Credenciales demasiado largas (>255 bytes)");
        assert!(!err.contains(usuario));
        assert!(!err.contains(clave));
        handle.join().unwrap();
    }

    #[test]
    fn udp_rechaza_metodo_version_y_rep_invalido() {
        // Version SOCKS incorrecta en method negotiation.
        let (port, handle) = spawn_server(|stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[4, 0]).unwrap();
        });
        let mut cfg = cfg_proxy("", "");
        cfg.proxy_port = port;
        assert_eq!(
            probar_proxy_udp(&cfg),
            Err("SOCKS version invalida: 0x04".to_string())
        );
        handle.join().unwrap();

        // El proxy rechaza todos los metodos.
        let (port, handle) = spawn_server(|stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 0xff]).unwrap();
        });
        cfg.proxy_port = port;
        assert_eq!(
            probar_proxy_udp(&cfg),
            Err("El proxy rechazo todos los metodos de autenticacion".to_string())
        );
        handle.join().unwrap();

        // Metodo no ofrecido.
        let (port, handle) = spawn_server(|stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 1]).unwrap();
        });
        cfg.proxy_port = port;
        assert_eq!(
            probar_proxy_udp(&cfg),
            Err("El proxy eligio un metodo no ofrecido: 0x01".to_string())
        );
        handle.join().unwrap();

        // REP 0x07 significa rechazo explicito de UDP ASSOCIATE.
        let (port, handle) = spawn_server(|stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 0]).unwrap();
            let _ = leer_udp_associate(stream);
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        cfg.proxy_port = port;
        assert_eq!(probar_proxy_udp(&cfg), Ok(false));
        handle.join().unwrap();

        // REP distinto de exito y rechazo explicito -> error indeterminado.
        let (port, handle) = spawn_server(|stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 0]).unwrap();
            let _ = leer_udp_associate(stream);
            stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        cfg.proxy_port = port;
        assert_eq!(
            probar_proxy_udp(&cfg),
            Err("UDP ASSOCIATE rechazado: REP=0x01".to_string())
        );
        handle.join().unwrap();

        // Version incorrecta en reply de UDP ASSOCIATE.
        let (port, handle) = spawn_server(|stream| {
            let _ = leer_metodos(stream);
            stream.write_all(&[5, 0]).unwrap();
            let _ = leer_udp_associate(stream);
            stream.write_all(&[4, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        cfg.proxy_port = port;
        assert_eq!(
            probar_proxy_udp(&cfg),
            Err("SOCKS version invalida en reply: 0x04".to_string())
        );
        handle.join().unwrap();
    }

    #[test]
    fn udp_rechaza_rsv_atyp_invalidos_y_respuestas_incompletas() {
        let mut cfg = cfg_proxy("", "");
        let casos: Vec<(Vec<u8>, &str)> = vec![
            (
                vec![5, 0, 1, 1, 0, 0, 0, 0, 0, 0],
                "UDP ASSOCIATE reply con RSV invalido: 0x01",
            ),
            (
                vec![5, 0, 0, 0x09, 0, 0, 0, 0, 0, 0],
                "UDP ASSOCIATE reply con ATYP invalido: 0x09",
            ),
        ];
        for (respuesta, esperado) in casos {
            let (port, handle) = spawn_server(move |stream| {
                let _ = leer_metodos(stream);
                stream.write_all(&[5, 0]).unwrap();
                let _ = leer_udp_associate(stream);
                stream.write_all(&respuesta).unwrap();
            });
            cfg.proxy_port = port;
            assert_eq!(probar_proxy_udp(&cfg).unwrap_err(), esperado);
            handle.join().unwrap();
        }

        let incompletos: Vec<(Vec<u8>, &str)> = vec![
            (vec![5], "UDP ASSOCIATE read"),
            (vec![5, 0], "UDP ASSOCIATE reply header read"),
            (
                vec![5, 0, 0, 1, 127, 0],
                "UDP ASSOCIATE reply IPv4 incompleto",
            ),
            (
                vec![5, 0, 0, 3, 5, b'a', b'b'],
                "UDP ASSOCIATE reply dominio incompleto",
            ),
            (
                vec![5, 0, 0, 4, 0, 0, 0, 0],
                "UDP ASSOCIATE reply IPv6 incompleto",
            ),
        ];
        for (respuesta, prefijo) in incompletos {
            let (port, handle) = spawn_server(move |stream| {
                let _ = leer_metodos(stream);
                stream.write_all(&[5, 0]).unwrap();
                let _ = leer_udp_associate(stream);
                stream.write_all(&respuesta).unwrap();
            });
            cfg.proxy_port = port;
            let err = probar_proxy_udp(&cfg).unwrap_err();
            assert!(err.starts_with(prefijo), "error inesperado: {}", err);
            handle.join().unwrap();
        }
    }
}
