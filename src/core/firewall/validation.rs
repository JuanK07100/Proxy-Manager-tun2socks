// Validacion estructural pura de reglas y tablas nftables.
// Recibe texto y una especificacion explicita; no consulta ni modifica el sistema.

use super::rules::{ClienteNft, KillswitchSpec};

fn nft_tokens_sin_contadores(line: &str) -> Vec<&str> {
    let raw: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == "counter" {
            out.push("counter");
            i += 1;
            if i + 3 < raw.len() && raw[i] == "packets" && raw[i + 2] == "bytes" {
                i += 4;
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn extraer_cadena<'a>(rules: &'a str, nombre: &str) -> Option<Vec<&'a str>> {
    let mut dentro = false;
    let mut out = Vec::new();
    for line in rules.lines() {
        let t = line.trim();
        if !dentro {
            if let Some(rest) = t.strip_prefix("chain ") {
                let head = rest.split('{').next().unwrap_or("").trim();
                if head == nombre && t.contains('{') {
                    dentro = true;
                }
            }
        } else if t == "}" {
            return Some(out);
        } else if !t.is_empty() {
            out.push(t);
        }
    }
    None
}

fn patron_nft(s: &str) -> Vec<String> {
    s.split_whitespace().map(|t| t.to_string()).collect()
}

fn linea_coincide_patron(line: &str, patron: &[String]) -> bool {
    if patron.is_empty() {
        return false;
    }
    let tokens = nft_tokens_sin_contadores(line);
    tokens.len() >= patron.len()
        && tokens
            .windows(patron.len())
            .any(|w| w.iter().zip(patron.iter()).all(|(a, b)| *a == b.as_str()))
}

fn dev_de_campo(line: &str, campo: &str) -> Option<String> {
    let tokens = nft_tokens_sin_contadores(line);
    tokens.windows(2).find_map(|w| {
        if w[0] == campo {
            Some(w[1].trim_matches('"').to_string())
        } else {
            None
        }
    })
}

fn patrones_input_cliente(c: &ClienteNft) -> Vec<Vec<String>> {
    vec![
        patron_nft(&format!(
            "iifname \"{}\" meta nfproto ipv6 counter drop",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" udp sport 68 udp dport 67 counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" udp sport 67 udp dport 68 counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" ct state established,related counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" icmp type echo-request counter accept",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr != {} counter drop",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr {} udp dport 53 counter accept",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr {} tcp dport 53 counter accept",
            c.iface, c.network
        )),
        patron_nft(&format!("iifname \"{}\" counter drop", c.iface)),
    ]
}

fn patrones_forward_cliente(c: &ClienteNft, tun_dev: &str) -> Vec<Vec<String>> {
    vec![
        patron_nft(&format!(
            "iifname \"{}\" meta nfproto ipv6 counter drop",
            c.iface
        )),
        patron_nft(&format!(
            "iifname \"{}\" ip saddr != {} counter drop",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "iifname \"{}\" oifname \"{}\" counter accept",
            c.iface, tun_dev
        )),
        patron_nft(&format!("iifname \"{}\" counter drop", c.iface)),
        patron_nft(&format!(
            "iifname \"{}\" oifname \"{}\" ct state established,related ip daddr {} counter accept",
            tun_dev, c.iface, c.network
        )),
    ]
}

fn validar_cadena_clientes(
    cadena: &[&str],
    spec: &KillswitchSpec,
    es_input: bool,
) -> Result<(), String> {
    let nombre = if es_input {
        "input_guard"
    } else {
        "forward_guard"
    };
    if !es_input {
        let cabeceras: Vec<&str> = cadena
            .iter()
            .copied()
            .filter(|l| l.trim_start().starts_with("type "))
            .collect();
        if cabeceras.len() != 1 {
            return Err(
                "forward_guard debe tener exactamente una cabecera type/hook/policy".to_string(),
            );
        }
        if cabeceras[0].trim() != "type filter hook forward priority -5; policy drop;" {
            return Err(
                "forward_guard debe usar type filter hook forward priority -5; policy drop;"
                    .to_string(),
            );
        }
    }
    for line in cadena {
        if let Some(dev) = dev_de_campo(line, "iifname") {
            if !es_input && dev == spec.tun {
                continue;
            }
            if !spec.clientes.iter().any(|c| c.iface == dev) {
                return Err(format!(
                    "{} contiene reglas de cliente para la interfaz no cliente '{}'",
                    nombre, dev
                ));
            }
        }
    }
    let reglas: Vec<&str> = cadena
        .iter()
        .copied()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("type ") && !t.starts_with('#')
        })
        .collect();
    let mut patrones_todos: Vec<Vec<String>> = Vec::new();
    for c in &spec.clientes {
        if es_input {
            patrones_todos.extend(patrones_input_cliente(c));
        } else {
            patrones_todos.extend(patrones_forward_cliente(c, &spec.tun));
        }
    }
    if reglas.len() != patrones_todos.len() {
        return Err(format!(
            "{} tiene reglas adicionales, faltantes o duplicadas",
            nombre
        ));
    }
    for (line, patron) in reglas.iter().zip(patrones_todos.iter()) {
        if !linea_coincide_patron(line, patron) {
            return Err(format!(
                "{} no contiene las reglas esperadas en orden: linea inesperada '{}'",
                nombre, line
            ));
        }
    }
    Ok(())
}

fn patrones_output_cliente(c: &ClienteNft) -> Vec<Vec<String>> {
    let mut p = vec![
        patron_nft(&format!(
            "oifname \"{}\" ip daddr {} counter accept",
            c.iface, c.network
        )),
        patron_nft(&format!(
            "oifname \"{}\" udp sport 67 udp dport 68 counter accept",
            c.iface
        )),
    ];
    if c.es_ethernet {
        p.push(patron_nft(&format!(
            "oifname \"{}\" udp sport 68 udp dport 67 counter accept",
            c.iface
        )));
    }
    p
}

fn validar_output_guard(cadena: &[&str], spec: &KillswitchSpec) -> Result<(), String> {
    let mut patrones = vec![
        patron_nft("oifname \"lo\" counter accept"),
        patron_nft("meta nfproto ipv6 counter drop"),
        patron_nft(&format!("oifname \"{}\" counter accept", spec.tun)),
    ];
    for c in &spec.clientes {
        patrones.extend(patrones_output_cliente(c));
    }
    patrones.push(patron_nft(&format!(
        "oifname \"{}\" ip daddr {} tcp dport {} counter accept",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    )));
    patrones.push(patron_nft(&format!(
        "oifname \"{}\" ip daddr {} udp dport {} counter accept",
        spec.upstream, spec.proxy_ip, spec.proxy_port
    )));
    patrones.push(patron_nft(&format!(
        "oifname \"{}\" udp sport 68 udp dport 67 counter accept",
        spec.upstream
    )));
    patrones.push(patron_nft("counter drop"));

    for line in cadena {
        if let Some(dev) = dev_de_campo(line, "oifname") {
            let tokens = nft_tokens_sin_contadores(line);
            if let Some(idx) = tokens.iter().position(|t| *t == "daddr") {
                let addr = tokens.get(idx + 1).copied().unwrap_or("");
                if dev == spec.upstream {
                    if addr != spec.proxy_ip.as_str() {
                        return Err(format!(
                            "output_guard concede al upstream '{}' una excepcion LAN no permitida hacia {}",
                            dev, addr
                        ));
                    }
                } else if !spec
                    .clientes
                    .iter()
                    .any(|c| c.iface == dev && c.network == addr)
                {
                    return Err(format!(
                        "output_guard concede una excepcion LAN inesperada en '{}' hacia {}",
                        dev, addr
                    ));
                }
            }
        }
    }
    let reglas: Vec<&str> = cadena
        .iter()
        .copied()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("type ") && !t.starts_with('#')
        })
        .collect();
    if reglas.len() != patrones.len() {
        return Err("output_guard tiene reglas adicionales, faltantes o duplicadas".to_string());
    }
    for (line, patron) in reglas.iter().zip(patrones.iter()) {
        if !linea_coincide_patron(line, patron) {
            return Err(format!(
                "output_guard no contiene las reglas esperadas en orden: linea inesperada '{}'",
                line
            ));
        }
    }
    Ok(())
}

pub fn validar_reglas_killswitch(rules: &str, spec: &KillswitchSpec) -> Result<(), String> {
    let output = extraer_cadena(rules, "output_guard")
        .ok_or_else(|| "falta la cadena output_guard".to_string())?;
    let forward = extraer_cadena(rules, "forward_guard")
        .ok_or_else(|| "falta la cadena forward_guard".to_string())?;
    let input = extraer_cadena(rules, "input_guard")
        .ok_or_else(|| "falta la cadena input_guard".to_string())?;
    validar_output_guard(&output, spec)?;
    validar_cadena_clientes(&forward, spec, false)?;
    validar_cadena_clientes(&input, spec, true)?;
    Ok(())
}

pub fn nombre_cadena_nft_valido(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn parse_list_tables(salida: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for raw in salida.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() != 3 || tokens[0] != "table" || tokens[1].is_empty() || tokens[2].is_empty()
        {
            return Err(format!("salida inesperada de nft list tables: '{}'", line));
        }
        out.push((tokens[1].to_string(), tokens[2].to_string()));
    }
    Ok(out)
}

pub fn cabecera_tabla_coincide(reglas: &str, tabla: &str) -> bool {
    let first = match reglas.lines().map(str::trim).find(|l| !l.is_empty()) {
        Some(l) => l,
        None => return false,
    };
    let tokens: Vec<&str> = first.split_whitespace().collect();
    tokens == ["table", "inet", tabla, "{"]
}

pub fn interpretar_tabla_nft(
    reglas: &str,
    tabla: &str,
) -> Result<Vec<(String, Vec<String>)>, String> {
    if !cabecera_tabla_coincide(reglas, tabla) {
        return Err("cabecera de tabla nft inesperada o incompleta".to_string());
    }
    let mut lines = reglas
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let _ = lines.next();
    let mut chains: Vec<(String, Vec<String>)> = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    let mut cerrada = false;
    for line in lines {
        if cerrada {
            return Err("contenido inesperado despues del cierre de la tabla nft".to_string());
        }
        if let Some((name, body)) = current.as_mut() {
            if line == "}" {
                chains.push((name.clone(), std::mem::take(body)));
                current = None;
            } else {
                if line.contains('{') || line.contains('}') {
                    return Err("estructura de cadena nft no interpretable".to_string());
                }
                body.push(line.to_string());
            }
        } else if line == "}" {
            cerrada = true;
        } else if let Some(rest) = line.strip_prefix("chain ") {
            let (name, tail) = rest
                .split_once('{')
                .ok_or_else(|| "declaracion de cadena nft incompleta".to_string())?;
            if !tail.trim().is_empty() {
                return Err("contenido inesperado en declaracion de cadena nft".to_string());
            }
            let name = name.trim();
            if !nombre_cadena_nft_valido(name) {
                return Err(format!("nombre de cadena nft no valido: '{}'", name));
            }
            if chains.iter().any(|(n, _)| n == name) {
                return Err(format!("cadena nft duplicada: '{}'", name));
            }
            current = Some((name.to_string(), Vec::new()));
        } else {
            return Err(format!(
                "contenido nft no interpretable a nivel de tabla: '{}'",
                line
            ));
        }
    }
    if !cerrada || current.is_some() {
        return Err("tabla nft incompleta o no interpretable".to_string());
    }
    Ok(chains)
}

#[cfg(test)]
mod tests {
    use super::super::rules::generar_reglas_nft;
    use super::*;

    fn spec_prueba(upstream: &str, hot: &str, eth: &str) -> KillswitchSpec {
        let mut clientes = Vec::new();
        if hot != upstream {
            clientes.push(ClienteNft {
                iface: hot.to_string(),
                network: "10.42.0.0/24".to_string(),
                es_ethernet: false,
            });
        }
        if eth != upstream {
            if let Some(existente) = clientes.iter_mut().find(|c| c.iface == eth) {
                existente.es_ethernet = true;
            } else {
                clientes.push(ClienteNft {
                    iface: eth.to_string(),
                    network: "192.168.1.0/24".to_string(),
                    es_ethernet: true,
                });
            }
        }
        KillswitchSpec {
            table: "p51_proxy_guard".to_string(),
            tun: "tun0".to_string(),
            upstream: upstream.to_string(),
            proxy_ip: "10.221.171.82".to_string(),
            proxy_port: 1080,
            clientes,
        }
    }

    fn cadena_de(rules: &str, nombre: &str) -> String {
        let inicio = rules
            .find(&format!("chain {} {{", nombre))
            .expect("cadena no encontrada");
        let resto = &rules[inicio..];
        let fin = resto.find("\n    }\n").unwrap_or(resto.len());
        resto[..fin].to_string()
    }

    fn tabla_de(spec: &KillswitchSpec, owner_chain: Option<&str>) -> String {
        let mut rules = generar_reglas_nft(spec);
        if let Some(chain) = owner_chain {
            rules.truncate(rules.len() - 2);
            rules.push_str(&format!("    chain {} {{\n    }}\n}}\n", chain));
        }
        rules
    }

    #[test]
    fn input_guard_exige_established_antes_del_descarte_por_origen() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        let establecido = "iifname \"wlan0\" ct state established,related counter accept";
        let descarte = "iifname \"wlan0\" ip saddr != 10.42.0.0/24 counter drop";
        let input = cadena_de(&rules, "input_guard");
        let pos_est = input.find(establecido).unwrap();
        let pos_desc = input.find(descarte).unwrap();
        assert!(pos_est < pos_desc);

        let mut lineas: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let i_est = lineas.iter().position(|l| l.trim() == establecido).unwrap();
        let i_desc = lineas.iter().rposition(|l| l.trim() == descarte).unwrap();
        lineas.swap(i_est, i_desc);
        let alterado = lineas.join("\n");
        assert!(validar_reglas_killswitch(&alterado, &spec).is_err());
    }

    #[test]
    fn forward_guard_valida_orden_de_reglas() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        let saddr = "iifname \"wlan0\" ip saddr != 10.42.0.0/24 counter drop";
        let aceptar = "iifname \"wlan0\" oifname \"tun0\" counter accept";
        assert!(rules.find(saddr).unwrap() < rules.find(aceptar).unwrap());
        let mut lineas: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let i_s = lineas.iter().position(|l| l.trim() == saddr).unwrap();
        let i_a = lineas.iter().position(|l| l.trim() == aceptar).unwrap();
        lineas.swap(i_s, i_a);
        assert!(validar_reglas_killswitch(&lineas.join("\n"), &spec).is_err());
    }

    #[test]
    fn upstream_no_aparece_en_reglas_de_clientes_de_cadenas_protegidas() {
        let spec = spec_prueba("wlan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();
        let input = cadena_de(&rules, "input_guard");
        let forward = cadena_de(&rules, "forward_guard");
        assert!(!input.contains("wlan0"));
        assert!(!forward.contains("wlan0"));

        let mut lineas: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let idx = lineas
            .iter()
            .position(|l| l.trim() == "chain input_guard {")
            .unwrap();
        lineas.insert(
            idx + 2,
            "        iifname \"wlan0\" counter drop".to_string(),
        );
        assert!(validar_reglas_killswitch(&lineas.join("\n"), &spec).is_err());

        let mut lineas2: Vec<String> = rules.lines().map(|l| l.to_string()).collect();
        let idx2 = lineas2
            .iter()
            .position(|l| l.trim() == "chain output_guard {")
            .unwrap();
        lineas2.insert(
            idx2 + 2,
            "        oifname \"wlan0\" ip daddr 10.42.0.0/24 counter accept".to_string(),
        );
        assert!(validar_reglas_killswitch(&lineas2.join("\n"), &spec).is_err());
    }

    #[test]
    fn validar_reglas_rechaza_cadena_ausente_reglas_extra_red_excepciones_y_orden() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        assert!(validar_reglas_killswitch(
            &rules.replace("chain input_guard {", "chain otra_guard {"),
            &spec
        )
        .unwrap_err()
        .contains("falta la cadena input_guard"));

        let extra = rules.replace(
            "        oifname \"lo\" counter accept\n",
            "        oifname \"lo\" counter accept\n        counter accept\n",
        );
        assert!(validar_reglas_killswitch(&extra, &spec)
            .unwrap_err()
            .contains("reglas adicionales"));

        let sin_dns = rules.replace(
            "        iifname \"wlan0\" ip saddr 10.42.0.0/24 udp dport 53 counter accept\n",
            "",
        );
        assert!(validar_reglas_killswitch(&sin_dns, &spec).is_err());

        let interfaz_mala = rules.replace("iifname \"wlan0\"", "iifname \"wwan0\"");
        assert!(validar_reglas_killswitch(&interfaz_mala, &spec)
            .unwrap_err()
            .contains("interfaz no cliente"));

        let red_mala = rules.replace("ip saddr != 10.42.0.0/24", "ip saddr != 10.0.0.0/8");
        assert!(validar_reglas_killswitch(&red_mala, &spec).is_err());

        let socks_malo = rules.replace("tcp dport 1080", "tcp dport 1081");
        assert!(validar_reglas_killswitch(&socks_malo, &spec).is_err());

        let dhcp_malo = rules.replace(
            "oifname \"wwan0\" udp sport 68 udp dport 67 counter accept",
            "oifname \"wwan0\" udp sport 68 udp dport 67 counter drop",
        );
        assert!(validar_reglas_killswitch(&dhcp_malo, &spec).is_err());

        let icmp_malo = rules.replace(
            "iifname \"eth0\" icmp type echo-request counter accept",
            "iifname \"eth0\" icmp type echo-request counter drop",
        );
        assert!(validar_reglas_killswitch(&icmp_malo, &spec).is_err());

        let excepcion_lan_upstream = rules.replace(
            "oifname \"wwan0\" ip daddr 10.221.171.82 tcp dport 1080 counter accept",
            "oifname \"wwan0\" ip daddr 10.0.0.0/8 tcp dport 1080 counter accept",
        );
        assert!(validar_reglas_killswitch(&excepcion_lan_upstream, &spec)
            .unwrap_err()
            .contains("excepcion LAN no permitida"));

        let excepcion_lan_inesperada = rules.replace(
            "oifname \"wlan0\" ip daddr 10.42.0.0/24 counter accept",
            "oifname \"wlan0\" ip daddr 10.0.0.0/8 counter accept",
        );
        assert!(validar_reglas_killswitch(&excepcion_lan_inesperada, &spec)
            .unwrap_err()
            .contains("excepcion LAN inesperada"));

        assert_eq!(
            validar_reglas_killswitch("", &spec).unwrap_err(),
            "falta la cadena output_guard"
        );
    }

    #[test]
    fn forward_guard_exige_policy_drop_y_cabecera_valida() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        let accept = rules.replace(
            "type filter hook forward priority -5; policy drop;",
            "type filter hook forward priority -5; policy accept;",
        );
        assert!(validar_reglas_killswitch(&accept, &spec)
            .unwrap_err()
            .contains("policy drop"));

        let sin_cabecera = rules.replace(
            "        type filter hook forward priority -5; policy drop;\n",
            "",
        );
        assert!(validar_reglas_killswitch(&sin_cabecera, &spec)
            .unwrap_err()
            .contains("exactamente una cabecera"));

        let duplicada = rules.replace(
            "        type filter hook forward priority -5; policy drop;\n",
            "        type filter hook forward priority -5; policy drop;\n        type filter hook forward priority -5; policy drop;\n",
        );
        assert!(validar_reglas_killswitch(&duplicada, &spec)
            .unwrap_err()
            .contains("exactamente una cabecera"));

        let prioridad_mala = rules.replace(
            "type filter hook forward priority -5; policy drop;",
            "type filter hook forward priority 0; policy drop;",
        );
        assert!(validar_reglas_killswitch(&prioridad_mala, &spec).is_err());
    }

    #[test]
    fn forward_guard_rechaza_reglas_incompletas_duplicadas_o_bypass() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let rules = generar_reglas_nft(&spec);
        validar_reglas_killswitch(&rules, &spec).unwrap();

        let retorno_wlan = "iifname \"tun0\" oifname \"wlan0\" ct state established,related ip daddr 10.42.0.0/24 counter accept";
        assert!(rules.contains(retorno_wlan));

        let sin_retorno = rules.replace(&format!("        {}\n", retorno_wlan), "");
        assert!(validar_reglas_killswitch(&sin_retorno, &spec)
            .unwrap_err()
            .contains("adicionales, faltantes o duplicadas"));

        let retorno_duplicado = rules.replace(
            &format!("        {}\n", retorno_wlan),
            &format!("        {}\n        {}\n", retorno_wlan, retorno_wlan),
        );
        assert!(validar_reglas_killswitch(&retorno_duplicado, &spec)
            .unwrap_err()
            .contains("adicionales, faltantes o duplicadas"));

        let retorno_sin_ct = rules.replace(
            retorno_wlan,
            "iifname \"tun0\" oifname \"wlan0\" ip daddr 10.42.0.0/24 counter accept",
        );
        assert!(validar_reglas_killswitch(&retorno_sin_ct, &spec).is_err());

        let retorno_a_upstream = rules.replace(
            retorno_wlan,
            "iifname \"tun0\" oifname \"wwan0\" ct state established,related ip daddr 10.42.0.0/24 counter accept",
        );
        assert!(validar_reglas_killswitch(&retorno_a_upstream, &spec).is_err());

        for iface in ["veth1234", "docker0", "virbr0", "br-desconocida"] {
            let bypass = rules.replace(
                "        iifname \"wlan0\" counter drop\n",
                &format!(
                    "        iifname \"wlan0\" counter drop\n        iifname \"{}\" oifname \"wwan0\" counter accept\n",
                    iface
                ),
            );
            let err = validar_reglas_killswitch(&bypass, &spec).unwrap_err();
            assert!(
                err.contains("interfaz no cliente") || err.contains("adicionales"),
                "bypass por {} no fue rechazado: {}",
                iface,
                err
            );
        }

        let cliente_a_upstream = rules.replace(
            "iifname \"wlan0\" oifname \"tun0\" counter accept",
            "iifname \"wlan0\" oifname \"wwan0\" counter accept",
        );
        assert!(validar_reglas_killswitch(&cliente_a_upstream, &spec).is_err());
    }

    #[test]
    fn interpretar_tabla_nft_acepta_formato_actual_y_rechaza_malformados() {
        let spec = spec_prueba("wwan0", "wlan0", "eth0");
        let owner = "pm_owner_0123456789abcdef0123456789abcdef";
        let tabla = tabla_de(&spec, Some(owner));
        let chains = interpretar_tabla_nft(&tabla, "p51_proxy_guard").unwrap();
        let nombres: Vec<&str> = chains.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            nombres,
            vec!["output_guard", "forward_guard", "input_guard", owner]
        );
        assert!(chains[3].1.is_empty());
        assert!(!interpretar_tabla_nft(&tabla, "otra").is_ok());
        assert!(cabecera_tabla_coincide(&tabla, "p51_proxy_guard"));
        assert!(!cabecera_tabla_coincide("", "p51_proxy_guard"));

        let sin_cierre = tabla.trim_end_matches("}\n");
        assert!(interpretar_tabla_nft(sin_cierre, "p51_proxy_guard").is_err());
        let contenido_tras_cierre = format!("{}\ncounter accept\n", tabla.trim_end());
        assert!(interpretar_tabla_nft(&contenido_tras_cierre, "p51_proxy_guard").is_err());
        let cadena_incompleta = "table inet p51_proxy_guard {\n    chain input_guard\n}\n";
        assert!(interpretar_tabla_nft(cadena_incompleta, "p51_proxy_guard").is_err());
        let cadena_invalida = "table inet p51_proxy_guard {\n    chain in/put {\n    }\n}\n";
        assert!(interpretar_tabla_nft(cadena_invalida, "p51_proxy_guard").is_err());
        let duplicada =
            "table inet p51_proxy_guard {\n    chain a {\n    }\n    chain a {\n    }\n}\n";
        assert!(interpretar_tabla_nft(duplicada, "p51_proxy_guard").is_err());
        let llave_en_cuerpo =
            "table inet p51_proxy_guard {\n    chain a {\n        counter { x }\n    }\n}\n";
        assert!(interpretar_tabla_nft(llave_en_cuerpo, "p51_proxy_guard").is_err());
        let nivel_tabla_raro = "table inet p51_proxy_guard {\n    counter accept\n}\n";
        assert!(interpretar_tabla_nft(nivel_tabla_raro, "p51_proxy_guard").is_err());
    }
}
