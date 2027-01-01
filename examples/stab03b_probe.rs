// STAB-03B: arnes minimo para invocar funciones reales de produccion sin
// cargar la configuracion real del usuario ni ejecutar operaciones del host.
use proxy_manager::core::config::Config;
use proxy_manager::core::firewall::{construir_spec_killswitch, generar_reglas_nft, NftRoles};
use proxy_manager::core::socks5::{probar_proxy_tcp, probar_proxy_udp};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("uso: stab03b_probe tcp|udp <host> <port> [user pass] | rules <tabla> <tun> <upstream> <proxy_ip> <proxy_port>");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "tcp" | "udp" => {
            if args.len() < 4 {
                eprintln!("faltan host/puerto");
                std::process::exit(2);
            }
            let port: u16 = match args[3].parse() {
                Ok(p) if p > 0 => p,
                _ => {
                    eprintln!("puerto invalido");
                    std::process::exit(2);
                }
            };
            let cfg = Config {
                proxy_ip: args[2].clone(),
                proxy_port: port,
                proxy_user: args.get(4).cloned().unwrap_or_default(),
                proxy_pass: args.get(5).cloned().unwrap_or_default(),
                ..Config::default()
            };
            if args[1] == "tcp" {
                println!(
                    "{}",
                    if probar_proxy_tcp(&cfg) {
                        "OK_TRUE"
                    } else {
                        "OK_FALSE"
                    }
                );
            } else {
                match probar_proxy_udp(&cfg) {
                    Ok(true) => println!("OK_TRUE"),
                    Ok(false) => println!("OK_FALSE"),
                    Err(e) => {
                        // No hay secretos en cfg salvo user/pass; el error no debe incluirlos.
                        if cfg.proxy_user.is_empty() && cfg.proxy_pass.is_empty() {
                            println!("ERR {}", e);
                        } else {
                            println!("ERR sanitized");
                        }
                    }
                }
            }
        }
        "rules" => {
            if args.len() < 7 {
                eprintln!("faltan argumentos de reglas");
                std::process::exit(2);
            }
            let port: u16 = match args[6].parse() {
                Ok(p) if p > 0 => p,
                _ => {
                    eprintln!("puerto invalido");
                    std::process::exit(2);
                }
            };
            let roles = NftRoles {
                table: args[2].clone(),
                tun: args[3].clone(),
                proxy_port: port,
                hotspot_iface: "stab03bhot".to_string(),
                hotspot_network: "10.42.0.0/24".to_string(),
                ethernet_iface: "stab03beth".to_string(),
                ethernet_network: "192.168.1.0/24".to_string(),
            };
            let spec = match construir_spec_killswitch(&roles, &args[4], &args[5]) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {}", e);
                    std::process::exit(2);
                }
            };
            print!("{}", generar_reglas_nft(&spec));
        }
        _ => {
            eprintln!("subcomando desconocido");
            std::process::exit(2);
        }
    }
}
