// Menu interactivo CLI de Proxy Manager.

use proxy_manager::core::config::Config;

use super::{
    activar_ethernet, activar_hotspot, activar_proxy, actualizar_proxy, borrar_ip,
    buscar_tun2socks, cambiar_ip, cargar_ip, desactivar_ethernet, desactivar_hotspot,
    desactivar_proxy, estado_ethernet, estado_hotspot, estado_proxy, guardar_ip,
    instalar_tun2socks, read_line, adoptar_hotspot_interactivo, adoptar_ethernet_interactivo,
    reparar_hotspot_interactivo, reparar_ethernet_interactivo,
};

fn pausa() {
    println!();
    let _ = read_line("Presiona Enter para continuar...");
}

pub(super) fn menu(cfg: &mut Config) {
    loop {
        actualizar_proxy(cfg);
        println!();
        println!("======== PROXY SOCKS5 + COMPARTICION ========");
        println!("Proxy: {}:{}", cfg.proxy_ip, cfg.proxy_port);
        if buscar_tun2socks(cfg) {
            println!("tun2socks: instalado ({})", cfg.tun2socks);
        } else {
            println!("tun2socks: no instalado");
        }
        println!("----------------------------------------------");
        println!("1) Activar proxy (kill switch global)");
        println!("2) Desactivar proxy y restaurar red normal");
        println!("3) Consultar estado completo");
        println!("----------------------------------------------");
        println!("4) Cambiar IP del proxy");
        println!("5) Guardar IP actual");
        println!("6) Cargar IP guardada");
        println!("7) Eliminar IP guardada");
        println!("----------------------------------------------");
        println!("8) Activar hotspot Wi-Fi (requiere proxy activo)");
        println!("9) Desactivar hotspot Wi-Fi");
        println!("10) Consultar estado del hotspot/clientes");
        println!("----------------------------------------------");
        println!("11) Descargar / instalar tun2socks");
        println!("12) Activar comparticion Ethernet (Askey)");
        println!("13) Desactivar comparticion Ethernet");
        println!("14) Consultar estado Ethernet/clientes");
        println!("----------------------------------------------");
        println!("15) Adoptar perfil hotspot legacy (confirmacion explicita)");
        println!("16) Adoptar perfil Ethernet legacy (confirmacion explicita)");
        println!("17) Crear/reparar perfil hotspot");
        println!("18) Crear/reparar perfil Ethernet");
        println!("----------------------------------------------");
        println!("0) Salir");
        println!("==============================================");
        let opcion = match read_line("Selecciona: ") {
            Some(s) => s.trim().to_string(),
            None => return,
        };
        match opcion.as_str() {
            "1" => {
                activar_proxy(cfg);
            }
            "2" => {
                desactivar_proxy(cfg);
            }
            "3" => estado_proxy(cfg),
            "4" => {
                cambiar_ip(cfg);
            }
            "5" => {
                guardar_ip(cfg);
            }
            "6" => {
                cargar_ip(cfg);
            }
            "7" => {
                borrar_ip();
            }
            "8" => {
                activar_hotspot(cfg);
            }
            "9" => {
                desactivar_hotspot();
            }
            "10" => estado_hotspot(),
            "11" => {
                instalar_tun2socks(cfg, None);
            }
            "12" => {
                activar_ethernet(cfg, None);
            }
            "13" => {
                desactivar_ethernet();
            }
            "14" => estado_ethernet(),
            "15" => {
                adoptar_hotspot_interactivo();
            }
            "16" => {
                adoptar_ethernet_interactivo();
            }
            "17" => {
                reparar_hotspot_interactivo();
            }
            "18" => {
                reparar_ethernet_interactivo();
            }
            "0" => return,
            _ => println!("Opcion incorrecta."),
        }
        pausa();
    }
}
