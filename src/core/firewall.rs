// Logica pura de firewall/nftables: generacion, validacion y propiedad.
// No ejecuta nft ni accede al sistema de archivos.

mod ownership;
mod rules;
mod validation;

pub use ownership::{
    cadena_propietario_valida, es_hex_minusculas, parse_registro_propietario,
    serializar_registro_propietario, EstadoInstalacionNft, NftOwnership, NFT_OWNER_CHAIN_PREFIX,
    NFT_OWNER_SCHEMA,
};
pub use rules::{
    construir_clientes_nft, construir_spec_killswitch, generar_reglas_nft, ClienteNft,
    KillswitchSpec, NftRoles,
};
pub use validation::{
    cabecera_tabla_coincide, interpretar_tabla_nft, parse_list_tables, validar_reglas_killswitch,
};

pub fn generar_reglas_nft_con_marca(
    spec: &KillswitchSpec,
    owner_chain: Option<&str>,
) -> Result<String, String> {
    let mut out = generar_reglas_nft(spec);
    if let Some(chain) = owner_chain {
        if !cadena_propietario_valida(chain) {
            return Err("cadena de propietario invalida".to_string());
        }
        if !out.ends_with("}\n") {
            return Err("formato interno de reglas nftables inesperado".to_string());
        }
        out.truncate(out.len() - 2);
        out.push_str(&format!("    chain {} {{\n    }}\n}}\n", chain));
    }
    Ok(out)
}

/// Genera un unico batch atomico que reemplaza el contenido de una tabla
/// existente sin retirar la proteccion fuera de la transaccion nftables.
///
/// `flush table` elimina las reglas de todas las cadenas pero conserva las
/// propias cadenas; redeclarar una cadena base existente en el mismo batch
/// falla con EEXIST. Por eso se vacia la tabla, se eliminan las cuatro cadenas
/// propias ya verificadas (vacias) y se reconstruye la tabla con las reglas
/// nuevas dentro de la misma transaccion `nft -f`.
pub fn generar_batch_reemplazo_nft_con_marca(
    spec: &KillswitchSpec,
    owner_chain: &str,
) -> Result<String, String> {
    if !crate::core::config::validar_nft_table(&spec.table) {
        return Err("tabla nftables no valida para reemplazo".to_string());
    }
    let reglas = generar_reglas_nft_con_marca(spec, Some(owner_chain))?;
    let mut batch = format!("flush table inet {}\n", spec.table);
    for cadena in ["output_guard", "forward_guard", "input_guard", owner_chain] {
        batch.push_str(&format!("delete chain inet {} {}\n", spec.table, cadena));
    }
    batch.push_str(&reglas);
    Ok(batch)
}
