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
