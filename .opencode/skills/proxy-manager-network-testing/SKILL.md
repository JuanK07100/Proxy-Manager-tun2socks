
---
name: Proxy Manager Network Testing
description: Diseña y ejecuta pruebas aisladas para Proxy Manager: TUN, tun2socks, SOCKS5, UDP ASSOCIATE, nftables, rutas, NetworkManager, rollback y seguridad de procesos. Utilizar para baseline y validación de cambios de red.
---

# Proxy Manager — Pruebas de red e integración

## 1. Cuándo utilizar esta skill

Activar cuando una tarea requiera:

- Baseline del repositorio.
- Pruebas unitarias o de integración.
- Prototipos TUN.
- Validación de tun2socks.
- SOCKS5 TCP o UDP.
- Generación o validación de reglas nftables.
- Pruebas de rutas y DNS.
- NetworkManager.
- UID/GID y permisos de procesos.
- Rollback o recuperación.
- Validación de seguridad en procesos y archivos.

## 2. Principio de aislamiento

La máquina anfitriona debe permanecer sin alteraciones de red.

Preferir, según disponibilidad:

1. Pruebas unitarias y mocks.
2. User/network namespaces aislados.
3. Network namespaces desechables con limpieza garantizada.
4. Máquinas virtuales de prueba.

No ejecutar pruebas que modifiquen sobre la máquina anfitriona:

- Ruta por defecto.
- Direcciones de interfaces físicas.
- Reglas o tablas nftables activas.
- Perfiles NetworkManager.
- DNS global.
- `ip_forward`.
- Servicios de red.

No ejecutar `nft flush ruleset` sobre el host.

No crear o eliminar dispositivos TUN del host para una prueba automatizada.

Si el aislamiento no está disponible, informar del bloqueo. No sustituir una prueba aislada por una operación privilegiada sobre la red real.

## 3. Inspección previa

Antes de probar:

1. Comprobar rama, HEAD y cambios locales.
2. Leer AGENTS.md y las instrucciones pertinentes.
3. Identificar herramientas disponibles.
4. Identificar privilegios necesarios.
5. Diseñar cómo se limpiarán todos los recursos temporales.
6. Comprobar que la prueba no depende de interfaces físicas específicas.

No asumir nombres de interfaces como `wlan0`, `eth0` o `enp0s25`.

## 4. Baseline Rust

Ejecutar, cuando corresponda:

```bash
cargo fmt --check
cargo check
cargo test
cargo build --release
```

Ejecutar Clippy cuando el estado del proyecto lo permita:

```bash
cargo clippy --all-targets --all-features -- -D warnings
```

Registrar:
- Comando exacto.
- Código de salida.
- Errores y advertencias.
- Si el fallo es preexistente o nuevo, cuando exista evidencia.
- Tiempo o limitaciones solo si son relevantes.

No afirmar que existen pruebas funcionales por el mero hecho de que `cargo test` termine correctamente.

Para `--doctor`, comprobar primero si existe el binario y cómo debe ejecutarse. No instalar el programa como parte de un baseline sin autorización.

## 5. Pruebas TUN

Comparar:

### Alternativa A: descriptor heredado

- Crear TUN en un entorno aislado.
- Preparar el descriptor para herencia por `exec`.
- Validar `FD_CLOEXEC`.
- Invocar tun2socks con el mecanismo `fd://N`.
- Comprobar apertura y tráfico.
- Terminar el proceso y observar el estado del dispositivo.
- Verificar limpieza.

### Alternativa B: TUN persistente con usuario dedicado

Probar conceptualmente el flujo:

```bash
ip tuntap add dev tun0 mode tun user proxy-manager
```

Ejecutar tun2socks como el usuario dedicado y comprobar:

- Puede abrir el dispositivo.
- Puede utilizarlo sin root.
- El dispositivo conserva la persistencia prevista.
- El proceso puede cerrarse sin destruir accidentalmente el túnel.
- La limpieza privilegiada elimina el recurso propio.
- No se necesitan capabilities adicionales injustificadas.

No ejecutar este comando sobre el host. Utilizar un entorno aislado.

Comparar resultados, complejidad, superficie de privilegios y recuperación.

No elegir un mecanismo hasta disponer de evidencia reproducible.

## 6. Pruebas SOCKS5

Utilizar servidores mock o entornos de laboratorio.

Comprobar:

- Handshake SOCKS5.
- Autenticación RFC 1929.
- Respuestas inválidas.
- Timeout.
- Conexión TCP.
- UDP ASSOCIATE.
- Dirección de relay.
- Puerto de relay.
- Fallo durante el establecimiento.
- Cierre y recuperación.

Para UDP, incluir un caso donde BND.PORT sea distinto del puerto TCP del proxy.

Incluir otro caso donde BND.ADDR sea diferente de la IP configurada.

Verificar que la política inicial rechaza la segunda situación sin abrir UDP indiscriminadamente.

No considerar suficiente una prueba UDP que utilice el mismo puerto TCP y UDP.

## 7. Pruebas nftables

Preferir:

- Pruebas unitarias de generación.
- Fixtures con interfaces y direcciones ficticias.
- Validación sintáctica.
- Namespace aislado.
- Revisión de orden relativo de reglas.

Comprobar:
- Tabla desconocida.
- Tabla propia registrada.
- Tabla legacy sin manifiesto.
- Regla ausente.
- Regla duplicada.
- Regla fuera de orden.
- Upstream coincidente con hotspot.
- Upstream coincidente con Ethernet.
- Interfaces repetidas.
- Conjunto vacío de interfaces clientes.
- Clientes encaminados exclusivamente por TUN.
- Bloqueo de IPv6 cuando corresponda.

La prueba debe detectar reglas de input aplicadas incorrectamente a la interfaz upstream.

No aceptar una validación basada únicamente en que `nft list table` contenga ciertas cadenas.

Si se utiliza `nft -c`, especificar dónde se ejecutó y qué valida exactamente. La validación sintáctica no demuestra el comportamiento del firewall.

## 8. Pruebas NetworkManager

Preferir mocks o una VM desechable.

Probar:
- Perfil propiedad de Proxy Manager.
- Perfil ajeno con el mismo nombre.
- UUID distinto al registrado.
- Perfil modificado por el usuario.
- Perfil legacy sin manifiesto.
- `connection.autoconnect=yes`.
- `connection.autoconnect=no`.
- Reparación y restauración.
- Fallo parcial al crear o modificar perfiles.

No reparar perfiles reales del host como parte de pruebas automatizadas.

## 9. Pruebas de credenciales

Usar marcadores ficticios, diferentes para cada secreto. Por ejemplo:

```text
SOCKS_USER_MARKER
SOCKS_PASSWORD_MARKER
WPA_PASSWORD_MARKER
CURL_PASSWORD_MARKER
```

Comprobar las superficies relevantes:

- Argumentos de los procesos de prueba.
- Logs propios.
- stdout y stderr.
- Journal del entorno de prueba.
- Archivos temporales.
- Configuración generada.
- Mensajes de error.

No usar contraseñas reales.

No confundir una comprobación de argv con una comprobación de logs: ambas son necesarias.

No asumir que el resultado de buscar en `/proc` representa exactamente lo que podría leer cualquier usuario del sistema. Considerar los permisos y las condiciones del entorno.

## 10. Pruebas de rollback

Simular fallos en cada etapa relevante:

- Creación TUN.
- Configuración de interfaz.
- Ruta específica del proxy.
- Inicio tun2socks.
- Instalación del kill switch.
- Cambio de ruta por defecto.
- Configuración DNS.
- Activación hotspot.
- Activación Ethernet.
- Escritura del manifiesto.
- Restauración de perfiles.

Comprobar:

- Qué recursos llegaron a crearse.
- Qué compensaciones se ejecutaron.
- Qué compensaciones fallaron.
- Si se preservó la protección.
- Si una segunda recuperación es segura.
- Si se modificaron recursos ajenos.

No considerar exitosa una recuperación porque los comandos de rollback se hayan ejecutado. Comprobar el estado resultante.

## 11. firewalld y distribuciones

Considerar las diferencias entre CachyOS/Arch y Fedora.

Cuando sea posible, probar:
- nftables sin firewalld.
- firewalld activo.
- Recarga del firewall.
- Orden y prioridades de cadenas base.
- Tráfico permitido y bloqueado realmente.

Un `accept` en una cadena no garantiza que otra cadena base no descarte después el paquete.

No desactivar firewalld para conseguir que la prueba pase.

## 12. Limpieza

Cada prueba de integración debe:

- Identificar sus recursos.
- Crear nombres únicos dentro del entorno aislado.
- Registrar qué creó.
- Limpiar mediante `trap` o un mecanismo equivalente.
- Comprobar la limpieza.
- No borrar recursos que no haya creado.
- Informar si quedaron recursos residuales.

Si la limpieza falla, registrar el estado y no afirmar que el entorno quedó restaurado.

## 13. Informe de resultados

Diferenciar claramente:

- Compilación.
- Prueba unitaria.
- Prueba mock.
- Prueba en namespace.
- Prueba en VM.
- Prueba sobre hardware y red reales.

Para cada prueba indicar:

1. Qué comportamiento se comprobó.
2. Entorno utilizado.
3. Comando ejecutado.
4. Resultado real.
5. Código de salida.
6. Limitaciones.

No declarar que el tráfico funciona de extremo a extremo cuando solamente se validó la sintaxis de las reglas.

No declarar ausencia de fugas basándose únicamente en una compilación o en pruebas unitarias.

No avanzar a una fase posterior cuando la prueba de salida de la fase actual haya fallado.

