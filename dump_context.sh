#!/usr/bin/env bash
# dump_context.sh - Vuelca estructura + contenido de un proyecto Rust para revisión.
# Uso:  ./dump_context.sh [ruta_proyecto] [archivo_salida]
# Ej.:  ./dump_context.sh . contexto.txt

set -euo pipefail

ROOT="${1:-.}"
OUT="${2:-contexto.txt}"
ROOT="$(cd "$ROOT" && pwd)"

# Límites (ajústalos si quieres más/menos)
MAX_FILE_KB=200        # no volcar archivos > 200 KB (binarios grandes, locks enormes, etc.)
MAX_TOTAL_KB=4000      # presupuesto total de contenido volcado (~4 MB de texto)

# Extensiones que SÍ queremos volcar (texto de código/config)
TEXT_EXTS="rs|toml|lock|md|txt|sh|bash|zsh|conf|cfg|ini|json|yaml|yml|xml|service|desktop|nft|gitignore|env|example|sql|py|js|ts|css|html"

# Carpetas a excluir
EXCLUDE_DIRS=(target .git .svn node_modules build dist out .idea .vscode .cache __pycache__ .cargo/registry)

# Binarios / extensiones a saltar siempre
EXCLUDE_EXT="png|jpg|jpeg|gif|webp|ico|bmp|svg|pdf|zip|gz|tar|xz|bz2|7z|rar|so|dll|dylib|a|o|rlib|rmeta|exe|bin|class|jar|woff|woff2|ttf|otf|eot|mp3|mp4|wav|ogg|flac|mov|avi|mkv"

# ---------- Colores (solo si stdout es tty) ----------
if [[ -t 1 ]]; then
  C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'; C_RED=$'\e[31m'; C_CYAN=$'\e[36m'; C_GRN=$'\e[32m'; C_RST=$'\e[0m'
else
  C_BOLD=""; C_DIM=""; C_RED=""; C_CYAN=""; C_GRN=""; C_RST=""
fi

# ---------- Funciones ----------
human_size() {
  local bytes=$1
  if   (( bytes < 1024 )); then echo "${bytes}B"
  elif (( bytes < 1048576 )); then printf "%.1fK" "$(echo "$bytes/1024" | bc -l 2>/dev/null || echo 0)"
  else printf "%.1fM" "$(echo "$bytes/1048576" | bc -l 2>/dev/null || echo 0)"
  fi
}

is_excluded_dir() {
  local name="$1"
  for d in "${EXCLUDE_DIRS[@]}"; do
    [[ "$name" == "$d" ]] && return 0
  done
  return 1
}

is_binary_ext() {
  local path="$1"
  local ext="${path##*.}"
  [[ "$ext" =~ ^($EXCLUDE_EXT)$ ]]
}

is_text_ext() {
  local path="$1"
  local base
  base="$(basename "$path")"
  # Archivos sin extensión conocidos
  case "$base" in
    Cargo.toml|Cargo.lock|*.rs|*.toml|*.md|*.txt|*.sh|*.bash|.gitignore|.env|Makefile|Dockerfile|*.conf|*.cfg|*.ini|*.json|*.yaml|*.yml|*.xml|*.nft|*.service|*.desktop) return 0;;
  esac
  local ext="${base##*.}"
  [[ "$ext" =~ ^($TEXT_EXTS)$ ]]
}

# Detecta binarios por contenido (primeros 4KB)
is_binary_file() {
  local f="$1"
  if command -v file >/dev/null 2>&1; then
    file --mime "$f" 2>/dev/null | grep -q 'charset=binary' && return 0
  fi
  # Fallback: buscar byte NUL
  if command -v grep >/dev/null 2>&1; then
    LC_ALL=C grep -Iq . "$f" 2>/dev/null && return 1 || return 0
  fi
  return 1
}

# ---------- Cabecera ----------
{
  echo "================================================================================"
  echo "PROYECTO: $(basename "$ROOT")"
  echo "RUTA ABSOLUTA: $ROOT"
  echo "FECHA: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "HOST: $(uname -srm 2>/dev/null || echo desconocido)"
  echo "================================================================================"
  echo
} > "$OUT"

# ---------- 1) Árbol de directorios ----------
{
  echo "## 1) ESTRUCTURA DE DIRECTORIOS"
  echo "--------------------------------"
  if command -v tree >/dev/null 2>&1; then
    # tree con exclusiones
    prune_args=()
    for d in "${EXCLUDE_DIRS[@]}"; do prune_args+=(-I "$d"); done
    tree -a -L 6 -I "$(IFS='|'; echo "${EXCLUDE_DIRS[*]}")" -h --dirsfirst "$ROOT" 2>/dev/null || \
      find "$ROOT" -maxdepth 6 -not -path '*/target/*' -not -path '*/.git/*' -print | sed "s|$ROOT|.|" | sort
  else
    echo "(tree no instalado; usando find)"
    find "$ROOT" -maxdepth 6 \
      -not -path '*/target/*' -not -path '*/.git/*' -not -path '*/node_modules/*' \
      -printf '%y %10s  %p\n' 2>/dev/null \
      | sed "s|$ROOT|.|" | sort -k3
  fi
  echo
} >> "$OUT"

# ---------- 2) Resumen de archivos ----------
{
  echo "## 2) RESUMEN DE ARCHIVOS (tamaños)"
  echo "-----------------------------------"
  total_files=0
  total_bytes=0
  while IFS= read -r -d '' f; do
    # Saltar directorios excluidos
    rel="${f#$ROOT/}"
    skip=0
    IFS='/' read -ra parts <<< "$rel"
    for p in "${parts[@]}"; do
      if is_excluded_dir "$p"; then skip=1; break; fi
    done
    (( skip )) && continue

    size=$(wc -c < "$f" 2>/dev/null || echo 0)
    total_files=$((total_files+1))
    total_bytes=$((total_bytes+size))
    printf "%10s  %s\n" "$(human_size "$size")" "$rel"
  done < <(find "$ROOT" -type f -print0 2>/dev/null)
  echo "-----------------------------------"
  printf "TOTAL: %d archivos, %s\n" "$total_files" "$(human_size "$total_bytes")"
  echo
} >> "$OUT"

# ---------- 3) Contenido de archivos ----------
{
  echo "## 3) CONTENIDO DE ARCHIVOS"
  echo "--------------------------"
  echo "(se omiten binarios, target/, .git/ y archivos > ${MAX_FILE_KB}KB)"
  echo
} >> "$OUT"

budget_kb=$MAX_TOTAL_KB
dumped=0
skipped_bin=0
skipped_big=0
skipped_nontext=0

while IFS= read -r -d '' f; do
  rel="${f#$ROOT/}"

  # Saltar directorios excluidos
  skip=0
  IFS='/' read -ra parts <<< "$rel"
  for p in "${parts[@]}"; do
    if is_excluded_dir "$p"; then skip=1; break; fi
  done
  (( skip )) && continue

  # Saltar por extensión binaria conocida
  if is_binary_ext "$f"; then skipped_bin=$((skipped_bin+1)); continue; fi

  # Saltar por tamaño
  size_kb=$(( ($(wc -c < "$f" 2>/dev/null || echo 0)) / 1024 ))
  if (( size_kb > MAX_FILE_KB )); then
    skipped_big=$((skipped_big+1))
    {
      echo "----- ARCHIVO OMITIDO (demasiado grande: ${size_kb}KB) -----"
      echo "RUTA: ./$rel"
      echo
    } >> "$OUT"
    continue
  fi

  # Saltar si no es texto y no es extensión text
  if ! is_text_ext "$f" && is_binary_file "$f"; then
    skipped_bin=$((skipped_bin+1)); continue
  fi

  # Presupuesto total
  if (( budget_kb - size_kb < 0 )); then
    {
      echo "----- ARCHIVO OMITIDO (presupuesto total agotado) -----"
      echo "RUTA: ./$rel"
      echo
    } >> "$OUT"
    continue
  fi
  budget_kb=$((budget_kb - size_kb))

  {
    echo "==================== FILE: ./$rel ===================="
    printf "SIZE: %s (%d bytes)  LINES: %d\n" \
      "$(human_size "$((size_kb*1024))")" \
      "$((size_kb*1024))" \
      "$(wc -l < "$f" 2>/dev/null || echo 0)"
    echo "----------------------- BEGIN -----------------------"
    cat -- "$f"
    # Asegurar newline antes del marcador
    [[ "$(tail -c1 "$f" 2>/dev/null)" == "" ]] || echo
    echo "------------------------ END ------------------------"
    echo
  } >> "$OUT"

  dumped=$((dumped+1))
done < <(find "$ROOT" -type f -print0 2>/dev/null | sort -z)

# ---------- 4) Pie con resumen ----------
{
  echo "================================================================================"
  echo "RESUMEN DE VOLCADO"
  echo "================================================================================"
  echo "Archivos volcados:         $dumped"
  echo "Binarios omitidos:         $skipped_bin"
  echo "Archivos grandes omitidos: $skipped_big"
  echo "Presupuesto restante:      ~${budget_kb}KB"
  echo "================================================================================"
} >> "$OUT"

# ---------- Salida a stdout ----------
echo "${C_GRN}${C_BOLD}✅ Contexto generado:${C_RST} $OUT"
echo "   Tamaño: $(human_size "$(wc -c < "$OUT")")"
echo "   Archivos volcados: $dumped"
echo "   Omitidos -> binarios: $skipped_bin, grandes: $skipped_big"
echo
echo "${C_CYAN}Siguientes pasos:${C_RST}"
echo "  1. Revisa el archivo:  less $OUT"
echo "  2. Pégalo en la conversación (o una parte si es muy grande)."
echo
echo "${C_DIM}Tips:${C_RST}"
echo "  • Si el proyecto está en otro lado:    ./dump_context.sh /ruta/proyecto contexto.txt"
echo "  • Ajusta MAX_FILE_KB / MAX_TOTAL_KB si necesitas más contenido."
echo "  • Para excluir más carpetas, edita EXCLUDE_DIRS en la cabecera."
