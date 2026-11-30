#!/usr/bin/env bash
set -euo pipefail

TARGET_HOST="${TARGET_HOST:-127.0.0.1}"
PORTS="${PORTS:-443,8443}"
PROFILE="${PROFILE:-baseline}"
OUTPUT_DIR="${OUTPUT_DIR:-output}"
HOST_TIMEOUT="${HOST_TIMEOUT:-120s}"
ALLOWED_HOSTS="${ALLOWED_HOSTS:-}"
CONFIRM_ACTIVE_NSE="${CONFIRM_ACTIVE_NSE:-NO}"
DRY_RUN=0

usage() {
  cat <<'EOF'
Uso: audit-nmap.sh [opções]

Auditoria Nmap defensiva e limitada a um único host autorizado.

Opções:
  --host HOST       Alvo único. Padrão: 127.0.0.1
  --ports LISTA     Portas TCP, separadas por vírgula. Padrão: 443,8443
  --profile PERFIL  baseline | certificate | ciphers | http | active-nse | all
  --output-dir DIR  Diretório das evidências. Padrão: output
  --dry-run         Exibe os comandos sem executar Nmap
  -h, --help        Exibe esta ajuda

Hosts não locais precisam constar literalmente em ALLOWED_HOSTS, separados por
vírgula. Os perfis active-nse e all também exigem CONFIRM_ACTIVE_NSE=YES.
EOF
}

die() {
  printf 'Erro: %s\n' "$1" >&2
  exit 2
}

while (($#)); do
  case "$1" in
    --host)
      [[ $# -ge 2 ]] || die "--host requer um valor"
      TARGET_HOST="$2"
      shift 2
      ;;
    --ports)
      [[ $# -ge 2 ]] || die "--ports requer um valor"
      PORTS="$2"
      shift 2
      ;;
    --profile)
      [[ $# -ge 2 ]] || die "--profile requer um valor"
      PROFILE="$2"
      shift 2
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || die "--output-dir requer um valor"
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "opção desconhecida: $1" ;;
  esac
done

[[ "$TARGET_HOST" =~ ^[A-Za-z0-9._:-]+$ ]] || die "host contém caracteres inválidos"
[[ "$PORTS" =~ ^[0-9]+([,-][0-9]+)*$ ]] || die "lista de portas inválida"
[[ "$HOST_TIMEOUT" =~ ^[0-9]+(ms|s|m|h)$ ]] || die "HOST_TIMEOUT inválido"

case "$PROFILE" in
  baseline|certificate|ciphers|http|active-nse|all) ;;
  *) die "perfil inválido: $PROFILE" ;;
esac

case "$TARGET_HOST" in
  localhost|127.0.0.1|::1) ;;
  *)
    case ",${ALLOWED_HOSTS}," in
      *",${TARGET_HOST},"*) ;;
      *) die "host não autorizado; inclua-o explicitamente em ALLOWED_HOSTS" ;;
    esac
    ;;
esac

if [[ "$PROFILE" == "active-nse" || "$PROFILE" == "all" ]]; then
  [[ "$CONFIRM_ACTIVE_NSE" == "YES" ]] ||
    die "o perfil $PROFILE exige autorização e CONFIRM_ACTIVE_NSE=YES"
fi

command -v nmap >/dev/null 2>&1 || die "nmap não está instalado"

baseline_scripts=(ssl-cert tls-alpn)
cipher_scripts=(ssl-enum-ciphers ssl-dh-params)
http_scripts=(http-title http-headers http-security-headers http-methods)
active_scripts=(ssl-heartbleed ssl-ccs-injection ssl-poodle sslv2-drown)
selected_scripts=()

case "$PROFILE" in
  baseline|certificate)
    selected_scripts=("${baseline_scripts[@]}")
    ;;
  ciphers)
    selected_scripts=("${baseline_scripts[@]}" "${cipher_scripts[@]}")
    ;;
  http)
    selected_scripts=("${baseline_scripts[@]}" "${http_scripts[@]}")
    ;;
  active-nse)
    selected_scripts=("${baseline_scripts[@]}" "${active_scripts[@]}")
    ;;
  all)
    selected_scripts=(
      "${baseline_scripts[@]}"
      "${cipher_scripts[@]}"
      "${http_scripts[@]}"
      "${active_scripts[@]}"
    )
    ;;
esac

missing_scripts=()
for script_name in "${selected_scripts[@]}"; do
  if ! nmap --script-help "$script_name" >/dev/null 2>&1; then
    missing_scripts+=("$script_name")
  fi
done
if ((${#missing_scripts[@]})); then
  die "scripts NSE ausentes: ${missing_scripts[*]}"
fi

mkdir -p "$OUTPUT_DIR"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
prefix="$OUTPUT_DIR/nmap-${PROFILE}-${timestamp}"
script_list="$(IFS=,; printf '%s' "${selected_scripts[*]}")"

command_args=(
  nmap
  -Pn
  -sT
  -sV
  --version-light
  -T3
  --max-retries 2
  --host-timeout "$HOST_TIMEOUT"
  -p "$PORTS"
  --script "$script_list"
  --script-args "tls.servername=${TARGET_HOST},http.host=${TARGET_HOST}"
  -oA "$prefix"
  -- "$TARGET_HOST"
)

printf 'Alvo autorizado: %s\nPerfil: %s\nScripts: %s\n' \
  "$TARGET_HOST" "$PROFILE" "$script_list"

if ((DRY_RUN == 1)); then
  printf 'Comando: '
  printf '%q ' "${command_args[@]}"
  printf '\n'
  exit 0
fi

{
  printf 'executed_at_utc=%s\n' "$timestamp"
  printf 'target=%s\n' "$TARGET_HOST"
  printf 'ports=%s\n' "$PORTS"
  printf 'profile=%s\n' "$PROFILE"
  printf 'scripts=%s\n' "$script_list"
  printf 'nmap_version=%s\n' "$(nmap --version | head -n 1)"
} >"${prefix}-metadata.txt"

"${command_args[@]}"
python3 "$(dirname "$0")/summarize-nmap.py" "${prefix}.xml" \
  --output "${prefix}-summary.md"

printf 'Auditoria concluída. Evidências: %s.{nmap,gnmap,xml}\n' "$prefix"
printf 'Resumo: %s-summary.md\n' "$prefix"

