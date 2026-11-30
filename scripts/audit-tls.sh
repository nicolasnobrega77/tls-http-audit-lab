#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${TARGET_URL:-https://localhost:8443/health}"
OUTPUT_DIR="${OUTPUT_DIR:-output}"
CLIENT_CERT="${CLIENT_CERT:-}"
CLIENT_KEY="${CLIENT_KEY:-}"

host="$(python3 -c 'import sys,urllib.parse; print(urllib.parse.urlparse(sys.argv[1]).hostname or "")' "$TARGET_URL")"
case "$host" in
  localhost|127.0.0.1) ;;
  *)
    if [[ ",${ALLOWED_HOSTS:-}," != *",$host,"* ]]; then
      echo "Host não autorizado. Adicione-o explicitamente a ALLOWED_HOSTS." >&2
      exit 2
    fi
    ;;
esac

mkdir -p "$OUTPUT_DIR"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
report="$OUTPUT_DIR/tls-http-$timestamp.tsv"
printf 'profile\thttp_code\ttime_total\tssl_verify_result\thttp_version\n' > "$report"

mtls_args=()
if [[ -n "$CLIENT_CERT" || -n "$CLIENT_KEY" ]]; then
  [[ -f "$CLIENT_CERT" && -f "$CLIENT_KEY" ]] || {
    echo "CLIENT_CERT e CLIENT_KEY precisam existir." >&2
    exit 2
  }
  mtls_args=(--cert "$CLIENT_CERT" --key "$CLIENT_KEY")
fi

run_profile() {
  local name="$1"
  shift
  local result
  result="$(curl --silent --show-error --output /dev/null \
    --connect-timeout 5 --max-time 15 \
    "${mtls_args[@]}" "$@" \
    --write-out '%{http_code}\t%{time_total}\t%{ssl_verify_result}\t%{http_version}' \
    "$TARGET_URL")"
  printf '%s\t%s\n' "$name" "$result" >> "$report"
}

run_profile default
run_profile tls12 --tlsv1.2 --tls-max 1.2
run_profile tls13 --tlsv1.3 --tls-max 1.3
run_profile http11 --http1.1
run_profile http2 --http2

curl --silent --show-error --head --max-time 15 "${mtls_args[@]}" \
  "$TARGET_URL" > "$OUTPUT_DIR/headers-$timestamp.txt"

echo "Auditoria concluída: $report"

