#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: bash lab-ids/run.sh ports|connections|volume /path/to/conn.log [pretty|json]" >&2
  exit 2
fi
scenario=$1
input=$2
format=${3:-pretty}
case "$scenario" in
  ports) connections=100; expected=distinct_ports ;;
  connections) connections=20; expected=connection_rate ;;
  volume) connections=20; expected=volume_resp ;;
  *) echo "Unknown scenario: $scenario" >&2; exit 2 ;;
esac
case "$format" in
  pretty) extra=(-pretty) ;;
  json) extra=() ;;
  *) echo 'Format must be pretty or json' >&2; exit 2 ;;
esac
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ -f "$input" && -r "$input" ]] || { echo "Cannot read: $input" >&2; exit 1; }
[[ -x "$root/bin/zeek-detector" ]] || {
  echo "Build first: cd \"$root\" && go test ./... && mkdir -p bin && go build -o bin/zeek-detector ./cmd/detect" >&2
  exit 1
}
printf 'Scenario: %s; expected rule: %s (verify output, not an automatic assertion)\n' "$scenario" "$expected" >&2
exec "$root/bin/zeek-detector" -input "$input" -server 10.36.16.153 \
  -window 10 -ports 10 -connections "$connections" -bytes 1048576 "${extra[@]}"
