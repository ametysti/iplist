#!/usr/bin/env bash
set -uo pipefail

out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o)
      out="$2"
      shift 2
      ;;
    --retry|--max-time)
      shift 2
      ;;
    -*)
      shift
      ;;
    *)
      url="$1"
      shift
      ;;
  esac
done

if [ -z "$url" ]; then
  echo "mock curl: missing URL" >&2
  exit 98
fi

if [ -n "${MOCK_CALL_LOG:-}" ]; then
  printf '%s\n' "$url" >> "$MOCK_CALL_LOG"
fi

line="$(awk -F '\t' -v u="$url" '$1 == u { print $2 "\t" $3; exit }' "$MOCK_RESPONSES")"
if [ -z "$line" ]; then
  echo "mock curl: no fixture for $url" >&2
  exit 99
fi

status="${line%%$'\t'*}"
fixture="${line#*$'\t'}"
if [ "$status" != "200" ]; then
  echo "mock curl: HTTP $status for $url" >&2
  exit 22
fi

if [ -n "$out" ]; then
  cp "$MOCK_FIXTURES_DIR/$fixture" "$out"
else
  cat "$MOCK_FIXTURES_DIR/$fixture"
fi
