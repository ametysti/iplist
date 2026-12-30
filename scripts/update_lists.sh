#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

OUT_DIR="${IP_LIST_DIR:-ip_list}"
COUNTRIES_FILE="${BLOCKED_COUNTRIES_FILE:-blocked_countries.txt}"
CURL_BIN="${CURL_BIN:-curl}"
mkdir -p "$OUT_DIR"

fetch() {
  "$CURL_BIN" -fsSL --retry 3 --max-time 120 "$@"
}
IP_REGEX='^(([0-9]{1,3}\.){3}[0-9]{1,3}(\/([0-9]|[1-2][0-9]|3[0-2]))?|([0-9a-fA-F]{0,4}:){1,7}[0-9a-fA-F]{0,4}(\/([0-9]|[1-9][0-9]|1[0-1][0-9]|12[0-8]))?)$'

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

# Core Lists
fetch https://www.cloudflare.com/ips-v4 -o "$OUT_DIR/cloudflare_ips.lst"
echo "" >> "$OUT_DIR/cloudflare_ips.lst"
fetch https://www.cloudflare.com/ips-v6 >> "$OUT_DIR/cloudflare_ips.lst"
fetch https://check.torproject.org/exit-addresses | grep ExitAddress | awk '{print $2}' | sort -u > "$OUT_DIR/tor_ips.lst"
fetch https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt -o "$OUT_DIR/datacenter_ips.lst"
fetch https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt -o "$OUT_DIR/vpn_ips.lst"

fetch https://bunnycdn.com/api/system/edgeserverlist/plain -o "$OUT_DIR/bunnynet_ips.lst"
echo "" >> "$OUT_DIR/bunnynet_ips.lst"
fetch https://bunnycdn.com/api/system/edgeserverlist/ipv6/plain >> "$OUT_DIR/bunnynet_ips.lst"

fetch https://stripe.com/files/ips/ips_webhooks.txt -o "$OUT_DIR/stripe_webhook_ips.lst"

{
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/googlebot.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/duckduckbot.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/facebookbot.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/bingbot.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/telegrambot.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/twitterbot.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/yandex.ips; echo
  fetch https://raw.githubusercontent.com/AnTheMaker/GoodBots/refs/heads/main/iplists/applebot.ips; echo
} > "$tmp_dir/goodbots_combined.tmp"

sed -i 's/\r//' "$tmp_dir/goodbots_combined.tmp"
grep -E "$IP_REGEX" "$tmp_dir/goodbots_combined.tmp" | sort -u > "$OUT_DIR/good_bots.lst"

# THREATS.LST - curated high-signal malicious IPs (no open proxies / aggressive ASN blocks)
{
  fetch https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset; echo
  fetch https://raw.githubusercontent.com/elliotwutingfeng/ThreatFox-IOC-IPs/main/ips.txt; echo
  fetch https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt; echo
  fetch https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/refs/heads/main/abuseipdb-s100-30d.ipv4; echo
  fetch https://binarydefense.com/banlist.txt; echo
  fetch https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/botscout_7d.ipset; echo
} > "$tmp_dir/combined.tmp"

# Strip CR and inline comments (AbuseIPDB appends "# CC ASN ..." to every line)
sed -i 's/\r//; s/[[:space:]]*#.*//' "$tmp_dir/combined.tmp"
grep -E "$IP_REGEX" "$tmp_dir/combined.tmp" | sort -u > "$OUT_DIR/threats.lst"

# PROXY_IPS.LST - open proxies (large list, apply separately e.g. to write methods/API)
fetch https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_proxies.netset \
  | sed 's/\r//' | grep -E "$IP_REGEX" | sort -u > "$OUT_DIR/proxy_ips.lst"

# NETMOUNTAINS_IPS.LST - optional aggressive list (contains large /16-/10 ASN blocks)
fetch https://raw.githubusercontent.com/NETMOUNTAINS/Curated-IP-Blocklist/main/ip-blacklist.list \
  | sed 's/\r//' | grep -E "$IP_REGEX" | sort -u > "$OUT_DIR/netmountains_ips.lst"

# COUNTRY_BLOCKLIST.LST - countries selected in blocked_countries.txt
rm -f "$OUT_DIR"/country_??.lst "$OUT_DIR/country_blocklist.lst"
: > "$OUT_DIR/country_blocklist.lst"
if [ -f "$COUNTRIES_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line//$'\r'/}"
    line="${line#$'\xef\xbb\xbf'}"
    line="${line%%#*}"
    for cc in $line; do
      cc="$(printf '%s' "$cc" | tr '[:upper:]' '[:lower:]')"
      if ! [[ "$cc" =~ ^[a-z]{2}$ ]]; then
        echo "Invalid country code in blocked_countries.txt: '$cc'" >&2
        exit 1
      fi
      base="https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/$cc"
      fetch "$base/ipv4-aggregated.txt" -o "$tmp_dir/country_v4.tmp"
      if ! fetch "$base/ipv6-aggregated.txt" -o "$tmp_dir/country_v6.tmp" 2>/dev/null; then
        : > "$tmp_dir/country_v6.tmp"
      fi
      cat "$tmp_dir/country_v4.tmp" "$tmp_dir/country_v6.tmp" | grep -E "$IP_REGEX" | sort -u > "$OUT_DIR/country_${cc}.lst"
    done
  done < "$COUNTRIES_FILE"
fi
if compgen -G "$OUT_DIR/country_??.lst" > /dev/null; then
  sort -u "$OUT_DIR"/country_??.lst > "$OUT_DIR/country_blocklist.lst"
fi
