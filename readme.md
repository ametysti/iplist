# IPList

Lists of bad and good IPs, updated every hour by GitHub Actions.

## Threat IPs

`ip_list/threats.lst` combines these sources:
- FireHOL Level 1
- [ThreatFox IOC IPs](https://github.com/elliotwutingfeng/ThreatFox-IOC-IPs)
- [AbuseIPDB 100% confidence 30d](https://github.com/borestad/blocklist-abuseipdb)
- [Binary Defense Banlist](https://binarydefense.com/)
- [BotScout 7d](https://iplists.firehol.org/?ipset=botscout_7d)
- StopForumSpam Toxic IPs

The lists focus on attacks and abuse. Some entries can still be VPN or Tor IPs, so check the overlap if that matters for your setup.

Two lists are built separately:
- `ip_list/proxy_ips.lst` contains FireHOL's open proxy list, about 3 million entries. It is too large to merge into `threats.lst`. Load it only where you need it, such as write methods or API routes.
- `ip_list/netmountains_ips.lst` contains the [Netmountains Curated IP Blacklist](https://github.com/NETMOUNTAINS/Curated-IP-Blocklist). It is aggressive and includes large /16 to /10 ASN blocks, so expect some false positives.

## Good bots

Good bot IPs can bypass the normal checks. Allow read-only methods and deny the rest for them.

<details>
  <summary>HAProxy config</summary>
  
  ```haproxy
  acl is_read_only method GET HEAD
  acl is_good_bot src -f /etc/haproxy/ip_list/good_bots.lst
  http-request deny if is_good_bot !is_read_only
  http-request allow if is_good_bot
  ```
</details>

## Non-residential IP traffic

Threat IPs are denied unless they also appear on the Tor or VPN lists. Tor and datacenter IPs are denied on write methods (POST, PUT, PATCH, DELETE). A datacenter IP that also matches the VPN list is allowed. Read traffic is generally allowed, especially behind Cloudflare with working cache rules. VPN traffic should stay allowed, with tighter rate limits on API routes. The example also blocks open proxy IPs on write methods; remove that rule if the list does not fit your traffic.

<details>
  <summary>HAProxy config</summary>
  
  ```haproxy
  acl is_tor src -f /etc/haproxy/ip_list/tor_ips.lst
  acl is_vpn src -f /etc/haproxy/ip_list/vpn_ips.lst
  acl is_datacenter src -f /etc/haproxy/ip_list/dc_ips.lst
  acl is_malicious src -f /etc/haproxy/threat-intel/threats.lst
  acl is_proxy src -f /etc/haproxy/threat-intel/proxy_ips.lst

  http-request deny deny_status 403 if is_malicious !is_tor !is_vpn

  acl is_write_method method POST PUT PATCH DELETE
  http-request deny deny_status 403 if is_tor is_write_method
  http-request deny deny_status 403 if is_datacenter !is_vpn is_write_method
  http-request deny deny_status 403 if is_proxy is_write_method
  ```
</details>

## Country blacklist

Add ISO 3166-1 alpha-2 country codes to [`blocked_countries.txt`](blocked_countries.txt), one per line. Codes are case-insensitive and `#` starts a comment. After you edit the file, run the `Update Security IP Lists` workflow or wait for the hourly run.

The workflow downloads RIR-delegated IPv4 and IPv6 ranges from [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks), which updates daily. It writes:
- `ip_list/country_blocklist.lst` with all selected countries combined
- `ip_list/country_<cc>.lst` for each selected country

An empty or comment-only file produces an empty `country_blocklist.lst` and blocks no countries.

The data comes from RIR delegation records, not live geolocation. VPNs, proxies and some roaming or mobile users can appear in a different country than expected. Place the country deny rule after trusted allow rules such as good bots and Stripe webhooks.

<details>
  <summary>HAProxy config</summary>
  
  ```haproxy
  acl is_blocked_country src -f /etc/haproxy/ip_list/country_blocklist.lst
  http-request deny deny_status 403 if is_blocked_country
  ```
</details>

## Stripe whitelist

Stripe webhook IPs should bypass the WAF. Change `is_stripe_webhook_path` to match your webhook route, or remove it if you do not use Stripe webhooks.

<details>
  <summary>HAProxy config</summary>

  Edit is_stripe_webhook_path ACL to your liking or remove it.
  
  ```haproxy
  acl is_stripe_webhook_ip src -f /etc/haproxy/ip_list/stripe_webhook_ips.lst
  acl has_stripe_signature hdr_cnt(Stripe-Signature) gt 0
  acl is_stripe_webhook_path path_beg /api/webhooks/stripe

  http-request deny if is_stripe_webhook_path !is_stripe_webhook_ip
  http-request deny if is_stripe_webhook_path !has_stripe_signature
  http-request allow if is_stripe_webhook_path
  ```
</details>

## Tests

The update script and validator have tests that use mocked downloads, so they run offline. They need Node.js 22 or newer.

```bash
node --test "tests/*.test.mjs"
```

Validate the files in `ip_list` directly:

```bash
node scripts/validate_lists.mjs ip_list
```

Both commands run in CI. The update workflow runs the tests before fetching and validates the generated lists before committing them.
