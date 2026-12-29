# <img src="docs/icon.png" width="28" align="top" alt=""> Fairway

**English** · [Русский](README.ru.md)

[![CI](https://github.com/Crasher69/fairway/actions/workflows/ci.yml/badge.svg)](https://github.com/Crasher69/fairway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Crasher69/fairway)](https://github.com/Crasher69/fairway/releases/latest)
[![Go Report Card](https://goreportcard.com/badge/github.com/Crasher69/fairway)](https://goreportcard.com/report/github.com/Crasher69/fairway)
[![License](https://img.shields.io/github/license/Crasher69/fairway)](LICENSE)

A proxy load balancer that works out by itself which of your proxies performs
best for which site, and routes traffic by those measurements. One binary, no
dependencies, web panel built in.

```
fairway -proxy :7770 -admin 127.0.0.1:7771
```

<p align="center"><img src="docs/panel.png" width="900" alt="Fairway panel: proxies for a domain ranked by cost, one of them banned, time-to-first-byte chart"></p>

## Install

### Linux server (systemd)

`install.sh` sets fairway up as a systemd service on RHEL, Rocky, Alma,
Fedora, Debian and Ubuntu. It downloads the release binary for the machine's
architecture and checks it against `SHA256SUMS`, creates the `fairway` system
user, keeps the config in `/etc/fairway` and the data in `/var/lib/fairway`,
and starts the service.

```
curl -fsSLO https://raw.githubusercontent.com/Crasher69/fairway/main/install.sh
sudo bash install.sh
```

The service listens on every interface: the proxy on port `7770`, the panel
on `7771`, the project's standard ports. The script prints the
proxy address for clients and the panel link with the token. Useful options
(full list in `--help`):

```
sudo bash install.sh --proxy :3128                  # another proxy port
sudo bash install.sh --admin 127.0.0.1:7771         # panel reachable from the server only
sudo bash install.sh --open-firewall                # open the ports in firewalld/ufw
sudo bash install.sh --allow-from 203.0.113.0/24    # ...or only for one network
sudo bash install.sh --download                     # update to the latest release
sudo bash install.sh --version v0.3.0               # a specific release
sudo bash install.sh --uninstall                    # remove the service, keep config and data
```

An update keeps the ports already in the unit and never touches the config.

A fresh install works as a plain proxy right away: the config fairway creates
on first start has `allow_direct: true`, so until you add proxies and rules
traffic goes out directly from the server. The proxy is open to anyone who
can reach the port; see [Security](#security) for how to close it.

### Binaries

Prebuilt binaries are on the
[Releases page](https://github.com/Crasher69/fairway/releases/latest):
`fairway-linux-amd64`, `fairway-linux-arm64`, `fairway-windows-amd64.exe`,
`fairway-darwin-arm64` (Apple Silicon), `fairway-darwin-amd64` (Intel Mac).
Static, no dependencies: download and run. The latest build is always
available by a direct link, for example:

```
curl -LO https://github.com/Crasher69/fairway/releases/latest/download/fairway-linux-amd64
chmod +x fairway-linux-amd64
./fairway-linux-amd64 -proxy :7770 -admin 127.0.0.1:7771
```

Started this way, fairway keeps `config.json` and `data/` in the current
directory. There is also a [Docker image](#docker), or build from source, see
[Building](#building).

## Quick start

1. **Open the panel** with the token link from the log
   (`journalctl -u fairway -n 50` for the service): `http://server:7771/?token=…`.
   Set a password on the Access tab so you do not need the token after a
   restart.
2. **Point clients at the proxy.** Fairway is an HTTP proxy (plain HTTP and
   `CONNECT` for HTTPS):

   ```
   curl -x http://server:7770 https://example.com/
   export HTTPS_PROXY=http://server:7770 HTTP_PROXY=http://server:7770
   ```

   In a browser, set it as the HTTP and HTTPS proxy in the network settings.
   With no proxies configured, traffic goes out directly from the server.
3. **Add proxies** on the Proxies tab: one at a time, or a whole purchase
   through the list import (`ip:port:login:password`,
   `socks5://user:pass@host:port` and other common formats).
4. **Make a list** on the Lists tab and tick the proxies it should use.
5. **Add domain rules** on the Domains tab: which list serves which site.
   To balance all traffic, put a list in `defaults.list` or add a `*` rule.

After a few requests the Domains view shows which proxies serve each site,
their cost and their traffic share.

## Security

By default the proxy is open: anyone who can reach its port can use it, and
with `allow_direct: true` domains without a rule go out from the host's own
IP. That is the intended starting point, so a fresh install works at once.
To close it:

- **Proxy authorization.** On the Access tab turn on login and password for
  the proxy (`proxy_auth` in the config). Clients then pass
  `Proxy-Authorization: Basic`: browsers ask for it themselves, applications
  take it in the address, `http://login:password@server:7770`.
- **Direct traffic.** Set `"allow_direct": false` in `defaults`: a domain
  without a rule then gets a 503 instead of leaving from your real IP.
- **Firewall.** Open the ports only to your clients:

  ```
  sudo ufw allow proto tcp from 203.0.113.0/24 to any port 7770          # Ubuntu/Debian
  sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" \
       source address="203.0.113.0/24" port port="7770" protocol="tcp" accept' \
       && sudo firewall-cmd --reload                                      # RHEL family
  ```

  `install.sh --allow-from CIDR` does the same for both ports.

**The panel** on a non-loopback address lets in anyone with the token link or
the password; fairway warns about it in the log. Set a password, and keep the
token link out of shared logs. For a panel reachable from the server only, use
`--admin 127.0.0.1:7771` and an SSH tunnel: `ssh -L 7771:127.0.0.1:7771 user@server`.

**Docker bypasses ufw:** a port published with `-p 7770:7770` is reachable
from outside even when ufw denies it. Publish it on a specific address
(`-p 10.0.0.5:7770:7770`) or filter in the `DOCKER-USER` chain.

**The MITM root key** (`data/fairway-ca.key`) lets whoever holds it sign
certificates your whole network trusts; see [MITM](#mitm-see-the-requests).

## How it differs from gost, glider, 3proxy and Squid

Those support lists and rotation, but balance statically: round-robin,
least-conn or hand-written weights. Fairway keeps statistics per
**(domain, proxy) pair** and re-evaluates them on every request.

The practical difference: the same proxy can be fast for one site, half-dead
for another and banned on a third. Fairway sees it and spreads the traffic
accordingly.

## How it chooses

Every metric folds into a single number, the **cost**: how many seconds a
reference 64 KB response would take through this proxy.

```
cost = (connect time + time to first byte) + 64KB / throughput
cost /= (1 - error rate)²
```

Then a lottery weighted by `(1/cost)²`, plus 10% of requests go to
exploration: without it the leader would take all the traffic, and there would
be no way to learn that an outsider has recovered.

**Bans apply to one domain and one proxy.** A slow proxy stays in rotation
with a low weight. Fairway automatically bans a proxy after
three HTTP 403, 429 or 451 in a row (a single 403 is often about one URL, not
the proxy), an HTTP 407, three consecutive connection failures, or a captcha /
challenge page instead of content (MITM mode). A proxy that accepts the
connection and then never delivers a byte from the target counts as a
connection failure too: the target has to answer within the connect timeout
(for a tunnel) or the response timeout (for a request), see below.
A request the client itself abandoned (closed tab, navigated away) does not
count against the proxy. If every available proxy is automatically banned,
Fairway can use the one whose ban expires first. Manually banned proxies are
excluded from this fallback. New connections receive 503 if every proxy for
the domain is manually banned.

**A proxy that stays dead for a site is banned for longer each time.** Every
ban in a row with no successful reply in between is twice as long as the
previous one, up to `max_ban_duration`: 5, 10, 20, 40 minutes, then an hour.
When a ban ends the proxy gets a single test request, ahead of the queue; while
it is in flight the proxy gets nothing else. A success returns it to the
rotation and resets the growth; a connection failure or a challenge page bans
it again at once, without waiting for three failures (403 still needs three in
a row). Growth is also forgotten if the last ban ended longer than
`max_ban_duration` ago.

**A request that got no reply through one proxy is retried through another**,
up to three proxies in total, and the client does not notice. For tunnels
that covers everything the client sent before the target's first byte (the
TLS handshake included); for plain HTTP, requests without a body. In MITM
mode the upstream is swapped mid-tunnel, because the client speaks TLS to us
rather than to the target. Once a single byte has come back the request is
never retried: it may already have been executed. The same goes for a `POST`
or `PATCH` that reached the target and got no reply in time: the site may be
executing it, so the client gets `504` instead of a second payment or order.
Such requests are retried only if the proxy never connected. `GET`, `PUT`,
`DELETE` and requests with an `Idempotency-Key` header are retried as before.

Ratings survive a restart (`data/ratings.json`).

## Language

The log and the panel are in English by default. The switch in the panel
header changes the language of both the panel and the log; the choice is
stored in the config as `"language": "ru"` and survives a restart.
Command-line flags are always in English: they are parsed before the config
is read.

## Config

Created on first start, re-read on the fly, no restart needed. A broken edit is
not applied: the previous version stays in service.

```json
{
  "language": "en",
  "defaults": {
    "list": "residential",
    "allow_direct": false,
    "max_conns_per_proxy": 32,
    "ban_duration": "5m",
    "max_ban_duration": "1h",
    "connect_timeout": "15s",
    "response_timeout": "1m"
  },
  "proxies": [
    {
      "name": "p1",
      "scheme": "socks5",
      "host": "1.2.3.4",
      "port": 1080,
      "login": "user",
      "password": "pass",
      "country": "DE",
      "comment": "paid until December"
    },
    {"name": "p2", "scheme": "http", "host": "5.6.7.8", "port": 3128}
  ],
  "lists": [{"name": "residential", "proxies": ["p1", "p2"]}],
  "domains": [
    {"pattern": "example.com", "list": "residential", "max_parallel_proxies": 3},
    {"pattern": "*.example.com", "list": "residential", "mitm": true},
    {"pattern": "reports.example.org", "list": "residential", "response_timeout": "5m"}
  ]
}
```

Two timeouts, both in `defaults` and in a domain rule (empty in a rule means
"take from `defaults`"):

- `connect_timeout` — how long to wait for a connection to the site through a
  proxy (for a tunnel, until the site's first byte, i.e. the TLS handshake);
- `response_timeout` — how long to wait for the first byte of the response to
  a request (plain HTTP and MITM). The body may take as long as it takes.

Missing either one counts as a failure of that proxy for the domain, and the
request is retried through another proxy (a `POST` that timed out is not, see
above). Raise `response_timeout` for a site
that is slow to think (reports, exports), or healthy proxies get banned for
it. A config without timeouts gets `15s` and `1m` in `defaults` on load.

With MITM the connection to the site is made by Fairway itself, and by default
the site sees the TLS handshake of a Go client. Sites that filter by JA3/JA4
cut such traffic even when the request came from a real browser. A domain rule
can make the handshake look like a browser's:

```json
{"pattern": "shop.example.com", "list": "residential", "mitm": true,
 "tls_fingerprint": "chrome_133", "user_agent": "profile"}
```

- `tls_fingerprint` — `chrome_133`, `chrome_131`, `chrome_120`, `firefox_120`,
  `safari_16` or `ios_14`. The ClientHello, including ALPN, is that browser's,
  so the site usually answers over HTTP/2; WebSocket goes over a separate
  HTTP/1.1 connection, as in a browser. Works only together with `mitm`;
- `user_agent` — empty: the client's headers as they are; `profile`: the
  User-Agent and `sec-ch-ua*` of the same browser; any other string: that
  User-Agent. A Chrome handshake with a curl User-Agent gives itself away just
  as easily.

Over HTTP/2 the profile also sets what the Akamai fingerprint is made of: the
SETTINGS frame with its order, the connection WINDOW_UPDATE, PRIORITY frames
(old Firefox), the pseudo-header order and the priority in HEADERS, plus the
order of regular headers. Chrome 133, for one, gives
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`, the same as the browser.

Two limits are easy to mix up:

- `max_parallel_proxies` — how many **different** proxies from the list work
  on the domain at the same time;
- `max_conns_per_proxy` — how many connections **one** proxy holds.

`0` means "take from `defaults`", `-1` means "unlimited".

Rules match from specific to general: exact name → longest `*.suffix` →
`*` → `defaults.list`.

With `allow_direct: false` a domain without a rule gets a 503 instead of
silently leaving from your real IP. A missing field means `false`; the config
fairway writes on first start sets it to `true`, so a fresh install works as a
plain proxy at once.

Supported upstreams: `http://`, `https://`, `socks5://` and `direct`.

Lists hold proxies by `id`, a UUID that fairway assigns to every proxy itself
and writes back to the file the first time it reads it. The id is derived from
the proxy name, so a read-only config (for example a Docker `:ro` mount) gets
the same ids on every start and keeps its ratings. A proxy can be
renamed without breaking any list, and its rating and connection counters,
which are also kept by `id`, survive the rename. Ratings saved by earlier
versions under proxy names are moved to ids on startup. In a hand-edited file a list may still name
a proxy: on load the name is replaced with that proxy's `id`, which is also how
configs from earlier versions move to ids without losing any bindings.

## Panel

Listens on `127.0.0.1:7771` by default. Two ways in and both work at once:
the link with a token that fairway prints to the log on start, and a password
set on the Access tab. The password is kept in the config as a PBKDF2 hash and
survives a restart, unlike the token, which is new on every start unless it is
fixed by `-admin-token`.

Per domain it shows which proxies serve it, their latency, throughput, error
share, expected traffic share and status ("ok", "degraded", "banned until
14:32"), a live request log and a latency chart with hover details. A ban can
be lifted with one button without waiting it out. An empty panel shows how to
get started and the proxy address for the browser settings.

Light theme; dark follows the system setting or a button in the header.

Settings are split into tabs: **Proxies** (address, port, login, password,
country, comment; checked rows can be deleted, added to a list or removed from
one in bulk), **Lists** (pick proxies with checkboxes from the ones already
configured; a list can be renamed, references in rules follow) and
**Domains** (rule plus list from a dropdown). Changes are saved to the config
and applied immediately. There is a button to re-read the file if it was
edited by hand.

A provider's connection string — `socks5://user:pass@1.2.3.4:1080` — can be
pasted straight into the address field and is split into fields. A whole
purchase goes into the list import: it understands `ip:port:login:password`
and other common formats, assigns names, skips duplicates and shows which line
failed to parse. Imported proxies can go straight into a list.

Tables have search, and so does the proxy picker for lists: with fifty
upstreams there is no other way.

## Traffic

Open **Traffic** for completed exchanges, or select a domain in **Monitoring**
and click **View traffic**. This only sets the display filter. To record just
that domain, expand **Recording filters**, choose **Copy display filters**,
then **Start recording** (or **Apply to new requests** during recording).
An empty recording filter covers all domains. Recording is off at startup.

- Recording is shared across the process. Display filters and pause are local
  to the tab. Selecting a row pauses updates. Stopping keeps the buffer.
  Clearing removes entries for everyone. Stopping, clearing or applying new
  recording settings discards unfinished exchanges from the previous session.
- Separate domains and words with spaces or commas. Domain patterns such as
  `*.example.com` are supported. Keywords are case-insensitive. All search terms
  must match, any exclusion vetoes a match. Search URLs, headers, request or
  response bodies, or all fields. Try including `orders` and excluding
  `metrics health`. Domain and method are checked before copying. Other recording
  filters are applied before retaining a completed entry.
- For HTTP and MITM HTTPS the inspector shows parsed incoming requests and
  responses after plugin processing. Wire framing and original header order
  are not retained. Internal retries share a row with the final proxy.
  Opaque CONNECT tunnels have only destination and timing/size metadata.
  WebSocket frames are not captured.
- Δ marks plugin edits. Select Before plugins or After plugins to compare
  either side, including header diffs. The snapshots describe the plugin
  boundary. The transport can still set protocol or fingerprint headers.
  Keyword filters search both versions, including removed values. Filter
  by plugin name or enter `*` for any edits. Locally generated replies have
  no upstream original.
- The in-memory buffer holds up to 5,000 exchanges within an approximate
  128 MiB budget, oldest evicted first. Up to 128 HTTP exchanges can be
  copied concurrently. Skips are counted. Each body is limited to its first
  256 KiB with a partial indicator. Gzip and deflate previews have the same
  decoded limit. Search covers captured content only. Base64 represents the
  original captured bytes. These limits do not truncate forwarded traffic.

**No masking.** Anyone with panel access can read URLs, passwords, cookies,
tokens and bodies. Use a trusted local panel or SSH tunnel. Stop recording and
clear the buffer after debugging. Entries and filters stay out of the config
and ratings files.

## MCP for application debugging

MCP is off by default. Open **Access → MCP**, enter a listen address and
click **Enable MCP**. Use `127.0.0.1:7772` for a local agent or the server's
private IP on a trusted LAN. Copy the displayed URL into a Streamable HTTP
client, for example `http://127.0.0.1:7772/mcp`. **Disable MCP** closes the
port and active connections. To switch addresses, disable MCP and enable it
at the new address. Fairway keeps running.

The panel saves the selection to `mcp.json` under the data directory
(`-data`), separately from the proxy config. The initial address can be
set with `-mcp 127.0.0.1:7772`. Once saved, the panel selection takes
precedence. The `-mcp off` flag forces MCP off and locks the panel control
until Fairway is started without this flag. The Linux installer accepts
`--mcp` with the same values and preserves the flag on upgrade. Manage
firewall rules for this port separately.

**MCP uses plain HTTP without authentication.** The panel token and password
do not protect it. Any reachable client can read secrets in configuration
and captured traffic, change proxy settings and manage CA trust.
Limit access to trusted agents.
Account for indirect access via the forward proxy itself, port forwarding
and reverse proxies. Only the direct peer's IP is checked (loopback or
private). Requests with an Origin header are rejected. Treat traffic and
plugin output as untrusted data.

### Investigating a failure

1. Call `fairway_overview` and `get_domain` with `{"domain":"api.example.com"}`
   to inspect routing, MITM, limits and ban reasons and expiry. Use
   `get_proxy` with a name or ID in `proxy` for one upstream. Bans are
   per domain. Only automatic bans allow a fallback (`fallback`).
2. Find a `trace_id` in `get_timeline` and pass it to `get_request_trace`.
   Attempts are numbered and `total_ms` is cumulative. Each decrypted
   HTTP request gets its own ID, each opaque CONNECT gets one per tunnel.
   IDs stay inside Fairway. Click a short ID in Monitor to find its capture.
3. Attempt history works with recording off. To capture a new reproduction,
   call `set_recording` with `{"enabled":true,"filter":{"domain":"api.example.com"}}`.
   This changes the shared recording filter. Use the returned `latest_id`
   in place of 42 in a `search_traffic` call such as
   `{"after":42,"wait_seconds":15,"filter":{"include":"orders","exclude":"health metrics"}}`.
   Search filters leave recording settings intact.
4. Pass the numeric exchange ID to `get_exchange`, for example
   `{"id":43,"parts":["response.headers","response.body"]}`. Pass
   `next_offset` as `offset` for the next chunk. Use `raw:true` for the
   original captured bytes in Base64. The buffers are independent and
   bounded. Check `missing_start`, `partial` and `dropped`. Stop recording
   with `set_recording` and `{"enabled":false}`. Clearing traffic affects
   everyone.

For plugin edits call `search_traffic` with `{"filter":{"plugin":"header-rules"}}`
or `{"filter":{"plugin":"*"}}`. In `get_exchange`, `request` is the incoming
request and `response` the final response. Changed sides also have
`request_after` or `response_before`. For example, request
`{"id":43,"parts":["request.headers","request_after.headers","response_before.headers","response.headers"]}`.
Use the suffix `.body` for payloads. The `changes` array lists plugins, sides
and fields in execution order. Omit `parts` to read all available versions
within the body read limits.

### Manual proxy bans

Call `ban_proxy` with the name or persistent ID of a proxy in the effective
list. Use an exact host without scheme, port or wildcard, even when the rule
uses a wildcard. All four fields are required.

```json
{"domain":"api.example.com","proxy":"proxy-01","duration":"30m","reason":"Scheduled maintenance"}
```

Use a positive duration such as `30s`, `15m` or `1h30m` and a single-line
reason of up to 512 characters. The reason is logged. Repeating the call
replaces the manual ban's reason and sets a new duration from now. The
automatic ban and its strike counter stay independent. Manual bans work
with automatic bans disabled. In-flight requests and opaque tunnels continue.
With MITM, Fairway checks before the next request on an existing connection.

Monitor shows each ban separately with its source, reason, expiry and Unban
button. In `get_domain` and `get_proxy`, `active_bans` lists both bans when
they overlap, manual first. To lift just one, call `unban_proxy` with
`domain`, `proxy` and `"source":"manual"` or `"source":"automatic"`.
Omit `source` to lift both. Bans persist with rating snapshots.

### Administrative tools

Use `tools/list` for commands and schemas. Tools cover proxy management,
import and bulk actions, list membership, bans, existing rule options,
defaults, language, proxy authentication, certificates and config reload.
Proxy config edits require a file-backed configuration.

Plugins are read-only through MCP. Agents can inspect status, settings,
permissions, logs and UI HTML. They cannot invoke plugin methods, enable
or disable plugins, or change settings and permissions. Only administrators
outside MCP can control MCP or change the panel password. MCP reloads
reject plugin and panel password changes and skip plugin discovery.

MCP cannot add, remove or rename domain rules, reassign their lists,
change `defaults.list`, or delete or rename a referenced list. Editing
the proxies in a list is allowed. Checks also cover MCP reloads and all
plugins' `config.edit` calls while MCP is enabled. Independent panel logins
and direct file edits retain their normal permissions. The tool restriction
does not isolate clients that also have panel or filesystem access.

## Plugins

Plugins are WebAssembly modules that fairway runs in a sandbox on any OS:
syncing proxies with a provider's API, reacting to bans, editing lists.
Hook plugins also see and change requests going through the proxy: headers,
path, bodies, or answer on their own (plain HTTP and MITM domains). Each
plugin gets only the permissions its manifest asks for and you grant.

Open **Plugins → Manage plugins → Catalog** to install a stable release from
[fairway-plugins](https://github.com/Crasher69/fairway-plugins). Use **Install
from URL** for a direct ZIP asset link from a public GitHub release. Review
the publisher and requested permissions. **Installed** lets you update,
restore the previous version or uninstall. See the [plugin guide](docs/PLUGINS.md)
(in Russian).

## MITM: see the requests

Optionally Fairway decrypts HTTPS the way Fiddler or Charles do: it issues
its own root certificate and signs site certificates with it on the fly.

```
fairway -export-ca fairway-ca.crt
```

Import the file into "Trusted Root Certification Authorities" on the machines
of your network (by group policy in a domain). Enabled per rule with
`"mitm": true`.

Why a load balancer needs it: in a tunnel only bytes are visible, and a 403 is
indistinguishable from a slow response. With decryption the real HTTP status
is visible, so a ban is detected precisely. The body is visible too: if the
site returned a Cloudflare, DataDome or Yandex challenge page or a captcha
instead of content, the proxy is banned for that domain just like on a 403,
even though the status was 200.

Good to know in advance:

- **Certificate pinning.** Banking and mobile software checks a specific
  certificate, not the chain — it will not connect through MITM. Set
  `"mitm": false` for such domains, the tunnel stays transparent.
- **Revocation checks.** A private CA has no CRL or OCSP. Browsers do not
  check revocation for private roots, but `curl` on Windows fails with
  `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` — fixed by `--ssl-no-revoke`.
- **Firefox, Java and Python** keep their own certificate stores; the CA
  is added there separately.

The root key (`data/fairway-ca.key`) is the most valuable thing in the
installation: whoever gets it can sign certificates your whole network
trusts. File mode is 0600; do not expose the data directory.

## Docker

```
docker run -d --name fairway \
  -p 7770:7770 -p 127.0.0.1:7771:7771 \
  -v fairway-data:/data \
  ghcr.io/crasher69/fairway
```

Images for `linux/amd64` and `linux/arm64` are published to GitHub Container
Registry on every release. To build locally: `docker build -t fairway .`

The image is built on `scratch`: the binary, root certificates and time
zones. Publish the panel only on `127.0.0.1`. Docker publishes `-p 7770:7770`
on every interface past ufw: read [Security](#security) before running it on
a public host.

## Performance

On a local stand (everything on one Windows machine, 20 KB responses, one
pass through fairway with a `direct` upstream):

| mode | 100 connections | 500 connections |
|---|---|---|
| CONNECT tunnels | 65,000 req/s, 1.2 GB/s | 61,000 req/s |
| plain HTTP | 37,000 req/s, 700 MB/s | 33,000 req/s |
| MITM (decrypting) | 6,900 req/s, 130 MB/s | 6,700 req/s |

Tunnels cost two goroutines and about 40 KB of heap each; 500 MITM tunnels
take 157 MB because of TLS buffers on both sides. Plain HTTP goes through a
pool of keep-alive connections to the target. The stand is built entirely
from this repository (`cmd/benchtarget`, `cmd/loadgen`); method and details
in [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Building

Only Go is needed — no cgo, no frontend build.

```
go build ./cmd/fairway          # for the current system
./build.sh 1.0.0                # release binaries for linux, windows, macOS
go test ./...
go generate ./cmd/fairway       # redraw the icon (after editing internal/brand)
```

The Windows build carries the icon inside the exe: the resource is built by
our own code in `internal/brand`, without external tools, and is already in
the repository.

## License

[Apache License 2.0](LICENSE). Use, modify and embed in closed products;
contributors explicitly license their patents. Keep the `LICENSE` and
`NOTICE` files when redistributing.
