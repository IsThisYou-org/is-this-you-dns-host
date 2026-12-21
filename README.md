# Is this you? — DNS hosting service

Account-less hidden primary for DNSSEC-signed zones. Anyone may upload a zone. It is accepted only when the zone validates, the parent DS matches a KSK in the zone, the parent NS set equals the apex NS set, and that set includes every nameserver of this deployment. The service never holds zone-signing keys.

NSD is the only public DNS server. Internally, four supervised processes share `/opt/data`: the upload API, a zone-master controller, a UDP SOA/NOTIFY service, and a pre-fork TCP AXFR service. NSD transfers a single RFC 9432 catalog zone from the local AXFR service and learns member zones only from that catalog. `nsd.conf` lists the catalog zone and the member pattern. It is not rewritten when a zone is added.

This repository is MIT licensed.

## Run it

The image is Alpine 3.24. Compose sets `read_only: true`. Persistent data is the `/opt/data` volume. `/run` and `/tmp` are symlinks to `/dev/shm`, and `shm_size` sizes that tmpfs. There are no other tmpfs mounts. Copy the example config if you want different nameservers; Compose bind-mounts it at `/opt/data/etc/config.yaml`.

```sh
docker compose up --build
```

`docker compose up` does not publish TLS. Put a reverse proxy in front if you want HTTPS. `docker-compose.tls.yml` adds the owner's [easy-nginx](https://github.com/james-stevens/easy-nginx) image (`jamesstevens/easy-nginx`, MIT) as that proxy. Use `deploy/config.tls.yaml` so `trusted_proxies` is the compose network of the terminator:

```sh
docker compose -f docker-compose.yml -f docker-compose.tls.yml up --build
```

Place a PEM containing both the certificate and the private key at `deploy/easy-nginx/pems/upload.pem`, and set the public name in `deploy/easy-nginx/etc/nginx.input`. Port 80 on the terminator redirects to HTTPS. The service itself speaks plain HTTP only.

### Ports

| Port | Bind | Process | Published |
| --- | --- | --- | --- |
| 53/udp, 53/tcp | `0.0.0.0` | NSD, the public relay. Fixed address. | yes |
| 80/tcp | `0.0.0.0` | nginx external listener (`/api/` is the `/ext/` tree). Fixed address. | yes |
| 5353/udp | `127.0.0.1` | UDP service: SOA answers and NOTIFY. Fixed address. Not published. | no |
| 5353/tcp | `127.0.0.1` | Pre-fork AXFR service (default 5 children). Fixed address. IXFR is not requested. Localhost AXFR is always allowed. | no |
| 8081/tcp | `127.0.0.1` | nginx internal listener (`/api/` is the `/int/` tree). Fixed address. Not published. | no |
| 8000/tcp | `127.0.0.1` | gunicorn. Fixed address. Not published. | no |
| 9100/tcp | `0.0.0.0` | nginx metrics listener (`GET /metrics` only). Fixed port. Not published by Compose. | no |

### Outbound

Admission uses HTTPS to `resolver_base_url`. The default is `https://api.isthisyou.org/`. The chain walk, the delegation NS queries, and the apex DS re-check are JSON DoH to that URL. The container does not send its own DNS queries for lookups.

Parent nameservers are passed to the API as `servers=`, a comma-separated pair of names or addresses, with `rd=0`. The API asks the pair and returns the fastest answer. Hostnames are not resolved here.

If `secondaries` is set, NSD sends NOTIFY by UDP to each configured address and port (default 53). If `SYSLOG_SERVER` is set, syslogd forwards there (port 514 when the port is omitted). Neither is required for admission.

busybox `syslogd` listens on the `/dev/log` socket and does not accept incoming network syslog. Application logs go to that socket only. The default is `/opt/data/log/messages`. Set `SYSLOG_STDOUT=Y` to write the container's stdout instead, for testing. Set `SYSLOG_SERVER=<host[:port]>` to forward to a remote syslog server (port 514 when the port is omitted). `SYSLOG_SERVER` is checked first. When either variable is set, the local file is not written.

NSD binds port 53 as root and then drops to the `nsd` user. nginx's master binds port 80 as root; workers run as `nginx`. Compose adds `NET_BIND_SERVICE` and starts the container as root so those binds succeed on a read-only root. After the drop, NSD writes zone state under `/opt/data/nsd` and its pid under `/run/nsd`. nginx writes its generated config to `/run/nginx/nginx.conf` (rewritten at every start) and its temp files under `/tmp`. Gunicorn's control socket is `/run/gunicorn.ctl` (`--control-socket`; gunicorn 25.2 would otherwise create `$HOME/.gunicorn/gunicorn.ctl`). `PYTHONDONTWRITEBYTECODE=1`. Pid files, sockets and temp paths are under `/run` or `/tmp`, which are `/dev/shm`.

Before nginx starts, `nginx -t -c /run/nginx/nginx.conf` checks the generated file. nginx opens its pid file, temporary directories, and compiled-in error log while testing, so those paths are on `/run` and `/tmp` (`/var/log/nginx` is a symlink to `/tmp/nginx-log`). Before NSD starts, `nsd-checkconf` checks the generated `nsd.conf`. A failed check is logged once at error level, naming the generated file, the checker's stderr, and that `config.yaml` is the likely cause. The start script then replaces itself with `sleep` instead of exiting, so BusyBox init does not respawn it every second. `ps` shows `sleep 1001` when the nginx check failed and `sleep 1002` when the NSD check failed. A rejected `config.yaml` holds the API on `sleep 1003`, the controller on `sleep 1004`, the UDP service on `sleep 1005`, and AXFR on `sleep 1006`.

The Docker `HEALTHCHECK` runs `/usr/local/bin/healthcheck` (`--interval=30s`, `--timeout=3s`). It exits 0 only when both of these succeed: nginx answers `GET http://127.0.0.1/health`, and `dig -N -s 127.0.0.1:53 -t SOA` gets a SOA answer from NSD for the catalog zone. Recursion stays off; the command does not pass `-r`. The zone name is read from the generated `/opt/data/nsd/nsd.conf`, from the zone block marked `catalog: consumer`. `dig` is built from [mini-dig](https://github.com/james-stevens/mini-dig) during the image build and installed as `/usr/local/bin/dig`. On failure the script prints whether the REST check or the DNS check failed. On success it prints nothing. The `/health` location sets `access_log off`. A successful `/health`, `/ext/health`, or `/int/health` request is not written to gunicorn's access log or the application log. A failed health check is still logged.

### Layout

| Path | Contents |
| --- | --- |
| `/opt/data/etc/config.yaml` | Operator configuration. A missing file is empty configuration. |
| `/opt/data/spool` | Validated zone documents and operator drop jobs, one uniquely named file each. `tmp/` holds the file before `rename`. Not sharded. |
| `/opt/data/zones` | The zone body, one JSON file under `<hh>/<ll>/`. `catalogue.json` stays in this directory. |
| `/opt/data/catalog` | Catalog file (zone names and full SOA records) and its mtime, which is the catalog SOA serial. One catalog, not sharded. |
| `/opt/data/nsd` | Generated `nsd.conf`, TSIG control keys, transfer state. NSD's zone copies are `zones/<c1>/<c2>/<name>.zone`. |
| `/opt/data/log` | Syslog output. The default file is `/opt/data/log/messages`. |
| `/opt/data/host.db` | Zone metadata, admission, grace, and counters. The zone body is the JSON file, not a row in this database. |
| `/run`, `/tmp` | Symlinks to `/dev/shm`: pid files, the gunicorn control socket, the generated nginx config (`/run/nginx/nginx.conf`), nginx temp files. NSD remote-control is TCP `127.0.0.1:8952`, not a socket here. |

### Per-zone files

The hidden primary stores each zone under two directory levels. The canonical zone name is the apex with surrounding whitespace removed, lowercased with `str.lower()`, and with every trailing dot removed. `james.isthisyou.me.` and `James.IsThisYou.Me` are both `james.isthisyou.me`. Stored apexes are already ASCII (IDNA); this step does not punycode them again.

The hash input is the UTF-8 bytes of that string. The digest is 32-bit FNV-1a: offset basis `2166136261` (`0x811c9dc5`), prime `16777619` (`0x01000193`), and for each byte `hash = (hash XOR byte) * prime` modulo `2**32`. The 32-bit value is xor-folded to 16 bits: the high 16 bits XOR the low 16 bits, `(hash >> 16) ^ (hash & 0xFFFF)`. `hh` is the high byte of that 16-bit value and `ll` is the low byte, each written as two lowercase hex digits. The path is `<dir>/<hh>/<ll>/<file>`. Two levels is the whole layout. It stays two levels as the number of zones grows.

For `james.isthisyou.me` the FNV-1a 32-bit hash is `0x9d00b292`, the folded value is `0x2f92`, and the relative directory is `2f/92/`.

| Store | Path for `james.isthisyou.me` |
| --- | --- |
| Zone document | `/opt/data/zones/2f/92/james.isthisyou.me.json` |
| NSD member zonefile | `/opt/data/nsd/zones/j/a/james.isthisyou.me.zone` |
| NSD catalog zonefile | `/opt/data/nsd/zones/catalog.zone` |

The hidden primary's files use the hash above. NSD cannot put a hash in a `zonefile` pattern, so member zones use NSD's own character substitutions: `zonefile: "%1/%2/%s.zone"` on the `catalog-member` pattern. `%1` and `%2` are the first and second characters of the zone name, and `%s` is the whole name. For `james.isthisyou.me` that is `j/a/james.isthisyou.me.zone`.

NSD's `get_char` (`options.c`) uses `.` when the requested character does not exist. A path component `.` is the current directory, so a one-character name `a` is written as `a/./a.zone`, which is `a/a.zone`. The same thing happens when the second character really is `.`, as in `a.example` (`a/./a.example.zone`). Those zones share the first-character directory. The file name is still the full zone name, so they do not overwrite each other.

NSD creates the missing parent directories itself. `namedb_write_zonefile` in `dbcreate.c` calls `create_dirs`, which `mkdir`s each component mode `0750` and treats "already exists" as success. The `nsd.conf` manual and `doc/UPGRADING` say the same: directories named in a `zonefile` path are created as needed. This service creates `/opt/data/nsd/zones` and gives it to the `nsd` user before NSD starts, so those `mkdir`s succeed after NSD drops privileges. The character directories are not pre-created.

`zonefiles-write: 60` stores a changed zone within 60 seconds. On restart NSD reads the file, then runs the normal SOA refresh against `127.0.0.1:5353` and AXFRs when that serial is newer.

Files left from the earlier hash layout, `/opt/data/nsd/zones/<hh>/<ll>/*.axfr`, are deleted at startup. NSD transfers each of those zones once and writes the character path. The hidden primary's files under `/opt/data/zones` stay in the hash layout. Flat files already in `/opt/data/zones` are moved into `<hh>/<ll>/` on startup. That move is safe to run again.

Directories for the hidden primary are created when a file is written. Writes stay under `/opt/data` (or on the `/run` and `/tmp` tmpfs).

The spool is a queue of uniquely named job files, one per upload or operator drop, so it stays a single directory. Cron runs every 15 minutes. It deletes empty files older than five minutes at the top of `/opt/data/spool` (`find -maxdepth 1`) and files older than five minutes under `spool/tmp`. NSD's `xfrdir` holds transfer temps named `nsd-xfr-<pid>/xfr.<n>`. Those names are not zone names, so that directory is not sharded.

### HTTP

The HTTP API is specified in [`openapi.yaml`](openapi.yaml) (OpenAPI 3.1). That file follows the handlers in `src/dns_host/app.py`, the nginx listeners in `src/dns_host/render_nginx.py`, and the admission errors those handlers return. It does not add a field or a status the code does not implement. Continuous integration lints it with Spectral.

nginx presents each application tree as `/api/` on its own listener.

* External, port 80: `GET /health`, `GET /config`, `POST /api/v1/zones/{apex}`, and the same paths under `/ext/` on gunicorn. `/metrics` is not on this listener.
* Internal, `127.0.0.1:8081` (fixed): `POST /api/zones/drop` and `POST /api/zones/parent-state` (gunicorn paths `/int/zones/...`). Expire and delete are not on the public listener. gunicorn listens on `127.0.0.1:8000`, which is also fixed.
* Metrics, port 9100 (fixed): `GET /metrics`. nginx proxies that path to gunicorn `/int/metrics`.

`/health` reports the process, the catalog serial, and a localhost SOA query to the Python master. The container health check calls that URL and also asks NSD on `127.0.0.1:53` for the catalog SOA. `/metrics` runs `nsd-control stats_noreset` and returns Prometheus text (`text/plain; version=0.0.4`). Names are prefixed `nsd_`. A failed scrape is HTTP 503 and `nsd_up 0`.

Publish port 9100 only on the internal network or the network where Prometheus runs. Do not publish it on a public interface. Restrict `/metrics` at the TLS shedder or the firewall as well if a scrape should not be anonymous; the service does not authenticate it.

`GET /config` is unauthenticated and is not under `/v1`. It returns `{"ns": ["ns1.example.net.", ...]}` from the configured `service_ns` list, in that order, and sets `Cache-Control: public, max-age=300`.

## Configuration

`/opt/data/etc/config.yaml` is the configuration. Environment variables are not read. Unknown keys are rejected. A key repeated in one mapping is a warning, not an error: both line numbers are logged and the later value wins. A value of the wrong type, an integer outside its range, an unknown RR type, or a failed cross-check is reported with the key name. Every problem is listed, one per line, and the process exits. `health_check_dns` is a YAML boolean (`true` or `false`); a quoted string or a number is rejected. A secondary's TSIG secret may be inline or in `tsig_secret_file` (a Docker secret mount is a normal place). Secrets are never taken from a zone upload. Port 80, NSD (`0.0.0.0:53`), the data directory (`/opt/data`), and the ICANN trust-anchor file (`/app/deploy/root-anchors.ds`) are fixed by the image. They are not configuration keys.

| Key | Default | Role |
| --- | --- | --- |
| `service_ns` | unset; the process refuses to start | Public nameservers. All of them must appear in the apex NS and in a parent referral. That parent comparison is skipped when the child NS answer is co-hosted: AA is set, the NS RRset is in the answer section, and an RRSIG by the child apex validates under a child DNSKEY that matches the parent DS. |
| `secondaries` | empty | IP, optional port, optional TSIG. NSD `provide-xfr` and `notify` are generated from this list. |
| `axfr_allow` | empty | Extra CIDRs allowed to AXFR from NSD, for debugging. A bare address is a /32 or /128. `notify` is still generated only from `secondaries`. |
| `allow-domains` | empty | Domains that may be uploaded. Empty allows every domain. Otherwise a domain is accepted only when it is a strict child of a listed name. The listed name itself is refused. |
| `resolver_base_url` | `https://api.isthisyou.org/` | Base URL of a JSON DoH API (`Accept: application/dns-json`). Not a binary DoH endpoint (`application/dns-message`). |
| `catalog_zone` | `catalog.example.net.` | Catalog zone apex (RFC 9432). |
| `trusted_proxies` | empty | CIDRs allowed to supply `X-Forwarded-For` / `X-Forwarded-Proto` on the external listener. |
| `grace_days` | `90` | How long to keep serving after RRSIG expiry or parent DS/NS drift. |
| `max_body_bytes` / `max_rrsets` / `max_names` / `max_rdata_bytes` | 1 MiB / 2000 / 1000 / 4096 | Upload and rdata caps. |
| `max_records` | `100` | Data resource records in one upload. Each `rrdatas` entry counts, except `RRSIG`, `NSEC`, and `NSEC3`. `DNSKEY` counts. |
| `rate_limit_requests` / `rate_limit_window_seconds` | `30` / `60` | Submissions per source IP. `0` disables the count. |
| `zone_update_limit` / `zone_update_window_seconds` | `10` / `600` | Submissions of one zone name. `0` disables. |
| `parent_submit_limit` / `parent_submit_window_seconds` | `30` / `60` | Submissions under one parent zone. `0` disables. |
| `apexes_per_parent_per_day` | `0` | Distinct apexes per parent per UTC day. `0` disables. |
| `log_level` | `info` | Minimum severity for application logs and the gunicorn error, access, and root loggers. |

`log_level` is a syslog severity name, matched without regard to case: `debug`, `info`, `notice`, `warning` (also `warn`), `err` (also `error`), `crit`, `alert`, `emerg`. Aliases are stored as the syslog name (`warn` becomes `warning`, `error` becomes `err`). The application `log()` drops anything less severe than this level before sending the line to syslog. The same value sets the gunicorn `error`, `access`, and root loggers: `notice` is Python `INFO`, `err` is Python `ERROR`, and `crit`, `alert`, and `emerg` are Python `CRITICAL`. Production typically uses `warning`, which leaves routine per-request lines (a zone accepted or rejected, a rate limit, a NOTIFY that was sent) out of the log. An unrecognised value stops the process with a config validation error.

The example file lists the rate limits and the serial window.

Submission limits filter unsophisticated abuse. They are not a quota system.

* **Zone size.** `max_records` counts data resource records: each `rrdatas` entry whose type is not `RRSIG`, `NSEC`, or `NSEC3`. `DNSKEY` counts, and so does `NSEC3PARAM`. The three excluded types are what signing adds for signatures and denial, so a signed zone is not charged for them. A signed personal zone's data is a small set: SOA, the NS names, the DNSKEY set, and a few other records. An NSEC3 zone also includes NSEC3PARAM, which counts. The default of 100 admits that zone and a modest amount of real data. One RRset full of data records still counts as that many records; `max_rrsets` is a separate, much higher cap checked only after the document has been parsed. An oversized zone is HTTP 413 `zone_too_big`, and the message says the zone is too big. The body is not parsed and no parent lookup is made. A missing `max_records` key uses 100. The value cannot be 0.
* **Per source IP.** `rate_limit_requests` per `rate_limit_window_seconds` (30 per minute). The address is the one nginx sends as `X-Real-IP`. gunicorn listens on loopback and reads that header only when the immediate peer is loopback, which is the in-container nginx. nginx's real-ip module copies the client address out of `X-Forwarded-For` only when that peer is in `trusted_proxies`. A client that connects straight to port 80 cannot choose the address by sending either header. When `trusted_proxies` is empty, the TCP peer of nginx is the client address. The application does not read `X-Forwarded-For` itself: gunicorn's peer is always loopback, so treating `trusted_proxies` as the trust rule inside gunicorn would count every client as `127.0.0.1`.
* **Per zone.** `zone_update_limit` per `zone_update_window_seconds` (10 submissions per 10 minutes). Every submission of that apex counts, including the first and including ones that later fail validation. An oversized zone does not spend this budget. The counter is the same SQLite `rate_limit` table as the per-IP limit, with a `zone:` bucket.
* **Per parent zone.** `parent_submit_limit` per `parent_submit_window_seconds` (30 per minute). It runs once the parent walk has named the parent, and before the DS comparison and signature verification. The bucket is `parent-zone:` in that same table. This is separate from `apexes_per_parent_per_day`, which counts distinct apexes on a UTC day and stays off when left at 0. A zone already recorded for that parent today does not take another daily slot. It is also separate from `parent_query_budget`, which limits parent lookups per source IP (15 per minute) and was already there.

A rate rejection is HTTP 429 `rate_limited`. Setting one of those limits to 0 disables it.

A `zone_too_big` rejection and each rate-limit rejection is one info line in syslog. The line names the zone, the source IP, and the limit that fired (`max_records`, `rate_limit_requests`, `zone_update_limit`, `parent_submit_limit`, `apexes_per_parent_per_day`, or `parent_query_budget`). A size rejection includes the data-record count. A rate rejection includes the rate, such as `30/60s` or `5/day`. Parent limits also name the parent zone.

A TLD the ICANN root answers NXDOMAIN for is read from the resolver's local Handshake data. There is no Handshake trust-anchor setting.

Secondaries are one list. Each entry is an IP, an optional port, and an optional TSIG key name, secret (or `tsig_secret_file`), and algorithm. The generated NSD pattern emits `provide-xfr` and `notify` for those addresses. `axfr_allow` adds `provide-xfr` lines with `NOKEY` for each subnet, on the catalog zone and on the member pattern. Those subnets are not NOTIFY targets. A value that is not an IPv4 or IPv6 CIDR stops the process at startup.

`allow-domains` is a list of domain names. Omit it, or leave it empty, and every domain may be uploaded: that is the current behaviour. When the list is not empty, the name in the upload URL must be a strict child of one of those names. Comparison is on whole labels after lower-casing and stripping a trailing dot. `isthisyou.me` allows `james.isthisyou.me` and `a.b.isthisyou.me`. It refuses `isthisyou.me` and `notisthisyou.me`. The listed name itself is not accepted, so a parent zone that changes often can be named without hosting it. This is the first check. It uses only the URL apex, before the body is read and before any other validation, database work, or DNS lookup. A refused upload is HTTP 403 `domain_not_allowed`.

## Try an upload

The phone builds and signs the zone. For a dry run on a workstation:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python3 -m dns_host.demo_zone \
  --apex user.example. \
  --service-ns ns1.example.net.,ns2.example.net. \
  > /tmp/zone.json
```

The command writes the upload JSON to stdout and the KSK DS to stderr. The sample zone uses NSEC3. Pass `--nsec` for an NSEC chain. Before the first upload can succeed, the parent zone must already delegate to every `service_ns` name and publish that DS. A missing DS is the kill switch: new uploads fail, and the stored zone is dropped after `grace_days`.

```sh
curl -sS -X POST "http://127.0.0.1/api/v1/zones/user.example" \
  -H "content-type: application/json" \
  --data-binary @/tmp/zone.json
```

A success body is `{"apex", "serial", "catalogUpdated", "nextExpireHint"}`. `nextExpireHint` is the earliest RRSIG expiration. The first accept is HTTP 201; a later higher serial is HTTP 200.

The sample zone will not pass against the public resolver unless `user.example` is really delegated to this host. Point `resolver_base_url` at your own copy of the same JSON DoH API (`application/dns-json`, not a binary `application/dns-message` endpoint), or run the test suite, which signs a zone and answers the parent walk itself.

### Upload body

```json
{
  "kind": "dnsauth#signedZone",
  "apex": "user.example.",
  "rrsets": [
    {
      "kind": "dns#resourceRecordSet",
      "name": "user.example.",
      "type": "SOA",
      "ttl": 300,
      "rrdatas": ["ns1.example.net. hostmaster.user.example. 1731000000 3600 600 864000 300"]
    }
  ]
}
```

Names are stored absolute, lowercased, with one trailing dot. Unicode labels are converted with IDNA. A missing trailing dot is added; it does not make the name relative to the apex, so send `www.user.example.` and not `www`. Names inside rdata follow zone-file rules: no trailing dot means relative to the apex. Wildcards are rejected. Labels may contain underscore (`_auth`). Each `RRSIG` item is one covered type and uses that RRset's TTL; a rollover may include several signatures for the same covered type.

SOA serial is unix time. It must be greater than the serial already stored, not more than 5 minutes ahead of the service clock, and not older than one hour.

A user zone uses either NSEC or NSEC3. NSEC3 follows RFC 9276: hash algorithm 1, flags 0 (Opt-Out off), iterations 0, and an empty salt. The NSEC3 chain covers every authoritative owner name and every empty non-terminal, and is a single cycle. NSEC follows RFC 4034 and RFC 4035. An NSEC record exists only at an owner name that holds an RRset, including the apex, and not at an empty non-terminal. The type bitmap lists the RRsets at that name, including NSEC and RRSIG. The names form one closed chain in canonical DNS order (RFC 4034 section 6.1), and the last NSEC points back at the apex. A zone that contains both schemes is rejected, and so is a zone that contains neither. Each NSEC RRset and each NSEC3 RRset is signed like any other RRset. DNSKEY algorithm 13, 14, or 15 (P-256, P-384, or Ed25519), with a flags-257 KSK. The KSK and the ZSK use the same algorithm. Sample zones and the default key generator use algorithm 13. RRSIG lifetime is at most 30 days and the signature must be valid now. Current standard RR types plus WALLET (IANA type 262) are accepted when they validate, including `DNAME`. A signed zone may publish `keys.<zone>` as a DNAME to a name outside the zone. Data at a name strictly below a DNAME owner is rejected, because that name is occluded and DNS would not serve it (RFC 6672). Records at the DNAME owner itself are accepted, except a CNAME, which cannot share its owner name with other data. NSEC and NSEC3 records are the denial chain and are not occluded data. NSEC3 records are at hashed names under the apex. NSEC records are at the owner names that hold RRsets. Obsolete, experimental, and private-use types (NULL, HINFO, MD, MF, MB, private-use numbers, and the like) are rejected before signature checks. `WALLET` is accepted only at the zone apex. `URI` is accepted at the zone apex and at `_icon.<apex>` (RFC 7553). Each WALLET rdata is either two character-strings (type, identifier) or four (type, identifier, description, sort order). If the installed dnspython has no WALLET class, the same rdata is stored as RFC 3597 unknown-type wire.

### What the service checks, in order

`allow-domains` is checked first, from the apex in the URL alone. A missing or empty list allows every domain. Otherwise a name that is not a strict child of a listed domain is refused with HTTP 403 `domain_not_allowed`, and the listed name itself is refused. That refusal happens before the body is read, before any other validation, and before any database or DNS lookup.

Body size, then the per-IP upload rate, then JSON. The next check counts data resource records: each `rrdatas` entry except `RRSIG`, `NSEC`, and `NSEC3`. `DNSKEY` counts. More than `max_records` (100 when the key is omitted) is HTTP 413 `zone_too_big`. That rejection happens before the zone is parsed, before DNSSEC validation, and before any parent lookup. The per-zone submission rate is next, and a refusal there is HTTP 429 `rate_limited`, also before that work. After that, still offline: RRset, name, and rdata caps, owner names, one apex SOA, serial freshness, type policy (no data strictly below a DNAME, `URI` only at the apex or `_icon.<apex>`, `WALLET` only at the apex), TTL bounds, DNSKEY, RRSIG metadata, the NSEC or NSEC3 chain, apex NS contains every `service_ns`, and in-bailiwick NS names have A or AAAA glue. A one-label apex does not have to carry that glue: it is published at the parent root, and the resolver API resolves the hostname. Glue is checked before any parent query because it does not need the parent.

Only then does the service spend a parent-lookup token. Failed parent results are cached per apex for `negative_cache_ttl_seconds` and a retry in that window does not query again. The walk uses the JSON DoH API (`application/dns-json`) and these parameters: `name`, `type`, `do=1`, `rd`, `cd`, and `servers` for a comma-separated pair. One walk reads every root-zone RRset from one set of servers, with `rd=0`. The ICANN walk learns the root nameserver names from the resolver's local root copy (one `rd=0` NS query with no server), then reads the root DNSKEY, the root NS, the TLD DS, and the TLD delegation NS with `servers=` set to that list. `server=` is not sent on that walk: the API answers that parameter from its merged local root, which would mix Handshake data into an ICANN walk. An NXDOMAIN for the TLD at the root, from either the DS answer or the NS answer, is followed by one more read of that TLD's DS and NS: `rd=0`, `do=1`, and no `server` or `servers` parameter. That is the API's local root, and for a Handshake TLD the answer comes from the resolver's Handshake node. Those two RRsets are trusted as the anchor, signed or not, with no root DNSKEY check. From the first validated DNSKEY downward, ICANN and Handshake use the same steps: every query is `rd=0` and `do=1`, sent to that zone's nameservers. A truncated answer is retried once with `ct=1`. The steps and the error types are in `docs/validation.md`. If the no-server query is also NXDOMAIN, the ICANN `parent_ds_missing` error stands. The fallback is logged at info, with `Responder` when the API sends one. `do=1` answers are read from base64 `rdata`. Every RRset signature is validated locally. The resolver's AD bit is not trusted. `cd` follows `doh_cd`. A resolver transport failure is `parent_lookup_unavailable` (503) and the message includes the resolver error.

Delegation NS are not taken from a recursive lookup. A recursive lookup for the child NS follows the referral into the child, and the child is not served until admission, so the resolver returns SERVFAIL. That failure is not a parent answer. For each zone cut, including the apex being admitted, the service asks the parent nameservers through the same API: `rd=0` and `servers=` set to two names at a time (a final odd name is sent alone). A failed pair is followed by the next pair. The names are passed as hostnames or addresses; this service does not resolve them. The NS names are read from the ANSWER section or the AUTHORITY section. A referral is unsigned. The DS is fetched through the resolver and validated against the parent DNSKEY. That validated DS is what proves the chain. If it does not match the uploaded KSKs, the apex DS is read again the same way, described below. An authenticated NXDOMAIN or NODATA for the DS is unchanged.

If none of the parent pairs answer, admission fails with `parent_lookup_unavailable` (503). The message names the child and says the parent nameservers were unreachable, with each server and the transport error. If a parent answers NOERROR or NXDOMAIN and has no delegation NS, admission fails with `parent_chain_invalid` (403). The message names the child and the server that answered, and says the parent NS is missing. A SERVFAIL or other non-answer from a pair that did respond is `parent_lookup_unavailable` as well. The message names the servers that were asked and the rcode. It is not described as a missing delegation. Resolver queries and these parent queries share `max_doh_queries_per_walk`. One API call counts once.

The parent NS name set must equal the apex NS set. If the parent is missing a service NS the error is `parent_ns_incomplete` (403). The message names the apex, the server that answered, and each missing service nameserver, for example `parent NS for user.example (answered by ns1.example) is missing ns2.svc.test`. Names in messages have no trailing dot. The root is written as `the root`. Any other difference is `ns_set_mismatch` (422). That message names the same server and lists each missing name and each extra name. Those two checks are skipped only when the child NS response shows that the parent zone and the child zone are co-hosted. That takes all of the following. The response has the AA bit set. The child NS RRset is in the answer section. That RRset carries an RRSIG whose signer name is the child apex. The RRSIG validates under a child DNSKEY that matches the parent DS already authenticated by the walk. The DNSKEY is read from the same nameservers, with `rd=0` and `do=1`, and only when the other conditions hold. It is kept when a key in it matches that DS and the DNSKEY RRSIG validates under the matching key. The NS RRSIG must then validate under that DNSKEY RRset. A missing signature, a signature that does not validate, an answer without AA, or a referral is compared with the apex in the usual way. None of those is an error by itself. `apex_ns_incomplete`, `parent_ds_missing`, `parent_ds_mismatch`, and signature verification apply to every upload.

When the walk has named the parent, `parent_submit_limit` and `apexes_per_parent_per_day` are applied before the DS comparison and before signature verification. Either refusal is HTTP 429 `rate_limited`.

On an upload, the DS from that walk is compared with the uploaded KSKs before any signature in the zone is checked. The comparison is per algorithm: SHA-256 first, and SHA-384 only when SHA-256 did not match that algorithm. If nothing matches, or an algorithm in the supported DS set has no matching KSK, the service reads the apex DS again from the parent nameservers and compares once more. A set that already matches is not re-read. Signature verification is last.

That second read uses the resolver API, not a DNS query from this container. `rd=0`, `do=1`, and `servers=` is a comma-separated pair of the parent names or addresses (the same pairing as the delegation query). CD is not set. A pair that does not answer is skipped. A DS RRset is kept only when its RRSIG validates under the parent DNSKEY from the walk. A missing or bad signature is ignored. Validated records the resolver did not already return are added to its set. The resolver's own records stay. When the API includes `Responder`, that address is logged with the line that records the parent DS was used. The service does not cache the apex DS. `parent_ds_mismatch` is not written to the per-apex negative cache (that cache holds `parent_ns_incomplete`, `parent_ds_missing`, `parent_chain_invalid`, and `parent_lookup_unavailable`). The in-process cache holds validated DNSKEY RRsets, not DS. If the re-check cannot be completed, nothing is added and the mismatch stands.

The DoH resolver may still be serving a DS from before the parent changed it, up to that record's TTL. The `servers=` re-check is how a newly published DS is seen. For a name directly under the root, that re-check uses the same server set as the rest of that walk.

On success the API writes the validated zone document into the spool (an empty `mktemp` file in `/opt/data/spool`, the JSON under `spool/tmp`, then `rename` over the empty file). The controller, not the API, installs that document as the sharded JSON file, records metadata in SQLite, and updates the catalog file. The catalog serial is `max(now, last + 1)`, and is stored as the file mtime, only when catalog content changes: a member is added or removed, or another catalog RR changes. A content update of an existing member rewrites that member's metadata in the catalog file without bumping the serial, and the UDP service notifies only that member. NSD is not reloaded. It learns a new member from the catalog transfer. The AXFR service builds wire from the JSON file on each transfer.

## Supported key rollovers

ZSK rollover is pre-publish, as PowerDNS does it. Add the new ZSK, published but not signing. Wait. Switch signing from the old ZSK to the new one. Wait. Withdraw the old ZSK. Several RRSIGs over one RRset are accepted. This is tested end to end.

KSK rollover is Double-RRset (RFC 7583). Publish the new KSK and the new DS alongside the old pair, so both DS records match both KSKs. Withdraw the old DS, then withdraw the old KSK. Admission needs at least one parent DS to match a KSK in the zone.

Other rollover methods may work, but they are not supported.

## Processes

| Process | How it runs | Role |
| --- | --- | --- |
| REST API | gunicorn, `GUNICORN_WORKERS` (default 3) | Admission and DNSSEC validation, unchanged. Caches DNSKEYs already validated to the ICANN or Handshake root. Spools the zone document. |
| Zone controller | one process | Polls the spool, ignores empty files, directories and hidden names, re-checks the SOA serial, installs the zone, applies operator drop jobs, and ages out zones expired for more than 90 days. |
| DNS UDP | one process | Reloads the catalog on mtime change, answers SOA from the catalog, sends NOTIFY for the catalog when its serial changes, and for new or updated member zones. |
| DNS TCP | pre-fork, `axfr_children` (default 5) | `select` then `accept` on a non-blocking `127.0.0.1` socket. A failed accept is retried. Builds each user-zone AXFR from its JSON file. The catalog AXFR is the pre-built RFC 9432 payload. Each child refreshes the valid-zone list when the catalog file changes. |
| NSD | one process | Public port 53. Configured with only the catalog zone (`catalog: consumer`). Member zones come from that catalog and are stored with `zonefile: "%1/%2/%s.zone"`. Writes those files every 60 seconds, loads them on restart, then checks SOA. Remote control listens on `127.0.0.1:8952`. |
| cron | busybox `crond -f -S -l 9` | Every 15 minutes, deletes empty spool files and orphaned `tmp` files older than five minutes. Routine job starts are not logged. crond's own errors go to syslog. |

## Secondaries

NOTIFY is UDP, from the UDP service to the local NSD only (`127.0.0.1` port 53, from `127.0.0.1`): the catalog first on every catalog serial change, then each new or updated member. A content update of an existing member does not change the catalog serial, so the catalog is not notified. At start-up, once `catalog.json` has loaded, the catalog alone is notified, and a NOTIFY is sent only when the AXFR listener on `127.0.0.1:5353` accepts a connection. NSD transfers as soon as it accepts the NOTIFY. A refused connection on a zone it has never loaded is not tried again for about 20 to 40 seconds, so an early NOTIFY is held and the send is retried until the listener is up. A NOTIFY sent then starts the transfer at once, including after an earlier refusal. A NOTIFY that NSD does not acknowledge is retried with backoff up to one minute. A successful NOTIFY is logged at `info`. A failed attempt that will be retried is logged at `info` with the attempt number. When that NOTIFY will not be tried again, the failure is logged once at `warning`. Until `catalog.json` has loaded, the internal UDP and AXFR services do not bind or listen, so they never answer from an unloaded catalog. The catalog SOA uses refresh 60 s and retry 60 s by default, so NSD recovers on its own if a NOTIFY is lost. NSD NOTIFYs the secondaries itself; its `notify` lines are generated from the secondary list. `provide-xfr` lines are generated from that list and from `axfr_allow`, on the catalog zone and on the member pattern. NSD itself requests only AXFR (`request-xfr: AXFR`) from `127.0.0.1:5353`. Public AXFR is answered by NSD, not by the hidden TCP service. A bad TSIG on NSD's side is refused. TSIG is configured on each secondary (key name, secret or `tsig_secret_file`, and algorithm). There is no global TSIG key. `axfr_allow` entries use `NOKEY`.

The catalog is schema version 2 (`version.<catalog> TXT "2"`, member PTRs at `<label>.zones.<catalog>`). It is not signed. The tests speak AXFR with dnspython. NSD on port 53 is what a real secondary talks to.

The 90-day clear-out runs in the zone controller. Removing a zone updates the catalog; the UDP service notifies the catalog only.

### Drop a zone immediately

`grace_days` is how long a zone stays after RRSIG expiry or parent DS/NS drift. To remove a hosted zone before that, run `drop-zone` in the container. It is `/usr/local/bin/drop-zone`. It is not an HTTP route.

```sh
docker compose exec dns-host drop-zone user.example.
docker exec dns-host drop-zone user.example.
```

The command takes one or more apex names. Each name is normalised the same way as an upload: surrounding whitespace is removed, a missing trailing dot is added, labels are lowercased, and non-ASCII labels are converted with IDNA. A trailing dot does not make the name relative. `User.Example` and `user.example.` are the same zone. Repeated names are one drop.

```sh
docker exec dns-host drop-zone one.example. two.example.
```

The catalog zone is refused. A name that is not a DNS name is refused. If any name on the command is invalid or is the catalog zone, nothing is dropped. A name that is not hosted is reported and the command exits non-zero; other names on that command are still dropped.

`drop-zone` writes one job per zone into `/opt/data/spool` and waits up to 30 seconds for the zone controller to apply it. The controller is the process that writes the catalog, the zone files, and SQLite, so the drop does not race it and does not write on the read-only root. The zone leaves the catalog, the catalog serial changes, and the UDP service sends NOTIFY for the catalog zone only. NSD transfers that catalog and drops the member. Secondaries learn the removal from NSD. The JSON zone file, the NSD zone file under `/opt/data/nsd/zones`, and the SQLite row are removed. A negative-cache entry for that apex is deleted, so the next upload is not refused from a cached parent-check failure.

The command prints `dropped <apex>` for each zone it removed. It exits non-zero when a name is invalid, is the catalog zone, is not hosted, or the controller does not remove it. A job the controller has not read yet stays in the spool and is applied when the controller next polls.

## Push a zone you signed yourself

`tools/zone_push.py` is a maintainer utility. It is not copied into the container image. It does not sign zones and it does not change admission: the service still accepts only a full-zone `POST /api/v1/zones/{apex}` with `dnsauth#signedZone` JSON. The tool turns a master file, or an AXFR, into that JSON and sends it. A later file with a higher SOA serial is just another POST.

Install dnspython with the development requirements, then:

```sh
pip install -r requirements-dev.txt

# Print the JSON and do not contact the service. Stdout is only the document.
python3 tools/zone_push.py --zone-file /tmp/user.example.zone --dry-run

# POST it. The status and the service's JSON body are printed.
python3 tools/zone_push.py \
  --zone-file /tmp/user.example.zone \
  --base-url http://127.0.0.1:80

# Take the zone from an AXFR, then ask NSD whether the SOA serial matches.
python3 tools/zone_push.py \
  --axfr-zone user.example. \
  --axfr-server 192.0.2.53 \
  --axfr-port 53 \
  --tsig-key-name transfer.example. \
  --tsig-secret 'BASE64SECRET' \
  --base-url http://127.0.0.1:80 \
  --verify \
  --dns-server 127.0.0.1 \
  --dns-port 53
```

If the master file has no `$ORIGIN`, pass `--apex user.example.`. `--dry-run` writes a `request_id` on stderr so stdout stays valid JSON. A failed admission check is a non-zero exit and the HTTP status plus the JSON error body on stdout.

## Tests

```sh
pip install -r requirements-dev.txt
python3 -m pytest
```

The tests generate and sign fixture zones (algorithms 13, 14, and 15, NSEC and NSEC3). They do not use the network. GitHub Actions runs the tests, ruff (pyflakes), an OpenAPI lint of `openapi.yaml`, and a read-only container boot that checks HTTP, the public DNS port, and an empty `docker diff`.

Dev dependencies are pip-installed on the workstation and in CI. The image does not use pip: Alpine 3.24 supplies `py3-flask`, `py3-gunicorn`, `py3-dnspython`, `py3-cryptography`, and `py3-yaml`.

## Decisions

* **Secondary in CI.** dnspython performs AXFR in the tests. The container runs NSD as the relay. No Knot or BIND container.
* **Limits.** 1 MiB body, 100 data records (each `rrdatas` entry except RRSIG, NSEC, and NSEC3; DNSKEY counts), 2000 RRsets, 1000 names, 4096-byte rdata, 30 uploads per IP per minute, 10 submissions of one zone per 10 minutes, 30 submissions per parent zone per minute, 15 parent lookups per IP per minute. Distinct apexes per parent per day stays off unless `apexes_per_parent_per_day` is set.
* **Extra parent NS names.** The apex NS set and the parent delegation must be equal, and both must include every `service_ns`. An extra name at the parent fails `ns_set_mismatch` unless the apex has it too. That comparison is skipped only when the child NS answer is co-hosted: AA is set, the NS RRset is in the answer section with an RRSIG by the child apex, and the RRSIG validates under a child DNSKEY that matches the parent DS.
* **DS digests.** SHA-256 and SHA-384 are supported. SHA-256 is tried first for each algorithm, and SHA-384 is used only when SHA-256 does not match. SHA-1 is not accepted.
* **Remaining RRSIG lifetime.** A signature only has to be valid now (`rrsig_min_remaining_seconds` defaults to 0). Lifetime is at most 30 days.
* **Negative cache.** 60 seconds, one entry per apex (the latest parent-check failure).
* **Apex text.** Trim, IDNA, lowercase, one trailing dot. The URL apex and the JSON apex must match after that.
* **Glue.** `glue_missing` is returned before a parent query.
* **Handshake.** Always on. A TLD the ICANN root answers NXDOMAIN for is read with `rd=0` and no server, and that DS and NS are trusted without a root signature.
* **Parent chain failures.** A parent that answers with no delegation NS is `parent_chain_invalid` (403). The message names that name and the server that answered, and says the parent NS is missing. Parent nameservers that cannot be reached, and a nameserver that answers with SERVFAIL or another non-answer, are `parent_lookup_unavailable` (503). The message names the servers and the transport error or rcode. A resolver SERVFAIL is not reported as a parent answer. A resolver outage does not start the drift clock.
* **Drop.** Removing a zone notifies the catalog only. `drop-zone` removes a hosted zone immediately and does not wait for `grace_days`.
* **SOA** on the master is for NSD and for polling. Public clients use NSD.

## Not in this MVP

* IXFR from the Python master (NOTIMP). NSD falls back to AXFR.
* More than one hidden primary.
* A bundled secondary beside NSD.
* Re-checking individual RRsets against the previous zone (the serial is the replay control).
* The phone app, enrolment, and JWS verification.
* TLS on this container.
