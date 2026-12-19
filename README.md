# VoidDNS

## Web management UI

`ui/` contains the React + TypeScript management application, using Vite,
Mantine, React Router, and TanStack Query. It supports overview/cache clearing,
domain rules, local A/AAAA record sets, blocklist CRUD and refresh, runtime
settings, complete configuration validation/replacement/reload, and policy checks.
The UI and authenticated API share the embedded HTTP listener; neither runs in
the DNS query path.

The configuration editor uses Mantine `JsonInput` with two-space indentation on
load and blur, plus inline JSON syntax errors. Active-state review panels are
indented too. Formatting changes whitespace only: large integers, numeric
notation, duplicate keys, and string escapes remain intact for server validation.
Invalid drafts remain untouched.

Keep the administrator key file private and outside the frontend directory.
For frontend development, use Node.js 22.12+ and npm:

```sh
cd ui
npm ci
npm run dev
```

Open the local Vite URL and enter the existing administrator API key. The dev
server binds to loopback and proxies `/api/v1` to `http://127.0.0.1:8080`.
For a different backend, start it with
`VOID_DNS_API=http://127.0.0.1:18080 npm run dev`. This variable configures only
the development/preview proxy; it is not embedded into browser assets.
Never put credentials in a `VITE_*` variable or committed source.

```sh
npm run build
```

This regenerates API types from `src/api/openapi.json`, checks TypeScript, and
produces static assets in `ui/dist/`. `npm run generate` refreshes types alone.
`npm run preview` is a local build smoke check, not a production server.
Use a modern browser supporting `Promise.withResolvers`.

Production builds embed `ui/dist/` in the Zig executable. One VoidDNS process
serves the public UI and authenticated `/api/v1` namespace on the shared
`api.listen` listener, default **http://127.0.0.1:8080**. Node.js is build-only;
no separate UI server, launcher, or reverse proxy is required.
UI assets do not contain an API key. Frontend routes `/`, `/domains`, `/records`,
`/blocklists`, `/blocklists/{id}`, `/policy`, `/settings`, `/configuration`,
`/clients`, and `/requests` support direct navigation; unknown routes and missing
assets return `404`.
Keep management HTTP on loopback or a restricted network. Remote access requires
HTTPS termination and appropriate network controls.

The login field accepts any nonempty key without client-side length limits.
The backend accepts arbitrary key-file contents without length or character
restrictions; HTTP header rules still constrain keys sent by clients.

The API key stays in tab memory, not browser storage; reloading or signing out
clears the UI session. Only the theme preference is stored locally. Signing out
does not cancel accepted server operations. Writes are never automatically
retried: the UI polls accepted operations and reports saved, active, and
durability results. A failed activation can leave disk and runtime different.
Conflicts preserve editor drafts and require explicit current-state review;
expired pagination cursors restart the listing. If polling is interrupted, use
**Resume operation polling** before another write; after a server restart,
sign out and reconnect because operation IDs and revisions are process-local.

### Browsing imported domains

Open **Blocklists → source name → Domains** to inspect imported names. Search
by exact name or ASCII prefix and page through alphabetical results. Imported
rows are read-only: use an explicit allow rule to bypass imported blocking,
subject to higher-priority explicit blocks.

The snapshot selector distinguishes **Active** (published RAM used by DNS) from
**Saved** (durable import). Disabled sources can retain saved contents without
contributing to blocking. Degraded sources still serve a compatible saved
snapshot in RAM. Saved and active contents can differ after failed activation;
the view labels whether the displayed snapshot is active. No available snapshot
is distinct from a successfully imported empty list. If a snapshot changes while
paging, reload the contents rather than combining versions.

Request history and domain summaries show clickable **Lists now** pills, with
additional memberships behind **+N**. Click a pill to inspect that source's matching
rule (the parent name for suffix matches), or click a domain to inspect current
policy, explicit rules, local records, and containing active lists. **View requests** opens exact-name
history. Filters and domain inspection are URL-addressable.

**Recorded outcome** describes the original request; **Policy now** and list
pills describe current state. They are not historical attribution. A refresh or
rule change can make current memberships differ from those present at query
time. Disabled sources never appear as active membership pills. Lookup failures
are shown as unavailable, never as an empty match.

### Previewing a blocklist toggle

Open **Blocklists → source name → Settings** and run the preview for the last
24 hours or 7 days. It evaluates recorded queries under current DNS policy,
changing only this source. It shows queries that would become blocked or
unblocked, distinct affected clients and queried domains, and the 50
most affected queried domains. This is an estimate based on recorded traffic,
not a forecast or a reconstruction of past policy. If the history is shorter
than the selected window, the UI shows the effective time range and a warning.
No recorded queries is different from evaluating queries and finding no change.

Disabling previews the active snapshot. Enabling needs a compatible saved
snapshot; if none is available, refresh the source and retry. Previewing
does not download the source. Applying an enable uses the normal import
workflow, so a fresh import can have a different impact than the saved snapshot.
Use **Enable source** or **Disable source** to apply the previewed toggle. If
the preview becomes stale, refresh and review it before applying again.

## Building

Use Zig 0.17.1 and a matching ZLS version for editor diagnostics.

On a fresh dependency cache, prefetch the pinned transitive packages through Git:

```sh
zig fetch git+https://github.com/karlseguin/metrics.zig#ac167295b6a8fd84ca7af852c1032e6b246101f0
zig fetch git+https://github.com/karlseguin/websocket.zig#f2b3bad6875595e8dd42c726e8e914885a8b0ba0
```

This avoids the nested-root archive-cache/hash mismatch observed with this
Zig 0.17.1 installation and GitHub tarballs. Build the UI before compiling Zig:

```sh
(cd ui && npm ci && npm run build)
zig build
zig build test
zig build run -- --help
```

Arguments after `--` are forwarded to VoidDNS through the build system's
`addPassthruArgs` API. The source and pinned HTTP dependency now target Zig 0.17.

`zig build` invokes the Node.js 22 embedding tool `ui/embed.mjs` against
`ui/dist/`; keep Node available through compilation. The UI must already be built.

## Linux binaries and packages

[Linux binaries, packages, and containers](.github/workflows/linux-packages.yml) runs when
you push a `vX.Y.Z` tag or select **Run workflow** in GitHub Actions and enter
an `X.Y.Z` version. Only three-component numeric versions are accepted.
Manual builds default to `0.0.0`; use the intended release version when distributing
packages. Each architecture produces a binary `.tar.gz`, Debian `.deb`, Fedora
`.rpm`, Arch `.pkg.tar.zst`, and `SHA256SUMS-<architecture>`.

| Binary target | Intended systems | Debian | Fedora | Arch / Arch Linux ARM |
| --- | --- | --- | --- | --- |
| x86_64 | 64-bit Intel/AMD Linux | amd64 | x86_64 | x86_64 |
| aarch64 | 64-bit ARM Linux / Raspberry Pi OS | arm64 | aarch64 | aarch64 |
| armv7 | 32-bit ARMv7 hard-float Linux / Raspberry Pi OS | armhf | armv7hl | armv7h |

Select the architecture of the installed OS, not just the processor. ARMv7
covers Pi 2 and newer, including Zero 2; original Pi 1 and Pi Zero/Zero W
ARMv6 systems are not supported. Package generation does not imply that each
distribution still supports every architecture.

The workflow cross-compiles with Zig 0.17.1, `ReleaseFast`, and generic CPU
targets, using musl targets to avoid a host glibc dependency. It runs `--help`
for each binary (under QEMU for ARM), then uses pinned nFPM 2.43.4 to build all
three package formats from [one manifest](packaging/nfpm.yaml).

After all three builds succeed, the workflow publishes every archive, package,
and architecture-specific checksum file to the GitHub Release named `vX.Y.Z`.
A manual run creates that tag at the selected commit if it does not exist;
if the tag already exists, it must point to the commit being built. Rerunning
the workflow updates the existing release assets with matching filenames.
Only the release job receives `contents: write` permission.

Download your architecture's files from the repository's **Releases** page.
Workflow artifacts are also retained for 30 days; release assets do not have
that artifact expiration. Download all four files for your architecture and its
checksum file, then run, for example, `sha256sum -c SHA256SUMS-aarch64`.
The workflow does not sign packages or upload to distribution repositories.
Install the appropriate package using one of:

```sh
sudo apt install ./voiddns_*.deb
sudo dnf install ./voiddns*.rpm
sudo pacman -U ./voiddns*.pkg.tar.zst
```

Packages install `/usr/bin/VoidDNS`, documentation, the MIT license, examples,
and one `voiddns.service`. They require `ca-certificates` for HTTPS blocklist
downloads. Installation also copies `voiddns.json` and `blocked-domains.txt` into
`/etc/voiddns` and generates a unique 256-bit hexadecimal API key in
`/etc/voiddns/api.key` (no trailing newline). The directory is mode `0750`; new
configuration, blocklist, and key files are mode `0600`, owned by `voiddns`.
Existing configuration, blocklist, and credentials are preserved on installation,
reinstallation, and upgrade. If `/etc/voiddns/voiddns.json` already exists, the
packaged configuration is written to `/etc/voiddns/voiddns.json.new` instead,
replacing any previous `.new` copy. The installer prints this path and asks you
to review and merge changes manually; the service continues using `voiddns.json`.
The public development key in `examples/api.key` is not installed.

The service runs as `User=voiddns`, with working and configuration directory
`/etc/voiddns`, and only the DNS bind capability (`CAP_NET_BIND_SERVICE`).
Installation enables and starts it when systemd is running. The example binds
DNS to `127.0.0.1:53` and the UI/API to `127.0.0.1:8080`. Failed startup imports
use compatible saved snapshots when available; otherwise sources remain enabled
but unavailable. They are not automatically disabled or rewritten in JSON.
A port already in use or database startup failure can prevent startup.

Open `http://127.0.0.1:8080` and use the generated key to authenticate.
To display it:

```sh
sudo cat /etc/voiddns/api.key; printf '\n'
```

Edit `/etc/voiddns/voiddns.json` to customize listeners, upstreams, and filtering,
then run `sudo systemctl restart voiddns.service`. Keep the directory and JSON
writable by `voiddns` for API saves: atomic replacement creates a temporary file
in the same directory.

Binding port 53 requires appropriate privileges; use port 5353 for an
unprivileged smoke test. For the standalone archive, extract it and run
`./VoidDNS --config /path/to/voiddns.json`; install system CA certificates
separately if using HTTPS sources.

Manage the service with `systemctl status|start|stop voiddns.service`.
Archives contain the executable with the production UI embedded; run
`./VoidDNS --config /path/to/voiddns.json`. Node.js is not needed on deployment
hosts.

### Docker images

After the GitHub Release succeeds, the same workflow publishes
`ghcr.io/<owner>/<repository>:vX.Y.Z` (owner/repository lowercased).
One multi-platform tag contains `linux/amd64`, `linux/arm64`, and `linux/arm/v7`;
Docker selects the host architecture automatically. ARMv6 is not supported.
There is no floating `latest` tag. Rerunning a version replaces its image tag;
pin an image digest when immutable deployment is required.
The main Alpine image runs a single VoidDNS process with the UI embedded.
There is no standalone UI image or proxy target setting.

The container job alone receives `packages: write`. It reuses the checksummed
release binaries and pushes to GitHub Container Registry using `GITHUB_TOKEN`.
GHCR package visibility may
need to be changed to public for anonymous pulls; private images require
`docker login ghcr.io`.

The [Dockerfile](Dockerfile) uses Alpine with CA certificates for HTTPS imports,
runs as UID/GID `65532:65532`, and defaults to
`--config /config/voiddns.json`. No configuration or credentials are embedded.

Copy both example files into a host directory, then edit `voiddns.json`:
set `dns.listen.address` to `0.0.0.0`, `dns.listen.port` to `5353`, and
`api.listen` to `{"address":"0.0.0.0","port":8080}`. Create the private API key
before starting. Container loopback is not reachable through published ports.

```sh
mkdir -p container-config
cp examples/voiddns.json examples/blocked-domains.txt container-config/
# Edit container-config/voiddns.json as described above.
docker run -d --init --name voiddns \
  --cap-drop ALL --read-only --tmpfs /tmp \
  -p 53:5353/udp \
  -p 127.0.0.1:8081:8080 \
  --mount type=bind,src="$(pwd)/container-config",dst=/config \
  ghcr.io/<owner>/<repository>:vX.Y.Z
```

Replace the image placeholder with your repository and release version.
The host directory must be traversable and its input files readable by UID
65532. For API persistence, make the directory and configuration writable by
that UID: mount the **directory**, not just the JSON file, because saves use
same-directory temporary files and atomic replacement. API key files must be
owned by UID 65532 with mode `0600`. For DNS-only use without persistent edits,
the configuration mount can be read-only.

#### Docker Compose

The root `compose.yaml` publishes **host UDP and TCP port 53** to container port
5353, allowing the non-root process to run with all capabilities dropped.
Host port 53 must be available for both transports.

Compose binds the existing `examples` directory directly. Configure both listeners
for container networking before starting:

```sh
python3 - <<'PY'
import json
from pathlib import Path

path = Path("examples/voiddns.json")
config = json.loads(path.read_text())
config["dns"]["listen"] = {"address": "0.0.0.0", "port": 5353}
config["api"] = {**config.get("api", {}), "enabled": True,
                 "listen": {"address": "0.0.0.0", "port": 8080},
                 "key_file": "api.key"}
config["ui"] = {"enabled": True}
path.write_text(json.dumps(config, indent=2) + "\n")
PY
```

The JSON and `blocked-domains.txt` are mounted together at `/config`, so the
relative blocklist path resolves correctly. No configuration copy is needed.
The directory mount preserves atomic saves; API updates will modify the
files in `examples` directly. Create a private API key (without a trailing
newline), then give the container access. These commands change ownership of
the example directory and JSON so API saves can atomically replace it:

```sh
(umask 077; openssl rand -hex 32 | tr -d '\n' > examples/api.key)
sudo chown 65532:65532 examples examples/voiddns.json examples/api.key
sudo chmod 600 examples/api.key
```

Set the image to a published version or digest, then start:

```sh
export VOIDDNS_IMAGE=ghcr.io/<owner>/<repository>:vX.Y.Z
docker compose up -d
docker compose logs -f voiddns
```

Open **http://127.0.0.1:8081** and sign in with the exact contents of `api.key`.
The one shared management port is published on host loopback; no proxy is used.
Remote access requires an HTTPS reverse proxy and network controls; do not
expose this plaintext UI port directly to the Internet.

Replace the image placeholder before running. For locally built images,
use `VOIDDNS_IMAGE=voiddns:local`. The configuration remains operator-owned;
Compose does not overwrite it on restart. No separate UI image is required.
For DNS-only operation, set both `api.enabled` and `ui.enabled` to `false`;
no HTTP listener starts. UI-only operation is invalid.

DNS accepts UDP and TCP. Signal-based graceful shutdown is not
implemented; for cooperative shutdown, start with `-i` and append
`--config /config/voiddns.json --control-stdin`, then send `quit` through stdin. Include --database /data/voiddns.sqlite3 when replacing the container command.

To build a native amd64 image locally using Zig 0.17.1 (prefetch dependencies
as described above):

```sh
(cd ui && npm ci && npm run build)
zig build -Doptimize=ReleaseFast -Dtarget=x86_64-linux-musl -Dcpu=baseline
docker build --platform linux/amd64 \
  --build-arg BINARY_PATH=zig-out/bin/VoidDNS -t voiddns:local .
docker run --rm --platform linux/amd64 voiddns:local --help
```

For ARM64 use `aarch64-linux-musl`, `baseline`, and `linux/arm64`; for ARMv7
use `arm-linux-musleabihf`, `generic+v7a`, and `linux/arm/v7`. Running foreign
images requires QEMU/binfmt support. Without the `BINARY_PATH` override,
Docker expects prebuilt binaries under `container-bin/amd64/VoidDNS`,
`container-bin/arm64/VoidDNS`, and `container-bin/armv7/VoidDNS`, as populated
by the workflow; the Dockerfile does not download a compiler or build Zig.
The release workflow builds the UI first with Node.js 22 and the npm lockfile,
then embeds those assets in each architecture's executable.

## Startup configuration

Run with an explicit JSON configuration path:

```sh
zig build run -- --config examples/voiddns.json
```

For development without privileged-port permissions, copy the example and set
`dns.listen.port` to `5353`, then query with `dig @127.0.0.1 -p 5353 home.test A`.
The built executable accepts `--config <path> [--control-stdin]` or `--help`.
No implicit file search or environment overrides are performed. Relative
configuration paths are resolved against the working directory.

The complete schema is demonstrated in [`examples/voiddns.json`](examples/voiddns.json).
`schema_version`, non-null `api` and `ui` objects, `upstream`, and
`upstream.servers` are required. Server fields depend on the upstream transport:

| Field | Default | Accepted values |
| --- | --- | --- |
| `schema_version` | Required | `2` only |
| `dns.listen.address` | `"127.0.0.1"` | IPv4 literal |
| `dns.listen.port` | `53` | Integer, 1–65535 |
| `dns.tcp.max_connections` | `64` | Positive u32; excess accepted connections are closed |
| `dns.tcp.idle_timeout_ms` | `10000` | Positive u32; wait for the first byte of the next frame |
| `dns.tcp.read_timeout_ms` | `5000` | Positive u32; complete-frame deadline after its first byte |
| `dns.tcp.write_timeout_ms` | `5000` | Positive u32; complete-response write deadline |
| `upstream.servers` | Required | Nonempty array of upstream endpoints |
| `upstream.servers[].transport` | `"plain"` | `"plain"`, `"dot"`, or `"doh"` |
| `upstream.servers[].address` | Required for plain DNS and DoT | IPv4 literal |
| `upstream.servers[].port` | `53` for plain DNS, `853` for DoT | Integer, 1–65535; for DoH set the port in `url` |
| `upstream.servers[].tls_name` | Required for DoT | DNS hostname verified against the certificate |
| `upstream.servers[].url` | Required for DoH | HTTPS endpoint with a DNS hostname, no credentials or fragment; port defaults to `443` |
| `upstream.servers[].bootstrap_address` | Required for DoH | IPv4 literal to connect to without a DNS lookup |
| `upstream.timeout_ms` | `3000` | Integer, 1–4294967295 |
| `cache.capacity` | `4096` | Nonnegative integer fitting `usize`; zero disables caching |
| `cache.min_positive_ttl_seconds` | `0` | Integer, 0–4294967295; minimum internal positive-response retention, zero respects upstream TTL |
| `logging.level` | `"info"` | `"err"`, `"warn"`, `"info"`, `"debug"` |
| `records` | `[]` | Local IN A/AAAA record sets; see below |
| `api` | Required non-null object | Shared management HTTP configuration |
| `api.enabled` | `true` | Boolean |
| `api.listen.address`, `api.listen.port` | `"127.0.0.1"`, `8080` | IPv4 literal and port 1–65535 |
| `api.key_file` | Required when enabled | Restricted file containing the exact API key bytes |
| `api.file_root` | Omitted | Root for API-managed relative file sources; omission denies them |
| `api.allow_private_sources` | `false` | Explicitly permit private-network API URL sources |
| `ui` | Required non-null object | Embedded frontend configuration |
| `ui.enabled` | `true` | Boolean; requires `api.enabled = true` |

| `api.enabled` | `ui.enabled` | Behavior |
| --- | --- | --- |
| `true` | `true` | Public UI and authenticated API on the shared listener |
| `true` | `false` | Authenticated API only; frontend requests return `404` |
| `false` | `false` | DNS only; no HTTP listener or API key loading |
| `false` | `true` | Invalid configuration |

Schema 1 is a breaking migration with no compatibility mode. Change
`schema_version` to `2` and add explicit `api` and `ui` objects. For a former
DNS-only configuration use `"api":{"enabled":false},"ui":{"enabled":false}`.
For management access retain/configure `api.key_file` and use `"ui":{}` (enabled
by default). Omission or `null` is not equivalent to disabling either object.

Capacity counts cache slots, not bytes; large values still depend on available
memory. DNS listen and upstream dial addresses are IPv4 literals. Binding beyond
loopback exposes the DNS service to the selected network; restrict access with
appropriate network controls.

Files are limited to 1 MiB. Parsing rejects unknown and duplicate fields, comments,
trailing commas, wrong types, unsupported versions, and invalid values. Numeric
settings must use unquoted integer tokens, not fractions or exponent notation.
Invalid configuration stops startup before binding the listener. Semantic errors
identify the field, including upstream array indices; JSON syntax errors include
line and column.

All configuration handling lives under `src/config/`:

- `document.zig`: JSON-shaped `Document`, defaults, and standard typed decoding.
  A reflection-driven token contract rejects coercions such as `"port": "53"`,
  fractional/exponent integer fields, and numeric enum tags before decoding.
  There are no custom JSON parsing hooks.
- `config.zig`: semantic validation and conversion to an owned runtime `Config`,
  with binary addresses and independently owned strings.
- `definitions.zig`: normalized, owned filtering definitions converted from a document.
- `manager.zig`: file path ownership, bounded loading, and typed atomic saves.

`document.parse` returns `std.json.Parsed(Document)`; its strings and arrays remain
valid until `deinit`. The input bytes may be released immediately. Access sections
through fields such as `parsed.value.upstream.servers` and `parsed.value.blocks.lists`.
`config.fromDocument` creates an independent runtime snapshot; destroying the
parsed document does not invalidate it. Constructed documents may borrow strings
and slices, which must remain valid through conversion or saving.

Loading and saving validate definitions without fetching lists.
`Config.prepareState` separately builds independent RAM filtering state.
Colocated configuration tests run through `zig build test`.

`main.zig` owns one manager, the active configuration, managed RAM state, and a
long-lived DNS worker. Configuration snapshots and worker resources have separate
lifetimes. The DNS loop uses a concurrent task on Zig 0.17's threaded I/O backend;
cancellation wakes blocked I/O and joins the worker before shutdown or listener
replacement. No thread is forcibly terminated.

### Saving and reloading

Enable the local stdin control channel explicitly:

```sh
zig build run -- --config examples/voiddns.json --control-stdin
```

Enter one command per line:

| Command | Behavior |
| --- | --- |
| `reload` | Validate the configured file and atomically apply its semantic differences |
| `refresh <source-id>` | Reload the contents of one currently active source definition |
| `refresh-all` | Reload all source contents, including disabled sources, in one transaction |
| `save <candidate-file>` | Parse and validate a typed document, serialize and atomically save it to the configured path, then request reload |
| `quit` | Cooperatively stop and join the DNS worker, then exit |

EOF also exits cleanly when stdin control is enabled. Without `--control-stdin`,
stdin is never read. There is no file watcher or signal-based reload: external
edits require `reload` or a process restart. Command lines are limited to 4096
bytes; candidate files remain limited to 1 MiB. Paths after `save` are literal,
not shell-expanded. Relative list paths inside a candidate resolve against the
**target configuration directory**, not the candidate file's directory.

Main alone handles save/reload/refresh requests through a bounded synchronized
mailbox. Reload validates the entire document, then compares normalized records,
explicit rules, and source definitions with the last successfully applied state.
Whitespace, equivalent domain spelling, and record/source collection order do not
trigger changes. RRset address order remains significant because it controls
answer order. A semantically unchanged reload retains DNS resources.
Every completed management operation advances its revision.

| Change | Runtime work |
| --- | --- |
| Record added, removed, addresses/TTL changed | Publish the new record collection, retaining unchanged name/address allocations |
| Explicit allow/block changed | Add/remove only affected normalized names |
| Source added or URL/path/format changed | Import that source, including disabled sources; publish memberships only when enabled |
| Source removed or disabled | Release its RAM memberships; disabling retains its durable snapshot, deleting removes its stored memberships |
| Source enabled | Publish compatible retained memberships without source I/O |
| Source display name or global refresh policy changed | Update metadata or scheduling without source I/O |
| Log level changed | Update the atomic threshold |
| Upstream timeout changed | Update the pool timeout at a query boundary, retaining cache and rotation |
| Upstream servers changed | Replace the pool and clear the upstream response cache |
| Cache capacity changed | Replace only the cache; zero disables it |
| Minimum positive cache TTL changed | Replace only the cache, clearing existing responses and applying the new retention policy |
| Listener address/port changed | Cancel/join and rebind the worker, retaining unchanged resources |

**Reload is not refresh.** An unchanged file path or URL retains its last imported
snapshot even if its contents changed or the source is now unavailable. Use
`refresh <source-id>` or `refresh-all` to import new contents. These commands use
the active definitions, not unapplied edits in the configuration file. Disabled
sources can be refreshed even when global scheduling is off; unknown source IDs are rejected.
Refresh-all fetches every source and publishes prepared snapshots and health
together. Each failed fetch retains compatible last-known-good data, or leaves
that source unavailable when none exists. Restart attempts every source,
including disabled sources, even when global scheduling is off, before considering saved fallback.

Fetching, parsing, and staging happen while DNS continues serving. Every
fallible reservation completes before publication; invalid configuration,
allocation failure, or a storage failure rejects the whole candidate. Import
failures become source health rather than silently disabling definitions.
Main commits prepared source/rule/record changes under the state publication mutex. DNS
holds that mutex only through policy lookup and local-answer construction, never
through cache/upstream I/O. A query already past its policy check may finish with
the preceding policy. Large source commits still take time proportional to their
changed memberships and can briefly delay policy lookups.

Record/filtering-only changes preserve the listener, worker generation, and
response cache. Local answers and policy precede cache lookup; deleting a local
record may expose a still-valid upstream cache entry. Runtime pool/cache changes
wait for the current resolution to finish. Listener changes alone require a
serving gap: if replacement startup fails, main restores the previous listener
without publishing any candidate changes or discarding its cache. Failed listener
recovery exits with an error. Preparation retains old data plus staged changes,
not a second copy of every imported list. Source fetching can delay processing
later control requests.

Saving writes an exclusive temporary file in the target directory, syncs its
contents, atomically replaces the target, and syncs the directory on supported
POSIX systems. Replacement files use private `0600` permissions, subject to
umask; old permissions are not preserved. Pre-replacement failures retain the
original file. A directory-sync failure after replacement reports that the file
was replaced but durability is uncertain. Saves serialize the typed document with
two-space indentation, explicit defaults, and omitted null optional fields; input
formatting is not preserved. The serialized output must also fit 1 MiB before any
file is replaced. There is no cross-process writer lock.

**Saved does not mean active.** A successful save can be followed by a failed
import or bind. The previous DNS configuration remains active if recovery
succeeds, but the saved file remains the authority for the next reload/startup.
Coordinate external editors with application saves to avoid last-writer-wins
overwrites. API CRUD also persists through this configuration file; peer-managed
durability and synchronization remain unimplemented.
The configuration remains authoritative: records/rules/source definitions absent
from a successful candidate are removed. Records are identified by normalized
name/type, rules by normalized name/action, and sources by their stable ID.

### Custom DNS records

The optional top-level `records` array contains one entry per name and type:

```json
"records": [
  {
    "name": "home.test",
    "type": "A",
    "ttl": 60,
    "addresses": ["192.0.2.10", "192.0.2.11"]
  },
  {
    "name": "home.test",
    "type": "AAAA",
    "ttl": 60,
    "addresses": ["2001:db8::10", "2001:db8::11"]
  }
]
```

`name`, `type`, and `addresses` are required. Names use the exact-name
normalization rules below; types must be `"A"` or `"AAAA"`. Each entry accepts
1–16 IP literals of its declared family. Binary duplicate addresses are removed,
preserving first occurrence. Duplicate normalized name/type pairs are rejected,
even when their TTLs agree. `ttl` defaults to 60 seconds and accepts unsigned
32-bit integers including zero. Invalid entries reject the entire configuration.

An IN query receives every address in the matching set with the shared TTL,
not a randomly selected address. If the complete set cannot fit the client's
UDP limit (512 bytes without EDNS, at least 512 with EDNS), the response contains
only the question and the TC flag; no partial set is returned. Clients can retry
over TCP for the complete set; TCP ignores EDNS's UDP payload limit.
A missing name/type continues through filtering and
cache/upstream resolution; an A-only entry does not suppress upstream AAAA.
Explicit blocks still override local records. Generated answers are not cached.

Omitting `records` or using `[]` supplies no local records. There is no implicit
`home.test`; the example configuration now defines it explicitly.
The JSON-facing entries are available through `Document.records`.
`Config.records` owns normalized names and tagged binary address slices
(`.a: []const [4]u8` or `.aaaa: []const [16]u8`) with `ttl_seconds`.
All parsing and allocation happens during configuration loading, not queries.

## Domain filtering and blocklists

```sh
zig build run -- --config examples/voiddns.json
```

[`examples/voiddns.json`](examples/voiddns.json) includes both startup settings and
filtering definitions. The file-backed `example-domains` list remains enabled.
Remote protection defaults to [HaGeZi Multi PRO and Threat Intelligence Feeds
(TIF)](https://github.com/hagezi/dns-blocklists). The example uses the
[legacy plain-domain lists](https://github.com/hagezi/dns-blocklists-legacy),
which enumerate known subdomains for exact-match tools. HaGeZi's main
`wildcard/*-onlydomains.txt` files require `format: "wildcard_domains"` to cover
the listed apex and arbitrary subdomains. Existing `domains` sources remain
exact-only. The example keeps its existing legacy feeds; switching requires
checking current download sizes and peak import memory first.
The example downloads these lists directly from GitHub; jsDelivr can reject
uncached files when the legacy repository exceeds its package-size limit.

| Source IDs | Purpose | Enabled |
| --- | --- | --- |
| `hagezi-pro` | Balanced advertising and tracking protection | Yes |
| `hagezi-tif` | Additional malware, phishing, and other threat coverage | Yes |
| `hagezi-light`, `hagezi-normal` | Less aggressive Multi alternatives | No |
| `hagezi-pro-plus`, `hagezi-ultimate` | More aggressive Multi alternatives | No |
| `hagezi-native-*` | Twelve device/app tracker options across eleven vendors | No; opt in for relevant devices |
| `hagezi-doh` | DoH-only blocking | No; opt-in network policy |
| `firebog-adguard`, `firebog-admiral`, `firebog-easylist` | Existing advertising alternatives | No |
| `firebog-easyprivacy`, `firebog-prigent-ads` | Existing tracking and advertising alternatives | No |
| `matomo-referrer-spam`, `phishing-army` | Existing spam and phishing alternatives | No |
| `perflyst-android`, `perflyst-smarttv`, `perflyst-firetv` | Existing device tracking alternatives | No |

Enable exactly one Multi tier: Light, Normal, PRO, PRO++, or ULTIMATE. These
tiers build on each other; stacking them adds redundant downloads and membership
storage. TIF adds coverage beyond every Multi tier. More aggressive tiers and
native tracker lists can affect legitimate features. The two TikTok native
variants are alternatives; choose one. DoH blocking does not prevent bypass by
direct IP or enforce a firewall policy.

The example catalog keeps compatible legacy domain-list variants. Additional
current HaGeZi plain wildcard-domain feeds can be configured explicitly with
`wildcard_domains`. Imported allowlists, IP lists, Adblock rules, asterisk wildcard
syntax, regexes, and RPZ are not supported. Suffix entries may include a bare TLD;
such an entry blocks that TLD and every name beneath it, so use broad rules carefully.

Each source is limited to 32 MiB after decompression. PRO and TIF measured about
12.6 MiB and 26.5 MiB respectively when selected on 2026-11-13; future versions
may exceed the limit. Download sizes do not describe RAM consumption or peak
refresh usage; measure those separately for the target machine.

The example attempts every URL source at startup, including disabled sources.
Additional feeds can overlap with HaGeZi and each other, increasing download
time, disk space, and import memory usage. Disable a source to stop its DNS
contribution. Global `blocks.refresh.enabled: false` stops scheduled imports for all lists.
Failed imports retain compatible saved data indefinitely. Without a snapshot,
the source is unavailable until a successful import. Matching follows each source's declared format.
Ordinary reload preserves snapshots whose source definitions have not changed.

The file is authoritative, not a seed merged with another store. Apply changes
through the explicit reload channel above or restart. Omit `blocks` and `allows`
for empty filtering sets. The separate state file and `--state` flag are removed;
move their `blocks` and `allows` sections into the `--config` file.

```json
{
  "schema_version": 2,
  "api": {"enabled": false},
  "ui": {"enabled": false},
  "upstream": {
    "servers": [{"address": "1.1.1.1"}]
  },
  "blocks": {
    "lists": [
      {
        "id": "tracking",
        "name": "Tracking domains",
        "enabled": true,
        "source": {
          "kind": "url",
          "value": "https://example.org/tracking.txt"
        },
        "format": "wildcard_domains"
      }
    ],
    "domains": ["blocked.example"]
  },
  "allows": {
    "domains": ["allowed.example"]
  }
}
```

The document requires `schema_version: 2`, non-null `api` and `ui` objects, and
the upstream settings described above. Omitted `blocks`, `allows`, `lists`, and
`domains` are empty. Unknown and
duplicate fields, wrong types, and unsupported versions are rejected.
The complete configuration file is limited to 1 MiB.
Every list requires `id`, `source.kind`, `source.value`, and `format`:

| Field | Rules |
| --- | --- |
| `id` | Unique stable ID, 1–128 ASCII letters/digits or `.`, `_`, `-`; changing a display name does not change identity |
| `name` | Optional nonempty display name, up to 256 printable ASCII bytes |
| `enabled` | Defaults to `true`; disabled sources are validated but not loaded |
| `source.kind` | `url` or `file` |
| `source.value` | HTTP/HTTPS URL or filesystem path; URL credentials and fragments are rejected |
| `format` | Required: `domains` or `wildcard_domains` for URLs; either of those or `hosts` for local files |

Relative file sources resolve against the **configuration file's directory**, not
the working directory. Relative `--config` paths resolve against the working directory.
HTTP/HTTPS loads require a successful status; HTTPS uses system CA verification.
Each list is limited to 32 MiB after decompression. Every source load has a
30-second whole-load deadline, including DNS resolution and response decoding.

### Supported list formats

- URL sources accept `domains` and `wildcard_domains`: one domain per line,
  blank lines, and `#` comments. `hosts` is rejected for URLs, even when disabled.
  Hosts rows, Adblock rules, HTML, multiple domains on a line, and other invalid
  content fail the complete import rather than being skipped. No autodetection.
- `domains`: exact names, for URL or local-file sources.
- `wildcard_domains`: the same plain-domain syntax, for URL or local-file sources,
  but each entry matches its apex and all descendants at DNS label boundaries.
  Write `example.org`, not `*.example.org`. It matches `example.org`,
  `www.example.org`, and `a.b.example.org`, but not `badexample.org` or
  `example.org.evil`.
- `hosts`: local files only; an IPv4/IPv6 literal followed by one or more exact
  domain aliases. The address is ignored; imported names use the sinkhole policy.
- All formats accept blank lines, CRLF, and `#` comments, including inline comments.
  Duplicate names are deduplicated. Hosts imports ignore customary local aliases
  such as `localhost`, `localhost.localdomain`, and `ip6-localhost`.
- Names are ASCII, case-insensitive, with an optional trailing dot. Labels are
  1–63 bytes, total length at most 253 bytes excluding the trailing dot.
  Letters, digits, hyphens, and underscores are accepted; labels cannot start or
  end with a hyphen. Use ASCII punycode for internationalized names.
- Asterisk wildcards, Adblock syntax, URL rules, IP-literal domain entries, and
  malformed lines are rejected. One malformed line rejects the complete import.

Existing `domains`, `hosts`, explicit allow/block entries, and local records stay
**exact-only**. Subdomain matching is opt-in through `wildcard_domains`; an exact
allow for `example.org` does not allow `www.example.org`.

DNS lookup probes the exact RAM index, then the suffix index at the query name
and successive label boundaries. It allocates nothing and performs no I/O.
Source snapshots keep their matching kind and independent reference counts, so
removing a suffix source cannot erase an exact source's membership or vice versa.
Policy explanations and batch memberships expose the matched rule and match kind;
snapshot browsing remains a search of stored rule names, not expanded descendants.

### Precedence and responses

1. Explicit block → sinkhole, even if also explicitly allowed or local.
2. Explicit allow → bypass imported lists; use a matching local answer, otherwise
   cache/upstream.
3. Matching local DNS record → local answer.
4. Imported block → sinkhole.
5. Otherwise → cache/upstream.

A matching local answer currently means an available IN `A`/`AAAA` record for
the requested type. Blocked IN `A` requests receive `0.0.0.0`; blocked IN `AAAA`
requests receive `::`. Both use TTL zero. Other blocked types/classes receive
`NOERROR` with no answer records (NODATA), without an authority SOA.
Generated local and sinkhole answers are not inserted into the response cache.
Malformed/unsupported DNS questions are rejected rather than forwarded around
the policy checks.

### Ownership, updates, and limits

Before binding the listener, startup attempts every list, including disabled
lists, even when global scheduling is off. Startup and explicit refresh are **fetch-first**: VoidDNS
tries the configured URL or file before falling back. Missing files, failed
downloads, and malformed content are logged with source ID/name and a safe error
name, without exposing source locations. With the snapshot store configured,
failed new startup sources are not automatically disabled or saved back to JSON.
Invalid configuration, allocation failure, cancellation, or database startup
failure can still stop startup.

Imported memberships are durable in a **separate SQLite database**, selected with
`--lists-database <path>`. Its default is the complete `--database` path with
`.lists.sqlite3` appended: `--database /data/voiddns.sqlite3` uses
`/data/voiddns.sqlite3.lists.sqlite3` for imported lists. This is not the telemetry
database. Keep its directory writable and persistent, including SQLite sidecar
files. Explicit relative paths resolve against the working directory.

The storage model is generic: `lists`, `domains`, and `list_domains` track list
metadata, deduplicated normalized domains, and memberships. The only supported
list kind is `block`; this does not add imported allowlists or new configuration
names. The JSON file remains authoritative for definitions, enabled flags,
explicit rules, and local records. Stored snapshots never recreate deleted JSON
definitions. DNS policy checks use only the RAM index, never SQLite.

Snapshot database schema 3 migrates schemas 1 and 2 automatically at startup.
Existing sources retain `exact` semantics; new snapshots persist the source's
`exact` or `suffix` match kind, including empty snapshots. Names remain interned
across sources. Schema 2's opaque content versions and ordered per-source name
index support bounded browsing. The database uses WAL and an independent management
reader; keep the database and sidecars together when managing persistence.

A saved snapshot is eligible only when its source fingerprint matches the active
definition and import semantic version. The fingerprint covers source kind,
location and format, API-managed provenance, private-source access policy,
configured file root, and the resolved configuration base directory. Display
name, enabled-state, and global refresh-policy changes do not change source identity. Changing a
location, parser semantics, or access policy cannot resurrect an unrelated or
no-longer-compatible snapshot. Failed fetches with
a compatible snapshot are **degraded**. With no compatible snapshot, the source
is **unavailable**. A successful fetch is **active**, independent of enabled state,
and its complete result replaces previous saved data, including an empty import.
Disabled sources still fetch, parse, and persist snapshots but contribute no DNS
memberships. Re-enabling uses compatible retained data without fetching. Deleting a
source removes its stored memberships. Names supplied by another source remain
blocked, and explicit blocks stay independent of imported names.

The API and UI expose response-only import `status`, independent of `enabled`:
`state`, safe `last_error`, nullable `last_success_at_ms`, `last_attempt_at_ms`,
`last_completed_at_ms`, `next_refresh_at_ms` (Unix epoch milliseconds),
`consecutive_failures`, and `refreshing`. `snapshot_domain_count` counts retained
names; `active_domain_count` counts DNS contributions and is zero when disabled.
`domain_count` remains an alias for the active count. These fields never persist
in configuration and are rejected in source write bodies.

### Scheduled blocklist refresh

The single global `blocks.refresh` policy applies to **all blocklists**, including
disabled lists. It defaults to:
`{"enabled":true,"interval_seconds":86400,"jitter_percent":10,"retry_initial_seconds":300,"retry_max_seconds":21600}`.
Missing global fields use defaults. Objects and fields must not be null. Seconds
are positive integers up to 4294967295, jitter is an integer from 0 to 100, and
the maximum retry must be at least the initial retry.
Use **Blocklists → Global refresh settings** to edit all five fields, or edit
`blocks.refresh` in **Configuration**. The Blocklists editor saves through the
complete configuration's revision precondition, preserving unrelated settings
and collections. Conflicts preserve the draft and require explicit review of
current state before another save.
`blocks.refresh.enabled: false` disables scheduling globally, independently of
each source's DNS `enabled` flag. Startup imports and the one-source and
all-source manual refresh actions remain available. Disabled sources continue
updating saved snapshots without contributing RAM memberships.

Successful attempts schedule the normal interval with uniform plus/minus
`jitter_percent` variation. Failures, including saved-snapshot fallback, increment
the failure count and retry with exponential backoff from `retry_initial_seconds`,
capped at `min(interval_seconds, retry_max_seconds)`; retry jitter stays within
that cap. Success resets failures. Compatible last-known-good data never expires.
Startup imports count as attempts and establish the first deadlines. Reload
preserves unchanged data; metadata and schedule edits do not access sources.
Schedule edits recompute deadlines. Deadlines use monotonic time in RAM only,
are not persisted, and restart establishes a new schedule. Shutdown cancels
in-flight work and joins management before releasing owned runtime state.

Only one scheduled source runs globally at a time through the serialized
management job. Each scheduled source publishes atomically; manual refresh-all
publishes participating sources together. Completed refresh publications advance
the global revision, including health-only failures, so open editor preconditions
can become stale. Deadline bookkeeping alone does not advance the revision.
There is no file watcher or peer synchronization. Mutation commits require the publication mutex.
Main is the sole writer and prepares source contents outside that mutex; it
never changes live memberships until all participating plans have reserved
capacity successfully. Queries cannot borrow managed strings or records beyond
their guarded answer construction.

Prepared snapshot transactions commit before RAM publication. A later allocation
or activation failure can leave newer snapshots on disk while DNS continues using
the preceding RAM state. No SQLite operation runs under the DNS publication lock.

Run the localhost restart, fallback, and membership integration checks with:

```sh
zig build test-lists
```

- `domains/domain.zig` and `domains/store.zig`: normalization and explicit sets.
- `blocklist/source.zig`, `fetch.zig`, `parse.zig`: definitions and bounded import.
- `blocklist/index.zig`: RAM hash index with one interned name per unique domain,
  membership counts, and per-source slices referencing those names.
- `blocklist/service.zig`: owned source lifecycle and transactional replacement.
- `lists/store.zig`: durable generic list snapshots and source compatibility.
- `state/state.zig`, `state/filtering.zig`: state ownership and startup construction.
- `state/apply.zig`: prepared source/rule/record diffs and atomic publication.
- `policy/policy.zig`: precedence; `resolver/resolver.zig`: response construction
  and policy-before-cache dispatch.

Queries perform allocation-free RAM lookups; list I/O and parsing never run in
the DNS query path. Colocated parser, membership, refresh, state, and resolver
tests run through `zig build test`.

## Upstream resolvers

VoidDNS rotates through configured upstreams in order. The runnable example uses
Cloudflare DoH. To combine multiple encrypted resolvers, replace the `upstream`
section, for example:

```json
{
  "upstream": {
    "timeout_ms": 3000,
    "servers": [
      { "transport": "dot", "address": "1.1.1.1", "tls_name": "cloudflare-dns.com" },
      { "transport": "doh", "url": "https://dns.quad9.net/dns-query", "bootstrap_address": "9.9.9.9" }
    ]
  }
}
```

Use one entry for a single resolver, or combine DoT and DoH. Mixing plaintext
and encrypted endpoints is rejected. DoT uses length-prefixed DNS over TLS;
DoH sends DNS wire messages as HTTP/1.1 POSTs and does not follow redirects or
use proxies. Both use system certificate authorities and verify the configured
hostname while connecting to the configured IP. Each encrypted endpoint can
reuse one connection. Client-facing UDP and TCP are unchanged.

Only forwarded queries advance the rotation. Cache hits and local answers do not.
An exchange failure still advances the rotation for the next query; there is no
resolver failover or plaintext downgrade within a query. A truncated plain UDP
response retries the same resolver over plain TCP. `upstream.timeout_ms` bounds
the whole exchange, including connect, TLS handshake, writes, and reads;
ignored packets do not reset it. Endpoint changes replace the pool and clear
the response cache. Timeout-only changes preserve connections, rotation, and cache.

Run `zig build test-encrypted` for loopback interoperability tests
(requires Python 3 and the OpenSSL command-line tool).

UDP and TCP clients share the RAM cache and upstream rotation under the worker's
runtime mutex; resolution remains serialized. Idle clients and response writes
do not hold that mutex. Upstream sockets currently use IPv4.

### Incoming DNS over TCP

Both DNS listeners use `dns.listen`. Startup requires both binds to succeed.
TCP supports two-byte big-endian framing, messages up to 65,535 bytes, persistent
connections, and pipelining processed in request order. Incomplete, invalid, or
timed-out frames close only their connection. Shutdown and listener replacement
cooperatively cancel and join all clients.

Each admitted connection owns one reusable 65,535-byte packet buffer; there is
no per-query transport allocation. Connection limits and deadlines live under
`dns.tcp`; changes apply to new connections without rebinding. Existing clients
retain their admission-time settings. Lowering the limit does not evict existing
clients; no new clients are admitted until the active count is below the limit.
The kernel backlog and I/O task/socket overhead are additional to packet buffers.

Use `dig +tcp @127.0.0.1 -p 5353 home.test A` to request TCP explicitly.
Oversized cache/upstream answers sent to UDP clients become question-only TC
responses; eligible complete upstream answers remain cached (the existing
4,096-byte cache-entry ceiling still applies). Queries too large for an IPv4 UDP
datagram are forwarded directly over TCP.

## DNS cache

Responses are looked up in the RAM cache only after filtering policy and local
answers. Only upstream responses are inserted. `cache.capacity` configures the
slot count. By default, record TTLs determine expiry.
`cache.min_positive_ttl_seconds` optionally raises the internal lifetime of a
cacheable positive response to at least this many seconds. For example, `300`
reuses a response with a 60-second lifetime for up to 300 seconds, unless evicted.
Hits never renew that lifetime. Returned record TTLs still age from their original
values and saturate at zero; the setting does not extend client caching.

The default `0` respects upstream TTLs. Zero-TTL packets remain non-cacheable,
and NXDOMAIN/NODATA responses (including CNAME chains with SOA) keep their
SOA-derived limits. Longer retention reduces upstream traffic but can serve stale
destinations and delay failover or DNS changes. Configure it in the JSON file,
through `PUT /api/v1/settings` or `PUT /api/v1/config`, or in the UI's Settings
cache section. Changing it clears existing cached responses.

The cache uses direct-mapped slots and exact-sized packet storage. Hash collisions
replace entries. Responses larger than 4096 bytes, queries with EDNS options
other than COOKIE, transaction-authenticated responses, and truncated responses
bypass caching.

Negative responses require an authority SOA and respect its negative-cache TTL.
The cache belongs to one sequential DNS worker, with concurrent management access
guarded by the runtime mutex. Reload preserves it unless upstream servers,
capacity, or minimum positive retention change.

Cache responsibilities are split across three files:

- `src/cache/cache.zig`: slot allocation, lookup, expiration, and replacement.
- `src/cache/key.zig`: query eligibility and borrowed, transaction-ID-independent
  key bytes. The resolver saves these bytes before the response overwrites its buffer.
- `src/cache/entry.zig`: response validation, packed entry allocation/freeing, and
  replay with the client's transaction ID and aged TTLs.

Each entry still uses one exact-sized allocation containing its key, response,
and TTL offsets. The cache owns entries; entry creation and destruction use the
cache's allocator. This split adds no allocation or packet copy to the query path.

### DNS cookies

VoidDNS ignores DNS cookies; it does not provide cookie-based protection.
COOKIE options are stripped before cache lookup and upstream forwarding.
Different client cookies and a cookie-free query share a cache entry when the
remaining query fields match. The EDNS UDP payload size, version, DO flag, and
other options are preserved; options such as Client Subnet still bypass caching.
Requests without cookies do not require a normalization copy.

Unsolicited upstream cookies are removed before caching or replying. The usual
final OPT record is compacted and its RDLEN updated. For requests with records
after OPT, COOKIE is replaced by zero-filled EDNS Padding to preserve compression
offsets; these requests still bypass caching. A response with an unsolicited
cookie in a non-final OPT is rejected rather than shifting compressed records or
adding unsolicited padding. Signed messages containing cookies are rejected
rather than invalidating their signatures. Malformed EDNS framing is rejected.

After rebuilding and restarting, repeated `dig @127.0.0.1 coordimap.com A`
queries can hit the cache without `+nocookie`, subject to DNS TTL expiry.

## Logging

Logs are written to stderr using Zig's standard logger through `src/logging.zig`.
`logging.level` selects the runtime threshold; each level includes more severe
messages. All levels remain compiled in. The default `"info"` suppresses per-query
logs; select `"debug"` when diagnosing individual requests.

- `server`: client IP/port, queried domain, query type and class, and transaction
  ID before resolution (including cache hits). A and AAAA have readable type
  names; other types retain their numeric code. Resolution and reply failures
  include the client and transaction ID.
- `resolver`: query COOKIE removal and unsolicited response COOKIE removal.
  Cookie values are not logged.
- `cache`: initialization, hits, misses, expiry, slot replacement, insertion,
  and cache bypasses. Events include DNS transaction IDs when available,
  response sizes, and cache lifetimes.
- `upstream`: forwarding destination, received response size and RCODE,
  ignored-packet reasons, and forwarding failures (including receive timeouts).
  Forwarding failures use warning level.
- `blocklist`: source ID/name, lifecycle action, imported count, unique total,
  and import failures. Source URLs and filesystem paths are not logged by the
  blocklist service.

Binding port 53 requires appropriate permissions. Debug request logs contain
client addresses and queried domains;
restrict access and retention accordingly. Names use a trailing root dot and
decimal escapes for special bytes to prevent ambiguous names or injected log
lines. Raw DNS packets are not logged.

Verbose per-query logging adds I/O overhead and should be disabled when measuring
DNS throughput. At `"info"` or a more restrictive level, request-name decoding
and formatting for logging are skipped at runtime.

## Management API

See [`api.md`](api.md) for the developer and AI-agent API reference, request
schemas, operation lifecycle, error handling, and a complete client workflow.

The embedded server uses `karlseguin/http.zig`, pinned to Zig 0.17-compatible
revision `1bb71ff128a044b1645df91046473c38abbf965c`. The required `api` and `ui`
objects default to enabled. Set both enabled flags to `false` for DNS-only use.
The example enables both and requires a private `api.key` before startup.

Generate a key in the configuration directory:

```sh
(umask 077; openssl rand -hex 32 | tr -d '\n' > examples/api.key)
```

The example already contains the following API section:

```json
"api": {
  "enabled": true,
  "listen": { "address": "127.0.0.1", "port": 8080 },
  "key_file": "api.key",
  "allow_private_sources": false
}
```

`key_file` and `file_root` resolve relative to the configuration directory.
The key is the file's exact contents: no length or character restrictions, and
no whitespace or newline trimming. Empty keys are accepted but insecure; use a
strong random key. HTTP header syntax and server header-size limits still apply,
so use header-safe text without a trailing newline. Comparison is case-sensitive.
On POSIX, group/other permission bits must be zero. The server streams the file
through SHA-256 with a fixed-size buffer, erases temporary plaintext and hash
state, and retains only the digest. Send exactly one `X-API-Key` header.
Missing, duplicate, or incorrect keys return `401`; all keys have administrator
privileges.

API/UI settings, the shared HTTP listener, and key rotation require restart.
Live changes to API/UI settings are rejected before saving or publication.
No built-in TLS or CORS is provided: for remote access, use HTTPS termination
and network access controls. The embedded UI uses the API on the same origin;
do not distribute an administrator key inside a public frontend bundle.

### Resources and actions

All paths below start with `/api/v1` and require authentication, including the
embedded [OpenAPI 3.1 contract](src/api/openapi.json) at `/openapi.json`.

| Method and path | Behavior |
| --- | --- |
| `GET /status` | DNS listener readiness, worker generation, active address, configured upstream transports, revision, current operation, and saved/active agreement |
| `GET /settings` | Active `dns`, `upstream`, `cache`, and `logging` settings |
| `PUT /settings` | Replace all four settings sections; retain records, rules, sources, and API/UI settings |
| `GET /config` | Canonical active configuration, not the potentially different file contents |
| `PUT /config` | Save and activate a complete configuration |
| `POST /config/validate` | Strict schema/semantic validation without fetching sources or binding sockets |
| `POST /config/reload` | Load and activate the configured file |
| `GET /domains`, `POST /domains` | List or create explicit allow/block rules |
| `GET/PUT/DELETE /domains/{id}` | Read, replace, or delete an explicit rule |
| `GET /records`, `POST /records` | List or create local IN A/AAAA record sets |
| `GET/PUT/DELETE /records/{id}` | Read, replace, or delete a record set |
| `GET /blocklists`, `POST /blocklists` | List definitions with runtime health, or create a blocklist source definition |
| `GET/PUT/DELETE /blocklists/{id}` | Read, replace, or delete a source |
| `GET /blocklists/{id}/domains` | Read-only alphabetical browsing of an active or saved imported snapshot |
| `GET /blocklists/{id}/preview?enabled=true\|false&window=24h\|7d` | Estimate the impact of a single source toggle using current policy and retained requests; defaults to `24h` |
| `POST /blocklists/matches` | Read-only batch of current active memberships for up to 100 domain names; no `If-Match` |
| `POST /blocklists/{id}/refresh` | Refresh one source from its active definition |
| `POST /blocklists/refresh` | Atomically refresh all sources, including disabled sources, even when global scheduling is off |
| `GET /operations/{id}` | Poll a running or recently completed operation |
| `GET /policy/check?name=example.test&type=A` | Explain exact-name policy; never query upstream |
| `GET /cache` | Cache capacity and occupied slots, including entries not yet reclaimed after expiry |
| `DELETE /cache/entries` | Clear all cached upstream responses |

Status readiness means the DNS listener is running, not that upstream resolvers
are healthy. Policy checks accept `A`, `AAAA`, or a numeric DNS type and assume
class IN. They report the normalized name, decision, reason, matching
explicit/imported/local conditions, `matching_sources`, and a process-local
`membership_generation`. There are no imported allowlists, diagnostic-resolution
endpoints, or peer endpoints.

Domain request bodies contain `{"domain":"example.test","action":"block"}` or
`"allow"`. Their deterministic IDs are `block:example.test` and
`allow:example.test`. Record request bodies use the same `name`, `type`, `ttl`,
and `addresses` fields as configuration records; IDs are `A:home.test` and
`AAAA:home.test`. URL-encode IDs in paths. PUT can change a rule/record's identity,
but source IDs are immutable. Creating a duplicate identity returns `409`.
Do not include response-only `id` fields in rule/record request bodies.

Collection responses contain `items`, `next_cursor`, and `revision`. `limit`
is 1–100, default 50; `after` accepts the previous page's URL-encoded opaque
cursor. IDs sort lexicographically. Cursors include the revision: after a
completed mutation, a stale cursor returns `409` and the client must restart
its listing. Domain collections additionally accept `action=allow|block` and
an exact, normalized `domain` filter.

List contents use a separate snapshot-qualified response:
`{source_id, snapshot, items, next_cursor}`. `snapshot` includes `kind`, opaque
`version`, `last_success_at_ms`, total `domain_count`, and `active`. Select
`snapshot=active|saved`; the default is active for enabled sources and saved for
disabled sources. Optional `domain` (exact normalized name) and `prefix` filters
are mutually exclusive. `limit` is 1–100, default 50. Keep source, snapshot, and
filters unchanged when sending `after`; replaced snapshots return
`409 StaleCursor`. Missing contents return `404 SnapshotUnavailable`.

`POST /blocklists/matches` accepts `{"domains":["example.test","other.test"]}`.
It normalizes and deduplicates names and returns `{generation, sources, matches}`;
each match contains `domain` and `source_ids`. Source metadata is returned once.
Only published active/degraded memberships contribute. It does not fetch sources,
write configuration, require `If-Match`, or advance the revision.

`GET /blocklists/{id}/preview` is authenticated and read-only; it does not
require `If-Match`. Its `Cache-Control: no-store` response includes the
preview revision in `ETag`. To apply, send the complete source definition
with only `enabled` changed to `PUT /blocklists/{id}` and pass that preview
ETag in `If-Match`. On `412`, read a fresh preview rather than resubmitting
with a newer revision alone.

### Revisions, operations, and persistence

Read responses expose a quoted global revision in `ETag`. All mutations,
including POST creation, reload, refresh, and cache clearing, require that exact
value in `If-Match`. Missing preconditions return `428`; stale preconditions
return `412`. Validation does not require a revision. One writer operation runs
at a time; another valid-revision mutation returns `409` while it is busy.

Persistent edits, reload, and refresh return `202`, for example:

```json
{"operation":{"id":1,"status":"running","result":null,"error":null},"revision":1}
```

Poll `/operations/1` until `status` is `succeeded` or `failed`. Completion
includes `result.saved`, `result.active`, `result.durability`
(`unchanged`, `durable`, or `uncertain`), the resulting `revision`, and an
optional `resource_id`. Failures include an error name. `202` means accepted,
not successful. The last 64 completed operations are retained in RAM; older
IDs return `404`. Operation IDs and revisions reset on restart.

CRUD and settings writes build a candidate from the active configuration,
validate it, atomically save it, then prepare and publish its runtime changes.
The saved JSON file makes definitions survive restart; the separate list database
persists imported membership snapshots, not configuration authority.
File saving, source loading, and parsing happen in a background preparation
task. Main remains the only publisher; GETs and operation polling can proceed
while source I/O is pending. Runtime cache/pool inspection or replacement can
wait for an in-progress DNS resolution boundary.

If preparation, storage, or listener activation fails after saving, the old runtime
stays active while the candidate remains on disk. The failed operation reports
`saved: true, active: false`; `/status.saved_matches_active` becomes false.
It is null while an operation is running. The agreement flag tracks operations
performed by this process; it does not detect external file edits. A directory
sync failure reports uncertain durability and does not activate the candidate.
Use `GET /config` to recover the active document, then explicitly PUT it to
restore the saved configuration if desired. Do not assume a failed write left
the file unchanged.

Every completed operation, including failures, advances the management revision;
cache clearing does so immediately and returns `200`. Readiness, source contents,
operation history, and cached DNS packets are not persisted. Stdin commands use
the same writer; `quit`/EOF drain accepted operations before exit.

### Safe source management

Source bodies use the configuration `id`, optional `name`, `enabled`, `source`,
and `format` fields. API-added or content-modified sources receive the persisted
`api_managed: true` marker. Clients cannot clear this marker to regain operator
trust. It ensures restrictions also apply to refresh and startup after restart.
Unchanged operator-provided locations retain their trust; metadata-only edits
do not convert their paths or refetch their contents.

API-managed local sources require `api.file_root`. Their values are relative to
that root, never the configuration directory; absolute paths, traversal,
platform separator tricks, symlinks, and non-regular files are rejected.
API-managed URL sources resolve and validate their destination addresses once
per load, connect to a validated numeric address, and retain the original
hostname for TLS verification and HTTP Host. Redirects are refused.
Private, loopback, link-local, multicast, and reserved addresses are denied
unless `allow_private_sources` explicitly enables private-network access.
The 32 MiB decompressed limit and 30-second deadline apply to all source loads.

Ordinary request bodies are limited to 64 KiB; `/config` and `/config/validate`
permit 1 MiB. Application errors use JSON `error.code` and `error.message`.
Malformed HTTP framing and parser-level limits may return plaintext errors from
http.zig. Oversized or unread rejected bodies close the connection rather than
being drained; clients still transmitting a rejected body may see a reset.

### curl example

The following shell example uses `jq` to read JSON results:

```sh
API=http://127.0.0.1:8080/api/v1
KEY=$(cat examples/api.key)
curl --fail-with-body -H "X-API-Key: $KEY" "$API/status"

REV=$(curl --fail-with-body -sS -H "X-API-Key: $KEY" "$API/status" | jq -r .revision)
OP=$(curl --fail-with-body -sS \
  -H "X-API-Key: $KEY" -H "If-Match: \"$REV\"" \
  -H 'Content-Type: application/json' \
  -d '{"domain":"blocked.test","action":"block"}' "$API/domains" |
  jq -r .operation.id)
curl --fail-with-body -H "X-API-Key: $KEY" "$API/operations/$OP"
```

Repeat the last GET until it completes; obtain a fresh revision before the next
mutation. Use protected curl configuration/header files where exposing a key in
process arguments is unacceptable.

## Client history and metrics

VoidDNS uses [vrischmann/zig-sqlite](https://github.com/vrischmann/zig-sqlite),
pinned to revision 1eba1e490629897e71dc3a23aad6fe9a319e0c82, with bundled SQLite.
Supply the database path on the command line:

    zig build run -- --config examples/voiddns.json --database ./data/voiddns.sqlite3

Without --database, the path is $HOME/.config/voiddns/voiddns.sqlite3.
HOME must be absolute; there is no fallback to the working directory.
Relative explicit database paths resolve against the working directory.
Parent directories are created; new database files use mode 0600 on POSIX.
The directory must be writable for WAL sidecar files. Use local storage.
Database startup failure is fatal; unknown future schema versions are rejected.

The clients table contains a unique canonical observed IPv4 address, nullable
manually assigned name, and first/last seen times. The requests table contains
individual events. Addresses exclude ports; a shared DNS proxy appears as one
client. DHCP address reuse does not establish device identity. Client metadata
survives independently of history and is not peer-synchronized. Configuration,
rules, and local records still persist in the operator JSON file. DNS responses
and filtering lookup indexes remain RAM-only; imported memberships also have
durable snapshots in the separate list database described above.

Requests retain a rolling seven days based on receive time. Reads exclude
expired rows immediately. Cleanup runs at startup and every five minutes in
1000-row batches, continuing until the backlog clears. Clients and names remain.
SQLite reuses freed pages; the database file need not shrink. This is an age
limit, not a byte or row-count limit.

UDP datagrams and complete TCP DNS frames produce owned fixed-size events.
Incomplete TCP frames and ignored UDP response packets are not history entries.
Invalid queries may have unavailable name/type fields. Outcomes are blocked,
cached, forwarded, local, or rejected. Forwarded means an upstream exchange was
attempted, including timeouts. Upstream UDP-to-TCP fallback counts once; a client
retry counts separately. Processing/delivery errors overlap outcomes. NXDOMAIN
is not automatically an error. Duration covers processing through response
submission/write using a monotonic clock. Receive timestamps use Unix milliseconds.

DNS submits to a preallocated 4096-event queue without allocation, database I/O,
or waiting for queue locks. A writer drains batches of up to 256, polling every
250 ms when idle. Queue overflow/contention and failed transactions drop events
and increment a process-local loss counter, which saturates at 4,294,967,295
instead of wrapping. Its atomics are 32-bit for ARMv7 compatibility; the full
64-bit last-persistence timestamp uses a mutex outside the DNS path.
DNS remains available during runtime
database failures. Graceful shutdown joins producers and HTTP handlers before
draining; a crash can lose queued events.

All endpoints below require the existing X-API-Key:

| Endpoint | Response |
|---|---|
| GET /api/v1/metrics/summary | Totals, outcome counts, active clients, errors, blocked/cache-hit percentages, average duration |
| GET /api/v1/metrics/timeseries | Sparse time buckets; absent buckets have zero recorded events |
| GET /api/v1/metrics/domains | Domains ranked by matching request count |
| GET /api/v1/metrics/clients | Active clients ranked by matching request count |
| GET /api/v1/metrics/health | Writer health, pending events, dropped events since startup, last persistence, retention |
| GET /api/v1/clients | Clients by ascending ID with selected-period counts, including inactive clients |
| GET /api/v1/clients/{id} | Client identity and metadata |
| PATCH /api/v1/clients/{id} | Set a name or clear it with JSON null |
| GET /api/v1/requests | Newest requests first, ordered by receive time then ID |

Shared filters: from inclusive, to exclusive, client_id, resolution, exact domain,
numeric query_type, transport, and errors=true. Times accept Unix milliseconds
or UTC YYYY-MM-DDTHH:MM:SSZ. Default: last 24 hours. Maximum history: seven days,
excluding future times. A small retention-edge transport allowance is clamped to
the current cutoff. Limit is 1–100 (default 50). Interval accepts 1m, 5m, 15m, 1h;
defaults are 15m up to 24 hours, otherwise 1h. Maximum 1000 chart buckets.

Metric envelopes contain from_ms, to_ms, observed_at_ms, interval_ms, data, and
nullable next. Summary data is an object; other collection data is an array.
Request/client pagination uses opaque after cursors; preserve all filters.
Request cursors freeze time bounds and an insertion watermark. Retention may
remove old rows; restart the first page if a cursor expires. Client names reflect
current metadata, not historical name snapshots.

Client renames use synchronous SQLite writes serialized through main, requiring
quoted global If-Match from GET /status and returning a new ETag. Missing/stale
revisions return 428/412; a pending configuration writer returns 409. Incoming
telemetry does not advance the configuration revision. Metrics reads use a
separate serialized connection outside DNS locks and a two-second SQL execution
deadline. See the embedded OpenAPI contract for response schemas.

The Overview page combines listener readiness with one time-range selector and
Refresh action for activity, telemetry health, runtime, and cache data. Its compact
statistics strip links to matching request history, including blocked counts and
percentages, cache hit rate, active clients, and errors. The stacked activity chart
has labeled axes, keyboard-accessible outcome tooltips, and an alternative data
table. Select a bar to inspect that exact interval. Top clients, queried domains,
and blocked domains show up to five rows; drilldowns preserve the selected window.
Listener failures, telemetry loss, and saved/active disagreements appear above the
statistics. Routine runtime diagnostics and cache occupancy are expandable; cache
clearing still requires confirmation. Layouts support narrow screens and both themes.
Previous activity remains visible and marked when a telemetry refresh fails.
Metrics refresh every ten seconds while visible. Clients supports details and inline
naming; request history provides filters, expandable details, and pagination, and
stays still until refreshed. Its **Upstream** column shows the selected resolver
for each forwarded request, including failed attempts. It records the upstream
transport, dial address and port, TLS hostname when applicable, and the
resolver’s position in the pool at the time. DoH URL paths and query strings
are not recorded. Cached, blocked, local, and rejected requests did not contact
an upstream. Previously recorded rows have no upstream attribution.

Blocked percentage = blocked / total. Cache hit percentage =
cached / (cached + forwarded). Empty denominators display zero. Active clients
means distinct clients with matching retained requests. Errors overlap outcomes,
so they are not another stacked category. Counts describe retained recorded
events; loss is surfaced in the UI. There are no lifetime totals.

After building the UI and Zig executable, validate localhost integration with:

    zig build test-integration

Or run python3 tests/telemetry_integration.py against zig-out/bin/VoidDNS.

The integration test uses temporary files and checks UDP/TCP attribution,
classification, authentication, revision conflicts, pagination, restart
persistence, retention, and private file creation.

Packaged systemd services use /var/lib/voiddns/voiddns.sqlite3 via StateDirectory.
The container default is /data/voiddns.sqlite3; Compose mounts the persistent
voiddns-data volume there. Mount writable storage at /data when running the
container directly, especially with a read-only root filesystem.
