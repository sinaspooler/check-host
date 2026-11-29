# check-host — community server checking with donated nodes

A self-hostable, **open** alternative to check-host.net: everyone can **donate a node**
by running a tiny client on their server, PC or Android phone. The central server fans
checks (ping / HTTP / TCP / UDP / DNS) out to all donated nodes and shows their results
in the familiar check-host style UI.

```
 ┌──────────────┐   WebSocket    ┌─────────────┐
 │   Server     │◄──────────────►│  Node (any  │
 │  (Go + web)  │   tasks        │  OS/device) │
 └──────┬───────┘   results      └─────────────┘
        │  REST + static UI
        ▼
   Browser (check-host style table)
```

## Quick start

### Run the server

```sh
# from the repo root: serve the web UI + API on :8437
./scripts/run-server.sh            # or: go run ./cmd/server
# custom port / db / web dir
go run ./cmd/server -addr :8080 -db data.db -web ./web
# enable the admin API
ADMIN_TOKEN=change-me go run ./cmd/server
```

Open `http://localhost:8437/`, type a host and hit **Ping**. Results stream in live
from every connected node.

### Donate a node (the whole point!)

**Windows** — download `check-host-node-windows-amd64.exe` from
[Releases](https://github.com/sinaspooler/check-host/releases), put it next to
`scripts/run-node.bat` and double-click the script. Done.

**Linux / macOS** — same idea: `scripts/run-node.sh` downloads the right binary and
runs it. To keep it running forever:

```sh
sudo ./scripts/run-node.sh --service   # installs a systemd unit
```

**Android** — install `check-host-node-android.apk` from Releases, enter the server
URL, press **Start node**. The app keeps a foreground service alive.

The client stores its identity in `%APPDATA%\check-host-node\config.json`
(Windows) or `~/.config/check-host-node/config.json` (Linux) and reconnects with the
same node id. Point it somewhere else with `-server ws://your-host/ws/node`.

> Nodes start as **trial** and become publicly listed after a few successful checks.
> The server never asks donated machines to probe private/loopback targets (SSRF-safe).

## Server API

| Endpoint | Description |
|---|---|
| `POST /api/check` | `{probe: ping\|http\|tcp\|udp\|dns, target, port?, max_nodes?}` → `{request_id, ...}` |
| `GET /api/check/{id}` | report with one row per node (status, rtt, resolved IP) |
| `GET /api/nodes` | active node list (country, city, ISP, ASN) |
| `GET /api/health` | liveness + connected node count |
| `WS /ws/node` | donated nodes connect here (JSON messages, see `internal/proto`) |
| `GET /admin/api/nodes` + `/admin/api/node/{id}/{ban\|unban}` | admin (needs `X-Admin-Token`) |

Reports are permanent links: `http://your-host/?report=<request_id>`.

## Building from source

```sh
# clients (cross-compile from any machine with Go 1.25+)
GOOS=windows GOARCH=amd64 go build -o node.exe ./cmd/client
GOOS=linux   GOARCH=amd64 go build -o node     ./cmd/client

# Android: the Go agent is packaged as a native library; no NDK needed
GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o client-android/app/src/main/jniLibs/arm64-v8a/libclient.so ./cmd/client
cd client-android && gradle :app:assembleDebug   # → app-debug.apk

# server
go build -o server ./cmd/server
```

Tag a release (`git tag v0.1.0 && git push --tags`) and GitHub Actions builds every
artifact (Windows EXE, Linux binaries, macOS, Android APK) automatically.

## Xray config testing (next release)

The probe layer is pluggable (`internal/probes`): implement
`probes.Probe{Name(), Run(task)}` and register it — the protocol, dispatcher and UI
already carry arbitrary probe names (`"xray"` is reserved server-side and answers
with a friendly "next release" error). Planned client behaviour: accept a config
URI (vmess/vless/trojan/ss), boot a bundled xray-core with that config, measure
connect/auth/latency through the local inbound, report like a ping.

## Privacy & abuse

- Nodes run checks **only** against public internet targets; private ranges are refused server-side.
- Node identities are random ids + tokens; the server stores only the node's exit IP geo (country/city/ASN/ISP).
- Admins can ban misbehaving nodes; trial gating slows fake-node spam.

## License

MIT — see [LICENSE](LICENSE).
