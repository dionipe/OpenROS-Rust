# Running OpenROS-Rust in Docker

A minimal container runtime for `openrosd` with the same management protocols as
the appliance image: WinBox 4, WebFig (HTTP/HTTPS), RouterOS API, and native
Dropbear SSH. The container runs the static `openrosd` binary from source and
keeps all persistent state under `/rw`.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Multi-stage build: static `openrosd` (musl) + Debian slim runtime |
| `docker-compose.yml` | Example compose file with capabilities, ports, `/rw` volume, and healthcheck |
| `entrypoint.sh` | Creates `/rw` layout, persistent Dropbear host keys, TLS cert, and starts Dropbear |
| `openrosd-ssh-shell` | RouterOS CLI wrapper used as the login shell for OpenROS users |

## Prerequisites

- Linux host with Docker and Docker Compose v2
- `NET_ADMIN` and `NET_RAW` capabilities
- `/dev/net/tun` for WireGuard and other TUN-based features (`sudo modprobe tun`)
- Host kernel with `nftables` and `tc` support

## Build

From the repository root:

```sh
docker build -f contrib/docker/Dockerfile -t openros-rust:local .
```

Or with Compose from this directory:

```sh
cd contrib/docker
docker compose build
```

`RUST_IMAGE` can be overridden with `--build-arg RUST_IMAGE=<tag>` to pin a different Rust builder image.
The default image builds for the host's `x86_64` architecture; adjust the Rust
target and base image for ARM hosts.

## Run

```sh
cd contrib/docker
docker compose up -d
docker compose logs -f openros
docker compose ps
```

The example exposes the default service ports on all interfaces. If you change
a port in `/ip service`, update the matching mapping in `docker-compose.yml`.
On an untrusted network, restrict the published ports to localhost (for example
`"127.0.0.1:8291:8291"`) or firewall them on the host until the admin password
is set.

Persistent state is stored in `./rw` on the host:

```text
rw/
├── etc/openros/       # config.json, TLS certificates, authorized_keys
├── etc/dropbear/      # SSH host keys
├── files/             # RouterOS /file storage
├── packages/          # optional .orospkg packages
└── upgrade/           # package update staging
```

Back up the `rw/` directory before upgrading or replacing the container.

## First login and security

The container has no default password. `admin` starts with a blank password,
and blank-password SSH login is disabled unless `OPENROS_SSH_ALLOW_BLANK=1` is
set. On a trusted local network, bootstrap the admin password through WebFig
(`http://<host>:80` or `https://<host>:443`), or interactively:

```sh
docker compose exec openros openrosd cli
# then: /user set admin password=<new-password>
```

After setting a password, use WebFig/WinBox or SSH as `admin`. Dropbear is
started by the entrypoint and is reconciled by `openrosd` when `/ip service ssh`
is changed. Root SSH login is always rejected (`-w`).

Environment options supported by `entrypoint.sh`:

| Variable | Default | Meaning |
|---|---|---|
| `OPENROS_ENABLE_SSH` | `1` | Start Dropbear SSH inside the container |
| `OPENROS_SSH_PORT` | `22` | Initial Dropbear port; `/ip service ssh` can change it at runtime |
| `OPENROS_SSH_ALLOW_BLANK` | `0` | Allow blank-password SSH bootstrap; use only on a trusted network |

Persistent state must be mounted at `/rw`; `openrosd` reads its config, keys,
and marker files from that fixed path.

## Capabilities and networking

Unlike a VM, the container shares the host kernel. It can create nftables
rules, qdiscs, bridges, VLANs, and WireGuard interfaces through the kernel, but
cannot load kernel modules or manage host physical NICs.

For routed networks, enable IP forwarding on the host and allow the container's
network namespace to reach the interfaces you intend to route. Adding
`network_mode: host` is possible for lab use but removes network isolation and
requires extra care with host ports; the default compose file uses a bridge
network.

## Included and not included

The runtime image includes `openrosd`, `nftables`, `iproute2` (`ip`/`tc`),
`dropbear`, `wireguard-tools`, `curl`, `openssl`, and basic network utilities.

The full appliance image also bundles optional daemons and extra tools that are
not installed here by default: FRR, BIRD 3, strongSwan, accel-ppp, `crun`, and
the optional `.orospkg` package set. Those features remain available only if
their binaries are added to the image; the core CLI, WinBox, WebFig, firewall,
queues, WireGuard, and DNS features run without them.

## Shutdown

Compose sets `init: true` so PID 1 forwards `SIGTERM` to `openrosd`. Without an
init process, `openrosd serve` does not install a signal handler and `docker stop`
would wait for the grace period before `SIGKILL`.

## Healthcheck

`docker-compose.yml` checks the daemon over its IPC socket:

```sh
docker compose exec openros openrosd exec "/system identity print"
```

The container is healthy when that command exits successfully.
