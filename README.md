# dirtywrap-mitigation

A stopgap for [CVE-2026-145930 "Dirty Wrap"](https://www.cve.org/CVERecord?id=CVE-2026-145930),
which lets any local user, or any container, become root on the host through the kernel's
TLS module (kTLS). It blocks kTLS with an eBPF program until the nodes run a fixed kernel
(6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9, 7.4-rc6, or a distro backport).

## How it works

The bug is only reachable on a socket that has the `tls` upper layer protocol (ULP)
attached, and `setsockopt(SOL_TCP, TCP_ULP, ...)` is the only way to attach one. An eBPF
program on the `socket_setsockopt` LSM hook refuses that call on the whole node, whichever
way it is made: 64-bit or 32-bit system call, or io_uring.

Unlike unloading the `tls` module, this needs no reboot and keeps the drivers that
depend on `tls`, such as the Mellanox driver behind Azure Accelerated Networking.

Programs that try kTLS fall back to ordinary userspace TLS. Kernel features that need
kTLS, such as NFS or NVMe/TCP over TLS, fail instead.

## Requirements

- `bpf` among the active LSMs: `cat /sys/kernel/security/lsm`. AKS Ubuntu 24.04 nodes
  have it. Elsewhere it takes `lsm=...,bpf` on the kernel command line.
- Kernel BTF (`/sys/kernel/btf/vmlinux`) and cgroup v2.

A cgroup `setsockopt` program would not need `bpf` in the LSMs, but the kernel skips those
programs for 32-bit callers, so it does not protect a node that runs 32-bit programs.

## Layout

| Path | What |
|---|---|
| `dirtywrap-ebpf/` | The kernel program: refuses `TCP_ULP`, counts refusals, sends an event for each |
| `dirtywrap/` | The loader, which embeds the kernel program |
| `dirtywrap-common/` | The event layout both sides share |
| `deploy/daemonset.yaml` | Runs the loader on every node |

## The loader

```
dirtywrap run      load the block (or reuse a pinned one), self-test, then log refusals
dirtywrap status   exit 0 only if the block is pinned and verified (readiness probe)
dirtywrap unload   remove the block
```

The block is pinned in `/sys/fs/bpf/dirtywrap` and stays when the loader or its pod
stops, until `unload` or a reboot. A new version replaces a pinned one only after
`unload`. The self-test asks for a made-up ULP, so it never loads or uses `tls`.

Each refusal is logged with its process and cgroup, which names the pod and container:

```
BLOCKED kTLS attempt: pid=14307 uid=0 comm=t32 cgroup=/kubepods.slice/.../cri-containerd-<id>.scope
```

A container that exits within milliseconds of its attempt may be gone before the loader
looks it up, and is logged by cgroup ID only.

## Build

CI builds the image for every push and pull request, and publishes it to
`ghcr.io/kimsondrup/dirtywrap-mitigation` from `main` (as `:main` and `:sha-<commit>`)
and from tags (as `:<tag>`). To build by hand:

```sh
docker build -t dirtywrap .
```

Without Docker: Rust stable and nightly (with `rust-src`), and
[bpf-linker](https://github.com/aya-rs/bpf-linker#installation), then `cargo build --release`.

## Tested

On Ubuntu 24.04 (kernel 6.8, `bpf` LSM enabled), with the public proof of concept:
root from an unprivileged user without the block, `Operation not permitted` with it.
Every `TCP_ULP` path was refused for root, an unprivileged user and containers, 64-bit,
32-bit and io_uring. OpenSSL 3.5 and GnuTLS 3.8 with kTLS enabled fell back to
userspace TLS. Overhead is about 0.1 µs per `setsockopt` call.

## License

The eBPF program (`dirtywrap-ebpf/`) and the definitions it shares with the loader
(`dirtywrap-common/`) are dual licensed under the MIT license ([LICENSE](LICENSE)) or
the GNU General Public License, version 2 ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), at your
option. The kernel only loads LSM programs that declare a GPL-compatible license.

Everything else is under the MIT license.
