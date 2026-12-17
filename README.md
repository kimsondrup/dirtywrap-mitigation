# dirtywrap-mitigation

A stopgap for [CVE-2026-145930 "Dirty Wrap"](https://www.cve.org/CVERecord?id=CVE-2026-145930),
which lets any local user, or any container, become root through the kernel's TLS
module (kTLS). It blocks kTLS on Kubernetes nodes with an eBPF program until they run a
fixed kernel (6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9, 7.4-rc6, or a distro backport).

Not on Kubernetes? [dirtywrap-guard](https://github.com/mattmix/dirtywrap-guard), a
separate project, aims to apply the same kind of block to a single host as a systemd
service. I'm not involved in it, so I can't make any promises about it.

## How it works

The bug is only reachable on a socket that has the `tls` upper layer protocol (ULP)
attached and keys installed:

```c
setsockopt(fd, SOL_TCP, TCP_ULP, "tls")        // attach the ULP
setsockopt(fd, SOL_TLS, TLS_TX or TLS_RX, ...)  // install keys
```

An eBPF program on the `socket_setsockopt` LSM hook refuses both calls for every process
on the node, in a container or not, whichever way they are made: 64-bit or 32-bit system
call, or io_uring. Refusing the first is enough; refusing the second also covers a socket
that had the ULP attached before the block was loaded.

Unlike unloading the `tls` module, this needs no reboot and keeps the drivers that
depend on `tls`, such as the Mellanox driver behind Azure Accelerated Networking.

OpenSSL and GnuTLS, when set up to use kTLS, fall back to ordinary userspace TLS; most
other TLS libraries, such as those of Go, Java and Node.js, never use kTLS. Kernel
features that need kTLS, such as NFS or NVMe/TCP over TLS, fail instead.

## Requirements

- `bpf` among the active LSMs: `cat /sys/kernel/security/lsm`. AKS Ubuntu 24.04 nodes
  and RHEL 8 and later have it. Elsewhere it takes `lsm=...,bpf` on the kernel command
  line.
- Kernel BTF (`/sys/kernel/btf/vmlinux`), and bpffs mounted at `/sys/fs/bpf`.
- Nodes on amd64 or arm64.
- To name pods in the log: the kubelet's log directories (`/var/log/pods`,
  `/var/log/containers`). Without them, the block works the same, and the log shows pod
  UIDs and container IDs instead.

A cgroup `setsockopt` program would not need `bpf` in the LSMs, but the kernel skips those
programs for 32-bit callers, so it does not protect a node that runs 32-bit programs.

## Deploy

```sh
kubectl apply -f deploy/daemonset.yaml
kubectl -n kube-system get pods -l app=dirtywrap-ebpf -o wide
kubectl -n kube-system logs -l app=dirtywrap-ebpf --prefix --tail=-1
```

A pod is Ready only when the block is active on its node, and no kTLS set up before
the block is still in use there. Compare the DaemonSet's DESIRED and READY counts too
(`kubectl -n kube-system get ds dirtywrap-ebpf`): a node whose pod was never created,
for example because admission refused it, is not in the pod list.

Pods that are not Ready hold up updates of the DaemonSet, which replaces at most 10% of
them at a time. If many nodes cannot run the block, such as a node pool without `bpf`
among its LSMs, keep the DaemonSet off them with its node affinity.

To find kTLS users before blocking them, start in audit mode: set the container's args to
`["run", "--audit"]` and the readiness probe's command to
`["/dirtywrap", "status", "--audit"]`. Requests are then logged but allowed, so the nodes
are **not protected**, though the pods are Ready.

## Limits

- **Until the pod has started, the node is unprotected:** after a reboot, and on a new
  node, workloads can start before the block is installed. kTLS set up in that window
  keeps working until its sockets are closed; until then, the pod logs a `WARNING` that
  names what holds them, and stays NotReady. To close the window, give new nodes a taint
  that is removed once this pod is Ready.
- **Every `TCP_ULP` request is refused,** not only `tls`, as the hook does not see the
  ULP's name. That also stops other ULPs, such as `espintcp` (IPsec over TCP) and `smc`.
- **Root on the node can remove the block,** as it can any other protection. It stops
  unprivileged users and containers that are not privileged.

## Remove

Once the nodes run a fixed kernel, remove the block from each node, then delete the
DaemonSet. `unload` also stops the pod from installing the block again if it restarts.

```sh
for p in $(kubectl -n kube-system get pods -l app=dirtywrap-ebpf -o name); do
  kubectl -n kube-system exec "$p" -- /dirtywrap unload
done
kubectl delete -f deploy/daemonset.yaml
```

Deleting the DaemonSet alone leaves the block in place until each node reboots. Before
going back to version 0.1.0, remove the block this way.

## The loader

```
dirtywrap run [--audit]     install the block, self-test, report past kTLS use, then
                            log kTLS requests. --audit logs them without refusing them.
dirtywrap status [--audit]  exit 0 only if the block is installed, verified, and in the
                            given mode, and in enforce mode no kTLS set up before it is
                            still in use (for the readiness probe)
dirtywrap scan              report the network namespaces that have used kTLS
dirtywrap unload            remove the block, and keep `run` from installing it again in
                            this container
```

The block is pinned in `/sys/fs/bpf/dirtywrap` and stays when the loader or its pod
stops, until `unload` or a reboot. A new loader, such as a new version of the pod,
attaches and tests its own copy before it replaces the pinned one, so there is no gap,
and a copy that fails its test leaves the old one in place.

The self-test makes a request the kernel would reject anyway (`TCP_ULP` with an empty
name), so it never loads or uses `tls`.

### Log

At start, the loader reports which network namespaces on the node have used kTLS, from
the counters the kernel keeps for each (`/proc/<pid>/net/tls_stat`): the host's, which
the node's own processes and `hostNetwork` pods share, and every other one, such as each
pod's. The counts are of kTLS keys: a socket has one for each direction it encrypts, so
one socket can count twice. Then it logs each request with the pod and container that
made it, or for a process outside a pod, its cgroup, such as a systemd service or a login
session. After that, it logs at most one line a minute per container or cgroup.

This node had a pod with a kTLS socket open from before the block, on k3s:

```
dirtywrap 0.2.0, kernel 6.8.0-155-generic
RESULT: partly protected: kTLS requests are refused for every process on this node, but kTLS set up before the block keeps working (see the WARNING)
Past kTLS use on this node (checked the host's and 5 other network namespaces):
  host (the node's own processes and hostNetwork pods): 2 kTLS keys installed so far, 0 in use now
  pod=default/ktls-holder: 1 kTLS key installed so far, 1 in use now
WARNING: 1 kTLS key installed before the block is still in use, so kTLS keeps working on those sockets, and this pod stays NotReady until they are closed. Restart what holds them (pod=default/ktls-holder), or reboot the node.
Logging kTLS requests; repeats from one container are summed up at most once a minute
BLOCKED  host cgroup=/user.slice/user-0.slice/session-104.scope  process=t64 pid=53586 uid=0 option=TCP_ULP
BLOCKED  host cgroup=/user.slice/user-0.slice/session-104.scope  2817 more requests in the last minute
RESULT: protected: the kTLS keys installed before the block are no longer in use
BLOCKED  pod=default/poc container=poc  process=python3 pid=65998 uid=65534 option=TCP_ULP
```

The `ktls-holder` pod was then deleted, which closed its socket: the pod became Ready
with the second `RESULT` line. On a node where nothing holds kTLS, the start is:

```
RESULT: protected: kTLS requests are refused for every process on this node
Past kTLS use on this node: none (checked the host's and 20 other network namespaces)
```

The pod's namespace and name, and the container's name, come from the kubelet's log file
names, as log collectors such as Fluent Bit get them, so the loader needs no access to
the Kubernetes API. Where those are missing, it logs the pod UID and container ID from
the cgroup instead.

A container that exits within milliseconds of its request may be gone before the loader
looks it up; it is then logged without its pod. On cgroup v1 nodes, such as RHEL 8, the
loader finds the pod from the process instead of its cgroup, so this also applies to a
process that exits that soon. If requests come faster than the loader can log them, it
logs how many it missed.

## Build

CI builds the image for linux/amd64 and linux/arm64 for pull requests, pushes to `main`
and version tags. It publishes the last two to `ghcr.io/kimsondrup/dirtywrap-mitigation`:
from `main` as `:main` and `:sha-<commit>`, and from version tags such as `1.2.3` as
`:1.2.3`. To build by hand:

```sh
docker build -t dirtywrap .
docker buildx build --platform linux/amd64,linux/arm64 .
```

The Dockerfile pins the Rust toolchains, including the dated nightly that compiles the
eBPF program, and checks bpf-linker's checksum. Without Docker: Rust stable and nightly
(with `rust-src`), and [bpf-linker](https://github.com/aya-rs/bpf-linker#installation),
then `cargo build --release`.

### Verify an image

CI signs each published image with [cosign](https://github.com/sigstore/cosign), keyless:
the signature is tied to this repository's workflow and recorded in Sigstore's public
transparency log. To check that a release was built here, with cosign 3:

```sh
cosign verify ghcr.io/kimsondrup/dirtywrap-mitigation:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/kimsondrup/dirtywrap-mitigation/\.github/workflows/image\.yml@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$'
```

For an image from `main`, use `@refs/heads/main$` at the end of the identity instead.

## Tested

- **Ubuntu 24.04 (kernel 6.8, `bpf` LSM enabled), with the public proof of concept:**
  root from an unprivileged user without the block, `Operation not permitted` with it.
  `TCP_ULP` was refused for root, an unprivileged user and containers, from 64-bit and
  32-bit programs and through io_uring. `SOL_TLS` was refused on a socket that had the
  ULP attached before the block was loaded. OpenSSL 3.5 and GnuTLS 3.8 with kTLS enabled
  fell back to userspace TLS. Replacing the block let none of 600 requests through.
  Overhead is about 0.1 µs per `setsockopt` call.
- **AKS, Ubuntu 24.04 node image 202612.02.0 (kernel 6.8.0-1074-azure):** the proof of
  concept, run as an unprivileged user in a pod, got root in that pod without the block
  and was refused with it. The node's Mellanox network driver, which depends on `tls`,
  stayed loaded, so Accelerated Networking kept working; unloading `tls` instead would
  mean unloading that driver too, and slower networking.
- **Rocky Linux 8.10 (kernel 4.18.0-553):** `bpf` is among its LSMs by default. The
  block, its replacement, logging and `unload` worked as on Ubuntu.

## License

The eBPF program (`dirtywrap-ebpf/`) and the definitions it shares with the loader
(`dirtywrap-common/`) are dual licensed under the MIT license ([LICENSE](LICENSE)) or
the GNU General Public License, version 2 ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), at your
option. The kernel only loads LSM programs that declare a GPL-compatible license.

Everything else is under the MIT license.

Unless you state otherwise, contributions you submit are licensed on the same terms as
the files they change.
