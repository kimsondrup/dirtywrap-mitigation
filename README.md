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
features that need kTLS, such as NFS or NVMe/TCP over TLS, fail instead, unless you let
host root through (see [NFS and NVMe/TCP over TLS](#nfs-and-nvmetcp-over-tls)).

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

## Limits

- **Until the pod has started, the node is unprotected:** after a reboot, and on a new
  node, workloads can start before the block is installed. kTLS set up in that window
  keeps working until its sockets are closed; until then, the pod logs a `WARNING` that
  names what holds them, and stays NotReady. The check finds network namespaces through
  their processes, so it misses a socket kept in a namespace that no process is in any
  more, for example one passed out of a short-lived container. To close the window, give
  new nodes a taint that is removed once this pod is Ready.
- **Every `TCP_ULP` request is refused,** not only `tls`, as the hook does not see the
  ULP's name. That also stops other ULPs, such as `espintcp` (IPsec over TCP) and `smc`.
- **Root on the node can remove the block,** as it can any other protection. It stops
  unprivileged users and containers that are not privileged.

## Deploy

```sh
kubectl apply -f deploy/daemonset.yaml
kubectl -n kube-system get pods -l app=dirtywrap-ebpf -o wide
kubectl -n kube-system logs -l app=dirtywrap-ebpf --prefix --tail=-1
```

A pod is Ready only when the block is active on its node, and no kTLS set up before the
block is still in use there. Before it reports the block as active, its loader checks on
that node that the kernel refuses a test request. Compare the DaemonSet's DESIRED and
READY counts too (`kubectl -n kube-system get ds dirtywrap-ebpf`): a node whose pod was
never created, for example because admission refused it, is not in the pod list. To
alert on nodes that are not protected, use the readiness metrics you already collect,
such as kube-state-metrics' `kube_daemonset_status_number_ready` against
`kube_daemonset_status_desired_number_scheduled`.

Pods that are not Ready hold up updates of the DaemonSet, which replaces at most 10% of
them at a time. If many nodes cannot run the block, such as a node pool without `bpf`
among its LSMs, keep the DaemonSet off them with its node affinity.

To find kTLS users before blocking them, start in audit mode: set the container's args to
`["run", "--audit"]` and the readiness probe's command to
`["/dirtywrap", "status", "--audit"]`. Requests are then logged but allowed, so the nodes
are **not protected**, though the pods are Ready.

## Log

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
WARNING: 1 kTLS key installed before the block is still in use, so kTLS keeps working on its sockets, and this pod stays NotReady until they are closed. Restart what holds it, or reboot the node. In use in: pod=default/ktls-holder
Logging kTLS requests; repeats from one container are summed up once a minute
BLOCKED  host cgroup=/user.slice/user-0.slice/session-104.scope  process=t64 pid=53586 uid=0 option=TCP_ULP
BLOCKED  host cgroup=/user.slice/user-0.slice/session-104.scope  2817 more requests in the last minute, from t64
RESULT: protected: the kTLS keys installed before the block are no longer in use
BLOCKED  pod=default/poc container=poc  process=python3 pid=65998 uid=65534 option=TCP_ULP
```

The `ktls-holder` pod was then deleted, which closed its socket: the pod became Ready
with the second `RESULT` line. On a node where nothing holds kTLS, the start is:

```
RESULT: protected: kTLS requests are refused for every process on this node
Past kTLS use on this node: none (checked the host's and 20 other network namespaces)
```

With `dirtywrap/allow-host-root` set to `"true"`, on a node with an NFS over TLS mount:

```
RESULT: protected: kTLS requests are refused for every process on this node but host root (allow-host-root: processes with every capability on the host)
Past kTLS use on this node (checked the host's and 7 other network namespaces):
  host (the node's own processes and hostNetwork pods): 6 kTLS keys installed so far, 4 in use now
  (4 kTLS keys in use now came from host root, which is allowed)
Logging kTLS requests; repeats from one container are summed up once a minute
EXEMPT  host cgroup=/system.slice/tlshd.service  process=tlshd pid=79081 uid=0 option=TCP_ULP
BLOCKED  pod=default/root-plain container=t  process=t64 pid=79459 uid=0 option=TCP_ULP
EXEMPT  pod=default/root-privileged container=t  process=t64 pid=79458 uid=0 option=TCP_ULP
```

The block covers the node's own processes too, not only pods: they are logged with
their host cgroup, such as a systemd service or a login session.

On AKS nodes, the Azure VM agent tries kTLS now and then, and is refused. It falls back to
ordinary TLS and keeps working, so these lines are expected:

```
BLOCKED  host cgroup=/azure.slice/walinuxagent.service  process=python3 pid=1728 uid=0 option=TCP_ULP
BLOCKED  host cgroup=/azure.slice/walinuxagent.service  3 more requests in the last minute, from python3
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

## Remove

Remove the block once every node runs a kernel that fixes this bug and the other kTLS
bugs it also stops. One with a public exploit is
[CVE-2026-23240](https://www.cve.org/CVERecord?id=CVE-2026-23240). Its record lists no
fix for 6.1 or 6.6, and in December 2026 Canonical still listed it as unfixed for
Ubuntu 24.04.

Nothing is installed on the node's disk: the block lives in the kernel, pinned in
`/sys/fs/bpf/dirtywrap`, so a reboot also clears it. Deleting the DaemonSet does not.

1. Remove the block from every node, while the pods still exist:

   ```sh
   for p in $(kubectl -n kube-system get pods -l app=dirtywrap-ebpf -o name); do
     kubectl -n kube-system exec "$p" -- /dirtywrap unload
   done
   ```

   On each node, `unload` deletes the pins, which detaches the program, then checks
   that kTLS requests are allowed again. It prints `Removed the block from
   /sys/fs/bpf/dirtywrap`, or fails if the kernel still refuses requests 5 seconds
   later. The pod then turns NotReady, and if its container restarts, it does not
   install the block again.

2. Check that it is gone. The readiness check now fails on every pod:

   ```sh
   for p in $(kubectl -n kube-system get pods -l app=dirtywrap-ebpf -o name); do
     kubectl -n kube-system exec "$p" -- /dirtywrap status
   done
   ```

   Each should print `ERROR: the block is not loaded: ...`.

3. Delete the DaemonSet:

   ```sh
   kubectl delete -f deploy/daemonset.yaml
   ```

If you deleted the DaemonSet first, the block stays on each node until it reboots or is
replaced. To remove it without a reboot, apply the DaemonSet again and follow the steps
above: the new pods take over the pinned block, so `unload` can remove it.

To remove it from one node only, run `unload` in that node's pod, and keep the DaemonSet
off the node with its node affinity before you replace the pod; otherwise a new pod
installs it again.

Outside Kubernetes, run `dirtywrap unload` as root on the host.

Before going back to version 0.1.0, remove the block this way.

## NFS and NVMe/TCP over TLS

> **Off by default, and the least tested part of this project.** It is here so that
> nodes that really need NFS or NVMe/TCP over TLS are not left without a mitigation.
> If you don't use them, leave it off.

The kernel hands the TLS handshake for NFS and NVMe/TCP over TLS to `tlshd`, which sets up
kTLS on the socket as root. The block refuses that, so such mounts and connections fail.
To let them work, set the pod template's label `dirtywrap/allow-host-root` to `"true"`.
Processes with every capability in the host's user namespace may then set up kTLS: root
on the host, and privileged containers. These could remove the block anyway. Still
refused: root in a container that is not privileged, root in a user namespace (which
has every capability only inside it), and root that has dropped any capability.

The label is read through the Downward API, so it shows where the exemption is on:

```sh
kubectl -n kube-system get pods -l dirtywrap/allow-host-root=true -o wide
```

To turn it on for some nodes only, run a second copy of the DaemonSet under another
name, with the label set to `"true"` and a `nodeSelector` for those nodes, and keep the
first copy off them with its node affinity.

kTLS keys that host root installs don't count against readiness, and their requests are
logged as `EXEMPT`. If the loader cannot set the exemption up on a kernel, it logs a
`WARNING` and refuses host root like every other process.

The exemption has two gaps, both of which need root's help: a socket that host root set
up kTLS on stays usable when root passes it to another process, or another process
inherits it; and requests on an io_uring ring that host root created run with root's
credentials, also when another process uses the ring.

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
- **Reboots:** on AKS (node image 202612.02.0) and on k3s, the pod installed the block
  again 25 to 28 seconds after boot, with no manual step. A pod that runs the proof of
  concept when it starts was refused, as it started after the block in these runs; the
  order is not guaranteed (see [Limits](#limits)). On AKS, the Azure VM agent's kTLS
  attempts were refused, and its extensions kept reporting success.
- **Removal:** the steps in [Remove](#remove), followed on AKS, removed the block, and
  kTLS was allowed again.
- **arm64, Ubuntu 24.04 (kernel 6.8.0-155-generic, Hetzner CAX11), with the public
  proof of concept:** without the block, an unprivileged user overwrote the cached copy
  of `/usr/bin/su`. That gave no root shell, as the code it writes is for x86-64, so `su`
  crashed; code written for arm64 should get root the same way. With the
  block, `Operation not permitted` on the host and in a pod, and `su` was unchanged.
  `TCP_ULP` was refused for root and an unprivileged user, from 64-bit and 32-bit (Arm)
  programs, and through io_uring (tried on the host only). Before `bpf` was enabled, the
  pod stayed NotReady and reported that it was not protected. With the exemption on,
  host root and a privileged pod were let through, and the others were refused.
- **Rocky Linux 8.10 (kernel 4.18.0-553):** `bpf` is among its LSMs by default. The
  block, its replacement, logging and `unload` worked as on Ubuntu.
- **Rocky Linux 9.9 (kernel 5.14.0-741.34.1.el9_9, SELinux enforcing), with the public
  proof of concept:** `bpf` is among its LSMs by default. Root from an unprivileged user
  without the block, `Operation not permitted` with it, on the host and in a pod.
  `TCP_ULP` was refused for root and an unprivileged user, from 64-bit and 32-bit
  programs, through the 32-bit `socketcall`, and through io_uring (turned on for the
  test; RHEL 9 turns it off by default). On k3s with containerd, and with CRI-O, the
  runtime OpenShift uses, the log named the pods, including one that held kTLS from
  before the block, and SELinux logged no denials. A bonded interface kept working and
  failing over, the block was back 31 seconds after a reboot, and the steps in
  [Remove](#remove) worked.
- **NFS over TLS (Ubuntu 24.04, tlshd from ktls-utils 0.9):** without the exemption, the
  mount failed with `access denied by server`, and `tlshd` was logged as refused. With
  it, the mount worked and the data checked out; the pod stayed Ready with NFS's kTLS
  keys in use, also after the pod was replaced, and their record was cleared on unmount.
  Root in a pod that is not privileged, root in a user namespace, root without
  `CAP_SYS_MODULE`, and unprivileged users were still refused, as was the proof of
  concept. On Rocky Linux 8, without NFS, host root was let through and the others were
  refused.
- **[CVE-2026-23240](https://www.cve.org/CVERecord?id=CVE-2026-23240), another kTLS bug,
  on Ubuntu 24.04 (kernel 6.8.0-155-generic), with the
  [kernelCTF exploit](https://github.com/google/security-research/tree/master/pocs/linux/kernelctf/CVE-2026-23240_cos)
  in its trigger mode:** without the block, it got through both kTLS calls and ran all
  17,000 of its race attempts, with no visible crash, as its timing was tuned for
  Google's COS kernel. With the block, `Operation not permitted` at its first kTLS call,
  on the host and in a pod. Two other defenses stop this exploit before it reaches kTLS,
  so the test bypassed both: Ubuntu's `kmod` package blocks the `algif_aead` module, and
  containerd's default AppArmor profile refuses AF_ALG sockets in pods.

## Verify an image

CI signs each published image with [cosign](https://github.com/sigstore/cosign), keyless:
the signature is tied to this repository's workflow and recorded in Sigstore's public
transparency log. To check that a release was built here, with cosign 3:

```sh
cosign verify ghcr.io/kimsondrup/dirtywrap-mitigation:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/kimsondrup/dirtywrap-mitigation/\.github/workflows/image\.yml@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$'
```

For an image from `main`, use `@refs/heads/main$` at the end of the identity instead.

## The loader

```
dirtywrap run [--audit] [--allow-host-root]
                            install the block, self-test, report past kTLS use, then
                            log kTLS requests. --audit logs them without refusing them.
                            --allow-host-root (or ALLOW_HOST_ROOT=true) lets processes
                            with every capability on the host through.
dirtywrap status [--audit]  exit 0 only if the block is installed, verified, and in the
                            given mode, and in enforce mode no kTLS set up before it is
                            still in use (for the readiness probe)
dirtywrap scan              report the network namespaces that have used kTLS
dirtywrap unload            remove the block, and in a pod (POD_UID set), keep `run` from
                            installing it again in that pod
```

The block is pinned in `/sys/fs/bpf/dirtywrap` and stays when the loader or its pod
stops, until `unload` or a reboot. A new loader, such as a new version of the pod,
attaches and tests its own copy before it replaces the pinned one, so there is no gap,
and a copy that fails its test leaves the old one in place.

The self-test makes a request the kernel would reject anyway (`TCP_ULP` with an empty
name), so it never loads or uses `tls`.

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

## Credits

Dirty Wrap was found by Kyle Zeng, Eddy Tsalolikhin and Juan Agustin Niccolini, and fixed by
Juan Agustin Niccolini, who also wrote the public exploit: see the
[advisory](https://www.openwall.com/lists/oss-security/2026/12/16/3) and the
[write-up](https://agus.red/DirtyWrap).

## License

The eBPF program (`dirtywrap-ebpf/`) and the definitions it shares with the loader
(`dirtywrap-common/`) are dual licensed under the MIT license ([LICENSE](LICENSE)) or
the GNU General Public License, version 2 ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), at your
option. The kernel only loads LSM programs that declare a GPL-compatible license.

Everything else is under the MIT license.

Unless you state otherwise, contributions you submit are licensed on the same terms as
the files they change.
