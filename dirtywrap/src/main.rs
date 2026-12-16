// SPDX-License-Identifier: MIT
//! Loads the Dirty Wrap (CVE-2026-145930) block, pins it in /sys/fs/bpf so it
//! outlives this process, checks that it works, and logs kTLS requests.
//!
//!   dirtywrap run [--audit]  install the block, self-test, report past kTLS
//!                            use, then log kTLS requests until stopped. With
//!                            --audit, requests are logged but not refused.
//!   dirtywrap status [--audit]
//!                            exit 0 only if the block is pinned, `run` in this
//!                            container verified it, and it is in the given
//!                            mode (for a readiness probe)
//!   dirtywrap scan           report the network namespaces that used kTLS
//!   dirtywrap unload         remove the block, and stop `run` from installing
//!                            it again in this container
//!
//! The block stays when this process or its pod stops: only `unload` or a
//! reboot removes it. `run` replaces a pinned copy with its own, attaching the
//! new one before the old one goes, so the node is never unprotected.
//!
//! Host paths, as mounted in the container:
//!   CGROUP_ROOT     the cgroup v2 mount (default /sys/fs/cgroup), to find a
//!                   process's cgroup, and so its pod, from its cgroup ID
//!   POD_LOGS        the kubelet's pod log directories, named
//!                   <namespace>_<pod>_<pod UID> (default /var/log/pods)
//!   CONTAINER_LOGS  the kubelet's container log links, named
//!                   <pod>_<namespace>_<container>-<container ID>.log
//!                   (default /var/log/containers)

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use aya::{
    Btf, Ebpf,
    maps::{Array, Map, MapData, PerCpuArray, RingBuf},
    programs::{
        Lsm,
        links::{FdLink, PinnedLink},
    },
};
use dirtywrap_common::{Attempt, COUNT_REQUESTS, COUNT_UNLOGGED, MODE_AUDIT, MODE_ENFORCE, SOL_TLS};

const PIN_DIR: &str = "/sys/fs/bpf/dirtywrap";
/// The program's maps, pinned under their names in lower case.
const MAPS: [&str; 3] = ["MODE", "ATTEMPTS", "EVENTS"];
/// Written by `run` once the self-test passes; read by `status`. In a pod,
/// /tmp is an emptyDir, so this lasts as long as the pod.
const VERIFIED: &str = "/tmp/dirtywrap-verified";
/// Written by `unload`, so that `run` does not install the block again if
/// its container restarts before the DaemonSet is deleted.
const UNLOADED: &str = "/tmp/dirtywrap-unloaded";
/// Repeated requests from one container are logged at most this often.
const QUIET: Duration = Duration::from_secs(60);

fn pin(name: &str) -> String {
    format!("{PIN_DIR}/{}", name.to_lowercase())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["run"] => run(false),
        ["run", "--audit"] => run(true),
        ["status"] => status(false),
        ["status", "--audit"] => status(true),
        ["scan"] => scan().map(|scan| println!("{}", scan.summary)),
        ["unload"] => unload(),
        _ => {
            eprintln!("usage: dirtywrap run [--audit] | status [--audit] | scan | unload");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(audit: bool) -> Result<()> {
    let _ = fs::remove_file(VERIFIED);
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!("dirtywrap {}, kernel {}", env!("CARGO_PKG_VERSION"), kernel.trim());

    if Path::new(UNLOADED).exists() {
        println!(
            "RESULT: NOT protected: `dirtywrap unload` removed the block in this pod, so it \
             is not installed again. Replace the pod to install it."
        );
        sleep_forever();
    }

    let mut ebpf = install(audit)?;
    if !self_test(&ebpf, audit)? {
        remove_block()?;
        println!(
            "RESULT: NOT protected: the block had no effect, so it was removed. \
             Is \"bpf\" listed in /sys/kernel/security/lsm?"
        );
        sleep_forever();
    }
    fs::write(VERIFIED, b"").with_context(|| format!("writing {VERIFIED}"))?;
    if audit {
        println!("RESULT: audit mode: kTLS requests are logged and allowed. NOT protected.");
    } else {
        println!("RESULT: protected: kTLS requests are refused for every process on this node");
    }

    match scan() {
        Ok(scan) => {
            println!("{}", scan.summary);
            if scan.live > 0 {
                let (is, keeps) = if scan.live == 1 { ("is", "keeps") } else { ("are", "keep") };
                println!(
                    "WARNING: {} set up before the block was installed {is} still open and \
                     {keeps} working. Restart what holds them ({}), or reboot the node.",
                    sockets(scan.live),
                    scan.holders.join(", ")
                );
            }
        }
        Err(e) => println!("Past kTLS use on this node: could not check: {e:#}"),
    }
    println!(
        "Logging kTLS requests; repeats from one container are summed up at most once a minute"
    );
    watch(&mut ebpf)
}

fn sleep_forever() -> ! {
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// Loads and attaches the program, then pins it and its maps over any pinned
/// copy. Each is pinned under a temporary name and renamed over the old pin:
/// replacing the link's pin detaches the old program, after the new one is
/// attached.
fn install(audit: bool) -> Result<Ebpf> {
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/dirtywrap"
    )))
    .context("loading the eBPF object")?;
    // Before attaching, so the program never runs in the other mode.
    Array::<_, u32>::try_from(ebpf.map_mut("MODE").context("MODE map missing")?)?
        .set(0, &if audit { MODE_AUDIT } else { MODE_ENFORCE }, 0)
        .context("setting the mode")?;

    let btf = Btf::from_sys_fs().context("reading the kernel's BTF")?;
    let prog: &mut Lsm = ebpf
        .program_mut("socket_setsockopt")
        .context("program missing from the object")?
        .try_into()?;
    prog.load("socket_setsockopt", &btf)
        .context("loading the program into the kernel")?;
    let link_id = prog.attach().context("attaching to the LSM hook")?;
    let link: FdLink = prog.take_link(link_id)?.into();

    fs::create_dir_all(PIN_DIR).with_context(|| format!("creating {PIN_DIR}"))?;
    for name in MAPS {
        let map = ebpf.map(name).with_context(|| format!("{name} map missing"))?;
        replace_pin(&pin(name), |tmp| Ok(map.pin(tmp)?))?;
    }
    replace_pin(&pin("link"), |tmp| Ok(link.pin(tmp).map(drop)?))?;
    // Anything else is left over: by an older version (0.1.0's "blocked"), or
    // by a loader that stopped between pinning and renaming.
    let ours: Vec<String> = MAPS.iter().chain(&["link"]).map(|n| n.to_lowercase()).collect();
    for entry in fs::read_dir(PIN_DIR)?.flatten() {
        if !ours.iter().any(|n| entry.file_name() == n.as_str()) {
            remove_if_exists(&entry.path().to_string_lossy())?;
        }
    }
    Ok(ebpf)
}

fn replace_pin(path: &str, pin: impl FnOnce(&str) -> Result<()>) -> Result<()> {
    // Unique to this process, so two loaders cannot mix their pins. Not
    // ".new": bpffs refuses names with dots.
    let tmp = format!("{path}_new_{}", std::process::id());
    remove_if_exists(&tmp)?;
    pin(&tmp).with_context(|| format!("pinning {tmp}"))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming {tmp} to {path}"))
}

fn remove_if_exists(path: &str) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {path}"))
        }
        _ => Ok(()),
    }
}

/// Makes a request the block sees: TCP_ULP with an empty name, which the
/// kernel refuses with EINVAL without looking for a ULP, and the block with
/// EPERM. Returns the error.
fn probe() -> Result<io::Error> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("probe socket");
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let empty = [0u8; 1];
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_ULP,
            empty.as_ptr().cast(),
            0,
        )
    };
    if rc == 0 {
        bail!("probe: setsockopt(TCP_ULP) with an empty name succeeded");
    }
    Ok(io::Error::last_os_error())
}

/// Passes if the program counted a probe and, unless in audit mode, refused
/// it with EPERM.
fn self_test(ebpf: &Ebpf, audit: bool) -> Result<bool> {
    let attempts = || -> Result<u64> {
        let map = ebpf.map("ATTEMPTS").context("ATTEMPTS map missing")?;
        Ok(PerCpuArray::<_, u64>::try_from(map)?.get(&COUNT_REQUESTS, 0)?.iter().sum())
    };
    let before = attempts()?;
    let err = probe()?;
    let counted = attempts()? > before;
    let expected = if audit { libc::EINVAL } else { libc::EPERM };
    match err.raw_os_error() {
        Some(e) if e == expected && counted => Ok(true),
        Some(libc::EINVAL) if !counted => Ok(false),
        _ => bail!("self-test: unexpected setsockopt error ({err}), counted: {counted}"),
    }
}

/// One container (or host cgroup) that made kTLS requests.
struct Source {
    label: String,
    verb: &'static str,
    logged: Instant,
    more: u64,
}

/// Logs each kTLS request with the pod and container that made it. After a
/// line for a container, further requests from it within QUIET are counted
/// and reported in one line.
fn watch(ebpf: &mut Ebpf) -> Result<()> {
    let events = ebpf.take_map("EVENTS").context("EVENTS map missing")?;
    let mut events = RingBuf::try_from(events)?;
    let me = std::process::id();
    let mut sources: HashMap<u64, Source> = HashMap::new();
    let unlogged = |ebpf: &Ebpf| -> Option<u64> {
        let map = PerCpuArray::<_, u64>::try_from(ebpf.map("ATTEMPTS")?).ok()?;
        Some(map.get(&COUNT_UNLOGGED, 0).ok()?.iter().sum())
    };
    let mut unlogged_reported = unlogged(ebpf).unwrap_or(0);
    loop {
        while let Some(item) = events.next() {
            if item.len() < size_of::<Attempt>() {
                continue;
            }
            let a: Attempt = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            drop(item);
            if a.tgid == me {
                continue; // the self-test
            }
            let now = Instant::now();
            let first = !sources.contains_key(&a.cgroup_id);
            let source = sources.entry(a.cgroup_id).or_insert_with(|| Source {
                label: label_for_cgroup_id(a.cgroup_id),
                verb: if a.allowed != 0 { "ALLOWED" } else { "BLOCKED" },
                logged: now,
                more: 0,
            });
            if !first && now.duration_since(source.logged) < QUIET {
                source.more += 1;
                continue;
            }
            report_more(source);
            let comm = a.comm.split(|&b| b == 0).next().unwrap_or_default();
            println!(
                "{}  {}  process={} pid={} uid={} option={}",
                source.verb,
                source.label,
                // Set by the process itself: escaped, so it cannot forge lines.
                String::from_utf8_lossy(comm).escape_debug(),
                a.tgid,
                a.uid,
                if a.level == SOL_TLS as u32 { "SOL_TLS" } else { "TCP_ULP" },
            );
            source.logged = now;
        }

        let now = Instant::now();
        for source in sources.values_mut() {
            if now.duration_since(source.logged) >= QUIET {
                report_more(source);
            }
        }
        sources.retain(|_, s| now.duration_since(s.logged) < 10 * QUIET);
        if let Some(total) = unlogged(ebpf).filter(|&t| t > unlogged_reported) {
            println!(
                "WARNING: {} kTLS requests were not logged, as the event buffer was full",
                total - unlogged_reported
            );
            unlogged_reported = total;
        }

        // Sleep until the next request, so its cgroup is looked up while the
        // container that made it most likely still exists, or until the next
        // summary is due.
        let mut fd = libc::pollfd {
            fd: events.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut fd, 1, 10_000) };
    }
}

fn report_more(source: &mut Source) {
    if source.more > 0 {
        let s = if source.more == 1 { "" } else { "s" };
        println!(
            "{}  {}  {} more request{s} in the last minute",
            source.verb, source.label, source.more
        );
        source.more = 0;
        source.logged = Instant::now();
    }
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| default.into(), PathBuf::from)
}

/// Names the pod and container, or the host cgroup, of a cgroup ID.
fn label_for_cgroup_id(id: u64) -> String {
    let root = env_path("CGROUP_ROOT", "/sys/fs/cgroup");
    match cgroup_path(&root, id) {
        Some(path) => label_for_cgroup(&path, true),
        None => format!("cgroup-id={id} (not found)"),
    }
}

/// Finds the cgroup whose directory has inode number `id`, which on cgroup v2
/// is the cgroup ID, and returns its path relative to `root`.
/// Stays on root's filesystem: on cgroup v1 hosts, /sys/fs/cgroup holds other
/// filesystems whose inode numbers mean nothing here.
fn cgroup_path(root: &Path, id: u64) -> Option<String> {
    let dev = fs::metadata(root).ok()?.dev();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(meta) = fs::metadata(&dir) else { continue };
        if meta.dev() != dev {
            continue;
        }
        if meta.ino() == id {
            return Some(format!("/{}", dir.strip_prefix(root).ok()?.display()));
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            dirs.extend(
                entries
                    .flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .map(|e| e.path()),
            );
        }
    }
    None
}

/// "pod=<namespace>/<pod> container=<name>" for a pod's cgroup, from the
/// kubelet's log file names, or the pod UID and container ID when those are
/// missing. "host cgroup=<path>" for anything else.
fn label_for_cgroup(cgroup: &str, with_container: bool) -> String {
    let (pod_uid, container_id) = pod_ids(cgroup);
    let Some(pod_uid) = pod_uid else {
        let path: String = cgroup
            .split('/')
            .filter(|p| !p.is_empty() && *p != "..")
            .map(|p| format!("/{p}"))
            .collect();
        return format!("host cgroup={}", if path.is_empty() { "/" } else { &path });
    };
    let pod = find_log_name(&env_path("POD_LOGS", "/var/log/pods"), &format!("_{pod_uid}"))
        .and_then(|name| {
            let mut parts = name.split('_');
            Some(format!("pod={}/{}", parts.next()?, parts.next()?))
        })
        .unwrap_or_else(|| format!("pod-uid={pod_uid}"));
    let container_id = match container_id {
        Some(id) if with_container => id,
        _ => return pod,
    };
    let suffix = format!("-{container_id}.log");
    let dir = env_path("CONTAINER_LOGS", "/var/log/containers");
    let find = || {
        let name = find_log_name(&dir, &suffix)?;
        Some(name.strip_suffix(&suffix)?.rsplit('_').next()?.to_string())
    };
    // The kubelet links a container's log just after starting it, so a request
    // the container makes at once can come first: give it half a second.
    let mut name = find();
    for _ in 0..10 {
        if name.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
        name = find();
    }
    match name {
        Some(name) => format!("{pod} container={name}"),
        None => format!("{pod} container-id={}", &container_id[..12]),
    }
}

/// The pod UID and container ID in a kubelet cgroup path, for either cgroup
/// driver:
///   systemd:  .../kubepods-burstable-pod<UID, _ for ->.slice/cri-containerd-<ID>.scope
///   cgroupfs: .../kubepods/burstable/pod<UID>/<ID>
/// Takes the first pod cgroup under kubepods, and the container from the
/// cgroup right below it: deeper cgroups belong to whatever runs inside the
/// container, which could name them after another pod.
fn pod_ids(cgroup: &str) -> (Option<String>, Option<String>) {
    let parts: Vec<&str> = cgroup.split('/').collect();
    let Some(start) = parts.iter().position(|p| p.starts_with("kubepods")) else {
        return (None, None);
    };
    for (i, part) in parts.iter().enumerate().skip(start) {
        let slice = part.trim_end_matches(".slice");
        let Some(at) = slice.rfind("pod") else { continue };
        let uid = slice[at + 3..].replace('_', "-");
        // A UUID, or 32 hex digits for a static pod.
        let dashes = uid.matches('-').count();
        if !((uid.len() == 36 && dashes == 4) || (uid.len() == 32 && dashes == 0))
            || !uid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            continue;
        }
        let container_id = parts.get(i + 1).and_then(|part| {
            let id = part.trim_end_matches(".scope");
            let id = id.rsplit('-').next().unwrap_or(id);
            (id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit())).then(|| id.to_string())
        });
        return (Some(uid), container_id);
    }
    (None, None)
}

fn find_log_name(dir: &Path, suffix: &str) -> Option<String> {
    fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|name| name.ends_with(suffix))
}

/// Reports which network namespaces have used kTLS, from the counters the tls
/// module keeps for each: sockets set up since the namespace was created (or
/// the module loaded), and sockets using it now. Each pod has its own network
/// namespace; the host's is shared with hostNetwork pods.
struct Scan {
    summary: String,
    /// kTLS sockets open now, and the namespaces that hold them.
    live: u64,
    holders: Vec<String>,
}

fn sockets(n: u64) -> String {
    format!("{n} kTLS socket{}", if n == 1 { "" } else { "s" })
}

fn scan() -> Result<Scan> {
    const TOTAL: [&str; 4] = ["TlsTxSw", "TlsRxSw", "TlsTxDevice", "TlsRxDevice"];
    const NOW: [&str; 4] = ["TlsCurrTxSw", "TlsCurrRxSw", "TlsCurrTxDevice", "TlsCurrRxDevice"];

    let host_ns = fs::read_link("/proc/1/ns/net").context("reading /proc/1/ns/net")?;
    if !Path::new("/proc/1/net/tls_stat").exists() {
        return Ok(Scan {
            summary: "Past kTLS use on this node: none now: the tls module is not loaded".into(),
            live: 0,
            holders: Vec::new(),
        });
    }
    let mut pids: Vec<u32> = fs::read_dir("/proc")?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    // Oldest first: the host's init, then each pod's sandbox ("pause") process.
    pids.sort_unstable();

    let (mut seen, mut used, mut live, mut holders) = (HashSet::new(), Vec::new(), 0, Vec::new());
    for pid in pids {
        let Ok(ns) = fs::read_link(format!("/proc/{pid}/ns/net")) else {
            continue;
        };
        if seen.contains(&ns) {
            continue;
        }
        // If this process has just exited, the next one in the namespace is read.
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/net/tls_stat")) else {
            continue;
        };
        seen.insert(ns.clone());
        let sum = |names: &[&str]| -> u64 {
            stat.lines()
                .filter_map(|l| l.split_once(char::is_whitespace))
                .filter(|(name, _)| names.contains(name))
                .filter_map(|(_, value)| value.trim().parse::<u64>().ok())
                .sum()
        };
        let (total, now) = (sum(&TOTAL), sum(&NOW));
        live += now;
        if total + now == 0 {
            continue;
        }
        let who = if ns == host_ns {
            "host (the node's own processes and hostNetwork pods)".to_string()
        } else {
            let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
            let path = cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("?");
            label_for_cgroup(path, false)
        };
        used.push(format!("  {who}: {} set up so far, {now} open now", sockets(total)));
        if now > 0 {
            holders.push(who);
        }
    }
    let checked = format!(
        "the host's and {} other network namespaces",
        seen.len().saturating_sub(1)
    );
    let summary = if used.is_empty() {
        format!("Past kTLS use on this node: none (checked {checked})")
    } else {
        format!(
            "Past kTLS use on this node (checked {checked}):\n{}",
            used.join("\n")
        )
    };
    Ok(Scan { summary, live, holders })
}

fn status(audit: bool) -> Result<()> {
    PinnedLink::from_pin(pin("link")).context("the block is not loaded")?;
    if !Path::new(VERIFIED).exists() {
        bail!("the block is loaded, but `dirtywrap run` has not verified it here");
    }
    let open = |name: &str| MapData::from_pin(pin(name)).with_context(|| format!("opening {name}"));
    let mode = Array::<_, u32>::try_from(Map::Array(open("MODE")?))?.get(&0, 0)?;
    let attempts: u64 = PerCpuArray::<_, u64>::try_from(Map::PerCpuArray(open("ATTEMPTS")?))?
        .get(&COUNT_REQUESTS, 0)?
        .iter()
        .sum();
    let expected = if audit { MODE_AUDIT } else { MODE_ENFORCE };
    if mode != expected {
        bail!(
            "the block is in {} mode, but this probe expects {} mode",
            mode_name(mode),
            mode_name(expected)
        );
    }
    let (mode, done) = match mode {
        MODE_AUDIT => ("audit mode, NOT protected", "logged"),
        MODE_ENFORCE => ("protected", "refused"),
        other => return Err(anyhow!("unknown mode {other}")),
    };
    println!("{mode}: {attempts} kTLS requests {done} since the block was installed, self-test included");
    Ok(())
}

fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_AUDIT => "audit",
        MODE_ENFORCE => "enforce",
        _ => "unknown",
    }
}

fn unload() -> Result<()> {
    // Best effort: outside a pod, /tmp may not be writable or may be shared.
    let _ = fs::write(UNLOADED, b"");
    remove_block()?;
    // The kernel detaches the program shortly after the last reference goes,
    // which on some kernels takes a moment.
    for _ in 0..50 {
        if probe()?.raw_os_error() != Some(libc::EPERM) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    println!(
        "WARNING: kTLS requests are still refused 5 seconds later: another copy of the \
         program is still attached (see `bpftool link show`)"
    );
    Ok(())
}

fn remove_block() -> Result<()> {
    let _ = fs::remove_file(VERIFIED);
    // The link first: removing its pin detaches the program.
    remove_if_exists(&pin("link"))?;
    match fs::remove_dir_all(PIN_DIR) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("removing {PIN_DIR}"));
        }
        _ => {}
    }
    println!("Removed the block from {PIN_DIR}");
    Ok(())
}
