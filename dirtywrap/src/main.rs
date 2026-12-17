// SPDX-License-Identifier: MIT
//! Loads the Dirty Wrap (CVE-2026-145930) block, pins it in /sys/fs/bpf so it
//! outlives this process, checks that it works, and logs kTLS requests.
//!
//!   dirtywrap run [--audit] [--allow-host-root]
//!                            install the block, self-test, report past kTLS
//!                            use, then log kTLS requests until stopped. With
//!                            --audit, requests are logged but not refused.
//!                            With --allow-host-root, or ALLOW_HOST_ROOT=true,
//!                            processes with every capability in the host's
//!                            user namespace may set up kTLS, as tlshd does for
//!                            NFS and NVMe/TCP over TLS.
//!   dirtywrap status [--audit]
//!                            exit 0 only if the block is pinned, `run` in this
//!                            container verified it, it is in the given mode,
//!                            and in enforce mode no kTLS keys installed
//!                            before it are still in use (for a readiness probe)
//!   dirtywrap scan           report the network namespaces that used kTLS
//!   dirtywrap unload         remove the block, and, in a pod (POD_UID set),
//!                            stop `run` from installing it again in this pod
//!
//! The block stays when this process or its pod stops: only `unload` or a
//! reboot removes it. `run` replaces a pinned copy with its own: it attaches
//! and tests the new one first, and replaces the old one only if the test
//! passes, so the node is never unprotected.
//!
//! Host paths, as mounted in the container:
//!   CGROUP_ROOT     the host's /sys/fs/cgroup (default /sys/fs/cgroup). On
//!                   cgroup v2, finds a request's cgroup, and so its pod, from
//!                   its cgroup ID; on cgroup v1, /proc/<pid>/cgroup is used
//!   POD_LOGS        the kubelet's pod log directories, named
//!                   <namespace>_<pod>_<pod UID> (default /var/log/pods)
//!   CONTAINER_LOGS  the kubelet's container log links, named
//!                   <pod>_<namespace>_<container>-<container ID>.log
//!                   (default /var/log/containers)
//! And from the pod, through the Downward API:
//!   ALLOW_HOST_ROOT "true" for --allow-host-root
//!   POD_UID         the pod's UID, which `unload` records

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

mod kernel_btf;

use anyhow::{Context, Result, anyhow, bail};
use aya::{
    Btf, Ebpf,
    maps::{Array, HashMap as BpfHashMap, Map, MapData, PerCpuArray, RingBuf},
    programs::{
        Lsm,
        links::{FdLink, PinnedLink},
    },
};
use dirtywrap_common::{
    Attempt, COUNT_HOST_ROOT, COUNT_REQUESTS, COUNT_UNLOGGED, MODE_AUDIT, MODE_ENFORCE,
    OPT_ALL_CAPS, OPT_CRED_CAP_EFFECTIVE, OPT_CRED_USER_NS, OPT_HOST_ROOT, OPT_SOCKET_SK,
    OPT_TASK_CRED, OPT_USER_NS_LEVEL, OPTIONS, SOL_TLS, VERDICT_AUDIT, VERDICT_HOST_ROOT,
};
use kernel_btf::KernelBtf;

const PIN_DIR: &str = "/sys/fs/bpf/dirtywrap";
/// The program's maps, pinned under their names in lower case.
const MAPS: [&str; 5] = ["MODE", "OPTIONS", "ATTEMPTS", "EVENTS", "HOST_ROOT_KEYS"];
/// Written by `run` once the self-test passes; read by `status`. In a pod,
/// /tmp is an emptyDir, so this lasts as long as the pod.
const VERIFIED: &str = "/tmp/dirtywrap-verified";
/// Written by `unload` in a pod, with the pod's UID, so that `run` does not
/// install the block again if its container restarts before the DaemonSet is
/// deleted.
const UNLOADED: &str = "/tmp/dirtywrap-unloaded";
/// Repeated requests from one container are logged at most this often.
const QUIET: Duration = Duration::from_secs(60);

fn pin(name: &str) -> String {
    format!("{PIN_DIR}/{}", name.to_lowercase())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (audit, host_root) = (args.contains(&"--audit"), args.contains(&"--allow-host-root"));
    let flags = args.iter().skip(1).filter(|a| **a != "--audit" && **a != "--allow-host-root");
    let result = match (args.first().copied(), flags.count()) {
        (Some("run"), 0) => allow_host_root(host_root).and_then(|host_root| run(audit, host_root)),
        (Some("status"), 0) if !host_root => status(audit),
        (Some("scan"), 0) if !audit && !host_root => scan().map(|scan| println!("{}", scan.summary)),
        (Some("unload"), 0) if !audit && !host_root => unload(),
        _ => {
            eprintln!(
                "usage: dirtywrap run [--audit] [--allow-host-root] | status [--audit] | scan | unload"
            );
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

/// --allow-host-root, or ALLOW_HOST_ROOT, which a DaemonSet sets from a pod
/// label so that the label shows where it is on.
fn allow_host_root(flag: bool) -> Result<bool> {
    match std::env::var("ALLOW_HOST_ROOT").unwrap_or_default().as_str() {
        "true" => Ok(true),
        "" | "false" => Ok(flag),
        other => bail!("ALLOW_HOST_ROOT is {other:?}: it has to be \"true\" or \"false\""),
    }
}

fn pod_uid() -> Option<String> {
    std::env::var("POD_UID").ok().filter(|uid| !uid.is_empty())
}

fn run(audit: bool, host_root: bool) -> Result<()> {
    let _ = fs::remove_file(VERIFIED);
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!("dirtywrap {}, kernel {}", env!("CARGO_PKG_VERSION"), kernel.trim());

    if pod_uid().is_some_and(|uid| fs::read_to_string(UNLOADED).is_ok_and(|m| m == uid)) {
        println!(
            "RESULT: NOT protected: `dirtywrap unload` removed the block in this pod, so it \
             is not installed again. Replace the pod to install it."
        );
        sleep_forever();
    }

    // Tested before it replaces a pinned block, so a version that does not work
    // leaves the working one in place. The kernel runs the newest program on a
    // hook first, and stops at the first one that refuses.
    let replacing = Path::new(&pin("link")).exists();
    let options = match host_root.then(host_root_options) {
        Some(Err(e)) => {
            println!(
                "WARNING: host root cannot be let through, so it is refused like every \
                 other process: {e:#}"
            );
            None
        }
        other => other.transpose()?,
    };
    let (mut ebpf, links) = load(audit, options.as_ref())?;
    let shadowed = match self_test(&ebpf, audit, replacing)? {
        Test::Works => false,
        Test::Shadowed => true,
        Test::NoEffect => {
            drop(links);
            return no_effect();
        }
    };
    pin_block(&mut ebpf, links, options.is_some())?;
    if shadowed {
        // Only if the old block ran first: test again once it has gone, which
        // takes a moment after its pin is replaced.
        let mut result = Test::Shadowed;
        for _ in 0..50 {
            result = self_test(&ebpf, audit, true)?;
            if !matches!(result, Test::Shadowed) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        match result {
            Test::Works => {}
            Test::NoEffect => return no_effect(),
            Test::Shadowed => bail!(
                "self-test: another copy of the block is still attached and runs first \
                 (see `bpftool link show`)"
            ),
        }
    }
    let host_root = options.is_some() && host_root_works(&mut ebpf)?;
    fs::write(VERIFIED, b"").with_context(|| format!("writing {VERIFIED}"))?;

    let scan = scan();
    let exempt = host_root_keys();
    let in_use = scan.as_ref().map_or(0, |s| s.in_use.saturating_sub(exempt));
    let refused = if host_root {
        "kTLS requests are refused for every process on this node but host root \
         (allow-host-root: processes with every capability on the host)"
    } else {
        "kTLS requests are refused for every process on this node"
    };
    if audit {
        println!("RESULT: audit mode: kTLS requests are logged and allowed. NOT protected.");
    } else if in_use > 0 {
        println!(
            "RESULT: partly protected: {refused}, but kTLS set up before the block keeps \
             working (see the WARNING)"
        );
    } else {
        println!("RESULT: protected: {refused}");
    }
    match &scan {
        Ok(scan) => {
            println!("{}", scan.summary);
            if exempt > 0 {
                println!("  ({} in use now came from host root, which is allowed)", keys(exempt));
            }
            if !audit && in_use > 0 {
                let (is, it) = if in_use == 1 { ("is", "it") } else { ("are", "them") };
                println!(
                    "WARNING: {} installed before the block {is} still in use, so kTLS keeps \
                     working on {} sockets, and this pod stays NotReady until they are \
                     closed. Restart what holds {it}, or reboot the node. In use in: {}",
                    keys(in_use),
                    if in_use == 1 { "its" } else { "their" },
                    scan.holders.join("; ")
                );
            }
        }
        Err(e) => println!("Past kTLS use on this node: could not check: {e:#}"),
    }
    println!(
        "Logging kTLS requests; repeats from one container are summed up once a minute"
    );
    watch(&mut ebpf, !audit && in_use > 0)
}

/// Struct offsets and settings for the host root exemption.
fn host_root_options() -> Result<[u64; OPTIONS as usize]> {
    let btf = KernelBtf::from_sys_fs()?;
    let last: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .context("reading /proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse()
        .context("parsing /proc/sys/kernel/cap_last_cap")?;
    let mut options = [0; OPTIONS as usize];
    options[OPT_HOST_ROOT as usize] = 1;
    options[OPT_ALL_CAPS as usize] = u64::MAX >> (63 - last.min(63));
    options[OPT_TASK_CRED as usize] = btf.offset("task_struct", "cred")?;
    options[OPT_CRED_USER_NS as usize] = btf.offset("cred", "user_ns")?;
    options[OPT_CRED_CAP_EFFECTIVE as usize] = btf.offset("cred", "cap_effective")?;
    options[OPT_USER_NS_LEVEL as usize] = btf.offset("user_namespace", "level")?;
    options[OPT_SOCKET_SK as usize] = btf.offset("socket", "sk")?;
    Ok(options)
}

fn counter(ebpf: &Ebpf, index: u32) -> Result<u64> {
    let map = ebpf.map("ATTEMPTS").context("ATTEMPTS map missing")?;
    Ok(PerCpuArray::<_, u64>::try_from(map)?.get(&index, 0)?.iter().sum())
}

/// Tests the exemption with a request from this process, which has every
/// capability: the program has to let it through as host root. Until it has
/// gone, a block this one replaced may still refuse it. If the test fails,
/// turns the exemption off, so that status shows it is off.
fn host_root_works(ebpf: &mut Ebpf) -> Result<bool> {
    for _ in 0..50 {
        let before = counter(ebpf, COUNT_HOST_ROOT)?;
        let err = probe_here()?;
        match (counter(ebpf, COUNT_HOST_ROOT)? > before, err.raw_os_error()) {
            (true, Some(libc::EINVAL)) => return Ok(true),
            (true, Some(libc::EPERM)) => thread::sleep(Duration::from_millis(100)),
            _ => break,
        }
    }
    println!(
        "WARNING: allow-host-root is on, but this loader, which has every capability, was not \
         let through, so host root is refused like every other process"
    );
    Array::<_, u64>::try_from(ebpf.map_mut("OPTIONS").context("OPTIONS map missing")?)?
        .set(OPT_HOST_ROOT, &0, 0)
        .context("turning the exemption off")?;
    Ok(false)
}

/// Removes a block that does not work, says so, and waits.
fn no_effect<T>() -> Result<T> {
    remove_block()?;
    println!(
        "RESULT: NOT protected: the block had no effect, so it was not installed. \
         Is \"bpf\" listed in /sys/kernel/security/lsm?"
    );
    sleep_forever()
}

fn sleep_forever() -> ! {
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// Loads the program and attaches it, next to any pinned copy; with the host
/// root exemption (`options`), also the program that forgets freed sockets.
/// Returns the links with the names to pin them under.
fn load(audit: bool, options: Option<&[u64; OPTIONS as usize]>) -> Result<(Ebpf, Vec<(&'static str, FdLink)>)> {
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/dirtywrap"
    )))
    .context("loading the eBPF object")?;
    // Before attaching, so the program never runs with other settings.
    Array::<_, u32>::try_from(ebpf.map_mut("MODE").context("MODE map missing")?)?
        .set(0, &if audit { MODE_AUDIT } else { MODE_ENFORCE }, 0)
        .context("setting the mode")?;
    if let Some(options) = options {
        let mut map = Array::<_, u64>::try_from(ebpf.map_mut("OPTIONS").context("OPTIONS map missing")?)?;
        for (index, value) in (0..).zip(options) {
            map.set(index, value, 0).context("setting the options")?;
        }
    }

    let btf = Btf::from_sys_fs().context("reading the kernel's BTF")?;
    let mut links = vec![("link", attach(&mut ebpf, &btf, "socket_setsockopt")?)];
    if options.is_some() {
        links.push(("link_sk_free", attach(&mut ebpf, &btf, "sk_free_security")?));
    }
    Ok((ebpf, links))
}

fn attach(ebpf: &mut Ebpf, btf: &Btf, hook: &str) -> Result<FdLink> {
    let prog: &mut Lsm = ebpf
        .program_mut(hook)
        .with_context(|| format!("program {hook} missing from the object"))?
        .try_into()?;
    prog.load(hook, btf)
        .with_context(|| format!("loading the {hook} program into the kernel"))?;
    let link_id = prog.attach().with_context(|| format!("attaching to the {hook} LSM hook"))?;
    Ok(prog.take_link(link_id)?.into())
}

/// Pins the programs and their maps over any pinned copy. Each is pinned under
/// a temporary name and renamed over the old pin: replacing a link's pin
/// detaches the old program. With the exemption, first carries the old
/// block's host root keys over, so they are not taken for kTLS set up before
/// the block.
fn pin_block(ebpf: &mut Ebpf, links: Vec<(&'static str, FdLink)>, host_root: bool) -> Result<()> {
    fs::create_dir_all(PIN_DIR).with_context(|| format!("creating {PIN_DIR}"))?;
    if host_root {
        let old = MapData::from_pin(pin("HOST_ROOT_KEYS"))
            .ok()
            .and_then(|map| BpfHashMap::<_, u64, u32>::try_from(Map::HashMap(map)).ok());
        if let Some(old) = old {
            let mut new = BpfHashMap::<_, u64, u32>::try_from(
                ebpf.map_mut("HOST_ROOT_KEYS").context("HOST_ROOT_KEYS map missing")?,
            )?;
            for (sk, keys) in old.iter().flatten() {
                let _ = new.insert(&sk, &keys, 0);
            }
        }
    }
    for name in MAPS {
        let map = ebpf.map(name).with_context(|| format!("{name} map missing"))?;
        replace_pin(&pin(name), |tmp| Ok(map.pin(tmp)?))?;
    }
    let mut ours: Vec<String> = MAPS.iter().map(|n| n.to_lowercase()).collect();
    for (name, link) in links {
        replace_pin(&pin(name), |tmp| Ok(link.pin(tmp).map(drop)?))?;
        ours.push(name.to_string());
    }
    // Anything else is left over: by an older version (0.1.0's "blocked"), by
    // a block with the exemption ("link_sk_free"), or by a loader that stopped
    // between pinning and renaming.
    for entry in fs::read_dir(PIN_DIR)?.flatten() {
        if !ours.iter().any(|n| entry.file_name() == n.as_str()) {
            remove_if_exists(&entry.path().to_string_lossy())?;
        }
    }
    Ok(())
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

/// Makes a request the block sees, from a thread without capabilities, so
/// that the host root exemption does not apply. Returns the error.
fn probe() -> Result<io::Error> {
    thread::scope(|scope| {
        scope
            .spawn(|| drop_capabilities().and_then(|()| probe_here()))
            .join()
            .map_err(|_| anyhow!("the probe thread panicked"))?
    })
}

/// Clears the calling thread's effective capabilities. The capset system
/// call changes only the calling thread, unlike the C library's wrappers.
fn drop_capabilities() -> Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut header = Header { version: 0x2008_0522, pid: 0 };
    let mut data = [Data::default(); 2];
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error()).context("capget");
    }
    for d in &mut data {
        d.effective = 0;
    }
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error()).context("capset");
    }
    Ok(())
}

/// Makes a request the block sees, from the calling thread: TCP_ULP with an
/// empty name, which the kernel refuses with EINVAL without looking for a
/// ULP, and the block with EPERM. Returns the error.
fn probe_here() -> Result<io::Error> {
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

enum Test {
    /// The new program saw the probe and, in enforce mode, it was refused.
    Works,
    /// The new program did not see the probe, and nothing refused it.
    NoEffect,
    /// Another copy of the block refused the probe before the new one saw it.
    Shadowed,
}

/// Probes the newly loaded program. With another copy of the block still
/// attached (`other`), a refusal may come from that one: in audit mode, that
/// is expected.
fn self_test(ebpf: &Ebpf, audit: bool, other: bool) -> Result<Test> {
    let before = counter(ebpf, COUNT_REQUESTS)?;
    let err = probe()?;
    let counted = counter(ebpf, COUNT_REQUESTS)? > before;
    Ok(match (err.raw_os_error(), counted) {
        (Some(libc::EPERM), true) if !audit || other => Test::Works,
        (Some(libc::EINVAL), true) if audit => Test::Works,
        (Some(libc::EPERM), false) if other => Test::Shadowed,
        (Some(libc::EINVAL), false) => Test::NoEffect,
        _ => bail!("self-test: unexpected setsockopt error ({err}), counted: {counted}"),
    })
}

/// Where requests come from: a cgroup ID (cgroup v2), a cgroup path from
/// /proc/<pid>/cgroup (cgroup v1), or a process that is gone (cgroup v1).
#[derive(PartialEq, Eq, Hash)]
enum Origin {
    Id(u64),
    Path(String),
    Gone,
}

/// One container (or host cgroup) that made kTLS requests with one outcome.
struct Source {
    label: String,
    verb: &'static str,
    logged: Instant,
    more: u64,
    /// The names of the processes that made the `more` requests, up to 4.
    names: Vec<String>,
}

/// Logs each kTLS request with the pod and container that made it. After a
/// line for a container, further requests from it within QUIET are counted
/// and reported in one line.
fn watch(ebpf: &mut Ebpf, mut in_use: bool) -> Result<()> {
    let events = ebpf.take_map("EVENTS").context("EVENTS map missing")?;
    let mut events = RingBuf::try_from(events)?;
    let me = std::process::id();
    // On cgroup v1, the cgroup ID the program records is the v2 root's for
    // every process, so the process's own cgroup paths are used instead.
    let cgroup_v2 = env_path("CGROUP_ROOT", "/sys/fs/cgroup").join("cgroup.controllers").exists();
    let mut sources: HashMap<(Origin, u32), Source> = HashMap::new();
    let mut checked = Instant::now();
    // This container's requests are not logged: `unload`'s probe can come
    // while the block is still attached. The cgroup is learnt from the
    // self-test's requests, which come first.
    let mut own_cgroup = None;
    let own_path = proc_cgroup(me);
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
                own_cgroup.get_or_insert(a.cgroup_id);
                continue; // the self-test
            }
            // Set by the process itself: escaped, so it cannot forge lines.
            let comm = a.comm.split(|&b| b == 0).next().unwrap_or_default();
            let comm = String::from_utf8_lossy(comm).escape_debug().to_string();
            let own = if cgroup_v2 {
                own_cgroup == Some(a.cgroup_id)
            } else {
                own_path.is_some() && proc_cgroup(a.tgid) == own_path
            };
            if own && comm == "dirtywrap" {
                continue;
            }
            let now = Instant::now();
            let origin = if cgroup_v2 {
                Origin::Id(a.cgroup_id)
            } else {
                proc_cgroup(a.tgid).map_or(Origin::Gone, Origin::Path)
            };
            let key = (origin, a.verdict);
            let first = !sources.contains_key(&key);
            let source = sources.entry(key).or_insert_with_key(|(origin, verdict)| Source {
                label: match origin {
                    Origin::Id(id) => label_for_cgroup_id(*id),
                    Origin::Path(path) => label_for_cgroup(path, true),
                    Origin::Gone => "unknown (the process exited before it was looked up)".into(),
                },
                verb: match *verdict {
                    VERDICT_AUDIT => "ALLOWED",
                    VERDICT_HOST_ROOT => "EXEMPT",
                    _ => "BLOCKED",
                },
                logged: now,
                more: 0,
                names: Vec::new(),
            });
            if !first && now.duration_since(source.logged) < QUIET {
                source.more += 1;
                if source.names.len() < 4 && !source.names.contains(&comm) {
                    source.names.push(comm);
                }
                continue;
            }
            report_more(source);
            println!(
                "{}  {}  process={} pid={} uid={} option={}",
                source.verb,
                source.label,
                comm,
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
        if in_use && now.duration_since(checked) >= QUIET {
            checked = now;
            if scan().is_ok_and(|s| s.in_use <= host_root_keys()) {
                println!(
                    "RESULT: protected: the kTLS keys installed before the block are no \
                     longer in use"
                );
                in_use = false;
            }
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
            "{}  {}  {} more request{s} in the last minute, from {}",
            source.verb,
            source.label,
            source.more,
            source.names.join(", ")
        );
        source.more = 0;
        source.names.clear();
        source.logged = Instant::now();
    }
}

fn requests(n: u64) -> String {
    format!("{n} kTLS request{}", if n == 1 { "" } else { "s" })
}

/// kTLS keys in use that host root installed, from the pinned block.
fn host_root_keys() -> u64 {
    MapData::from_pin(pin("HOST_ROOT_KEYS"))
        .ok()
        .and_then(|map| BpfHashMap::<_, u64, u32>::try_from(Map::HashMap(map)).ok())
        .map_or(0, |map| map.iter().flatten().map(|(_, keys)| u64::from(keys)).sum())
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| default.into(), PathBuf::from)
}

/// Names the pod and container, or the host cgroup, of a cgroup ID.
fn label_for_cgroup_id(id: u64) -> String {
    let root = env_path("CGROUP_ROOT", "/sys/fs/cgroup");
    match cgroup_path_by_handle(&root, id).or_else(|| cgroup_path(&root, id)) {
        Some(path) => label_for_cgroup(&path, true),
        None => format!("cgroup-id={id} (not found)"),
    }
}

/// Opens the cgroup with ID `id` and returns its path relative to `root`, the
/// cgroup v2 mount: since kernel 5.5, a cgroup's ID is also the file handle
/// of its directory.
fn cgroup_path_by_handle(root: &Path, id: u64) -> Option<String> {
    #[repr(C)]
    struct Handle {
        bytes: u32,
        kind: i32,
        id: u64,
    }
    const FILEID_KERNFS: i32 = 0xfe;
    let mount = fs::File::open(root).ok()?;
    let mut handle = Handle { bytes: 8, kind: FILEID_KERNFS, id };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mount.as_raw_fd(),
            &mut handle as *mut Handle,
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let path = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
    Some(format!("/{}", path.strip_prefix(root).ok()?.display()))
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
    let pod_logs = env_path("POD_LOGS", "/var/log/pods");
    let pod_dir = find_log_name(&pod_logs, &format!("_{pod_uid}"));
    let pod = pod_dir
        .as_deref()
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
    // The kubelet makes a log directory for each of the pod's containers before
    // starting it, so with only one, that is the container.
    let only = || {
        let dir = pod_logs.join(pod_dir.as_deref()?);
        let mut names = fs::read_dir(dir)
            .ok()?
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| e.file_name().into_string().ok());
        let name = names.next()?;
        names.next().is_none().then_some(name)
    };
    // The kubelet links a container's log just after starting it, so a request
    // the container makes at once can come first: give it half a second.
    let mut name = find().or_else(only);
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
///   systemd:  /kubepods.slice/kubepods-burstable.slice/
///             kubepods-burstable-pod<UID, _ for ->.slice/cri-containerd-<ID>.scope
///   cgroupfs: /kubepods/burstable/pod<UID>/<ID>
/// With the kubelet on the systemd driver and the runtime on cgroupfs, the
/// container's cgroup is "<pod slice>:cri-containerd:<ID>", read here as
/// "<pod slice>/cri-containerd-<ID>". kind puts all of it below
/// /kubelet.slice/kubelet-kubepods.slice or /kubelet/kubepods.
/// Seen from another cgroup namespace, the path starts with "..", and then may
/// start below kubepods. The path has to start with the kubelet's cgroups, so
/// that cgroups named like them deeper down, such as in a systemd user's
/// delegated subtree, do not count. Takes the first pod cgroup, and the
/// container from the cgroup right below it: deeper cgroups belong to whatever
/// runs inside the container, which could name them after another pod.
fn pod_ids(cgroup: &str) -> (Option<String>, Option<String>) {
    let parts: Vec<String> = cgroup
        .split('/')
        .filter(|p| !p.is_empty())
        .flat_map(|p| match p.splitn(3, ':').collect::<Vec<_>>()[..] {
            [slice, prefix, id] => vec![slice.to_string(), format!("{prefix}-{id}")],
            _ => vec![p.to_string()],
        })
        .collect();
    let start = parts.iter().position(|p| p != "..").unwrap_or(parts.len());
    match parts.get(start).map(String::as_str) {
        Some(p) if p.starts_with("kubepods") || p.starts_with("kubelet") => {}
        Some(p) if start > 0 && (p == "burstable" || p == "besteffort" || p.starts_with("pod")) => {}
        _ => return (None, None),
    }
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

/// A process's cgroup path, from /proc/<pid>/cgroup. None once the process is
/// exiting: on cgroup v1, its cgroups then read as "/".
fn proc_cgroup(pid: u32) -> Option<String> {
    const PF_EXITING: u64 = 0x4;
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    // Read after the cgroups, so these were read before it started exiting.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The fields after the process name, which may itself hold ")": state,
    // ppid, pgrp, session, tty_nr, tpgid, flags.
    let flags: u64 = stat.rsplit_once(')')?.1.split_whitespace().nth(6)?.parse().ok()?;
    if flags & PF_EXITING != 0 {
        return None;
    }
    pick_cgroup(&cgroup)
}

/// From /proc/<pid>/cgroup, which on cgroup v1 has a line per hierarchy: the
/// path that names a pod, else the cgroup v2 one unless it is the root (on
/// cgroup v1 hosts, the unused v2 hierarchy is listed as "0::/"), else
/// systemd's, else the first.
fn pick_cgroup(text: &str) -> Option<String> {
    let lines: Vec<(&str, &str)> = text
        .lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, ':');
            fields.next()?;
            Some((fields.next()?, fields.next()?))
        })
        .collect();
    lines
        .iter()
        .find(|(_, path)| pod_ids(path).0.is_some())
        .or_else(|| lines.iter().find(|(c, path)| c.is_empty() && *path != "/"))
        .or_else(|| lines.iter().find(|(c, _)| *c == "name=systemd"))
        .or(lines.first())
        .map(|(_, path)| path.to_string())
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
/// The counts are of keys: a socket has one for each direction it encrypts.
struct Scan {
    summary: String,
    /// kTLS keys in use now, and the namespaces that hold them.
    in_use: u64,
    holders: Vec<String>,
}

fn keys(n: u64) -> String {
    format!("{n} kTLS key{}", if n == 1 { "" } else { "s" })
}

fn scan() -> Result<Scan> {
    const TOTAL: [&str; 4] = ["TlsTxSw", "TlsRxSw", "TlsTxDevice", "TlsRxDevice"];
    const NOW: [&str; 4] = ["TlsCurrTxSw", "TlsCurrRxSw", "TlsCurrTxDevice", "TlsCurrRxDevice"];

    let host_ns = fs::read_link("/proc/1/ns/net").context("reading /proc/1/ns/net")?;
    if !Path::new("/proc/1/net/tls_stat").exists() {
        return Ok(Scan {
            summary: "Past kTLS use on this node: none now: the tls module is not loaded".into(),
            in_use: 0,
            holders: Vec::new(),
        });
    }
    let mut pids: Vec<u32> = fs::read_dir("/proc")?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    // Oldest first: the host's init, then each pod's sandbox ("pause") process.
    pids.sort_unstable();

    let (mut seen, mut used, mut in_use, mut holders) = (HashSet::new(), Vec::new(), 0, Vec::new());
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
        in_use += now;
        if total + now == 0 {
            continue;
        }
        let who = if ns == host_ns {
            "host (the node's own processes and hostNetwork pods)".to_string()
        } else {
            match proc_cgroup(pid) {
                Some(path) => label_for_cgroup(&path, false),
                None => format!("pid={pid} (cgroup unknown)"),
            }
        };
        used.push(format!("  {who}: {} installed so far, {now} in use now", keys(total)));
        if now > 0 {
            holders.push(who);
        }
    }
    let checked = match seen.len().saturating_sub(1) {
        0 => "the host's network namespace".to_string(),
        1 => "the host's and 1 other network namespace".to_string(),
        n => format!("the host's and {n} other network namespaces"),
    };
    let summary = if used.is_empty() {
        format!("Past kTLS use on this node: none (checked {checked})")
    } else {
        format!(
            "Past kTLS use on this node (checked {checked}):\n{}",
            used.join("\n")
        )
    };
    Ok(Scan { summary, in_use, holders })
}

fn status(audit: bool) -> Result<()> {
    PinnedLink::from_pin(pin("link")).context("the block is not loaded")?;
    if !Path::new(VERIFIED).exists() {
        bail!("the block is loaded, but `dirtywrap run` has not verified it here");
    }
    let open = |name: &str| MapData::from_pin(pin(name)).with_context(|| format!("opening {name}"));
    let mode = Array::<_, u32>::try_from(Map::Array(open("MODE")?))?.get(&0, 0)?;
    let counts = PerCpuArray::<_, u64>::try_from(Map::PerCpuArray(open("ATTEMPTS")?))?;
    let count = |index: u32| -> Result<u64> { Ok(counts.get(&index, 0)?.iter().sum()) };
    let (all, host_root) = (count(COUNT_REQUESTS)?, count(COUNT_HOST_ROOT)?);
    let exempting = Array::<_, u64>::try_from(Map::Array(open("OPTIONS")?))?.get(&OPT_HOST_ROOT, 0)? != 0;
    let expected = if audit { MODE_AUDIT } else { MODE_ENFORCE };
    if mode != expected {
        bail!(
            "the block is in {} mode, but this probe expects {} mode",
            mode_name(mode),
            mode_name(expected)
        );
    }
    if mode == MODE_ENFORCE {
        let scan = scan()?;
        let in_use = scan.in_use.saturating_sub(host_root_keys());
        if in_use > 0 {
            let (is, it) = if in_use == 1 { ("is", "it") } else { ("are", "them") };
            bail!(
                "partly protected: {} installed before the block {is} still in use. Restart \
                 what holds {it}, or reboot the node. In use in: {}",
                keys(in_use),
                scan.holders.join("; ")
            );
        }
    }
    let exempted = if exempting {
        format!(", and {} let through for host root,", requests(host_root))
    } else {
        String::new()
    };
    match mode {
        MODE_AUDIT => println!(
            "audit mode, NOT protected: {} logged since the block was installed, self-test \
             included",
            requests(all)
        ),
        MODE_ENFORCE => println!(
            "protected: {} refused{exempted} since the block was installed, self-test included",
            requests(all - host_root)
        ),
        other => bail!("unknown mode {other}"),
    }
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
    // Only in a pod, whose /tmp is its own: on a host, the marker would keep
    // `run` from ever installing the block again.
    if let Some(uid) = pod_uid() {
        fs::write(UNLOADED, uid).with_context(|| format!("writing {UNLOADED}"))?;
    }
    if !remove_block()? {
        println!("No block was installed in {PIN_DIR}");
    }
    // The kernel detaches the program shortly after the last reference goes,
    // which on some kernels takes a moment.
    for _ in 0..50 {
        if probe()?.raw_os_error() != Some(libc::EPERM) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!(
        "kTLS requests are still refused 5 seconds later: another copy of the program is \
         still attached (see `bpftool link show`)"
    )
}

/// Removes the pinned block, if any, and returns whether there was one.
fn remove_block() -> Result<bool> {
    let _ = fs::remove_file(VERIFIED);
    let existed = Path::new(PIN_DIR).exists();
    // The link first: removing its pin detaches the program.
    remove_if_exists(&pin("link"))?;
    match fs::remove_dir_all(PIN_DIR) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("removing {PIN_DIR}"));
        }
        _ => {}
    }
    if existed {
        println!("Removed the block from {PIN_DIR}");
    }
    Ok(existed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "0a1b2c3d-1111-2222-3333-444455556666";
    const CID: &str = "4f8e2d1c9b7a65f0e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a190";

    fn ids(path: &str) -> (Option<String>, Option<String>) {
        pod_ids(path)
    }

    #[test]
    fn systemd_driver() {
        let u = UID.replace('-', "_");
        let path = format!(
            "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{u}.slice/cri-containerd-{CID}.scope"
        );
        assert_eq!(ids(&path), (Some(UID.into()), Some(CID.into())));
        let guaranteed = format!("/kubepods.slice/kubepods-pod{u}.slice/cri-containerd-{CID}.scope");
        assert_eq!(ids(&guaranteed), (Some(UID.into()), Some(CID.into())));
    }

    #[test]
    fn cgroupfs_driver() {
        assert_eq!(ids(&format!("/kubepods/besteffort/pod{UID}/{CID}")), (Some(UID.into()), Some(CID.into())));
        assert_eq!(ids(&format!("/kubepods/pod{UID}/{CID}")), (Some(UID.into()), Some(CID.into())));
        assert_eq!(ids(&format!("/kubepods/burstable/pod{UID}")), (Some(UID.into()), None));
    }

    #[test]
    fn mixed_cgroup_drivers() {
        let u = UID.replace('-', "_");
        let path = format!("/kubepods-burstable-pod{u}.slice:cri-containerd:{CID}");
        assert_eq!(ids(&path), (Some(UID.into()), Some(CID.into())));
        let path = format!("/kubepods.slice/kubepods-pod{u}.slice:cri-containerd:{CID}");
        assert_eq!(ids(&path), (Some(UID.into()), Some(CID.into())));
    }

    #[test]
    fn kind() {
        let u = UID.replace('-', "_");
        let path = format!(
            "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/\
             kubelet-kubepods-besteffort-pod{u}.slice/cri-containerd-{CID}.scope"
        );
        assert_eq!(ids(&path), (Some(UID.into()), Some(CID.into())));
        assert_eq!(ids(&format!("/kubelet/kubepods/burstable/pod{UID}/{CID}")), (Some(UID.into()), Some(CID.into())));
    }

    #[test]
    fn static_pod() {
        let uid = "0123456789abcdef0123456789abcdef";
        assert_eq!(ids(&format!("/kubepods/burstable/pod{uid}/{CID}")), (Some(uid.into()), Some(CID.into())));
    }

    #[test]
    fn relative_to_another_cgroup_namespace() {
        let u = UID.replace('-', "_");
        let path = format!("/../../kubepods-besteffort-pod{u}.slice/cri-containerd-{CID}.scope");
        assert_eq!(ids(&path), (Some(UID.into()), Some(CID.into())));
        assert_eq!(ids(&format!("/../../pod{UID}/{CID}")), (Some(UID.into()), Some(CID.into())));
        assert_eq!(ids(&format!("/../../../besteffort/pod{UID}/{CID}")), (Some(UID.into()), Some(CID.into())));
    }

    #[test]
    fn nested_cgroups_do_not_name_another_pod() {
        let other = "99999999-8888-7777-6666-555555555555";
        let path = format!("/kubepods/burstable/pod{UID}/{CID}/kubepods/pod{other}/{CID}");
        assert_eq!(ids(&path), (Some(UID.into()), Some(CID.into())));
        // A container's own child cgroup is not the container.
        let path = format!("/kubepods/burstable/pod{UID}/init/{CID}");
        assert_eq!(ids(&path), (Some(UID.into()), None));
    }

    #[test]
    fn not_a_pod() {
        let u = UID.replace('-', "_");
        for path in [
            "/".to_string(),
            "/system.slice/containerd.service".into(),
            "/../../../system.slice/kubelet.service".into(),
            format!("/user.slice/user-1000.slice/user@1000.service/kubepods-burstable-pod{u}.slice/x"),
            format!("/../../../user.slice/kubepods-pod{u}.slice/cri-containerd-{CID}.scope"),
            "/kubepods/burstable/podnot-a-uid".into(),
        ] {
            assert_eq!(ids(&path), (None, None), "{path}");
        }
    }

    #[test]
    fn host_labels() {
        assert_eq!(label_for_cgroup("/system.slice/nginx.service", true), "host cgroup=/system.slice/nginx.service");
        assert_eq!(label_for_cgroup("/../../system.slice/x.service", true), "host cgroup=/system.slice/x.service");
        assert_eq!(label_for_cgroup("/", true), "host cgroup=/");
    }

    #[test]
    fn picks_the_pod_cgroup_on_cgroup_v1() {
        let v1 = format!(
            "12:pids:/kubepods/burstable/pod{UID}/{CID}\n\
             11:cpu,cpuacct:/kubepods/burstable/pod{UID}/{CID}\n\
             1:name=systemd:/kubepods/burstable/pod{UID}/{CID}\n"
        );
        assert_eq!(pick_cgroup(&v1), Some(format!("/kubepods/burstable/pod{UID}/{CID}")));
        let host = "12:pids:/system.slice/sshd.service\n1:name=systemd:/system.slice/sshd.service\n";
        assert_eq!(pick_cgroup(host), Some("/system.slice/sshd.service".into()));
        let legacy = "12:pids:/system.slice/a.service\n1:name=systemd:/system.slice/a.service\n0::/\n";
        assert_eq!(pick_cgroup(legacy), Some("/system.slice/a.service".into()));
        assert_eq!(pick_cgroup("0::/\n"), Some("/".into()));
        let hybrid = "1:name=systemd:/user.slice\n0::/user.slice/user-0.slice/session-1.scope\n";
        assert_eq!(pick_cgroup(hybrid), Some("/user.slice/user-0.slice/session-1.scope".into()));
        assert_eq!(pick_cgroup("0::/system.slice/a:b.service\n"), Some("/system.slice/a:b.service".into()));
        assert_eq!(pick_cgroup(""), None);
    }
}
