// SPDX-License-Identifier: MIT
//! Loads the Dirty Wrap (CVE-2026-145930) block, pins it in /sys/fs/bpf so it
//! outlives this process, checks that it works, and logs refused attempts.
//!
//!   dirtywrap run      load the block (or reuse a pinned one), self-test, then
//!                      log every refused attempt until stopped
//!   dirtywrap status   exit 0 only if the block is pinned and `run` in this
//!                      container verified it (for a readiness probe)
//!   dirtywrap unload   remove the block
//!
//! The block stays when this process or its pod stops: only `unload` or a
//! reboot removes it. A new version replaces a pinned one only after `unload`.
//!
//! CGROUP_ROOT names the host's cgroup v2 mount, used to turn the cgroup ID of
//! a refused process into a path that identifies its pod (default
//! /sys/fs/cgroup; in a container, mount the host's there or elsewhere).

use std::{
    fs, io,
    net::TcpListener,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    process::ExitCode,
    thread,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use aya::{
    maps::{Map, MapData, PerCpuArray, RingBuf},
    programs::{
        links::{FdLink, PinnedLink},
        Lsm,
    },
    Btf, Ebpf,
};
use dirtywrap_common::Blocked;

const PIN_DIR: &str = "/sys/fs/bpf/dirtywrap";
/// Written by `run` once the self-test passes; read by `status`.
const VERIFIED: &str = "/tmp/dirtywrap-verified";

fn pin(name: &str) -> String {
    format!("{PIN_DIR}/{name}")
}

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("run") => run(),
        Some("status") => status(),
        Some("unload") => unload(),
        _ => {
            eprintln!("usage: dirtywrap run|status|unload");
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

fn run() -> Result<()> {
    let _ = fs::remove_file(VERIFIED);
    if load()? {
        println!("Loaded the block and pinned it at {PIN_DIR}");
    } else {
        println!("Reusing the block already pinned at {PIN_DIR}");
    }

    if self_test()? {
        fs::write(VERIFIED, b"").with_context(|| format!("writing {VERIFIED}"))?;
        println!("RESULT: protected: setsockopt(TCP_ULP) is refused on this node");
    } else {
        unload()?;
        println!(
            "RESULT: NOT protected: the block had no effect, so it was removed. \
             Is \"bpf\" listed in /sys/kernel/security/lsm?"
        );
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
    watch()
}

/// Loads, attaches and pins the program and its maps, unless a pinned copy
/// exists. Returns whether it loaded a new copy.
fn load() -> Result<bool> {
    if Path::new(&pin("link")).exists() {
        return Ok(false);
    }
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/dirtywrap"
    )))
    .context("loading the eBPF object")?;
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
    for name in ["BLOCKED", "EVENTS"] {
        ebpf.map(name)
            .with_context(|| format!("map {name} missing"))?
            .pin(pin(&name.to_lowercase()))
            .with_context(|| format!("pinning map {name}"))?;
    }
    // Pinned last: the link's pin is what marks the block as loaded, and it
    // keeps the program attached after this process exits.
    link.pin(pin("link")).context("pinning the link")?;
    Ok(true)
}

/// Asks for a made-up ULP on a TCP socket. The block refuses every TCP_ULP
/// request with EPERM; without it the kernel answers ENOENT, as no such ULP
/// exists. The made-up name means this never loads or uses the tls module.
fn self_test() -> Result<bool> {
    let socket = TcpListener::bind("127.0.0.1:0").context("self-test socket")?;
    let name = b"dirtywrap-test";
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_ULP,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    let err = io::Error::last_os_error();
    match (rc, err.raw_os_error()) {
        (-1, Some(libc::EPERM)) => Ok(true),
        (-1, Some(libc::ENOENT)) => Ok(false),
        _ => bail!("self-test: unexpected setsockopt result {rc} ({err})"),
    }
}

/// Logs each refused attempt, with the process's cgroup to identify its pod.
fn watch() -> Result<()> {
    let events = MapData::from_pin(pin("events")).context("opening the events map")?;
    let mut events = RingBuf::try_from(Map::RingBuf(events))?;
    let cgroup_root = std::env::var("CGROUP_ROOT").unwrap_or_else(|_| "/sys/fs/cgroup".into());
    let me = std::process::id();
    loop {
        while let Some(item) = events.next() {
            if item.len() < size_of::<Blocked>() {
                continue;
            }
            let ev: Blocked = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            let comm = ev.comm.split(|&b| b == 0).next().unwrap_or_default();
            let cgroup = cgroup_path(Path::new(&cgroup_root), ev.cgroup_id)
                .unwrap_or_else(|| format!("id {} (no longer exists)", ev.cgroup_id));
            println!(
                "BLOCKED kTLS attempt{}: pid={} uid={} comm={} cgroup={cgroup}",
                if ev.tgid == me { " (self-test)" } else { "" },
                ev.tgid,
                ev.uid,
                String::from_utf8_lossy(comm),
            );
        }
        // Sleep until the next event, so its cgroup is looked up while the
        // container that caused it most likely still exists.
        let mut fd = libc::pollfd {
            fd: events.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut fd, 1, -1) };
    }
}

/// Finds the cgroup whose directory has inode number `id`, which on cgroup v2
/// is the cgroup ID, and returns its path relative to `root`.
fn cgroup_path(root: &Path, id: u64) -> Option<String> {
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        if fs::metadata(&dir).is_ok_and(|m| m.ino() == id) {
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

fn status() -> Result<()> {
    PinnedLink::from_pin(pin("link")).context("the block is not loaded")?;
    if !Path::new(VERIFIED).exists() {
        bail!("the block is loaded but `dirtywrap run` has not verified it here");
    }
    let blocked = MapData::from_pin(pin("blocked")).context("opening the counter")?;
    let blocked: PerCpuArray<_, u64> = PerCpuArray::try_from(Map::PerCpuArray(blocked))?;
    let total: u64 = blocked.get(&0, 0)?.iter().sum();
    println!("protected: {total} TCP_ULP requests refused since loaded, self-tests included");
    Ok(())
}

fn unload() -> Result<()> {
    let _ = fs::remove_file(VERIFIED);
    for name in ["link", "blocked", "events"] {
        match fs::remove_file(pin(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", pin(name)))
            }
            _ => {}
        }
    }
    let _ = fs::remove_dir(PIN_DIR);
    println!("Removed the block from {PIN_DIR}");
    Ok(())
}
