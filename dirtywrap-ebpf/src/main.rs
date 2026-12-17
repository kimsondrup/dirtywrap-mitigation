// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]
#![no_main]

//! Dirty Wrap (CVE-2026-145930) stopgap: refuse the setsockopt calls that set
//! up kTLS on a socket.
//!
//! The vulnerable kTLS code only runs on a socket that has the "tls" upper
//! layer protocol (ULP) attached and keys installed:
//!   setsockopt(fd, SOL_TCP, TCP_ULP, "tls")       attach the ULP
//!   setsockopt(fd, SOL_TLS, TLS_TX or TLS_RX, ..)  install keys
//! Every way to make these calls passes this LSM hook: the system call (64- or
//! 32-bit) and io_uring. Refusing the first is enough; refusing the second
//! also covers sockets that had the ULP attached before this program loaded.
//! Programs that try kTLS, such as OpenSSL, fall back to userspace TLS.
//!
//! In audit mode the calls are reported but allowed, to find kTLS users before
//! blocking them. Needs "bpf" in the active LSMs (/sys/kernel/security/lsm).
//!
//! Optionally, host root may make the calls: a caller with every capability
//! in the initial user namespace, which could remove this block anyway. That
//! is how tlshd sets up kTLS for NFS and NVMe/TCP over TLS. Root in a user
//! namespace, such as in most containers, does not count. Keys installed this
//! way are counted per socket until it is freed, so the loader can tell them
//! from kTLS set up before the block.
//!
//! The kernel only loads LSM programs that declare a GPL-compatible license,
//! hence this crate's dual license and the LICENSE string below.

use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_get_current_cgroup_id, bpf_get_current_task, bpf_probe_read_kernel},
    macros::{lsm, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use dirtywrap_common::{
    Attempt, COUNT_HOST_ROOT, COUNT_REQUESTS, COUNT_UNLOGGED, COUNTS, MODE_AUDIT, OPT_ALL_CAPS,
    OPT_CRED_CAP_EFFECTIVE, OPT_CRED_USER_NS, OPT_HOST_ROOT, OPT_SOCKET_SK, OPT_TASK_CRED,
    OPT_USER_NS_LEVEL, OPTIONS as OPTION_COUNT, SOL_TCP, SOL_TLS, TCP_ULP, TLS_RX, TLS_TX,
    VERDICT_AUDIT, VERDICT_BLOCKED, VERDICT_HOST_ROOT,
};

const EPERM: i32 = 1;

/// MODE_ENFORCE (the default, 0) or MODE_AUDIT, set by the loader.
#[map]
static MODE: Array<u32> = Array::with_max_entries(1, 0);

/// The host root exemption and the struct offsets it needs (OPT_*), set by
/// the loader.
#[map]
static OPTIONS: Array<u64> = Array::with_max_entries(OPTION_COUNT, 0);

/// Per CPU, since the program was loaded: kTLS setup requests seen
/// (COUNT_REQUESTS), those not logged as EVENTS was full (COUNT_UNLOGGED),
/// and those let through for host root (COUNT_HOST_ROOT).
#[map]
static ATTEMPTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(COUNTS, 0);

/// Sockets with kTLS keys that host root installed: struct sock address to
/// number of keys, until the socket is freed.
#[map]
static HOST_ROOT_KEYS: HashMap<u64, u32> = HashMap::with_max_entries(4096, 0);

/// One record per request, for the loader to log: room for about 6500.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

fn count(index: u32) {
    if let Some(count) = ATTEMPTS.get_ptr_mut(index) {
        unsafe { *count += 1 };
    }
}

fn option(index: u32) -> u64 {
    OPTIONS.get(index).copied().unwrap_or(0)
}

fn read_u64(addr: u64) -> Option<u64> {
    unsafe { bpf_probe_read_kernel(addr as *const u64) }.ok()
}

/// A pointer argument of the hook, as a plain number. The verifier types it as
/// a kernel pointer, which it does not let us add an offset that is only known
/// at load time to.
fn raw_arg(ctx: &LsmContext, n: usize) -> u64 {
    read_u64(unsafe { (ctx.as_ptr() as *const u64).add(n) } as u64).unwrap_or(0)
}

/// True if the calling task has every capability in the initial user
/// namespace. False whenever something cannot be read, so wrong offsets only
/// make the exemption refuse.
fn is_host_root() -> bool {
    let task = unsafe { bpf_get_current_task() };
    let Some(cred) = read_u64(task + option(OPT_TASK_CRED)) else { return false };
    let Some(user_ns) = read_u64(cred + option(OPT_CRED_USER_NS)) else { return false };
    let level = unsafe { bpf_probe_read_kernel((user_ns + option(OPT_USER_NS_LEVEL)) as *const u32) };
    // kernel_cap_t is 64 bits on every kernel: a u64, or two u32 before 6.3.
    let Some(caps) = read_u64(cred + option(OPT_CRED_CAP_EFFECTIVE)) else { return false };
    let all = option(OPT_ALL_CAPS);
    level == Ok(0) && all != 0 && caps & all == all
}

#[lsm(hook = "socket_setsockopt")]
pub fn socket_setsockopt(ctx: LsmContext) -> i32 {
    // The hook's arguments are (struct socket *sock, int level, int optname).
    // The verdict of earlier LSM programs follows them, but it is always 0
    // here, as a refusal skips the programs after it; on kernels with an early
    // backport of BPF LSM (RHEL 8) it is not set at all, so it is not read.
    let (level, optname): (i32, i32) = (ctx.arg(1), ctx.arg(2));
    if !(level == SOL_TCP && optname == TCP_ULP) && level != SOL_TLS {
        return 0;
    }

    let host_root = option(OPT_HOST_ROOT) != 0 && is_host_root();
    let verdict = if host_root {
        VERDICT_HOST_ROOT
    } else if MODE.get(0).is_some_and(|mode| *mode == MODE_AUDIT) {
        VERDICT_AUDIT
    } else {
        VERDICT_BLOCKED
    };
    count(COUNT_REQUESTS);
    if host_root {
        count(COUNT_HOST_ROOT);
        if level == SOL_TLS && (optname == TLS_TX || optname == TLS_RX) {
            let sock = raw_arg(&ctx, 0);
            if let Some(sk) = read_u64(sock + option(OPT_SOCKET_SK)).filter(|_| sock != 0) {
                let keys = unsafe { HOST_ROOT_KEYS.get(&sk) }.copied().unwrap_or(0);
                let _ = HOST_ROOT_KEYS.insert(&sk, &(keys + 1), 0);
            }
        }
    }
    if let Some(mut entry) = EVENTS.reserve::<Attempt>(0) {
        entry.write(Attempt {
            cgroup_id: unsafe { bpf_get_current_cgroup_id() },
            tgid: ctx.tgid(),
            uid: ctx.uid(),
            verdict,
            level: level as u32,
            comm: ctx.command().unwrap_or_default(),
        });
        entry.submit(0);
    } else {
        count(COUNT_UNLOGGED);
    }
    if verdict == VERDICT_BLOCKED { -EPERM } else { 0 }
}

/// Forgets a freed socket's host root keys. Only attached with the exemption.
#[lsm(hook = "sk_free_security")]
pub fn sk_free_security(ctx: LsmContext) -> i32 {
    let _ = HOST_ROOT_KEYS.remove(&raw_arg(&ctx, 0));
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
