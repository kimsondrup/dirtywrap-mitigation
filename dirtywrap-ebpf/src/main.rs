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
//! The kernel only loads LSM programs that declare a GPL-compatible license,
//! hence this crate's dual license and the LICENSE string below.

use aya_ebpf::{
    EbpfContext,
    helpers::bpf_get_current_cgroup_id,
    macros::{lsm, map},
    maps::{Array, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use dirtywrap_common::{
    Attempt, COUNT_REQUESTS, COUNT_UNLOGGED, MODE_AUDIT, SOL_TCP, SOL_TLS, TCP_ULP,
};

const EPERM: i32 = 1;

/// MODE_ENFORCE (the default, 0) or MODE_AUDIT, set by the loader.
#[map]
static MODE: Array<u32> = Array::with_max_entries(1, 0);

/// Per CPU, since the program was loaded: kTLS setup requests seen
/// (COUNT_REQUESTS), and those not logged as EVENTS was full (COUNT_UNLOGGED).
#[map]
static ATTEMPTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

/// One record per request, for the loader to log: room for about 6500.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

fn count(index: u32) {
    if let Some(count) = ATTEMPTS.get_ptr_mut(index) {
        unsafe { *count += 1 };
    }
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

    let audit = MODE.get(0).is_some_and(|mode| *mode == MODE_AUDIT);
    count(COUNT_REQUESTS);
    if let Some(mut entry) = EVENTS.reserve::<Attempt>(0) {
        entry.write(Attempt {
            cgroup_id: unsafe { bpf_get_current_cgroup_id() },
            tgid: ctx.tgid(),
            uid: ctx.uid(),
            allowed: audit as u32,
            level: level as u32,
            comm: ctx.command().unwrap_or_default(),
        });
        entry.submit(0);
    } else {
        count(COUNT_UNLOGGED);
    }
    if audit { 0 } else { -EPERM }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
