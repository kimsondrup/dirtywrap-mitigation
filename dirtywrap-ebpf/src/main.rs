// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]
#![no_main]

//! Dirty Wrap (CVE-2026-145930) stopgap: refuse setsockopt(SOL_TCP, TCP_ULP).
//!
//! The vulnerable kTLS code only runs on a socket that has the "tls" upper
//! layer protocol (ULP) attached, and setsockopt(TCP_ULP) is the only way to
//! attach one, whether through the system call (64- or 32-bit) or io_uring.
//! All of them pass this LSM hook. Programs that try kTLS, such as OpenSSL,
//! fall back to ordinary userspace TLS when it fails.
//!
//! Needs "bpf" in the active LSMs (/sys/kernel/security/lsm).

use aya_ebpf::{
    helpers::bpf_get_current_cgroup_id,
    macros::{lsm, map},
    maps::{PerCpuArray, RingBuf},
    programs::LsmContext,
    EbpfContext,
};
use dirtywrap_common::Blocked;

const SOL_TCP: i32 = 6;
const TCP_ULP: i32 = 31;
const EPERM: i32 = 1;

/// Refused attempts since the program was loaded, per CPU.
#[map]
static BLOCKED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// One record per refused attempt, for the loader to log.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

#[lsm(hook = "socket_setsockopt")]
pub fn socket_setsockopt(ctx: LsmContext) -> i32 {
    // The hook's arguments (struct socket *sock, int level, int optname),
    // then the verdict of the LSM programs that ran before this one.
    let (level, optname, ret): (i32, i32, i32) = (ctx.arg(1), ctx.arg(2), ctx.arg(3));
    if ret != 0 {
        return ret;
    }
    if level != SOL_TCP || optname != TCP_ULP {
        return 0;
    }

    if let Some(count) = BLOCKED.get_ptr_mut(0) {
        unsafe { *count += 1 };
    }
    if let Some(mut entry) = EVENTS.reserve::<Blocked>(0) {
        entry.write(Blocked {
            tgid: ctx.tgid(),
            uid: ctx.uid(),
            cgroup_id: unsafe { bpf_get_current_cgroup_id() },
            comm: ctx.command().unwrap_or_default(),
        });
        entry.submit(0);
    }
    -EPERM
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
