// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]

/// Values of the MODE map.
pub const MODE_ENFORCE: u32 = 0;
pub const MODE_AUDIT: u32 = 1;

/// Indexes of the ATTEMPTS counters: requests seen, and requests that could
/// not be logged because the event buffer was full.
pub const COUNT_REQUESTS: u32 = 0;
pub const COUNT_UNLOGGED: u32 = 1;

/// The setsockopt levels and option this block refuses (include/linux/socket.h,
/// include/uapi/linux/tcp.h).
pub const SOL_TCP: i32 = 6;
pub const SOL_TLS: i32 = 282;
pub const TCP_ULP: i32 = 31;

/// One kTLS setup request, sent from the kernel program to the loader.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Attempt {
    /// cgroup v2 ID: the inode number of the process's cgroup directory,
    /// which names the pod and container.
    pub cgroup_id: u64,
    /// Process ID in the host's PID namespace.
    pub tgid: u32,
    pub uid: u32,
    /// Nonzero if audit mode let the call through.
    pub allowed: u32,
    /// SOL_TCP (attaching the tls ULP) or SOL_TLS (installing keys).
    pub level: u32,
    /// Process name, NUL-padded.
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Attempt {}
