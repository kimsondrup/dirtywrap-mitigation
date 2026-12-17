// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]

/// Values of the MODE map.
pub const MODE_ENFORCE: u32 = 0;
pub const MODE_AUDIT: u32 = 1;

/// Indexes of the ATTEMPTS counters: requests seen, requests that could not be
/// logged because the event buffer was full, and requests let through for
/// host root.
pub const COUNT_REQUESTS: u32 = 0;
pub const COUNT_UNLOGGED: u32 = 1;
pub const COUNT_HOST_ROOT: u32 = 2;
pub const COUNTS: u32 = 3;

/// Indexes of the OPTIONS map, set by the loader. OPT_HOST_ROOT is 1 to let
/// host root through: a caller with every capability (OPT_ALL_CAPS) in the
/// initial user namespace. The rest are byte offsets of struct members, read
/// from the kernel's BTF.
pub const OPT_HOST_ROOT: u32 = 0;
pub const OPT_ALL_CAPS: u32 = 1;
pub const OPT_TASK_CRED: u32 = 2;
pub const OPT_CRED_USER_NS: u32 = 3;
pub const OPT_CRED_CAP_EFFECTIVE: u32 = 4;
pub const OPT_USER_NS_LEVEL: u32 = 5;
pub const OPT_SOCKET_SK: u32 = 6;
pub const OPTIONS: u32 = 7;

/// What the program did with a request.
pub const VERDICT_BLOCKED: u32 = 0;
pub const VERDICT_AUDIT: u32 = 1;
pub const VERDICT_HOST_ROOT: u32 = 2;

/// The setsockopt levels and option this block refuses (include/linux/socket.h,
/// include/uapi/linux/tcp.h).
pub const SOL_TCP: i32 = 6;
pub const SOL_TLS: i32 = 282;
pub const TCP_ULP: i32 = 31;
/// SOL_TLS options that install keys (include/uapi/linux/tls.h).
pub const TLS_TX: i32 = 1;
pub const TLS_RX: i32 = 2;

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
    /// VERDICT_BLOCKED, VERDICT_AUDIT or VERDICT_HOST_ROOT.
    pub verdict: u32,
    /// SOL_TCP (attaching the tls ULP) or SOL_TLS (installing keys).
    pub level: u32,
    /// Process name, NUL-padded.
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Attempt {}
