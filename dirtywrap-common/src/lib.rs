// SPDX-License-Identifier: MIT OR GPL-2.0-only
#![no_std]

/// A refused setsockopt(TCP_ULP), sent from the kernel program to the loader.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Blocked {
    /// Process ID in the host's PID namespace.
    pub tgid: u32,
    pub uid: u32,
    /// cgroup v2 ID: the inode number of the process's cgroup directory,
    /// which names the pod and container.
    pub cgroup_id: u64,
    /// Process name, NUL-padded.
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Blocked {}
