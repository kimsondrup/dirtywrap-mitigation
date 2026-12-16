// SPDX-License-Identifier: MIT
use which::which;

/// The eBPF build needs the `bpf-linker` binary, which cargo cannot express as
/// a dependency: rebuild whenever the one on $PATH changes.
fn main() {
    let bpf_linker = which("bpf-linker").unwrap();
    println!("cargo:rerun-if-changed={}", bpf_linker.to_str().unwrap());
}
