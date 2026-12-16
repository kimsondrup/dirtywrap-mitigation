// SPDX-License-Identifier: MIT
use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;

/// Compiles dirtywrap-ebpf for the BPF target with nightly and bpf-linker,
/// into OUT_DIR, where main.rs embeds it.
fn main() -> anyhow::Result<()> {
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;
    let cargo_metadata::Package {
        name,
        manifest_path,
        ..
    } = packages
        .into_iter()
        .find(|cargo_metadata::Package { name, .. }| name.as_str() == "dirtywrap-ebpf")
        .ok_or_else(|| anyhow!("dirtywrap-ebpf package not found"))?;
    let ebpf_package = aya_build::Package {
        name: name.as_str(),
        root_dir: manifest_path
            .parent()
            .ok_or_else(|| anyhow!("no parent for {manifest_path}"))?
            .as_str(),
        ..Default::default()
    };
    // The Dockerfile pins a dated nightly; by default, the latest one.
    println!("cargo:rerun-if-env-changed=EBPF_TOOLCHAIN");
    let toolchain = std::env::var("EBPF_TOOLCHAIN").ok();
    let toolchain = toolchain.as_deref().map_or(Toolchain::Nightly, Toolchain::Custom);
    aya_build::build_ebpf([ebpf_package], toolchain)
}
