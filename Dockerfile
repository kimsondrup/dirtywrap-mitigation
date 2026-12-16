# Builds the Dirty Wrap (CVE-2026-145930) eBPF block as one static binary on an empty
# image. The binary embeds the eBPF program; the image holds nothing else but the
# license texts.
#   docker build -t dirtywrap .
#   docker buildx build --platform linux/amd64,linux/arm64 .
# The build stage runs on the build host and cross-compiles for each platform, so no
# emulation is needed. CI builds, signs and publishes it: .github/workflows/image.yml
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
# The nightly toolchain compiles the eBPF program. bpf-linker has to handle its LLVM
# output, so the two are pinned together: change them together.
ARG EBPF_TOOLCHAIN=nightly-2026-12-16
ARG BPF_LINKER_VERSION=v0.13.0
ARG BPF_LINKER_SHA256_X86_64=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410
ARG BPF_LINKER_SHA256_AARCH64=248e25f5c6a7242b054bd8f705470abb7a5a79b2b7c07df347c5d7049b783452
ENV EBPF_TOOLCHAIN=$EBPF_TOOLCHAIN
RUN apt-get update && apt-get install -y --no-install-recommends zstd \
 && rustup toolchain install "$EBPF_TOOLCHAIN" --profile minimal --component rust-src \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
 && arch="$(uname -m)" && file="bpf-linker-$arch-unknown-linux-musl.tar.zst" \
 && case "$arch" in \
      x86_64) sum="$BPF_LINKER_SHA256_X86_64" ;; \
      aarch64) sum="$BPF_LINKER_SHA256_AARCH64" ;; \
      *) echo "no bpf-linker checksum for $arch" >&2; exit 1 ;; \
    esac \
 && curl -sSfLo "/tmp/$file" "https://github.com/aya-rs/bpf-linker/releases/download/$BPF_LINKER_VERSION/$file" \
 && echo "$sum  /tmp/$file" | sha256sum -c - \
 && tar --zstd -x -C /usr/local/cargo/bin -f "/tmp/$file" && rm "/tmp/$file"
# Rust's own linker, with the C runtime that ships with the musl targets: no C
# cross-compiler needed.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
WORKDIR /src
COPY . .
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-musl ;; \
      arm64) target=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && cargo build --release --locked --target "$target" -p dirtywrap \
 && cp "target/$target/release/dirtywrap" /dirtywrap

FROM scratch
COPY LICENSE LICENSE-GPL-2.0 /licenses/
COPY --from=build /dirtywrap /dirtywrap
ENTRYPOINT ["/dirtywrap"]
CMD ["run"]
