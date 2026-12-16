# Builds the Dirty Wrap (CVE-2026-145930) eBPF block as one static binary on an empty
# image. The binary embeds the eBPF program; the image holds nothing else.
#   docker build -t dirtywrap .   (CI builds and publishes it: .github/workflows/image.yml)
FROM docker.io/library/rust:1-bookworm AS build
ARG BPF_LINKER_VERSION=v0.13.0
RUN apt-get update && apt-get install -y --no-install-recommends zstd \
 && rustup toolchain install nightly --profile minimal --component rust-src \
 && rustup target add x86_64-unknown-linux-musl \
 && curl -sSfL "https://github.com/aya-rs/bpf-linker/releases/download/${BPF_LINKER_VERSION}/bpf-linker-x86_64-unknown-linux-musl.tar.zst" \
    | tar --zstd -x -C /usr/local/cargo/bin
WORKDIR /src
COPY . .
RUN cargo build --release --locked --target x86_64-unknown-linux-musl -p dirtywrap

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/dirtywrap /dirtywrap
ENTRYPOINT ["/dirtywrap"]
CMD ["run"]
