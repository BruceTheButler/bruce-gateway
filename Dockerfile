FROM docker:29.10.1-cli@sha256:f65e9c50deb9606383e317aabf6ea5336a5e81721ff038de7ec988b998a6336c AS docker-cli


FROM ghcr.io/github/github-mcp-server:v2.3.0@sha256:f8ee4dedc7d5c8cb32854ab91cc92a31c55a8a5510708cf8742e9f9427588ca6 AS github-mcp

FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS compile
RUN apt-get update && apt-get install -y --no-install-recommends make curl ca-certificates python3 git && rm -rf /var/lib/apt/lists/*
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && printf "fn main() {}\n" > src/main.rs && cargo fetch --locked

FROM compile AS test-dependencies
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
RUN rustup component add rustfmt clippy \
    && cargo clippy --locked --offline --all-targets \
    && cargo build --locked --offline \
    && cargo clean -p bruce-gateway

FROM test-dependencies AS test
COPY Makefile ./
COPY src ./src
COPY tests ./tests
COPY repository ./repository
# Keep per-commit test output out of the exported dependency cache.
RUN --mount=type=bind,from=test-dependencies,source=/source/target,target=/source/target,rw make test

FROM compile AS release-dependencies
# Compile locked dependencies against a placeholder, then discard the package output.
RUN cargo build --release --locked --offline && cargo clean --release -p bruce-gateway

FROM release-dependencies AS release
COPY Makefile ./
COPY src ./src
COPY repository ./repository
RUN make build-release

FROM compile AS codex-cli
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=x86_64; sha=9ed2110b4f0a2792faa7ee5a6bec2c56c14204470affbdef0f03c4c184299c42; host_sha=be7a350db0abde72fe8a945f8939852b5ef4390dc3e12be0aaa7043f23bf2bca ;; \
      arm64) arch=aarch64; sha=c0a23098ae235cb4336e04fe86a19dc0ffc81bcbcc07f7c1cc5e39dc88e11bad; host_sha=04f160c7fe00678cbd307dee2287d30bfd04327a25fb6be945966c4bfa091611 ;; \
      *) exit 1 ;; \
    esac; \
    asset="codex-${arch}-unknown-linux-musl"; \
    curl -fsSL --retry 3 "https://github.com/openai/codex/releases/download/rust-v0.175.0/$asset.tar.gz" -o /tmp/codex.tgz; \
    echo "$sha  /tmp/codex.tgz" | sha256sum -c -; \
    tar -xzf /tmp/codex.tgz -C /tmp; \
    install -m 0755 "/tmp/$asset" /usr/local/bin/codex; \
    /usr/local/bin/codex --version; rm /tmp/codex.tgz "/tmp/$asset"; \
    host_asset="codex-code-mode-host-${arch}-unknown-linux-musl"; \
    curl -fsSL --retry 3 "https://github.com/openai/codex/releases/download/rust-v0.175.0/$host_asset.tar.gz" -o /tmp/code-mode-host.tgz; \
    echo "$host_sha  /tmp/code-mode-host.tgz" | sha256sum -c -; \
    tar -xzf /tmp/code-mode-host.tgz -C /tmp; \
    install -m 0755 "/tmp/$host_asset" /usr/local/bin/codex-code-mode-host; \
    test -x /usr/local/bin/codex-code-mode-host; rm /tmp/code-mode-host.tgz "/tmp/$host_asset"

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
USER 1000:1000

FROM runtime AS gateway
USER root
RUN apt-get update && apt-get install -y --no-install-recommends gh git openssh-client python3 && rm -rf /var/lib/apt/lists/*
USER 1000:1000
COPY --from=codex-cli /usr/local/bin/codex /usr/local/bin/codex-code-mode-host /usr/local/bin/
COPY --from=compile /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=release /source/target/release/bruce-gateway /opt/bruce-gateway
COPY --from=github-mcp /server/github-mcp-server /usr/local/bin/github-mcp-server
CMD ["/opt/bruce-gateway"]
