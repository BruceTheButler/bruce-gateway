FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli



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
      amd64) arch=x86_64; sha=0509630fd2a65c6dd96b3bb6fdd7e3922c78899b324be86748f6fc3535b8705f; host_sha=66685c35e777bb019458795df0a1ac4865dd3e3e7c489fc703d45c2198108112 ;; \
      arm64) arch=aarch64; sha=bb12c2b70cfbdddf9a3026799980a02657e91bf295a94a1490b54f760b869dea; host_sha=44d094d45a2d73605ff7fce26c67b6b38499194a7585e3eebadc2f2fd26e1518 ;; \
      *) exit 1 ;; \
    esac; \
    asset="codex-${arch}-unknown-linux-musl"; \
    curl -fsSL --retry 3 "https://github.com/openai/codex/releases/download/rust-v0.178.0/$asset.tar.gz" -o /tmp/codex.tgz; \
    echo "$sha  /tmp/codex.tgz" | sha256sum -c -; \
    tar -xzf /tmp/codex.tgz -C /tmp; \
    install -m 0755 "/tmp/$asset" /usr/local/bin/codex; \
    /usr/local/bin/codex --version; rm /tmp/codex.tgz "/tmp/$asset"; \
    host_asset="codex-code-mode-host-${arch}-unknown-linux-musl"; \
    curl -fsSL --retry 3 "https://github.com/openai/codex/releases/download/rust-v0.178.0/$host_asset.tar.gz" -o /tmp/code-mode-host.tgz; \
    echo "$host_sha  /tmp/code-mode-host.tgz" | sha256sum -c -; \
    tar -xzf /tmp/code-mode-host.tgz -C /tmp; \
    install -m 0755 "/tmp/$host_asset" /usr/local/bin/codex-code-mode-host; \
    test -x /usr/local/bin/codex-code-mode-host; rm /tmp/code-mode-host.tgz "/tmp/$host_asset"

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
USER 1000:1000

FROM runtime AS gateway
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client python3 python3-venv libx11-6 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/vnc && /opt/vnc/bin/pip install --no-cache-dir vncdotool==1.2.0
USER 1000:1000
COPY --from=codex-cli /usr/local/bin/codex /usr/local/bin/codex-code-mode-host /usr/local/bin/
COPY --from=compile /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY browser-desktop/vnc_control.py /opt/bruce-vnc-control.py
COPY browser-desktop/seccomp.json /opt/bruce-browser-seccomp.json
COPY --from=release /source/target/release/bruce-gateway /opt/bruce-gateway
CMD ["/opt/bruce-gateway"]
