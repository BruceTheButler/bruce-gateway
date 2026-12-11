FROM docker:29.10.1-cli@sha256:f65e9c50deb9606383e317aabf6ea5336a5e81721ff038de7ec988b998a6336c AS docker-cli

FROM grafana/mcp-grafana:2.7.0@sha256:e01df3c489fd9efcc93c768b0bcc6db7d4884e2b814bd64a7c61f97f8249d67b AS grafana-mcp

FROM ghcr.io/github/github-mcp-server:v2.3.0@sha256:f8ee4dedc7d5c8cb32854ab91cc92a31c55a8a5510708cf8742e9f9427588ca6 AS github-mcp

FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS compile
RUN apt-get update && apt-get install -y --no-install-recommends make curl ca-certificates python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /source
COPY Cargo.toml Cargo.lock Makefile ./
COPY src ./src
COPY tests ./tests
RUN rustup component add rustfmt clippy && cargo fetch --locked

FROM compile AS test
RUN make test

FROM compile AS release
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
RUN apt-get update && apt-get install -y --no-install-recommends gh && rm -rf /var/lib/apt/lists/*
USER 1000:1000
COPY --from=codex-cli /usr/local/bin/codex /usr/local/bin/codex-code-mode-host /usr/local/bin/
COPY --from=compile /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=release /source/target/release/bruce-gateway /opt/bruce-gateway
COPY repository/worker.py /opt/repository/
COPY --from=grafana-mcp /app/mcp-grafana /usr/local/bin/mcp-grafana
COPY --from=github-mcp /server/github-mcp-server /usr/local/bin/github-mcp-server
CMD ["/opt/bruce-gateway"]

# Adapted from OpenClaw v2026.9.9 scripts/docker/sandbox/Dockerfile.
# Avoid BuildKit-only cache mounts so the existing host builder also works.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS sandbox

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
  && apt-get upgrade -y --no-install-recommends \
  && apt-get install -y --no-install-recommends \
    bash \
    build-essential \
    ca-certificates \
    chromium \
    ffmpeg \
    fonts-dejavu-core \
    curl \
    git \
    gh \
    jq \
    libstdc++6 \
    libgl1 \
    libglib2.0-0 \
    libgomp1 \
    libsndfile1 \
    python3 \
    python3-venv \
    python3-yaml \
    poppler-utils \
    ripgrep \
    socat \
    xz-utils \
  && rm -rf /var/lib/apt/lists/*

# Debian supplies security-maintained OS tools; upgrade base packages as well.
# Pinned upstream archives supply the latest Node LTS and Hugo Extended.
# The sandbox image currently targets Linux AMD64.
RUN curl -fsSL https://nodejs.org/dist/v26.15.0/node-v26.15.0-linux-x64.tar.xz -o /tmp/node.tar.xz \
  && echo '8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6  /tmp/node.tar.xz' | sha256sum -c - \
  && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
  && rm /tmp/node.tar.xz \
  && curl -fsSL https://github.com/gohugoio/hugo/releases/download/v0.172.0/hugo_extended_0.172.0_linux-amd64.tar.gz -o /tmp/hugo.tar.gz \
  && echo '6c945801f805c730c37dfc6ab98a06f98bd75f105bb5f9d8ce8ad4c1b7f15034  /tmp/hugo.tar.gz' | sha256sum -c - \
  && tar -xzf /tmp/hugo.tar.gz -C /usr/local/bin hugo \
  && rm /tmp/hugo.tar.gz

# npm's current stable CLI is newer than the copy bundled with Node LTS.
RUN curl -fsSL https://registry.npmjs.org/npm/-/npm-12.2.3.tgz -o /tmp/npm.tgz \
  && echo 'fa0711dd513fa1386bbad3962a292cb813461cb57dedf07d6eb7efe76dffe897  /tmp/npm.tgz' | sha256sum -c - \
  && npm install --global /tmp/npm.tgz --ignore-scripts --no-audit --no-fund \
  && rm /tmp/npm.tgz \
  && test "$(npm --version)" = 12.2.3

# Media libraries live in an isolated, image-owned venv, not writable user state.
COPY sandbox/requirements-media.txt /opt/bruce-media/requirements.txt
RUN python3 -m venv /opt/bruce-media/venv \
  && /opt/bruce-media/venv/bin/pip install --no-cache-dir --only-binary=:all: --require-hashes -r /opt/bruce-media/requirements.txt \
  && /opt/bruce-media/venv/bin/pip check

# Use Debian Chromium and FFmpeg rather than downloading browser binaries at runtime.
# Revideo is MIT-licensed; dependency versions/integrities are locked in Git.
ENV PUPPETEER_SKIP_DOWNLOAD=true \
    PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium \
    DISABLE_TELEMETRY=true \
    FFMPEG_PATH=/usr/bin/ffmpeg \
    FFPROBE_PATH=/usr/bin/ffprobe \
    HF_HUB_DISABLE_XET=1 \
    HF_HUB_DISABLE_TELEMETRY=1
COPY sandbox/package.json sandbox/package-lock.json /opt/bruce-revideo/
RUN cd /opt/bruce-revideo \
  && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
  && node -e "require('@revideo/renderer');" \
  && DISABLE_TELEMETRY=true node node_modules/@revideo/cli/dist/index.js --version \
  && ln -s /opt/bruce-revideo/node_modules/.bin/revideo /usr/local/bin/revideo
COPY sandbox/smoke-media.sh /usr/local/bin/bruce-media-check
RUN chmod 755 /usr/local/bin/bruce-media-check
ENV PATH=/opt/bruce-media/venv/bin:$PATH
RUN /usr/bin/python3 -c "import yaml" && python3 -c "import yaml"
RUN bruce-media-check

RUN useradd --uid 1000 --user-group --create-home --shell /bin/bash sandbox \
  && mkdir /proxy
COPY sandbox/entrypoint.py /usr/local/bin/bruce-sandbox-entrypoint
RUN chmod 755 /usr/local/bin/bruce-sandbox-entrypoint

# This proxy URL resolves only inside the sandbox's loopback namespace. Direct
# connections still fail because Compose creates the sandbox with network none.
ENV HTTP_PROXY=http://127.0.0.1:3128 \
    HTTPS_PROXY=http://127.0.0.1:3128 \
    http_proxy=http://127.0.0.1:3128 \
    https_proxy=http://127.0.0.1:3128 \
    NO_PROXY= \
    no_proxy= \
    npm_config_cache=/tmp/npm \
    XDG_CACHE_HOME=/tmp/.cache \
    HUGO_CACHEDIR=/tmp/hugo-cache \
    HF_HOME=/tmp/huggingface

ENTRYPOINT ["/usr/local/bin/bruce-sandbox-entrypoint"]

COPY --from=compile --chown=1000:1000 /usr/local/rustup /usr/local/rustup
COPY --from=compile --chown=1000:1000 /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:$PATH
RUN rustc --version && cargo --version
RUN mkdir -p /workspace && chown 1000:1000 /workspace
ENV HOME=/workspace
WORKDIR /workspace
USER 1000:1000
CMD ["sleep", "infinity"]
