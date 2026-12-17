FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && \
    test "$(dpkg --print-architecture)" = amd64 && \
    curl -fsSLo /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb && \
    apt-get install -y --no-install-recommends /tmp/chrome.deb tini tigervnc-standalone-server tigervnc-tools openbox xdotool python3 python3-websocket imagemagick fonts-liberation dbus-x11 && \
    rm /tmp/chrome.deb && rm -rf /var/lib/apt/lists/* && \
    useradd --create-home --uid 1000 desktop
COPY start.sh /usr/local/bin/browser-start
COPY control.py /usr/local/bin/browser-control
ENV DISPLAY=:1
USER desktop
EXPOSE 5900
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/browser-start"]
