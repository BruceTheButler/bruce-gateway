# On-demand Chrome desktop

Build the browser image on the Docker host with
`docker build -t bruce-browser:local browser-desktop`. The image targets amd64.
Provision a private host data directory owned by UID 1000 and bind it into
the gateway at `/run/bruce-browser-data`. This is a gateway mount. The browser
container is created on demand by the gateway, with a bind to the agent's own
subdirectory. The setting `browser_desktop` accepts
`{"image":"bruce-browser:local"}` through the regular per-agent approval flow.
The image must already be available to the host daemon. The gateway stops the old desktop before
replacing it. At startup the desktop clears stale Chrome singleton files
before launching Chrome. The profile and saved browser data persist
across container replacement.

Ask the agent to open its desktop. From the laptop use
`python3 connect.py SSH-HOST AGENT` with TigerVNC's `vncviewer` on the path.
The SSH account needs operator access to inspect that container and read its
VNC credential file. Run the client as the deployment operator over the LAN.
The launcher reads the Docker-assigned loopback port and generated VNC
credential, opens an SSH tunnel and starts TigerVNC. The agent sees only the
port and container name. The password file stays with the private agent profile.

For deployment acceptance, use the gateway tool to open a benign HTTP page,
capture a screenshot, then click a page control and capture a second screenshot.
Confirm the Codex turn can see the change. Join through VNC from the laptop
and confirm it is the same tab. Recreate the browser container with the same
bind mount and check a persistent test cookie. Verify Chrome starts with
its sandbox enabled under the target host's Docker security configuration.

The gateway ships Playwright's [Docker seccomp profile](https://github.com/microsoft/playwright/blob/v1.56.1/utils/docker/seccomp_profile.json)
to allow Chrome's unprivileged user namespace sandbox. The target host
must also permit unprivileged user namespaces. The container runs as
UID 1000 and never passes Chrome's no-sandbox option.

Use `tabs` to get the tab ID, then use the `devtools` action with `tab`,
`method` and optional `params`. Each call sends one Chrome DevTools Protocol
command to that tab and returns its result. The connection closes after each
command, so commands that depend on event subscriptions across calls need a
persistent CDP client. The same tab remains available to the UI controls.
Deploy a matching gateway and browser image to enable the action.

The gateway exports `bruce_gateway_browser_devtools_commands_total` with
`success` and `failure` outcomes for commands submitted to an enabled browser.

## Additional VNC desktops

Use `configuration add_entry` on `desktop_vnc_targets` with entry ID
`office` and value `{"host":"office.example.internal","port":5900,"credential_service":"office-vnc"}`.
Register the named credential service as
type password, grant the account only to agents that can use that desktop,
and enter the VNC password in Settings. The VNC client uses the password
field. Use a private encrypted network path from the gateway container to
the VNC server. Standard VNC password authentication does not encrypt the
desktop stream.

Select the desktop by passing `target: "office"` to `browser_desktop`.
Omit `target` to use Chrome. VNC targets support opening, screenshots,
clicking, dragging, scrolling, typing and key combinations such as
`command+n`. The gateway image includes the VNC client. The existing browser image
still runs Chrome, its VNC server and the DevTools controller. Browser
screenshots and desktop input use the same VNC client as named targets.
The gateway reaches the browser's VNC server over a Docker exec byte
stream, without publishing another port. On first use it provisions a
new browser VNC password for that profile; the existing human viewer
helper continues to read the current viewer password file.

The primary gateway exports VNC call counts and latency under
`bruce_gateway_desktop_vnc_total` and
`bruce_gateway_desktop_vnc_duration_seconds`, labelled by outcome.
