#!/usr/bin/env python3
"""Install and maintain an ivnpd floodfill node on ivnp_net (netId 105) with Docker.

Commands: install, update, check, uninstall. Needs Python 3.11+, Docker, the GitHub CLI
(gh, logged in) and systemd user services. See docs/node-deployment.md.
"""

import argparse
import configparser
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

REPO = "gosuda/IVNP"
IMAGE = "ghcr.io/gosuda/ivnpd"
CONTAINER = "ivnpd"
PREVIOUS = "ivnpd-prev"
SEED_URL = "https://hotseed.gosuda.org"
NETWORK_ID = 105
DEFAULT_PORT = 14443
CONTROL_PORT = 7650
METRICS_PORT = 19090
UPDATER_UNIT = "ivnpd-updater"
SOAK_SECONDS = 4 * 3600
ROLLOUT_WINDOW_SECONDS = 86400
STOP_TIMEOUT_SECONDS = 660
HEALTH_TIMEOUT_SECONDS = 120
TRANSPORTS = ("ntcp2", "ssu2", "vtls", "vquic")
PUBLIC_RESEED_PATTERN = re.compile(
    r"netid=2\b|i2p-reseed|reseed2\.i2p|i2pd\.xyz", re.IGNORECASE
)


@dataclass(frozen=True)
class Layout:
    root: Path

    @property
    def data(self) -> Path:
        return self.root / "data"

    @property
    def config(self) -> Path:
        return self.data / "ivnp.conf"

    @property
    def state(self) -> Path:
        return self.root / "updater"

    @property
    def salt(self) -> Path:
        return self.state / "rollout.salt"

    @property
    def failed_tag(self) -> Path:
        return self.state / "failed-release.tag"

    @property
    def swap_marker(self) -> Path:
        return self.state / "swap-in-progress"

    @property
    def script(self) -> Path:
        return self.root / "bin" / "ivnpd-docker.py"


def log(message: str) -> None:
    print(
        f"[{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ}] ivnpd-docker: {message}", flush=True
    )


def run(*command: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=check, capture_output=True, text=True)


def fetch(url: str, token: str | None = None, timeout: float = 30) -> tuple[int, bytes]:
    headers = {"User-Agent": "ivnpd-docker/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=timeout
        ) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def dig(value: object, *keys: str) -> object:
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    path.chmod(0o600)


def transport_section(name: str, port: int, advertise_host: str | None) -> str:
    lines = [
        f"[{name}]",
        "enabled = true",
        "bind_host = 0.0.0.0",
        f"bind_port = {port}",
    ]
    if advertise_host:
        lines += [f"advertise_host = {advertise_host}", f"advertise_port = {port}"]
    lines.append("share_port = true")
    if name in ("vtls", "vquic"):
        lines.append("auto_pin_sni = true")
    lines += ["max_sessions = 256", "idle_timeout = 5m"]
    return "\n".join(lines)


def render_config(port: int, advertise_host: str | None, token: str) -> str:
    transports = "\n\n".join(
        transport_section(name, port, advertise_host) for name in TRANSPORTS
    )
    return f"""[paths]
data_dir = /data
temp_dir = /data/tmp

[network]
id = {NETWORK_ID}
profile = dedicated
ipv4 = true
ipv6 = false
peer_address_policy = public

[router]
floodfill = true
transit = true
max_transit_tunnels = 4096
max_transit_bandwidth_bytes_per_second = 12500000
graceful_shutdown_timeout = 10m

[netdb]
bucket_capacity = 8
bucket_subnet_quota = 2
lookup_capacity = 16
min_routers = 1
router_info_floodfill_k = 5
lease_set_floodfill_k = 4

[tunnel]
hops = 1
ip_restriction = 2
exploratory_inbound_target = 2
exploratory_outbound_target = 2
exploratory_pool_capacity = 4
build_pending_capacity = 16
maintenance_interval = 5s
probe_timeout = 10s
probe_failure_threshold = 2

{transports}

[reseed]
enabled = true
endpoints = {SEED_URL}/i2pseeds.su3?netid={NETWORK_ID}
timeout = 30s
verify_anchor_count = 1

[sam]
enabled = false

[addressbook]
enabled = false

[http_proxy]
enabled = false

[socks5]
enabled = false

[control]
enabled = true
listen_host = 127.0.0.1
listen_port = {CONTROL_PORT}
bearer_token = {token}
max_connections = 8

[metrics]
enabled = true
listen_host = 127.0.0.1
listen_port = {METRICS_PORT}
max_connections = 8

[log]
level = info
format = text
"""


def read_token(layout: Layout) -> str:
    if not layout.config.exists():
        raise RuntimeError(f"no config at {layout.config}; run install first")
    parser = configparser.ConfigParser()
    parser.read(layout.config, encoding="utf-8")
    return parser["control"]["bearer_token"]


def user_spec() -> str:
    return f"{os.getuid()}:{os.getgid()}"


def container_args(tag: str, layout: Layout) -> list[str]:
    return [
        "docker",
        "run",
        "-d",
        "--name",
        CONTAINER,
        "--network",
        "host",
        "--restart",
        "unless-stopped",
        "--stop-timeout",
        str(STOP_TIMEOUT_SECONDS),
        "--user",
        user_spec(),
        "--memory",
        "220m",
        "--memory-reservation",
        "180m",
        "--memory-swap",
        "348m",
        "--cpus",
        "0.75",
        "--ulimit",
        "nofile=4096:4096",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--no-healthcheck",
        "-e",
        "GOMEMLIMIT=140MiB",
        "-e",
        "GOGC=50",
        "-e",
        "GOMAXPROCS=1",
        "-v",
        f"{layout.data}:/data",
        f"{IMAGE}:{tag}",
    ]


def container_exists(name: str) -> bool:
    return run("docker", "container", "inspect", name, check=False).returncode == 0


def container_running() -> bool:
    result = run(
        "docker",
        "inspect",
        "--format",
        "{{.State.Running}}",
        CONTAINER,
        check=False,
    )
    return result.stdout.strip() == "true"


def current_tag() -> str:
    image = run(
        "docker", "inspect", "--format", "{{.Config.Image}}", CONTAINER
    ).stdout.strip()
    return image.rsplit(":", 1)[1]


def healthz_ok() -> bool:
    try:
        status, _ = fetch(f"http://127.0.0.1:{METRICS_PORT}/healthz", timeout=5)
    except OSError:
        return False
    return status == 200


def wait_healthy() -> bool:
    deadline = time.monotonic() + HEALTH_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if not container_running():
            return False
        if healthz_ok():
            return True
        time.sleep(3)
    return False


def verify_and_pull(tag: str) -> None:
    run(
        "gh",
        "attestation",
        "verify",
        f"oci://{IMAGE}:{tag}",
        "--repo",
        REPO,
        "--signer-workflow",
        f"{REPO}/.github/workflows/release.yml",
        "--source-ref",
        f"refs/tags/{tag}",
        "--deny-self-hosted-runners",
    )
    log(f"attestation verified for {IMAGE}:{tag}")
    run("docker", "pull", f"{IMAGE}:{tag}")


def config_valid(tag: str, layout: Layout) -> bool:
    result = run(
        "docker",
        "run",
        "--rm",
        "--user",
        user_spec(),
        "--read-only",
        "-v",
        f"{layout.data}:/data",
        f"{IMAGE}:{tag}",
        "-config",
        "/data/ivnp.conf",
        "-test-config",
        check=False,
    )
    if result.returncode != 0:
        log(f"-test-config rejected {tag}: {result.stderr.strip()}")
    return result.returncode == 0


def latest_stable_release() -> tuple[str, float]:
    status, body = fetch(f"https://api.github.com/repos/{REPO}/releases/latest")
    if status != 200:
        raise RuntimeError(f"GitHub releases API returned HTTP {status}")
    release = json.loads(body)
    if dig(release, "draft") or dig(release, "prerelease"):
        raise RuntimeError("latest release is a draft or prerelease")
    tag = str(dig(release, "tag_name")).strip()
    if "-" in tag:
        raise RuntimeError(f"skipping hyphenated prerelease tag {tag}")
    published = datetime.fromisoformat(str(dig(release, "published_at")))
    return tag, (datetime.now(UTC) - published).total_seconds()


def load_or_create_salt(layout: Layout) -> str:
    if layout.salt.exists():
        salt = layout.salt.read_text(encoding="utf-8").strip()
        if len(salt) >= 32:
            return salt
    salt = secrets.token_hex(32)
    write_private(layout.salt, salt + "\n")
    return salt


def rollout_offset_seconds(salt: str, tag: str) -> int:
    digest = hashlib.sha256(f"{salt}:{tag}".encode()).digest()
    return int.from_bytes(digest[:8], "big") % ROLLOUT_WINDOW_SECONDS


def restore_previous() -> None:
    if container_exists(PREVIOUS):
        run("docker", "rm", "-f", CONTAINER, check=False)
        run("docker", "rename", PREVIOUS, CONTAINER)
    run("docker", "start", CONTAINER)


def swap_to(tag: str, layout: Layout) -> bool:
    if container_exists(PREVIOUS):
        run("docker", "rm", "-f", PREVIOUS)
    layout.swap_marker.touch()
    try:
        log(f"draining {CONTAINER} (up to {STOP_TIMEOUT_SECONDS}s)")
        run("docker", "stop", "-t", str(STOP_TIMEOUT_SECONDS), CONTAINER)
        run("docker", "rename", CONTAINER, PREVIOUS)
        started = run(*container_args(tag, layout), check=False).returncode == 0
        healthy = started and wait_healthy()
    except BaseException:
        restore_previous()
        layout.swap_marker.unlink(missing_ok=True)
        raise
    if not healthy:
        log(f"{tag} failed its health check; rolling back")
        restore_previous()
    layout.swap_marker.unlink(missing_ok=True)
    return healthy


def recover_interrupted_swap(layout: Layout) -> None:
    if not layout.swap_marker.exists():
        return
    replacement_launched = (
        container_exists(PREVIOUS)
        and container_exists(CONTAINER)
        and container_running()
    )
    if replacement_launched and wait_healthy():
        log(f"replacement {CONTAINER} is healthy; clearing swap marker")
    elif replacement_launched:
        log(
            "replacement failed its health check after an interrupted swap; rolling back"
        )
        layout.failed_tag.write_text(current_tag() + "\n", encoding="utf-8")
        restore_previous()
    elif container_exists(CONTAINER) and container_running():
        log(f"swap marker found but {CONTAINER} is running; clearing marker")
    else:
        log(f"interrupted swap found; restoring {CONTAINER}")
        restore_previous()
    layout.swap_marker.unlink()


def deferral(
    layout: Layout, current: str, tag: str, wait_seconds: float, force: bool
) -> str | None:
    if current == tag:
        return "already running latest stable release"
    if force:
        return None
    if (
        layout.failed_tag.exists()
        and layout.failed_tag.read_text(encoding="utf-8").strip() == tag
    ):
        return f"skipping previously failed release {tag}"
    if wait_seconds > 0:
        return f"release {tag} scheduled in {int(wait_seconds)}s; deferring"
    return None


def update(layout: Layout, dry_run: bool, force: bool) -> int:
    layout.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    recover_interrupted_swap(layout)
    if not container_exists(CONTAINER):
        raise RuntimeError(f"container {CONTAINER} not found; run `install` first")
    if not container_running():
        log(f"{CONTAINER} is stopped without an interrupted swap; leaving it alone")
        return 0
    current = current_tag()
    tag, age = latest_stable_release()
    offset = rollout_offset_seconds(load_or_create_salt(layout), tag)
    required_age = SOAK_SECONDS + offset
    log(
        f"current={current} latest={tag} age={int(age)}s soak={SOAK_SECONDS}s offset={offset}s required={required_age}s"
    )
    reason = deferral(layout, current, tag, required_age - age, force)
    if reason:
        log(reason)
        return 0
    if dry_run:
        log(f"dry-run: eligible to update {current} -> {tag}")
        return 0
    verify_and_pull(tag)
    if not config_valid(tag, layout):
        layout.failed_tag.write_text(tag + "\n", encoding="utf-8")
        raise RuntimeError(f"{tag} rejected the existing config")
    if swap_to(tag, layout):
        layout.failed_tag.unlink(missing_ok=True)
        log(f"update to {tag} succeeded; {PREVIOUS} kept stopped for manual rollback")
        return 0
    layout.failed_tag.write_text(tag + "\n", encoding="utf-8")
    return 1


def default_gateway() -> str | None:
    for line in Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split()
        if fields[1] == "00000000":
            return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
    return None


def probe_datagram(payload: bytes, destination: tuple[str, int]) -> bytes | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(payload, destination)
        try:
            return sock.recvfrom(2048)[0]
        except OSError:
            return None


def router_maps_ports() -> bool:
    gateway = default_gateway()
    if gateway is None:
        return False
    reply = probe_datagram(b"\x00\x00", (gateway, 5351))
    if (
        reply is not None
        and len(reply) >= 12
        and reply[1] == 128
        and reply[2:4] == b"\x00\x00"
    ):
        return True
    search = (
        b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\n'
        b"MX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    )
    reply = probe_datagram(search, ("239.255.255.250", 1900))
    return reply is not None and b"LOCATION" in reply.upper()


def port_free(port: int, kind: int) -> bool:
    with socket.socket(socket.AF_INET, kind) as sock:
        try:
            sock.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


def unprivileged_port_start() -> int:
    path = Path("/proc/sys/net/ipv4/ip_unprivileged_port_start")
    return int(path.read_text(encoding="ascii")) if path.exists() else 1024


def require_timer_python() -> None:
    probe = run(
        "python3", "-c", "import sys; sys.exit(sys.version_info < (3, 11))", check=False
    )
    if probe.returncode != 0:
        raise RuntimeError(
            "python3 on PATH is older than 3.11; the update timer runs this script through it"
        )


def preflight(port: int, advertise_host: str | None) -> None:
    for tool in ("docker", "gh", "systemctl", "python3"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"required command not found: {tool}")
    require_timer_python()
    run("docker", "info")
    if not container_exists(CONTAINER):
        if port < unprivileged_port_start():
            raise RuntimeError(
                f"port {port} is below net.ipv4.ip_unprivileged_port_start "
                f"({unprivileged_port_start()}); the container has no capabilities. "
                f"Lower the sysctl to {port} or pick a higher --port"
            )
        busy = [
            f"{port}/{name}"
            for name, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM))
            if not port_free(port, kind)
        ]
        busy += [
            f"{p}/tcp"
            for p in (CONTROL_PORT, METRICS_PORT)
            if not port_free(p, socket.SOCK_STREAM)
        ]
        if busy:
            raise RuntimeError(f"ports already in use: {', '.join(busy)}")
    linger = run(
        "loginctl",
        "show-user",
        str(os.getuid()),
        "-p",
        "Linger",
        "--value",
        check=False,
    )
    if linger.stdout.strip() != "yes":
        print(
            f"warning: user lingering is off, so the update timer stops at logout. Fix: sudo loginctl enable-linger {os.environ.get('USER', '$USER')}"
        )
    if advertise_host is None and not router_maps_ports():
        print(
            "warning: the router answers neither NAT-PMP nor UPnP. Forward the port yourself and rerun with --advertise-host PUBLIC_IPV4."
        )


def unit_texts(layout: Layout) -> dict[str, str]:
    search_path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    path = os.pathsep.join(dict.fromkeys(search_path.split(os.pathsep))).replace(
        "%", "%%"
    )
    service = f"""[Unit]
Description=ivnpd delayed container updater
After=network-online.target

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=1800
Environment="PATH={path}"
ExecStart="{layout.script}" --dir "{layout.root}" update
"""
    timer = """[Unit]
Description=ivnpd randomized release check (per-release hash rollout)

[Timer]
OnCalendar=*-*-* 00/6:00:00 UTC
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
"""
    return {f"{UPDATER_UNIT}.service": service, f"{UPDATER_UNIT}.timer": timer}


def unit_dir() -> Path:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return config_home / "systemd" / "user"


def install_updater(layout: Layout) -> None:
    layout.script.parent.mkdir(parents=True, exist_ok=True)
    if layout.script.resolve() != Path(__file__).resolve():
        shutil.copy2(Path(__file__).resolve(), layout.script)
    layout.script.chmod(0o755)
    unit_dir().mkdir(parents=True, exist_ok=True)
    for name, text in unit_texts(layout).items():
        target = unit_dir() / name
        target.unlink(missing_ok=True)
        target.write_text(text, encoding="utf-8")
    run("systemctl", "--user", "daemon-reload")
    run("systemctl", "--user", "enable", "--now", f"{UPDATER_UNIT}.timer")


def install(
    layout: Layout, port: int, advertise_host: str | None, tag: str | None
) -> int:
    preflight(port, advertise_host)
    release = tag or latest_stable_release()[0]
    verify_and_pull(release)
    layout.data.mkdir(mode=0o700, parents=True, exist_ok=True)
    (layout.data / "tmp").mkdir(mode=0o700, exist_ok=True)
    if layout.config.exists():
        log(f"keeping existing config {layout.config}")
    else:
        write_private(
            layout.config, render_config(port, advertise_host, secrets.token_hex(24))
        )
    if not config_valid(release, layout):
        raise RuntimeError("ivnpd rejected the config; fix it and rerun")
    if not container_exists(CONTAINER):
        run(*container_args(release, layout))
        log(f"started {CONTAINER} {release}")
    elif not container_running():
        run("docker", "start", CONTAINER)
        log(f"started stopped container {CONTAINER}")
    else:
        log(
            f"container {CONTAINER} already exists; leaving it running (use `update` to change version)"
        )
    install_updater(layout)
    if not wait_healthy():
        raise RuntimeError(
            f"{CONTAINER} did not become healthy; see `docker logs {CONTAINER}`"
        )
    log(
        "node is up. Floodfill and reachability take a few minutes; verify with `check`."
    )
    log(
        f"back up {layout.data / 'state'} (router.keys, router.state) and {layout.config}"
    )
    return 0


def uninstall(layout: Layout) -> int:
    run("systemctl", "--user", "disable", "--now", f"{UPDATER_UNIT}.timer", check=False)
    run("systemctl", "--user", "stop", f"{UPDATER_UNIT}.service", check=False)
    for name in unit_texts(layout):
        (unit_dir() / name).unlink(missing_ok=True)
    run("systemctl", "--user", "daemon-reload", check=False)
    for name in (CONTAINER, PREVIOUS):
        if container_exists(name):
            log(f"stopping {name} (graceful drain, up to {STOP_TIMEOUT_SECONDS}s)")
            run("docker", "stop", "-t", str(STOP_TIMEOUT_SECONDS), name, check=False)
            run("docker", "rm", name)
    log(
        f"data kept in {layout.root}; delete it only if you do not need the router identity"
    )
    return 0


def archive_entry(router_hash: str) -> bytes:
    raw_url_hash = router_hash.replace("~", "_").rstrip("=")
    return f"routerInfo-{raw_url_hash}.dat".encode()


def run_checks(checks: list[tuple[str, Callable[[], bool]]]) -> int:
    failed = 0
    for name, probe in checks:
        try:
            ok = probe()
        except (
            OSError,
            RuntimeError,
            ValueError,
            KeyError,
            subprocess.CalledProcessError,
        ):
            ok = False
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
        failed += not ok
    return int(failed > 0)


def check(layout: Layout) -> int:
    token = read_token(layout)

    def control(path: str) -> tuple[int, object]:
        status, body = fetch(f"http://127.0.0.1:{CONTROL_PORT}{path}", token, 5)
        return status, json.loads(body)

    @cache
    def stats() -> object:
        return json.loads(fetch(f"{SEED_URL}/stats?netid={NETWORK_ID}", timeout=15)[1])

    def seed_lists_router() -> bool:
        router_hash = str(dig(control("/router-info?format=json")[1], "hash"))
        return (
            archive_entry(router_hash)
            in fetch(f"{SEED_URL}/i2pseeds.su3?netid={NETWORK_ID}")[1]
        )

    def node_ready() -> bool:
        status, payload = control("/readyz")
        readiness = ("floodfill_advertised", "router_reachable")
        return (
            status == 200
            and dig(payload, "ready") is True
            and all(dig(payload, "readiness", key) is True for key in readiness)
        )

    def logs() -> str:
        result = run("docker", "logs", CONTAINER)
        return result.stdout + result.stderr

    def systemd_value(*args: str) -> str:
        return run("systemctl", "--user", *args, check=False).stdout.strip()

    def restart_policy() -> bool:
        fmt = "{{.State.Running}} {{.HostConfig.RestartPolicy.Name}}"
        return (
            run("docker", "inspect", "-f", fmt, CONTAINER).stdout.strip()
            == "true unless-stopped"
        )

    def docker_enabled() -> bool:
        return run("systemctl", "is-enabled", "docker", check=False).returncode == 0

    def lingering() -> bool:
        return (
            run(
                "loginctl", "show-user", str(os.getuid()), "-p", "Linger", "--value"
            ).stdout.strip()
            == "yes"
        )

    checks: list[tuple[str, Callable[[], bool]]] = [
        ("container runs with restart=unless-stopped", restart_policy),
        ("docker daemon enabled at boot", docker_enabled),
        ("user lingering on (timer runs without login)", lingering),
        (
            "update timer enabled",
            lambda: systemd_value("is-enabled", f"{UPDATER_UNIT}.timer") == "enabled",
        ),
        (
            "last update run succeeded",
            lambda: (
                systemd_value(
                    "show", f"{UPDATER_UNIT}.service", "-p", "Result", "--value"
                )
                == "success"
            ),
        ),
        ("healthz ok", healthz_ok),
        (
            "network_id is 105",
            lambda: (
                dig(control("/router-info?format=json")[1], "network_id") == NETWORK_ID
            ),
        ),
        ("readyz 200, floodfill advertised, reachable", node_ready),
        (
            "no public I2P reseed host in logs",
            lambda: PUBLIC_RESEED_PATTERN.search(logs()) is None,
        ),
        ("no ERROR log lines", lambda: "level=ERROR" not in logs()),
        ("ivnp_net reseed archive lists this router", seed_lists_router),
        (
            "ivnp_net reseed stats list floodfill peers",
            lambda: int(str(dig(stats(), "floodfill_peers"))) >= 1,
        ),
    ]
    status = run_checks(checks)
    print(
        f"reseed stats: floodfill_peers={dig(stats(), 'floodfill_peers')} reachable_peers={dig(stats(), 'reachable_peers')}"
    )
    return status


def port_number(text: str) -> int:
    port = int(text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be 1..65535")
    return port


def public_ipv4(text: str) -> str:
    try:
        address = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError as error:
        raise argparse.ArgumentTypeError("must be an IPv4 literal") from error
    if not address.is_global:
        raise argparse.ArgumentTypeError("must be a public IPv4 address")
    return str(address)


def release_tag(text: str) -> str:
    if re.fullmatch(r"v\d+\.\d+\.\d+", text) is None:
        raise argparse.ArgumentTypeError("must look like v0.13.0")
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Install and maintain an ivnpd floodfill node on ivnp_net with Docker."
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=Path.home() / ".local" / "share" / "ivnpd",
        help="node home (default %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    install_parser = commands.add_parser(
        "install", help="verify, configure, start the node and arm the update timer"
    )
    install_parser.add_argument(
        "--port",
        type=port_number,
        default=DEFAULT_PORT,
        help="shared transport port (default %(default)s)",
    )
    install_parser.add_argument(
        "--advertise-host",
        type=public_ipv4,
        help="public IPv4 when the router has no NAT-PMP or UPnP",
    )
    install_parser.add_argument(
        "--tag", type=release_tag, help="release to install (default latest stable)"
    )
    update_parser = commands.add_parser(
        "update", help="apply a delayed release update (run by the timer)"
    )
    update_parser.add_argument(
        "--dry-run", action="store_true", help="report the decision without updating"
    )
    update_parser.add_argument(
        "--force",
        action="store_true",
        help="bypass soak, rollout window and failed-release guard",
    )
    commands.add_parser("check", help="verify the running node and timer")
    commands.add_parser(
        "uninstall", help="remove the node and timer, keep the data directory"
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    layout = Layout(args.dir.expanduser().resolve())
    try:
        match args.command:
            case "install":
                return install(layout, args.port, args.advertise_host, args.tag)
            case "update":
                return update(layout, args.dry_run, args.force)
            case "check":
                return check(layout)
            case _:
                return uninstall(layout)
    except subprocess.CalledProcessError as error:
        print(
            f"error: {' '.join(error.cmd)}: {(error.stderr or '').strip()}",
            file=sys.stderr,
        )
    except (RuntimeError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
