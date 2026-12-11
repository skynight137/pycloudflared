from __future__ import annotations

import atexit
import logging
import re
import subprocess
import threading
import urllib.request
from pathlib import Path
from typing import NamedTuple

from .util import download, get_info

logger = logging.getLogger(__name__)

url_pattern = re.compile(r"(?P<url>https?://\S+\.trycloudflare\.com)")
metrics_pattern = re.compile(r"(?P<url>127\.0\.0\.1:\d+/metrics)")

# cloudflared logs this once a named tunnel connection is established.
_registered_pattern = re.compile(r"Registered tunnel connection")
_metrics_pattern = re.compile(r"(?P<url>127\.0\.0\.1:\d+/metrics)")
# The ingress-config line carries the dashboard hostname(s), e.g.
# config="{\"ingress\":[{\"hostname\":\"test.0x499.my.id\", ...}]}"
# The tunnel token itself does NOT contain the hostname — it only
# carries account id, tunnel id and secret — so the hostname is read
# back from cloudflared's log. The token is never printed, logged,
# or included in any message.
_hostname_pattern = re.compile(r'hostname\\*":\\*"([^"\\]+)')

# Metrics gauge reporting how many edge connections the tunnel holds.
# Zero (or an unreachable metrics endpoint) means the tunnel is down
# even when the process is still alive.
_ha_connections_pattern = re.compile(
    r"^cloudflared_tunnel_ha_connections\s+(\d+)",
    re.MULTILINE,
)

# Watchdog defaults.
_WATCHDOG_METRICS_TIMEOUT = 5.0  # seconds for one metrics fetch
_RESPAWN_MAX_ATTEMPTS = 3  # start attempts per respawn before waiting for the next tick
_RESPAWN_BACKOFF_BASE = 2.0  # seconds; doubled each attempt, capped at 10s
_RESPAWN_BACKOFF_CAP = 10.0
# Extra stderr lines read after the first registration, to catch the
# ingress-config line carrying the dashboard hostname.
_REGISTRATION_EXTRA_LINES = 5


def _parse_ha_connections(metrics_text: str) -> int:
    """Extract the ``cloudflared_tunnel_ha_connections`` gauge value."""
    match = _ha_connections_pattern.search(metrics_text)
    if match is None:
        msg = "cloudflared_tunnel_ha_connections gauge not found in metrics"
        raise ValueError(msg)
    return int(match.group(1))


def _fetch_ha_connections(
    metrics_url: str, timeout: float = _WATCHDOG_METRICS_TIMEOUT
) -> int:
    """Fetch the metrics endpoint and return the HA-connections gauge."""
    with urllib.request.urlopen(metrics_url, timeout=timeout) as resp:  # noqa: S310
        return _parse_ha_connections(resp.read().decode("utf-8", "replace"))


class TunnelInfo(NamedTuple):
    """A running cloudflared tunnel."""

    tunnel: str  # public URL (try-cloudflare URL, or https://<hostname> for named)
    metrics: str  # metrics URL ("" when no metrics port was given)
    process: subprocess.Popen
    hostname: str  # public hostname (trycloudflare host, or named tunnel hostname)


class Tunnel:
    """
    Run a cloudflared tunnel.

    All configuration lives in the constructor; ``run()`` starts the
    tunnel and ``terminate()`` stops it. One instance manages one
    tunnel.

    - ``Tunnel(port=7860)``: anonymous try-cloudflare tunnel
      (``cloudflared tunnel --url``). Needs a local ``port`` to
      expose; returns the random ``*.trycloudflare.com`` URL.
    - ``Tunnel(token="<token>")``: named tunnel (``cloudflared tunnel
      run --token``). The token comes from the Cloudflare Zero Trust
      dashboard (Networks > Tunnels); the public hostname is
      configured dashboard-side, so no port is needed. The hostname
      is read back from cloudflared's log and returned as
      ``TunnelInfo.hostname`` (and ``tunnel`` = ``https://<hostname>``).

    There is no environment-variable fallback for the token — pass it
    explicitly. The token is never printed, logged, or included in any
    message.

    Auto-restart (on by default): after ``run()`` succeeds, a daemon
    watchdog thread checks the tunnel every ``check_interval`` seconds
    — the cloudflared process must be alive, and when a metrics URL
    is available the ``cloudflared_tunnel_ha_connections`` gauge must
    be greater than zero. On an unhealthy check the watchdog logs an
    ERROR with the evidence and respawns the tunnel with the same
    start method (``_run_named`` for a token, ``_run_try_cloudflare``
    otherwise), with backoff between attempts. Pass
    ``auto_restart=False`` to opt out. ``terminate()`` stops the
    watchdog first, so a deliberate stop never respawns. The checker
    logs through the ``pycloudflared.tunnel`` logger.
    """

    def __init__(  # noqa: PLR0913 — config object; all params are independent knobs
        self,
        token: str | None = None,
        port: int | str | None = None,
        metrics_port: int | str | None = None,
        verbose: bool = True,
        *,
        auto_restart: bool = True,
        check_interval: float = 30.0,
    ) -> None:
        self.token = token
        self.port = int(port) if port is not None else None
        self.metrics_port = metrics_port
        self.verbose = verbose
        self.auto_restart = auto_restart
        self.check_interval = check_interval
        self._info: TunnelInfo | None = None
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None

    def run(self) -> TunnelInfo:
        """
        Start the tunnel (returns the running one if already started).

        Returns
        -------
        TunnelInfo (NamedTuple)
            tunnel: str, public URL ("" for a named tunnel whose
                hostname was not found in cloudflared's log)
            metrics: str, metrics url ("" when no metrics port was given)
            process: subprocess.Popen, cloudflared process Popen object
            hostname: str, public hostname ("" when unknown)

        Raises
        ------
        ValueError
            When ``token`` is None and no ``port`` was given.
        RuntimeError
            When cloudflared fails to start or the tunnel never registers.
        """
        if self._info is not None:
            if self.verbose:
                self._print(self._info)
            self._start_watchdog()
            return self._info
        if self.token is None:
            if self.port is None:
                msg = "port is required for a try-cloudflare tunnel (token=None)"
                raise ValueError(msg)
            self._info = self._run_try_cloudflare()
        else:
            self._info = self._run_named()
        if self.verbose:
            self._print(self._info)
        self._start_watchdog()
        return self._info

    def terminate(self) -> None:
        """
        Stop the running tunnel.

        The watchdog is stopped first, so a deliberate stop never
        respawns the tunnel.

        Raises
        ------
        ValueError
            When no tunnel is running.
        """
        if self._info is None:
            msg = "no tunnel is running."
            raise ValueError(msg)
        self._stop_watchdog()
        self._info.process.terminate()
        atexit.unregister(self._info.process.terminate)
        self._info = None

    # -- auto-restart watchdog (daemon thread) -------------------------
    def _start_watchdog(self) -> None:
        """Start the auto-restart watchdog thread (idempotent, auto-on)."""
        if not self.auto_restart:
            return
        thread = self._watchdog_thread
        if thread is not None and thread.is_alive():
            return
        self._watchdog_stop.clear()
        self._watchdog_thread = threading.Thread(
            target=self._watchdog_loop,
            name="pycloudflared-watchdog",
            daemon=True,
        )
        self._watchdog_thread.start()

    def _stop_watchdog(self) -> None:
        """Signal the watchdog loop to exit and wait briefly for it."""
        self._watchdog_stop.set()
        thread = self._watchdog_thread
        self._watchdog_thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _watchdog_loop(self) -> None:
        """Periodic tunnel health check; respawns a confirmed-dead tunnel.

        Runs until the stop event is set (by ``terminate()``). A single
        failing tick never kills the loop — the error is logged and the
        next tick runs on schedule.
        """
        while not self._watchdog_stop.wait(self.check_interval):
            self._watchdog_tick_safe()

    def _watchdog_tick_safe(self) -> None:
        """Run one watchdog tick; a failing tick never kills the loop."""
        try:
            self._watchdog_tick()
        except Exception:
            logger.exception("Tunnel watchdog tick failed")

    def _watchdog_tick(self) -> None:
        """Check health once; respawn the tunnel when unhealthy."""
        if self._watchdog_stop.is_set():
            return
        healthy, evidence = self._check_health()
        if healthy:
            return
        logger.error(
            "Cloudflare tunnel unhealthy — restarting (evidence=%s)",
            evidence,
        )
        self._respawn()

    def _check_health(self) -> tuple[bool, str]:
        """Return (healthy, evidence) for the current tunnel."""
        info = self._info
        if info is None:
            return False, "no tunnel running"
        exit_code = info.process.poll()
        if exit_code is not None:
            return False, f"tunnel process not alive (exit_code={exit_code})"
        if not info.metrics:
            return True, "process alive (no metrics URL)"
        try:
            ha = _fetch_ha_connections(info.metrics)
        except (ValueError, OSError) as e:
            # ValueError: gauge missing; OSError covers URLError/timeout.
            return False, f"metrics fetch failed: {e}"
        if ha == 0:
            return False, "ha_connections=0"
        return True, f"ha_connections={ha}"

    def _respawn(self) -> bool:
        """Restart the tunnel with the original start method.

        Retries up to ``_RESPAWN_MAX_ATTEMPTS`` times with exponential
        backoff. On success ``self._info`` is replaced with the new
        tunnel; on failure it keeps the old (dead) info so the next
        tick retries. Returns True on success.
        """
        backoff = _RESPAWN_BACKOFF_BASE
        for attempt in range(1, _RESPAWN_MAX_ATTEMPTS + 1):
            if self._watchdog_stop.is_set():
                return False
            try:
                if self.token is None:
                    new_info = self._run_try_cloudflare()
                else:
                    new_info = self._run_named()
            except RuntimeError:
                logger.exception(
                    "Cloudflare tunnel restart attempt %d/%d failed",
                    attempt,
                    _RESPAWN_MAX_ATTEMPTS,
                )
                if attempt < _RESPAWN_MAX_ATTEMPTS:
                    self._watchdog_stop.wait(min(backoff, _RESPAWN_BACKOFF_CAP))
                    backoff *= 2
                continue
            if self._watchdog_stop.is_set():
                # Stopped while the new tunnel was starting: clean it
                # up instead of leaking an untracked cloudflared.
                new_info.process.terminate()
                atexit.unregister(new_info.process.terminate)
                return False
            old_info = self._info
            if old_info is not None:
                atexit.unregister(old_info.process.terminate)
            self._info = new_info
            logger.info("Cloudflare tunnel restarted: %s", new_info.tunnel)
            return True
        logger.error("Cloudflare tunnel restart failed after retries — still down")
        return False

    # -- try-cloudflare (token=None) ------------------------------------
    def _run_try_cloudflare(self) -> TunnelInfo:
        info = get_info()
        if not Path(info.executable).exists():
            download(info)

        args = [
            info.executable,
            "tunnel",
            "--url",
            f"http://127.0.0.1:{self.port}",
        ]

        if self.metrics_port is not None:
            args += [
                "--metrics",
                f"127.0.0.1:{self.metrics_port}",
            ]

        cloudflared = subprocess.Popen(  # noqa: S603
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            encoding="utf-8",
        )

        atexit.register(cloudflared.terminate)

        tunnel_url = metrics_url = ""

        # Scan up to 50 stderr lines for the tunnel + metrics URLs.
        for _ in range(50):
            line = cloudflared.stderr.readline()  # pyright: ignore[reportOptionalMemberAccess]

            url_match = url_pattern.search(line)
            metric_match = metrics_pattern.search(line)
            if url_match:
                tunnel_url = url_match.group("url")
            if metric_match:
                metrics_url = "http://" + metric_match.group("url")

            if tunnel_url and metrics_url:
                break

        else:
            msg = "Cloudflared failed to start"
            raise RuntimeError(msg)

        hostname = tunnel_url.split("://", 1)[-1] if tunnel_url else ""
        return TunnelInfo(tunnel_url, metrics_url, cloudflared, hostname)

    # -- named tunnel (token given) --------------------------------------
    def _run_named(self) -> TunnelInfo:
        info = get_info()
        if not Path(info.executable).exists():
            download(info)

        # --metrics is a GLOBAL cloudflared flag: it must come before the
        # `tunnel` subcommand. `cloudflared tunnel run` rejects it in the
        # subcommand position ("flag provided but not defined: -metrics")
        # and exits immediately, so the named tunnel never registers.
        # (The try-cloudflare path uses `tunnel --url`, where --metrics IS
        # valid after `tunnel` — only `tunnel run` is affected.)
        args = [info.executable]

        if self.metrics_port is not None:
            args += [
                "--metrics",
                f"127.0.0.1:{self.metrics_port}",
            ]

        args += [
            "tunnel",
            "--no-autoupdate",
            "run",
            "--token",
            self.token,
        ]

        cloudflared = subprocess.Popen(  # noqa: S603
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            encoding="utf-8",
        )

        atexit.register(cloudflared.terminate)

        try:
            metrics_url, hostname = self._wait_for_registration(cloudflared)
        except RuntimeError:
            cloudflared.terminate()
            atexit.unregister(cloudflared.terminate)
            raise

        tunnel_url = f"https://{hostname}" if hostname else ""
        return TunnelInfo(tunnel_url, metrics_url, cloudflared, hostname)

    def _wait_for_registration(
        self,
        cloudflared: subprocess.Popen,
    ) -> tuple[str, str]:
        """
        Read cloudflared stderr until the tunnel registers.

        Returns
        -------
        (metrics_url, hostname)
            Metrics url ("" when no metrics port was given) and the
            dashboard hostname parsed from the ingress-config line
            ("" when it was not seen).

        Raises
        ------
        RuntimeError
            When cloudflared exits early or the tunnel never registers.
        """
        registered = False
        metrics_url = ""
        hostname = ""
        lines_after_reg = 0
        # Scan up to 50 stderr lines for the registration, metrics URL
        # and hostname. The ingress-config line (with the hostname)
        # usually arrives a couple of lines after the first
        # registration, so after registering we keep reading a few
        # more lines for it before stopping.
        for _ in range(50):
            if cloudflared.poll() is not None:
                break
            line = cloudflared.stderr.readline()  # pyright: ignore[reportOptionalMemberAccess]
            if _registered_pattern.search(line):
                registered = True
            metric_match = _metrics_pattern.search(line)
            if metric_match:
                metrics_url = "http://" + metric_match.group("url")
            if not hostname:
                host_match = _hostname_pattern.search(line)
                if host_match:
                    hostname = host_match.group(1)
            if registered:
                lines_after_reg += 1
                if (self.metrics_port is None or metrics_url) and (
                    hostname or lines_after_reg >= _REGISTRATION_EXTRA_LINES
                ):
                    break

        if not registered:
            msg = "Cloudflared failed to start the named tunnel"
            raise RuntimeError(msg)
        return metrics_url, hostname

    @staticmethod
    def _print(info: TunnelInfo) -> None:
        if info.tunnel:
            print(f" * Running on {info.tunnel}")  # noqa: T201
        elif info.hostname:
            print(f" * Named tunnel running on {info.hostname}")  # noqa: T201
        else:
            print(" * Named tunnel running")  # noqa: T201
        if info.metrics:
            print(f" * Traffic stats available on {info.metrics}")  # noqa: T201
