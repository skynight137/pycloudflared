from __future__ import annotations

import atexit
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

from .util import download, get_info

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
    """

    def __init__(
        self,
        token: str | None = None,
        port: int | str | None = None,
        metrics_port: int | str | None = None,
        verbose: bool = True,
    ) -> None:
        self.token = token
        self.port = int(port) if port is not None else None
        self.metrics_port = metrics_port
        self.verbose = verbose
        self._info: TunnelInfo | None = None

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
        return self._info

    def terminate(self) -> None:
        """
        Stop the running tunnel.

        Raises
        ------
        ValueError
            When no tunnel is running.
        """
        if self._info is None:
            msg = "no tunnel is running."
            raise ValueError(msg)
        self._info.process.terminate()
        atexit.unregister(self._info.process.terminate)
        self._info = None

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
                    hostname or lines_after_reg >= 5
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
