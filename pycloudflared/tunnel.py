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
# The token itself is never printed, logged, or included in any message.
_registered_pattern = re.compile(r"Registered tunnel connection")
_metrics_pattern = re.compile(r"(?P<url>127\.0\.0\.1:\d+/metrics)")


class TunnelInfo(NamedTuple):
    """A running cloudflared tunnel."""

    tunnel: str  # public URL for try-cloudflare; "" for a named tunnel
    metrics: str
    process: subprocess.Popen


class Tunnel:
    """
    Run a cloudflared tunnel.

    One class for both tunnel kinds — the only difference is the token:

    - ``Tunnel()`` / ``Tunnel(token=None)``: anonymous trycloudflare
      tunnel (``cloudflared tunnel --url``). Needs a local ``port``
      to expose; returns the random ``*.trycloudflare.com`` URL.
    - ``Tunnel(token="<token>")``: named tunnel (``cloudflared tunnel
      run --token``). The token comes from the Cloudflare Zero Trust
      dashboard (Networks > Tunnels); the public hostname is
      configured dashboard-side, so no port is needed.

    There is no environment-variable fallback for the token — pass it
    explicitly. The token is never printed, logged, or included in any
    message.
    """

    def __init__(self, token: str | None = None) -> None:
        self.token = token
        self._running_try: dict[int, TunnelInfo] = {}
        self._running_named: TunnelInfo | None = None

    def __call__(
        self,
        port: int | str | None = None,
        metrics_port: int | str | None = None,
        verbose: bool = True,
    ) -> TunnelInfo:
        """
        Launch the tunnel.

        Parameters
        ----------
        port : int | str | None, optional, default None
            Local port to expose. Required when ``token`` is None
            (try-cloudflare); ignored for a named tunnel.
        metrics_port : int | str | None, optional, default None
            Port to launch the metrics server on. If None, no metrics
            server is started.
        verbose : bool, default True
            Print a short note once the tunnel is up.

        Returns
        -------
        TunnelInfo (NamedTuple)
            tunnel: str, public URL ("" for a named tunnel)
            metrics: str, metrics url ("" when no metrics port was given)
            process: subprocess.Popen, cloudflared process Popen object

        Raises
        ------
        ValueError
            When ``token`` is None and no ``port`` is given.
        RuntimeError
            When cloudflared fails to start or the tunnel never registers.
        """
        if self.token is None:
            if port is None:
                msg = "port is required for a try-cloudflare tunnel (token=None)"
                raise ValueError(msg)
            return self._run_try_cloudflare(port, metrics_port, verbose)
        return self._run_named(metrics_port, verbose)

    # -- try-cloudflare (token=None) ------------------------------------
    def _run_try_cloudflare(
        self,
        port: int | str,
        metrics_port: int | str | None,
        verbose: bool,
    ) -> TunnelInfo:
        info = get_info()
        if not Path(info.executable).exists():
            download(info)

        port = int(port)
        if port in self._running_try:
            urls = self._running_try[port]
            if verbose:
                self._print(urls.tunnel, urls.metrics)
            return urls

        args = [
            info.executable,
            "tunnel",
            "--url",
            f"http://127.0.0.1:{port}",
        ]

        if metrics_port is not None:
            args += [
                "--metrics",
                f"127.0.0.1:{metrics_port}",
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

        urls = TunnelInfo(tunnel_url, metrics_url, cloudflared)
        if verbose:
            self._print(urls.tunnel, urls.metrics)

        self._running_try[port] = urls
        return urls

    # -- named tunnel (token given) --------------------------------------
    def _run_named(
        self,
        metrics_port: int | str | None,
        verbose: bool,
    ) -> TunnelInfo:
        if self._running_named is not None:
            if verbose:
                self._print(self._running_named.tunnel, self._running_named.metrics)
            return self._running_named

        info = get_info()
        if not Path(info.executable).exists():
            download(info)

        args = [
            info.executable,
            "tunnel",
            "--no-autoupdate",
            "run",
            "--token",
            self.token,
        ]

        if metrics_port is not None:
            args += [
                "--metrics",
                f"127.0.0.1:{metrics_port}",
            ]

        cloudflared = subprocess.Popen(  # noqa: S603
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            encoding="utf-8",
        )

        atexit.register(cloudflared.terminate)

        try:
            metrics_url = self._wait_for_registration(cloudflared, metrics_port)
        except RuntimeError:
            cloudflared.terminate()
            atexit.unregister(cloudflared.terminate)
            raise

        running = TunnelInfo("", metrics_url, cloudflared)
        if verbose:
            self._print(running.tunnel, running.metrics)
        self._running_named = running
        return running

    @staticmethod
    def _wait_for_registration(
        cloudflared: subprocess.Popen,
        metrics_port: int | str | None,
    ) -> str:
        """
        Read cloudflared stderr until the tunnel registers.

        Returns
        -------
        str
            Metrics url ("" when no metrics port was given).

        Raises
        ------
        RuntimeError
            When cloudflared exits early or the tunnel never registers.
        """
        registered = False
        metrics_url = ""
        # Scan up to 50 stderr lines for the registration + metrics URL.
        for _ in range(50):
            if cloudflared.poll() is not None:
                break
            line = cloudflared.stderr.readline()  # pyright: ignore[reportOptionalMemberAccess]
            if _registered_pattern.search(line):
                registered = True
            metric_match = _metrics_pattern.search(line)
            if metric_match:
                metrics_url = "http://" + metric_match.group("url")
            if registered and (metrics_port is None or metrics_url):
                break

        if not registered:
            msg = "Cloudflared failed to start the named tunnel"
            raise RuntimeError(msg)
        return metrics_url

    @staticmethod
    def _print(tunnel_url: str, metrics_url: str) -> None:
        if tunnel_url:
            print(f" * Running on {tunnel_url}")  # noqa: T201
        else:
            print(" * Named tunnel running")  # noqa: T201
        if metrics_url:
            print(f" * Traffic stats available on {metrics_url}")  # noqa: T201

    def terminate(self, port: int | str | None = None) -> None:
        """
        Terminate a running tunnel.

        Parameters
        ----------
        port : int | str | None, optional, default None
            For a try-cloudflare tunnel (``token`` is None), the port
            to terminate. For a named tunnel, ignored.

        Raises
        ------
        ValueError
            When no matching tunnel is running.
        """
        if self.token is not None:
            if self._running_named is not None:
                self._running_named.process.terminate()
                atexit.unregister(self._running_named.process.terminate)
                self._running_named = None
            else:
                msg = "no named tunnel is running."
                raise ValueError(msg)
            return

        if port is None:
            msg = "port is required to terminate a try-cloudflare tunnel"
            raise ValueError(msg)
        port = int(port)
        if port in self._running_try:
            self._running_try[port].process.terminate()
            atexit.unregister(self._running_try[port].process.terminate)
            del self._running_try[port]
        else:
            msg = f"port {port!r} is not running."
            raise ValueError(msg)


# Anonymous try-cloudflare tunnel (token=None). For a named tunnel,
# construct your own: Tunnel(token="<token>")().
try_cloudflare = Tunnel()
