from __future__ import annotations

import atexit
import os
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

from .util import download, get_info

DEFAULT_LINES_TO_CHECK = 50

url_pattern = re.compile(r"(?P<url>https?://\S+\.trycloudflare\.com)")
metrics_pattern = re.compile(r"(?P<url>127\.0\.0\.1:\d+/metrics)")

# cloudflared logs this once a named tunnel connection is established.
# The token itself is never printed, logged, or included in any message.
_registered_pattern = re.compile(r"Registered tunnel connection")
_metrics_pattern = re.compile(r"(?P<url>127\.0\.0\.1:\d+/metrics)")


def get_lines_to_check() -> int:
    return int(os.getenv("PYCLOUDFLARED_LINES_TO_CHECK", DEFAULT_LINES_TO_CHECK))


class Urls(NamedTuple):
    tunnel: str
    metrics: str
    process: subprocess.Popen


class Tunnel(NamedTuple):
    """A running named cloudflared tunnel."""

    metrics: str
    process: subprocess.Popen


def resolve_tunnel_token(tunnel_token: str | None = None) -> str:
    """
    Resolve the tunnel token.

    The token must be passed explicitly as ``tunnel_token``. There is
    no environment-variable fallback.

    Returns
    -------
    str
        The tunnel token.

    Raises
    ------
    ValueError
        When no token is provided. The message never contains the
        token value.
    """
    if tunnel_token:
        return tunnel_token
    msg = "No tunnel token provided. Pass tunnel_token=<token>."
    raise ValueError(msg)


class TryCloudflare:
    def __init__(self):
        self.running: dict[int, Urls] = {}

    def __call__(
        self,
        port: int | str,
        metrics_port: int | str | None = None,
        verbose: bool = True,
    ) -> Urls:
        """
        launches 'trycloudflare' cloudflared tunnel on the given port
        <https://try.cloudflare.com>

        Parameters
        ----------
        port : int | str
            port to launch the tunnel on.
        metrics_port : int | str | None, optional, default None
            port to launch the metrics server on,
            if None, cloudflared will use a random port to launch the metrics server on.
        verbose : bool, default True
            print the tunnel url and metrics url

        Returns
        -------
        Urls (NamedTuple)
            tunnel: str, tunnel url
            metrics: str, metrics url
            process: subprocess.Popen, cloudflared process Popen object

        Raises
        ------
        RuntimeError
            When cloudflared fails to start
        """
        info = get_info()
        if not Path(info.executable).exists():
            download(info)

        port = int(port)
        if port in self.running:
            urls = self.running[port]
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

        lines = get_lines_to_check()
        for _ in range(lines):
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

        urls = Urls(tunnel_url, metrics_url, cloudflared)
        if verbose:
            self._print(urls.tunnel, urls.metrics)

        self.running[port] = urls
        return urls

    @staticmethod
    def _print(tunnel_url: str, metrics_url: str) -> None:
        print(f" * Running on {tunnel_url}")  # noqa: T201
        print(f" * Traffic stats available on {metrics_url}")  # noqa: T201

    def terminate(self, port: int | str) -> None:
        """
        terminates the cloudflared tunnel on the given port

        Parameters
        ----------
        port : int | str
            port to terminate the tunnel on.

        Raises
        ------
        ValueError
            When the port is not running
        """
        port = int(port)
        if port in self.running:
            self.running[port].process.terminate()
            atexit.unregister(self.running[port].process.terminate)
            del self.running[port]
        else:
            msg = f"port {port!r} is not running."
            raise ValueError(msg)


try_cloudflare = TryCloudflare()


class NamedTunnel:
    """
    Run a named cloudflared tunnel with your own token.

    Mirrors :class:`TryCloudflare`, but for named tunnels
    (``cloudflared tunnel run --token``) instead of anonymous
    trycloudflare tunnels. The tunnel hostname is configured
    dashboard-side (Cloudflare Zero Trust > Networks > Tunnels).
    """

    def __init__(self) -> None:
        self._running: Tunnel | None = None

    def __call__(
        self,
        tunnel_token: str | None = None,
        metrics_port: int | str | None = None,
        verbose: bool = True,
    ) -> Tunnel:
        """
        Launch a named cloudflared tunnel using the given token.

        Parameters
        ----------
        tunnel_token : str | None, optional, default None
            Tunnel token (from the Cloudflare Zero Trust dashboard:
            Networks > Tunnels). The token must be passed explicitly;
            there is no environment-variable fallback.
        metrics_port : int | str | None, optional, default None
            Port to launch the metrics server on. If None, no metrics
            server is started.
        verbose : bool, default True
            Print a short note once the tunnel is up.

        Returns
        -------
        Tunnel (NamedTuple)
            metrics: str, metrics url ("" when no metrics port was given)
            process: subprocess.Popen, cloudflared process Popen object

        Raises
        ------
        ValueError
            When no tunnel token is available.
        RuntimeError
            When cloudflared fails to start or the tunnel never registers.
        """
        token = resolve_tunnel_token(tunnel_token)

        if self._running is not None:
            if verbose:
                self._print(self._running.metrics)
            return self._running

        info = get_info()
        if not Path(info.executable).exists():
            download(info)

        args = [
            info.executable,
            "tunnel",
            "--no-autoupdate",
            "run",
            "--token",
            token,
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

        running = Tunnel(metrics_url, cloudflared)
        if verbose:
            self._print(running.metrics)
        self._running = running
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
        lines = get_lines_to_check()
        for _ in range(lines):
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
    def _print(metrics_url: str) -> None:
        print(" * Named tunnel running")  # noqa: T201
        if metrics_url:
            print(f" * Traffic stats available on {metrics_url}")  # noqa: T201

    def terminate(self) -> None:
        """
        Terminate the running named tunnel.

        Raises
        ------
        ValueError
            When no named tunnel is running.
        """
        if self._running is not None:
            self._running.process.terminate()
            atexit.unregister(self._running.process.terminate)
            self._running = None
        else:
            msg = "no named tunnel is running."
            raise ValueError(msg)


tunnel = NamedTunnel()
