"""Tests for the pycloudflared auto-restart watchdog (pytest style).

No real cloudflared process is spawned; ``Tunnel._run_named`` /
``Tunnel._run_try_cloudflare`` and the metrics fetch are mocked.
"""

import time
from contextlib import suppress
from unittest.mock import patch

import pytest

from pycloudflared.tunnel import Tunnel, TunnelInfo, _parse_ha_connections

METRICS_URL = "http://127.0.0.1:6000/metrics"


class FakePopen:
    """Minimal stand-in for subprocess.Popen."""

    def __init__(self, exit_code=None):
        self._exit_code = exit_code
        self.terminated = False

    def poll(self):
        return self._exit_code

    def terminate(self):
        self.terminated = True
        if self._exit_code is None:
            self._exit_code = -15


def _make_info(process, metrics=METRICS_URL):
    return TunnelInfo(
        tunnel="https://example.test",
        metrics=metrics,
        process=process,
        hostname="example.test",
    )


def _wait_until(predicate, timeout=2.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


@pytest.fixture
def tunnel_factory():
    """Create Tunnel instances; terminate them all after the test."""
    tunnels = []

    def _make(**kwargs):
        kwargs.setdefault("verbose", False)
        kwargs.setdefault("check_interval", 0.05)
        tunnel = Tunnel(**kwargs)
        tunnels.append(tunnel)
        return tunnel

    yield _make
    for tunnel in tunnels:
        with suppress(ValueError):
            tunnel.terminate()


def test_watchdog_starts_by_default(tunnel_factory):
    """Auto-on: run() starts the watchdog thread."""
    proc = FakePopen()
    tunnel = tunnel_factory(token="test-token")
    with patch.object(Tunnel, "_run_named", return_value=_make_info(proc)):
        tunnel.run()
    assert tunnel._watchdog_thread is not None
    assert tunnel._watchdog_thread.is_alive()
    assert tunnel._watchdog_thread.daemon


def test_watchdog_opt_out(tunnel_factory):
    """auto_restart=False: run() starts no watchdog thread."""
    proc = FakePopen()
    tunnel = tunnel_factory(token="test-token", auto_restart=False)
    with patch.object(Tunnel, "_run_named", return_value=_make_info(proc)):
        tunnel.run()
    assert tunnel._watchdog_thread is None


def test_healthy_no_respawn(tunnel_factory):
    """Healthy tunnel (process alive, HA>0): no respawn across ticks."""
    proc = FakePopen()
    tunnel = tunnel_factory(token="test-token")
    with patch.object(
        Tunnel, "_run_named", return_value=_make_info(proc)
    ) as run_named, patch("pycloudflared.tunnel._fetch_ha_connections", return_value=4):
        tunnel.run()
        time.sleep(0.3)  # ~6 ticks at 0.05s interval
        assert run_named.call_count == 1


def test_respawn_on_process_death(tunnel_factory):
    """Dead process: watchdog respawns and replaces self._info."""
    proc1 = FakePopen()
    proc2 = FakePopen()
    info1 = _make_info(proc1)
    # Respawned info has no metrics URL, so the next tick is healthy
    # (process-alive only) and does not respawn again.
    info2 = _make_info(proc2, metrics="")
    tunnel = tunnel_factory(token="test-token")
    with patch.object(Tunnel, "_run_named", side_effect=[info1, info2]) as run_named:
        tunnel.run()
        proc1._exit_code = 1  # simulate cloudflared dying
        respawned = _wait_until(lambda: run_named.call_count == 2)
        assert respawned, "watchdog did not respawn"
        assert tunnel._info is info2
        assert tunnel._watchdog_thread.is_alive()


def test_ha_zero_triggers_respawn(tunnel_factory):
    """Process alive but HA=0: watchdog respawns."""
    proc1 = FakePopen()
    proc2 = FakePopen()
    info1 = _make_info(proc1)
    # Respawned info has no metrics URL, so the next tick is healthy
    # (process-alive only) and does not respawn again.
    info2 = _make_info(proc2, metrics="")
    tunnel = tunnel_factory(token="test-token")
    with patch.object(
        Tunnel, "_run_named", side_effect=[info1, info2]
    ) as run_named, patch("pycloudflared.tunnel._fetch_ha_connections", return_value=0):
        tunnel.run()
        respawned = _wait_until(lambda: run_named.call_count == 2)
        assert respawned, "HA=0 did not trigger respawn"
        assert tunnel._info is info2


def test_terminate_stops_watchdog_no_respawn(tunnel_factory):
    """Deliberate stop: no respawn after terminate()."""
    proc = FakePopen()
    # Long interval so no tick fires during this test; terminate()
    # wakes the sleeping thread immediately via the stop event.
    tunnel = tunnel_factory(token="test-token", check_interval=10.0)
    with patch.object(Tunnel, "_run_named", return_value=_make_info(proc)) as run_named:
        tunnel.run()
        proc._exit_code = 1  # process dies
        tunnel.terminate()  # deliberate stop
        time.sleep(0.2)
        assert run_named.call_count == 1
    assert tunnel._watchdog_thread is None


def test_respawn_failure_keeps_old_info(tunnel_factory):
    """Respawn attempts all fail: old info kept, watchdog keeps trying."""
    proc = FakePopen()
    info = _make_info(proc)
    tunnel = tunnel_factory(token="test-token")
    calls = {"n": 0}

    def _run_named_side_effect():
        calls["n"] += 1
        if calls["n"] == 1:
            return info
        msg = "boom"
        raise RuntimeError(msg)

    with patch.object(
        Tunnel, "_run_named", side_effect=_run_named_side_effect
    ) as run_named, patch("pycloudflared.tunnel._RESPAWN_BACKOFF_BASE", 0.01), patch(
        "pycloudflared.tunnel._RESPAWN_BACKOFF_CAP", 0.05
    ):
        tunnel.run()
        proc._exit_code = 1
        # At least one full respawn cycle (3 failed attempts).
        attempted = _wait_until(lambda: run_named.call_count >= 4, timeout=3.0)
        assert attempted, "respawn cycle did not run"
        assert tunnel._info is info
        assert tunnel._watchdog_thread.is_alive()


def test_parse_ha_connections():
    text = (
        "# HELP cloudflared_tunnel_ha_connections\n"
        "# TYPE cloudflared_tunnel_ha_connections gauge\n"
        "cloudflared_tunnel_ha_connections 4\n"
    )
    assert _parse_ha_connections(text) == 4
    with pytest.raises(ValueError, match="gauge not found"):
        _parse_ha_connections("no gauge here\n")
