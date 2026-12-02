"""Shared fixtures: a clock, a signed parent chain, and a Flask client."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from dns_host.app import create_app
from dns_host.config import DEFAULT_TYPES, Settings
from dns_host.names import normalise_name
from dns_host.notify import RecordingNotifier
from dns_host.storage import Store
from tests.support import Lab


class Clock:

    def __init__(self, start: int | None = None):
        self.t = int(start if start is not None else time.time())

    def __call__(self) -> int:
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def syslog_lines(monkeypatch):
    """JSON lines ``log()`` sends to syslog."""

    recorded = []
    monkeypatch.setattr("dns_host.logutil._opened", False)

    def openlog(*_args, **_kwargs):
        return None

    def write(_priority, line):
        recorded.append(line)

    monkeypatch.setattr("syslog.openlog", openlog)
    monkeypatch.setattr("syslog.syslog", write)
    return recorded


@pytest.fixture
def lab(clock):
    return Lab(clock.t)


@pytest.fixture
def settings(tmp_path: Path, clock, lab, monkeypatch):
    monkeypatch.setattr("dns_host.config.DATA_DIR", tmp_path)
    return Settings(
        service_ns=list(lab.service_ns),
        secondaries=[("127.0.0.1", 9)],
        resolver_base_url="https://resolver.test/",
        catalog_zone=normalise_name("catalog.svc.test."),
        catalog_rname=normalise_name("hostmaster.svc.test."),
        trust_anchors=[lab.root_ds],
        type_allowlist=frozenset(item.strip().upper()
                                 for item in DEFAULT_TYPES.split(",")
                                 if item.strip()),
        health_check_dns=False,
        now_fn=clock,
        rate_limit_requests=100,
        parent_query_budget=100,
        zone_update_limit=100,
        parent_submit_limit=100,
    )


@pytest.fixture
def env(tmp_path, clock, lab, settings):
    store = Store(tmp_path / "host.db")
    store.ensure_catalog(clock.t)
    notifier = RecordingNotifier()
    app = create_app(settings, lookup=lab, store=store, notifier=notifier)
    return type(
        "Env",
        (),
        {
            "clock": clock,
            "lab": lab,
            "settings": settings,
            "store": store,
            "notifier": notifier,
            "client": app.test_client(),
        },
    )()


def post(env,
         body,
         apex=None,
         ip="203.0.113.10",
         raw=None,
         content_type="application/json"):
    if apex is None:
        apex = str(body.get("apex", "user.example.")).rstrip(".")
    data = raw if raw is not None else __import__("json").dumps(body).encode()
    response = env.client.post(
        f"/v1/zones/{apex}",
        data=data,
        headers={
            "Content-Type": content_type,
            "X-Real-IP": ip
        },
    )
    if response.status_code in (200, 201):
        from dns_host.controller import Controller

        Controller(env.settings, env.store, notifier=env.notifier).run_once()
    return response
