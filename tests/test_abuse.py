"""Submission caps: zone size before validation, and the three rate limits."""

import json
from datetime import datetime, timezone

from dns_host.config import Settings
from dns_host.pipeline import verify_signatures
from dns_host.zone import parse_upload, submitted_record_count
from tests.conftest import post


def _txt_zone(count: int, apex: str = "user.example.") -> dict:
    name = apex if apex.endswith(".") else apex + "."
    return {
        "kind":
        "dnsauth#signedZone",
        "apex":
        name,
        "rrsets": [{
            "kind": "dns#resourceRecordSet",
            "name": name,
            "type": "TXT",
            "ttl": 300,
            "rrdatas": [f'"item-{index}"' for index in range(count)],
        }],
    }


def _rrset(name: str, rdtype: str, count: int) -> dict:
    return {
        "kind": "dns#resourceRecordSet",
        "name": name,
        "type": rdtype,
        "ttl": 300,
        "rrdatas": [f'"item-{index}"' for index in range(count)],
    }


def test_missing_limits_use_the_built_in_defaults():
    loaded = Settings.from_mapping({})
    bare = Settings()
    assert loaded.max_records == bare.max_records == 100
    assert loaded.zone_update_limit == bare.zone_update_limit == 10
    assert loaded.zone_update_window_seconds == 600
    assert loaded.parent_submit_limit == 30
    assert loaded.parent_submit_window_seconds == 60
    assert loaded.rate_limit_requests == 30
    assert loaded.rate_limit_window_seconds == 60
    assert loaded.apexes_per_parent_per_day == 0
    assert Settings.from_mapping({"max_records": None}).max_records == 100
    assert Settings.from_mapping({"max_records": ""}).max_records == 100


def test_record_count_skips_generated_dnssec_and_keeps_dnskey():
    body = {
        "rrsets": [
            _rrset("user.example.", "TXT", 2),
            _rrset("user.example.", "DNSKEY", 2),
            _rrset("user.example.", "NSEC3PARAM", 1),
            _rrset("user.example.", "RRSIG", 9),
            _rrset("user.example.", "nsec", 3),
            _rrset("user.example.", "NSEC3", 4),
            _rrset("user.example.", "TYPE46", 5),
            _rrset("user.example.", "47", 6),
        ],
    }
    # TXT, DNSKEY, and NSEC3PARAM. RRSIG, NSEC, NSEC3, TYPE46, and "47" are out.
    assert submitted_record_count(body) == 5


def test_a_normal_signed_zone_fits_under_the_default_cap(env):
    zone = env.lab.zone()
    count = submitted_record_count(zone)
    raw = sum(len(item["rrdatas"]) for item in zone["rrsets"])
    assert count is not None and count < raw
    assert count <= 100
    assert any(item["type"] == "DNSKEY" for item in zone["rrsets"])
    response = post(env, zone)
    assert response.status_code == 201, response.get_json()


def test_oversized_zone_is_rejected_before_validation(env, monkeypatch):
    """One RRset of data records over the cap is too big before parse or DNSSEC.

    ``max_rrsets`` would still allow that single set. The data-record count
    is what rejects it, and nothing after the count is allowed to run.
    """

    def explode(*_args, **_kwargs):
        raise AssertionError("oversized zone did further work")

    monkeypatch.setattr("dns_host.admit.parse_upload", explode)
    monkeypatch.setattr("dns_host.admit.offline_checks", explode)
    monkeypatch.setattr("dns_host.admit.parent_checks", explode)
    monkeypatch.setattr("dns_host.admit.verify_signatures", explode)
    monkeypatch.setattr("dns_host.admit.Catalog.load", explode)
    extra = env.settings.max_records + 1
    response = post(env, _txt_zone(extra))
    assert response.status_code == 413
    body = response.get_json()
    assert body["error"] == "zone_too_big"
    assert "too big" in body["message"]
    assert str(extra) in body["message"]
    assert env.lab.calls == []


def test_signatures_and_denial_records_do_not_push_a_zone_over_the_cap(env, monkeypatch):
    calls = {"parse": 0}
    real = parse_upload

    def wrapped(*args, **kwargs):
        calls["parse"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr("dns_host.admit.parse_upload", wrapped)
    limit = env.settings.max_records
    body = _txt_zone(limit)
    name = body["apex"]
    body["rrsets"].extend([
        _rrset(name, "RRSIG", 40),
        _rrset(name, "NSEC", 10),
        _rrset(name, "NSEC3", 10),
    ])
    response = post(env, body)
    assert calls["parse"] == 1
    assert response.get_json()["error"] != "zone_too_big"
    assert env.lab.calls == []

    def explode(*_args, **_kwargs):
        raise AssertionError("DNSKEY over the cap was parsed")

    monkeypatch.setattr("dns_host.admit.parse_upload", explode)
    body["rrsets"].append(_rrset(name, "DNSKEY", 1))
    rejected = post(env, body)
    assert rejected.status_code == 413
    assert rejected.get_json()["error"] == "zone_too_big"
    assert env.lab.calls == []


def test_the_record_cap_allows_exactly_max_records(env, monkeypatch):
    calls = {"parse": 0}
    real = parse_upload

    def wrapped(*args, **kwargs):
        calls["parse"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr("dns_host.admit.parse_upload", wrapped)
    response = post(env, _txt_zone(env.settings.max_records))
    assert calls["parse"] == 1
    assert response.status_code != 413
    assert response.get_json()["error"] != "zone_too_big"
    assert env.lab.calls == []


def test_oversized_zone_does_not_spend_the_zone_update_budget(env):
    env.settings.zone_update_limit = 1
    rejected = post(env, _txt_zone(env.settings.max_records + 1))
    assert rejected.status_code == 413
    follow = post(env, {
        "kind": "dnsauth#signedZone",
        "apex": "user.example.",
        "rrsets": [],
    })
    assert follow.status_code != 429
    assert follow.get_json()["error"] != "rate_limited"


def test_zone_update_rate_limit_is_per_apex_and_skips_validation(env, monkeypatch):
    env.settings.zone_update_limit = 1
    calls = {"parse": 0}
    real = parse_upload

    def wrapped(*args, **kwargs):
        calls["parse"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr("dns_host.admit.parse_upload", wrapped)
    first = post(env, _txt_zone(1))
    assert first.status_code != 429
    assert calls["parse"] == 1
    second = post(env, _txt_zone(1))
    assert second.status_code == 429
    body = second.get_json()
    assert body["error"] == "rate_limited"
    assert "zone update" in body["message"]
    assert calls["parse"] == 1
    other = post(env, _txt_zone(1, apex="other.example."))
    assert other.status_code != 429
    assert calls["parse"] == 2
    assert env.lab.calls == []


def test_parent_submit_rate_limit_skips_signature_checks(env, monkeypatch):
    env.settings.parent_submit_limit = 1
    seen = {"signatures": 0}

    def wrapped(*args, **kwargs):
        seen["signatures"] += 1
        return verify_signatures(*args, **kwargs)

    monkeypatch.setattr("dns_host.admit.verify_signatures", wrapped)
    first = post(env, env.lab.zone())
    assert first.status_code == 201, first.get_json()
    assert seen["signatures"] == 1
    env.clock.t += 5
    second = post(env, env.lab.zone(serial=env.clock.t))
    assert second.status_code == 429
    body = second.get_json()
    assert body["error"] == "rate_limited"
    assert "parent zone" in body["message"]
    assert seen["signatures"] == 1


def test_zero_disables_the_zone_and_parent_submission_rates(env):
    env.settings.zone_update_limit = 0
    env.settings.parent_submit_limit = 0
    for _ in range(3):
        response = post(env, {
            "kind": "dnsauth#signedZone",
            "apex": "user.example.",
            "rrsets": [],
        })
        assert response.status_code != 429


def test_forwarded_headers_do_not_override_a_non_loopback_peer(env):
    env.settings.rate_limit_requests = 1

    def send(peer, real_ip, forwarded):
        return env.client.post(
            "/v1/zones/user.example",
            data=b"{",
            headers={
                "Content-Type": "application/json",
                "X-Real-IP": real_ip,
                "X-Forwarded-For": forwarded,
            },
            environ_base={"REMOTE_ADDR": peer},
        )

    first = send("198.51.100.20", "203.0.113.8", "203.0.113.8")
    second = send("198.51.100.20", "203.0.113.9", "203.0.113.9")
    other = send("198.51.100.21", "203.0.113.8", "203.0.113.8")
    assert first.status_code == 400
    assert second.status_code == 429
    assert second.get_json()["error"] == "rate_limited"
    assert other.status_code == 400
    assert env.lab.calls == []


def test_loopback_proxy_uses_x_real_ip_not_forwarded_for(env):
    env.settings.rate_limit_requests = 1

    def send(real_ip, forwarded):
        return env.client.post(
            "/v1/zones/user.example",
            data=b"{",
            headers={
                "Content-Type": "application/json",
                "X-Real-IP": real_ip,
                "X-Forwarded-For": forwarded,
            },
        )

    first = send("203.0.113.5", "198.51.100.50")
    second = send("203.0.113.5", "198.51.100.51")
    other = send("203.0.113.6", "203.0.113.5")
    assert first.status_code == 400
    assert second.status_code == 429
    assert other.status_code == 400
    assert env.lab.calls == []


def _limit_lines(syslog_lines, limit):
    rows = []
    for line in syslog_lines:
        row = json.loads(line)
        if row.get("limit") == limit:
            rows.append(row)
    return rows


def test_zone_too_big_is_one_syslog_line(env, syslog_lines):
    extra = env.settings.max_records + 1
    response = post(env, _txt_zone(extra), ip="203.0.113.7")
    assert response.status_code == 413
    assert set(response.get_json()) == {"error", "message"}
    rows = _limit_lines(syslog_lines, "max_records")
    assert len(rows) == 1
    row = rows[0]
    assert row["msg"] == "zone rejected"
    assert row["apex"] == "user.example."
    assert row["client_ip"] == "203.0.113.7"
    assert row["error"] == "zone_too_big"
    assert row["records"] == extra
    assert "rate" not in row
    assert "message" not in row


def test_per_ip_limit_is_one_syslog_line(env, syslog_lines):
    env.settings.rate_limit_requests = 1
    assert post(env, {}, raw=b"{", ip="203.0.113.5").status_code == 400
    second = post(env, {}, raw=b"{", ip="203.0.113.5")
    assert second.status_code == 429
    assert set(second.get_json()) == {"error", "message"}
    rows = _limit_lines(syslog_lines, "rate_limit_requests")
    assert len(rows) == 1
    row = rows[0]
    assert row["msg"] == "rate limited"
    assert row["apex"] == "user.example."
    assert row["client_ip"] == "203.0.113.5"
    assert row["rate"] == "1/60s"
    assert "records" not in row


def test_zone_update_limit_is_one_syslog_line(env, syslog_lines):
    env.settings.zone_update_limit = 1
    assert post(env, _txt_zone(1), ip="198.51.100.8").status_code != 429
    second = post(env, _txt_zone(1), ip="198.51.100.9")
    assert second.status_code == 429
    rows = _limit_lines(syslog_lines, "zone_update_limit")
    assert len(rows) == 1
    row = rows[0]
    assert row["msg"] == "rate limited"
    assert row["apex"] == "user.example."
    assert row["client_ip"] == "198.51.100.9"
    assert row["rate"] == "1/600s"
    assert set(second.get_json()) == {"error", "message"}


def test_parent_submit_limit_is_one_syslog_line(env, syslog_lines):
    env.settings.parent_submit_limit = 1
    assert post(env, env.lab.zone(), ip="203.0.113.20").status_code == 201
    env.clock.t += 5
    second = post(env, env.lab.zone(serial=env.clock.t), ip="203.0.113.21")
    assert second.status_code == 429
    rows = _limit_lines(syslog_lines, "parent_submit_limit")
    assert len(rows) == 1
    row = rows[0]
    assert row["msg"] == "rate limited"
    assert row["apex"] == "user.example."
    assert row["client_ip"] == "203.0.113.21"
    assert row["parent"] == "example."
    assert row["rate"] == "1/60s"


def test_daily_apex_cap_is_one_syslog_line(env, syslog_lines):
    env.settings.apexes_per_parent_per_day = 1
    day = datetime.fromtimestamp(env.settings.now(),
                                 timezone.utc).strftime("%Y-%m-%d")
    env.store.remember_parent_day("example.", "taken.example.", day)
    response = post(env, env.lab.zone(), ip="203.0.113.30")
    assert response.status_code == 429
    assert response.get_json()["error"] == "rate_limited"
    rows = _limit_lines(syslog_lines, "apexes_per_parent_per_day")
    assert len(rows) == 1
    row = rows[0]
    assert row["msg"] == "rate limited"
    assert row["apex"] == "user.example."
    assert row["client_ip"] == "203.0.113.30"
    assert row["parent"] == "example."
    assert row["rate"] == "1/day"


def test_parent_lookup_budget_is_one_syslog_line(env, syslog_lines):
    env.settings.parent_query_budget = 1
    assert post(env, env.lab.zone(), ip="203.0.113.40").status_code == 201
    env.clock.t += 5
    second = post(env, env.lab.zone(serial=env.clock.t), ip="203.0.113.40")
    assert second.status_code == 429
    rows = _limit_lines(syslog_lines, "parent_query_budget")
    assert len(rows) == 1
    row = rows[0]
    assert row["msg"] == "rate limited"
    assert row["apex"] == "user.example."
    assert row["client_ip"] == "203.0.113.40"
    assert row["rate"] == "1/60s"
    assert "parent" not in row
