"""Spec rules that the original suite did not cover."""

import json
from pathlib import Path

import dns.name
import dns.query
import pytest

from dns_host.config import (
    DNS_BIND,
    DNS_PORT,
    GUNICORN_BIND,
    HTTP_PORT,
    INTERNAL_HTTP_PORT,
    NSD_BIND,
    NSD_PORT,
    TRUST_ANCHOR_FILE,
    Secondary,
    Settings,
    data_dir,
)
from dns_host.dns_server import DnsServer
from dns_host.nsdconf import render_nsd
from dns_host.zonesign import generate_key
from tests.conftest import post
from tests.test_axfr_grace import _records, _xfr


def test_default_resolver_and_ports():
    settings = Settings()
    assert settings.resolver_base_url == "https://api.isthisyou.org/"
    assert DNS_BIND == "127.0.0.1"
    assert DNS_PORT == 5353
    assert INTERNAL_HTTP_PORT == 8081
    assert GUNICORN_BIND == "127.0.0.1:8000"
    assert HTTP_PORT == 80
    assert NSD_BIND == "0.0.0.0"
    assert NSD_PORT == 53
    assert TRUST_ANCHOR_FILE == Path("/app/deploy/root-anchors.ds")
    assert not hasattr(settings, "dns_bind")
    assert not hasattr(settings, "dns_port")
    assert not hasattr(settings, "allow_localhost_xfr")
    assert not hasattr(settings, "internal_http_port")
    assert not hasattr(settings, "gunicorn_bind")
    assert not hasattr(settings, "http_port")
    assert not hasattr(settings, "nsd_bind")
    assert not hasattr(settings, "nsd_port")
    assert not hasattr(settings, "data_dir")
    assert not hasattr(settings, "manage_nsd")
    assert not hasattr(settings, "axfr_require_tsig")
    assert not hasattr(settings, "tsig_key_name")
    assert not hasattr(settings, "tsig_secret")
    assert not hasattr(settings, "tsig_algo")
    assert "web3dns.net" not in settings.resolver_base_url


def test_missing_config_refuses_without_service_ns(tmp_path):
    settings = Settings.load(tmp_path / "absent.yaml")
    assert settings.resolver_base_url == "https://api.isthisyou.org/"
    assert settings.service_ns == []
    with pytest.raises(SystemExit):
        settings.require_service_ns()


def test_algorithm_15_is_accepted(env):
    env.lab.child_ksk_priv, env.lab.child_ksk = generate_key(257, 15)
    env.lab.child_zsk_priv, env.lab.child_zsk = generate_key(256, 15)
    env.lab.publish()
    response = post(env, env.lab.zone())
    assert response.status_code == 201, response.get_json()


@pytest.mark.parametrize(
    ("rdtype", "rdata"),
    [
        ("HINFO", '"CPU" "OS"'),
        ("NULL", "\\# 0"),
        ("MD", "mail.example."),
        ("MF", "mail.example."),
        ("MB", "mail.example."),
        ("TYPE65280", "\\# 1 AA"),
    ],
)
def test_obsolete_and_private_types_are_rejected_before_signatures(
        env, rdtype, rdata):
    body = env.lab.zone()
    body["rrsets"].append({
        "kind": "dns#resourceRecordSet",
        "name": "user.example.",
        "type": rdtype,
        "ttl": 300,
        "rrdatas": [rdata],
    })
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "type_not_allowed"
    assert env.lab.calls == []


_DNAME_TARGET = "7e9a2f4c8b1d.dnsauth-keys.example."


def _served(env):
    server = DnsServer(env.settings, env.store)
    server.start()
    try:
        # Keep owner names absolute. The shared AXFR helper relativizes them.
        messages = dns.query.xfr(
            "127.0.0.1",
            env.lab.apex.to_text(),
            port=server.port,
            timeout=2,
            relativize=False,
        )
        return _records(messages)
    finally:
        server.stop()


def test_signed_zone_with_dname_is_accepted_and_served(env):
    apex = env.lab.apex.to_text()
    owner = f"keys.{apex}"
    body = env.lab.zone(extras=[
        (owner, "DNAME", [_DNAME_TARGET]),
        (owner, "TXT", ['"at-the-dname-owner"']),
        (f"www.{apex}", "A", ["192.0.2.10"]),
        (f"keys2.{apex}", "A", ["192.0.2.11"]),
    ])
    response = post(env, body)
    assert response.status_code == 201, response.get_json()
    assert env.lab.calls, "parent lookup should run for a valid zone"
    assert env.store.get_zone(apex) is not None
    records = _served(env)
    assert (owner, "DNAME", _DNAME_TARGET) in records
    assert any(
        name == owner and rdtype == "TXT" and "at-the-dname-owner" in text
        for name, rdtype, text in records)
    assert (f"www.{apex}", "A", "192.0.2.10") in records
    assert (f"keys2.{apex}", "A", "192.0.2.11") in records
    assert any(rdtype == "NSEC3" for _name, rdtype, _text in records)


def test_apex_dname_is_accepted_when_only_nsec3_is_below(env):
    apex = env.lab.apex.to_text()
    response = post(env,
                    env.lab.zone(extras=[(apex, "DNAME", [_DNAME_TARGET])]))
    assert response.status_code == 201, response.get_json()
    records = _served(env)
    assert (apex, "DNAME", _DNAME_TARGET) in records
    assert any(rdtype == "NSEC3" for _name, rdtype, _text in records)


@pytest.mark.parametrize("prefix", ["www", "a.b"])
def test_data_strictly_below_dname_is_rejected(env, prefix):
    apex = env.lab.apex.to_text()
    owner = f"keys.{apex}"
    below = f"{prefix}.{owner}"
    body = env.lab.zone(extras=[
        (owner, "DNAME", [_DNAME_TARGET]),
        (below, "TXT", ['"hidden"']),
    ])
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "type_not_allowed",
        "message":
        f"TXT at {below.rstrip('.')} is occluded by DNAME at {owner.rstrip('.')}",
    }
    assert env.lab.calls == []


def test_cname_at_dname_owner_uses_the_cname_check(env):
    apex = env.lab.apex.to_text()
    owner = f"keys.{apex}"
    body = env.lab.zone(extras=[
        (owner, "DNAME", [_DNAME_TARGET]),
        (owner, "CNAME", ["elsewhere.example."]),
    ])
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "type_not_allowed"
    assert response.get_json()["message"] == (
        f"CNAME at {owner.rstrip('.')} shares its owner name with other data")
    assert env.lab.calls == []


def test_uri_at_apex_and_icon_is_accepted(env):
    apex = env.lab.apex.to_text()
    icon = f"_icon.{apex}"
    apex_uri = '10 1 "https://example.org/issuer"'
    icon_uri = '10 1 "https://example.org/icon.png"'
    body = env.lab.zone(extras=[
        (apex, "URI", [apex_uri]),
        (icon, "URI", [icon_uri]),
    ])
    response = post(env, body)
    assert response.status_code == 201, response.get_json()
    assert env.lab.calls
    records = _served(env)
    assert (apex, "URI", apex_uri) in records
    assert (icon, "URI", icon_uri) in records


@pytest.mark.parametrize("prefix", ["_web._tcp", "www", "_icon.www"])
def test_uri_outside_apex_and_icon_is_rejected(env, prefix):
    apex = env.lab.apex.to_text()
    owner = f"{prefix}.{apex}"
    body = env.lab.zone(extras=[
        (owner, "URI", ['10 1 "https://example.org/j"']),
    ])
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "type_not_allowed",
        "message":
        (f"URI at {owner.rstrip('.')} is only permitted at the zone apex "
         f"{apex.rstrip('.')} or at _icon.{apex.rstrip('.')}"),
    }
    assert env.lab.calls == []


def test_wallet_is_apex_only(env):
    apex = env.lab.apex.to_text()
    wallet = env.lab.zone(extras=[(f"www.{apex}", "WALLET",
                                   ['"btc" "bc1qexampleaddress"'])], )
    response = post(env, wallet)
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "type_not_allowed"
    assert "only permitted at the zone apex" in response.get_json()["message"]
    assert "URI" not in response.get_json()["message"]
    assert env.lab.calls == []


def test_provide_xfr_and_notify_come_from_one_secondary_list():
    settings = Settings(
        secondaries=[
            Secondary("192.0.2.10",
                      53,
                      tsig_key_name="one.example.",
                      tsig_secret="c2VjcmV0MQ=="),
            Secondary("192.0.2.11", 5353),
        ],
        catalog_zone=dns.name.from_text("catalog.example.net."),
    )
    upload = {
        "tsig_secret": "from-the-zone-json",
        "secondaries": ["198.51.100.9"]
    }
    text = render_nsd(settings)
    assert upload["tsig_secret"] not in text
    assert "198.51.100.9" not in text
    assert "request-xfr: AXFR 127.0.0.1@5353 NOKEY" in text
    assert "catalog: consumer" in text
    assert 'catalog-member-pattern: "catalog-member"' in text
    assert text.count("\nzone:") == 1
    assert "user.example" not in text
    assert 'zonefile: "%1/%2/%s.zone"' in text
    assert 'zonefile: "catalog.zone"' in text
    assert "zonefiles-write: 60" in text
    provide = [
        line.split("provide-xfr:", 1)[1].strip() for line in text.splitlines()
        if line.strip().startswith("provide-xfr:")
    ]
    notify = [
        line.split("notify:", 1)[1].strip() for line in text.splitlines()
        if line.strip().startswith("notify:")
    ]
    assert provide == notify
    assert provide.count("192.0.2.10 one.example.") == 2
    assert provide.count("192.0.2.11@5353 NOKEY") == 2
    assert "c2VjcmV0MQ==" in text


def test_internal_drop_updates_the_catalogue(env):
    assert post(env, env.lab.zone()).status_code == 201
    env.notifier.zones.clear()
    response = env.client.post(
        "/int/zones/drop",
        json={
            "apexes": ["user.example."],
            "reason": "test"
        },
    )
    assert response.status_code == 200, response.get_json()
    assert env.store.get_zone("user.example.") is None
    assert env.notifier.zones == ["catalog.svc.test."]
    catalogue = json.loads(
        (data_dir() / "catalog" / "catalog.json").read_text())
    assert catalogue["zones"] == []


def test_dns_serves_the_catalogue_file(env):
    assert post(env, env.lab.zone()).status_code == 201
    server = DnsServer(env.settings, env.store)
    server.start()
    try:
        assert any(rdtype == "SOA" for _name, rdtype, _text in _records(
            _xfr(server.port, "user.example.")))
        path = data_dir() / "catalog" / "catalog.json"
        data = json.loads(path.read_text())
        data["zones"] = []
        path.write_text(json.dumps(data))
        catalog = _records(_xfr(server.port, "catalog.svc.test."))
        assert not any(rdtype == "PTR" for _name, rdtype, _text in catalog)
    finally:
        server.stop()
