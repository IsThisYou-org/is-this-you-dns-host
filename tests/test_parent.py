"""Parent DS/NS results and the hosting-side negative cache."""

import json

import dns.name
import dns.rrset
import pytest

from dns_host.chain import _query_type, _walk_from_root
from dns_host.dnskey_cache import get_process_cache
from dns_host.doh import LookupError, LookupResponse
from dns_host.errors import ApiError
from dns_host.logutil import set_log_level
from tests.conftest import post
from tests.support import _key, _rr


def test_parent_ds_missing_is_cached(env):
    env.lab.publish(ds="missing")
    first = post(env, env.lab.zone())
    assert first.status_code == 403, first.get_json()
    assert first.get_json() == {
        "error": "parent_ds_missing",
        "message":
        "parent DS for user.example. (answered by ns1.example., ns2.example.) "
        "is proved absent",
    }
    calls = len(env.lab.calls)
    assert calls > 0
    second = post(env, env.lab.zone(serial=env.clock.t + 1))
    assert second.status_code == 403
    assert second.get_json()["error"] == "parent_ds_missing"
    assert len(env.lab.calls) == calls


def test_parent_ds_mismatch(env):
    env.lab.publish(ds="mismatch")
    response = post(env, env.lab.zone())
    assert response.status_code == 403, response.get_json()
    assert response.get_json()["error"] == "parent_ds_mismatch"
    assert env.lab.calls


def test_parent_ns_incomplete(env):
    env.lab.publish(ns="incomplete")
    response = post(env, env.lab.zone())
    assert response.status_code == 403, response.get_json()
    assert response.get_json() == {
        "error": "parent_ns_incomplete",
        "message":
        "parent NS for user.example. (answered by ns1.example., ns2.example.) "
        "is missing ns2.svc.test.",
    }


def test_ns_set_mismatch(env):
    env.lab.publish(ns="extra")
    response = post(env, env.lab.zone())
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "ns_set_mismatch",
        "message":
        "parent NS for user.example. (answered by ns1.example., ns2.example.) "
        "has extra ns.other.example.",
    }


def test_delegation_ns_is_asked_at_the_parent(env):
    response = post(env, env.lab.zone())
    assert response.status_code == 201, response.get_json()
    apex = env.lab.apex.to_text()
    parent = env.lab.parent.to_text()
    ns_calls = [
        call for call in env.lab.calls
        if call["type"] == "NS" and call["rd"] == 0 and call.get("servers")
    ]
    assert any(call["name"] == apex for call in ns_calls)
    assert any(call["name"] == parent for call in ns_calls)
    assert all(call["do"] == 1 and call["server"] is None for call in ns_calls)


def test_parent_nodata_says_served_no_delegation(env):
    soa = dns.rrset.from_text(
        env.lab.parent,
        300,
        "IN",
        "SOA",
        "ns1.example. hostmaster.example. 1 3600 600 864000 300",
    )
    authority = [_rr(soa.name, soa.rdtype, soa.ttl, rdata) for rdata in soa]
    for server in env.lab.parent_ns:
        env.lab.responses[_key(env.lab.apex, "NS",
                               server)] = LookupResponse(status=0,
                                                         authority=authority)
    response = post(env, env.lab.zone())
    assert response.status_code == 403, response.get_json()
    body = response.get_json()
    assert body["error"] == "parent_chain_invalid"
    assert body["message"] == (
        "parent NS for user.example. "
        "(answered by ns1.example., ns2.example.) is missing")
    assert "parent returned no delegation" not in body["message"]


def test_missing_parent_response_is_unreachable(env):
    env.lab.responses.pop(_key(env.lab.apex, "NS", None), None)
    for server in env.lab.parent_ns:
        env.lab.responses.pop(_key(env.lab.apex, "NS", server), None)
    response = post(env, env.lab.zone())
    assert response.status_code == 503, response.get_json()
    body = response.get_json()
    assert body["error"] == "parent_lookup_unavailable"
    assert body["message"] == (
        "parent nameservers for user.example. did not answer the delegation "
        "query: ns1.example., ns2.example.: status 2 (SERVFAIL)")
    assert "served no delegation" not in body["message"]
    assert "parent returned no delegation" not in body["message"]


def test_parent_status_servfail_is_not_a_missing_delegation(env):
    for server in env.lab.parent_ns:
        env.lab.responses[_key(env.lab.apex, "NS",
                               server)] = LookupResponse(status=2)
    response = post(env, env.lab.zone())
    assert response.status_code == 503, response.get_json()
    body = response.get_json()
    assert body["error"] == "parent_lookup_unavailable"
    assert body["message"] == (
        "parent nameservers for user.example. did not answer the delegation "
        "query: ns1.example., ns2.example.: status 2 (SERVFAIL)")
    assert "served no delegation" not in body["message"]
    assert "parent returned no delegation" not in body["message"]


def test_bad_signature_runs_after_parent_and_ds(env):
    response = post(
        env,
        env.lab.zone(tamper=f"_auth.7e9a2f4c8b1d.{env.lab.apex.to_text()}"))
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "zone_validation_failed"
    assert any(
        call["type"] == "DS" and (call.get("server") or call.get("servers"))
        for call in env.lab.calls)


class _RecordingLookup:

    def __init__(self, status=0):
        self.calls = []
        self.status = status

    def query(self,
              name,
              rdtype,
              *,
              server=None,
              servers=None,
              rd=0,
              do=1,
              cd=None):
        self.calls.append({
            "name": name,
            "type": rdtype,
            "server": server,
            "servers": list(servers) if servers else None,
            "rd": rd,
            "do": do,
            "cd": cd,
        })
        return LookupResponse(status=self.status)


@pytest.mark.parametrize(
    ("name", "rdtype", "servers", "rd", "sent_servers"),
    [
        (".", "DNSKEY", [None], 0, None),
        (".", "NS", [None], 0, None),
        ("example.", "DS", ["a.root-servers.net."], 0, ["a.root-servers.net."
                                                        ]),
        ("me.", "DS", ["a.root-servers.net.", "b.root-servers.net."
                       ], 0, ["a.root-servers.net.", "b.root-servers.net."]),
        ("example.", "DNSKEY", ["ns1.example.", "ns2.example."
                                ], 0, ["ns1.example.", "ns2.example."]),
        ("example.", "NS", ["a.root-servers.net."], 0, ["a.root-servers.net."
                                                        ]),
        ("me.", "DNSKEY", ["ns1.me."], 0, ["ns1.me."]),
        ("me.", "NS", ["a.root-servers.net."], 0, ["a.root-servers.net."]),
        ("user.example.", "DS", ["ns1.example."], 0, ["ns1.example."]),
        ("user.example.", "NS", ["ns1.example."], 0, ["ns1.example."]),
        ("isthisyou.me.", "DS", ["ns1.me."], 0, ["ns1.me."]),
        ("james.isthisyou.me.", "DNSKEY", ["ns1.isthisyou.me."
                                           ], 0, ["ns1.isthisyou.me."]),
    ],
)
def test_every_walk_query_is_rd0(env, name, rdtype, servers, rd, sent_servers):
    env.settings.doh_cd = 0
    lookup = _RecordingLookup()
    _query_type(lookup, env.settings, dns.name.from_text(name), rdtype,
                servers)
    assert len(lookup.calls) == 1
    call = lookup.calls[0]
    assert call["name"] == name
    assert call["type"] == rdtype
    assert call["rd"] == rd
    assert call["do"] == 1
    assert call["cd"] == 0
    assert call["server"] is None
    assert call["servers"] == sent_servers


def test_tld_dnskey_is_asked_at_the_tld_nameservers(env):
    get_process_cache().clear()
    response = post(env, env.lab.zone())
    assert response.status_code == 201, response.get_json()
    dnskeys = [
        call for call in env.lab.calls
        if call["type"] == "DNSKEY" and call["name"] == "example."
    ]
    assert dnskeys, "the walk must fetch the TLD DNSKEY"
    assert all(
        call["rd"] == 0 and call["do"] == 1 and call["server"] is None
        and call["servers"] == [name.to_text() for name in env.lab.parent_ns]
        for call in dnskeys)
    root = [call for call in env.lab.calls if call["name"] == "."]
    assert root
    assert all(call["rd"] == 0 and call.get("server") is None
               and call["type"] in {"DNSKEY", "NS"} for call in root)
    assert any(call["type"] == "NS" and call.get("servers") is None
               for call in root)
    assert any(call["servers"] == ["a.root-servers.net."] for call in root)
    tld_ds = [
        call for call in env.lab.calls
        if call["type"] == "DS" and call["name"] == "example."
    ]
    assert tld_ds
    assert all(call["rd"] == 0 and call.get("server") is None
               and call.get("servers") == ["a.root-servers.net."]
               for call in tld_ds)
    below = [
        call for call in env.lab.calls if not call.get("direct") and (
            call["name"] not in {".", "example."} or
            (call["name"] == "example." and call["type"] != "DS"))
    ]
    assert below
    assert all(call["rd"] == 0 and call["do"] == 1 and call["server"] is None
               and call.get("servers") for call in below)
    apex_ns = [
        call for call in env.lab.calls
        if call["name"] == "user.example." and call["type"] == "NS"
    ]
    assert apex_ns
    assert all(call["rd"] == 0 and call["do"] == 1 and call.get("servers")
               for call in apex_ns)
    resolver = [call for call in env.lab.calls if not call.get("direct")]
    assert all(call["cd"] == env.settings.doh_cd for call in resolver)


def test_explicit_root_servers_are_used_for_root_zone_data(env):
    server = "hs-root.example."
    for rdtype in ("DNSKEY", "NS"):
        env.lab.responses[(".", rdtype,
                           server)] = env.lab.responses[(".", rdtype, "")]
    env.lab.responses[("example.", "DS",
                       server)] = env.lab.responses[("example.", "DS",
                                                     "a.root-servers.net.")]
    env.lab.responses[("example.", "NS",
                       server)] = env.lab.responses[("example.", "NS",
                                                     "a.root-servers.net.")]
    env.lab.calls.clear()
    delegation = _walk_from_root(
        env.lab,
        env.settings,
        env.lab.apex,
        env.settings.now(),
        anchors=[env.lab.root_ds],
        root_servers=[server],
        cache=None,
        root_id="handshake",
    )
    assert delegation.parent_zone == env.lab.parent
    root_zone = [
        call for call in env.lab.calls
        if not call.get("direct") and (call["name"] == "." or (
            call["name"] == "example." and call["type"] == "DS"))
    ]
    assert root_zone
    assert all(
        call["rd"] == 0 and call["do"] == 1
        and call.get("servers") == [server] and call.get("server") is None
        for call in root_zone)
    other = [
        call for call in env.lab.calls
        if call not in root_zone and not call.get("direct")
    ]
    assert any(call["type"] == "DNSKEY" and call["name"] == "example."
               for call in other)
    assert all(call["rd"] == 0 and call["do"] == 1 and call["server"] is None
               and call.get("servers") for call in other)
    apex_ns = [
        call for call in env.lab.calls
        if call["name"] == env.lab.apex.to_text() and call["type"] == "NS"
    ]
    assert apex_ns
    assert all(call["rd"] == 0 and call["do"] == 1 and call.get("servers")
               for call in apex_ns)


def test_lookup_error_text_is_logged_and_returned(env, syslog_lines):
    set_log_level("info")

    class Boom:

        def __init__(self):
            self.n = 0

        def query(self,
                  name,
                  rdtype,
                  *,
                  server=None,
                  servers=None,
                  rd=0,
                  do=1,
                  cd=None):
            self.n += 1
            raise LookupError(f"resolver request failed: attempt {self.n}")

    with pytest.raises(ApiError) as raised:
        _query_type(
            Boom(),
            env.settings,
            dns.name.root,
            "DNSKEY",
            ["a.root-servers.net.", "b.root-servers.net."],
        )
    err = raised.value
    assert err.status == 503
    assert err.error == "parent_lookup_unavailable"
    assert err.message == (
        "DNSKEY lookup for . (asked a.root-servers.net., b.root-servers.net.) "
        "failed: resolver request failed: attempt 1")
    logged = [json.loads(line) for line in syslog_lines]
    warnings = [
        item for item in logged if item.get("msg") == "parent lookup failed"
    ]
    assert [item["error"] for item in warnings] == [
        "resolver request failed: attempt 1",
    ]
    assert all(item["level"] == "warning" for item in warnings)
