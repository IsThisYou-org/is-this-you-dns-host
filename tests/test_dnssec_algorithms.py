"""DNSSEC algorithms 13 (P-256), 14 (P-384), and 15 (Ed25519).

Key generation defaults to algorithm 13. Admission accepts 13, 14, and 15.
The KSK and the ZSK of one zone use the same algorithm. A P-384 zone still
verifies when the parent chain was signed with the default P-256 keys.
"""

import dns.dnssec
import dns.name
import dns.rrset
import pytest

from dns_host.zonesign import generate_key, sign_rrset
from tests.conftest import post


def test_default_key_is_algorithm_13():
    _private, key = generate_key(257)
    assert int(key.algorithm) == 13
    assert int(key.protocol) == 3


def test_generate_key_rejects_other_algorithms():
    for algorithm in (8, 16):
        with pytest.raises(ValueError, match="13, 14, or 15"):
            generate_key(256, algorithm)


def test_sign_and_verify_p384_while_default_is_p256():
    """Algorithm 14 verifies. The default generator remains algorithm 13."""

    owner = dns.name.from_text("user.example.")
    default_private, default_key = generate_key(256)
    p384_private, p384_key = generate_key(256, 14)
    assert int(default_key.algorithm) == 13
    assert int(p384_key.algorithm) == 14
    rrset = dns.rrset.from_text(owner, 300, "IN", "TXT", '"hello"')
    now = 1_700_000_100
    for private, key in ((default_private, default_key), (p384_private,
                                                          p384_key)):
        signature = sign_rrset(rrset, private, key, owner, now - 100,
                               now + 86400)
        dns.dnssec.validate(
            rrset,
            dns.rrset.from_rdata(owner, 300, signature),
            {owner: dns.rrset.from_rdata(owner, 300, key)},
            now=float(now),
        )


def test_algorithm_14_zone_is_accepted(env):
    """The uploaded zone is P-384. The parent chain stays default P-256."""

    assert int(env.lab.parent_zsk.algorithm) == 13
    env.lab.child_ksk_priv, env.lab.child_ksk = generate_key(257, 14)
    env.lab.child_zsk_priv, env.lab.child_zsk = generate_key(256, 14)
    env.lab.publish()
    response = post(env, env.lab.zone())
    assert response.status_code == 201, response.get_json()


def test_p384_parent_chain_verifies_default_p256_zone(env):
    """Parent signatures are algorithm 14. The uploaded zone stays algorithm 13."""

    env.lab.parent_ksk_priv, env.lab.parent_ksk = generate_key(257, 14)
    env.lab.parent_zsk_priv, env.lab.parent_zsk = generate_key(256, 14)
    env.lab.publish()
    assert int(env.lab.child_ksk.algorithm) == 13
    response = post(env, env.lab.zone())
    assert response.status_code == 201, response.get_json()


def test_p256_ksk_and_p384_zsk_are_rejected(env):
    """One zone may not use algorithm 13 on the KSK and 14 on the ZSK."""

    env.lab.child_zsk_priv, env.lab.child_zsk = generate_key(256, 14)
    assert int(env.lab.child_ksk.algorithm) == 13
    assert int(env.lab.child_zsk.algorithm) == 14
    response = post(env, env.lab.zone())
    assert response.status_code == 422, response.get_json()
    payload = response.get_json()
    assert payload["error"] == "bad_dnskey"
    message = payload["message"]
    assert message == (
        "DNSKEY at user.example. KSK and ZSK algorithms differ "
        "(KSK 13; ZSK 14)")
    assert env.lab.calls == []


@pytest.mark.parametrize("algorithm", [8, 16])
def test_other_dnskey_algorithms_are_rejected(env, algorithm):
    body = env.lab.zone()
    for item in body["rrsets"]:
        if item["type"] != "DNSKEY":
            continue
        item["rrdatas"] = [
            rdata.replace(" 3 13 ", f" 3 {algorithm} ", 1)
            for rdata in item["rrdatas"]
        ]
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    payload = response.get_json()
    assert payload["error"] == "bad_dnskey"
    assert "13, 14, or 15" in payload["message"]
    assert env.lab.calls == []


def test_other_rrsig_algorithms_are_rejected(env):
    body = env.lab.zone()
    rewritten = False
    for item in body["rrsets"]:
        if item["type"] != "RRSIG":
            continue
        updated = []
        for rdata in item["rrdatas"]:
            parts = rdata.split()
            parts[1] = "8"
            updated.append(" ".join(parts))
            rewritten = True
        item["rrdatas"] = updated
    assert rewritten
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    payload = response.get_json()
    assert payload["error"] == "rrsig_key_mismatch"
    assert "13, 14, or 15" in payload["message"]
    assert env.lab.calls == []
