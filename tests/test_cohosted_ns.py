"""Co-hosted parent and child on the same authoritative nameservers.

The child NS answer is co-hosted only when AA is set, the NS RRset is in
the answer section, an RRSIG names the child apex as signer, and that
RRSIG validates under a child DNSKEY that matches the parent DS. Admission
then skips ``parent_ns_incomplete`` and ``ns_set_mismatch``. A missing or
bad signature is not an error: those checks still run. So does an answer
without AA, and a referral. DS, upload signatures, and the apex NS check
still run.
"""

import dns.dnssec
import dns.rrset
import pytest

from dns_host.zonesign import generate_key
from tests.conftest import post

_EXTRA = "ns.other.example."


def _service_names(env):
    return [name.to_text() for name in env.settings.service_ns]


def _child_targets(env, shape):
    """NS names that fail the parent NS checks when those checks run."""

    names = _service_names(env)
    if shape == "incomplete":
        return names[:1]
    return names + [_EXTRA]


def _ns_rrset(env, targets):
    return dns.rrset.from_text(env.lab.apex, 300, "IN", "NS", *targets)


def _publish_child_dnskey(env, ksk=None, ksk_priv=None, zsk=None):
    """Child DNSKEY, matching ``ksk`` to the parent DS, at the parent servers."""

    lab = env.lab
    ksk = lab.child_ksk if ksk is None else ksk
    ksk_priv = lab.child_ksk_priv if ksk_priv is None else ksk_priv
    zsk = lab.child_zsk if zsk is None else zsk
    rrset = dns.rrset.from_rdata(lab.apex, 300, ksk, zsk)
    sig = lab._sig(rrset, ksk_priv, ksk, lab.apex)
    lab._put(lab.apex, "DNSKEY", None, rrset, sig)
    for server in lab.parent_ns:
        lab._put(lab.apex, "DNSKEY", server, rrset, sig)


def _store_ns(env, rrset, sigs, *, section, aa):
    lab = env.lab
    lab._put(lab.apex, "NS", None, rrset, sigs, section=section, aa=aa)
    for server in lab.parent_ns:
        lab._put(lab.apex, "NS", server, rrset, sigs, section=section, aa=aa)


def _signed_ns(env, targets, private=None, dnskey=None):
    lab = env.lab
    rrset = _ns_rrset(env, targets)
    if private is None:
        private, dnskey = lab.child_zsk_priv, lab.child_zsk
    return rrset, lab._sig(rrset, private, dnskey, lab.apex)


def _upload(env, *, tamper=None, ns_names=None, serial=None):
    kwargs = {"ns_names": ns_names if ns_names is not None else _service_names(env)}
    if tamper is not None:
        kwargs["tamper"] = tamper
    if serial is not None:
        kwargs["serial"] = serial
    return post(env, env.lab.zone(**kwargs))


def _apex_dnskey_calls(env):
    apex = env.lab.apex.to_text()
    return [call for call in env.lab.calls if call["type"] == "DNSKEY" and call["name"] == apex]


@pytest.mark.parametrize("shape", ["incomplete", "extra"])
def test_signed_aa_child_ns_skips_parent_ns_checks(env, shape):
    _publish_child_dnskey(env)
    rrset, sigs = _signed_ns(env, _child_targets(env, shape))
    _store_ns(env, rrset, sigs, section="answer", aa=True)
    response = _upload(env)
    assert response.status_code == 201, response.get_json()
    dnskey = _apex_dnskey_calls(env)
    assert dnskey
    assert all(call["rd"] == 0 and call["do"] == 1 for call in dnskey)
    parent = [name.to_text() for name in env.lab.parent_ns]
    assert all(call["servers"] == parent for call in dnskey)


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_aa_without_rrsig_still_checks_ns(env, shape, status, error):
    rrset = _ns_rrset(env, _child_targets(env, shape))
    _store_ns(env, rrset, None, section="answer", aa=True)
    response = _upload(env)
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error
    assert _apex_dnskey_calls(env) == []


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_aa_rrsig_not_matching_ds_still_checks_ns(env, shape, status, error):
    _publish_child_dnskey(env)
    other_priv, other = generate_key(256)
    rrset, sigs = _signed_ns(env, _child_targets(env, shape), other_priv, other)
    _store_ns(env, rrset, sigs, section="answer", aa=True)
    response = _upload(env)
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error
    assert _apex_dnskey_calls(env)


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_aa0_answer_still_checks_ns(env, shape, status, error):
    _publish_child_dnskey(env)
    rrset, sigs = _signed_ns(env, _child_targets(env, shape))
    _store_ns(env, rrset, sigs, section="answer", aa=False)
    response = _upload(env)
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error
    assert _apex_dnskey_calls(env) == []


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_referral_still_checks_ns(env, shape, status, error):
    _publish_child_dnskey(env)
    rrset, sigs = _signed_ns(env, _child_targets(env, shape))
    _store_ns(env, rrset, sigs, section="authority", aa=False)
    response = _upload(env)
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error
    assert _apex_dnskey_calls(env) == []


def test_cohosted_ns_still_checks_ds_mismatch(env):
    other_priv, other = generate_key(257)
    zsk_priv, zsk = generate_key(256)
    lab = env.lab
    ds = dns.rrset.from_rdata(lab.apex, 300, dns.dnssec.make_ds(lab.apex, other, "SHA256"))
    ds_sig = lab._sig(ds, lab.parent_zsk_priv, lab.parent_zsk, lab.parent)
    lab._put(lab.apex, "DS", None, ds, ds_sig)
    for server in lab.parent_ns:
        lab._put(lab.apex, "DS", server, ds, ds_sig)
    _publish_child_dnskey(env, ksk=other, ksk_priv=other_priv, zsk=zsk)
    rrset, sigs = _signed_ns(env, _child_targets(env, "incomplete"), zsk_priv, zsk)
    _store_ns(env, rrset, sigs, section="answer", aa=True)
    response = _upload(env)
    assert response.status_code == 403, response.get_json()
    assert response.get_json()["error"] == "parent_ds_mismatch"


def test_cohosted_ns_still_verifies_signatures(env):
    _publish_child_dnskey(env)
    rrset, sigs = _signed_ns(env, _child_targets(env, "incomplete"))
    _store_ns(env, rrset, sigs, section="answer", aa=True)
    response = _upload(env, tamper=f"_auth.7e9a2f4c8b1d.{env.lab.apex.to_text()}")
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "zone_validation_failed"


def test_cohosted_ns_still_requires_apex_service_ns(env):
    _publish_child_dnskey(env)
    rrset, sigs = _signed_ns(env, _child_targets(env, "incomplete"))
    _store_ns(env, rrset, sigs, section="answer", aa=True)
    response = _upload(env, ns_names=[env.lab.service_ns[0].to_text()])
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "apex_ns_incomplete"
    assert env.lab.calls == []
