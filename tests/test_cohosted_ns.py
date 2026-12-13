"""Co-hosted parent and child on the same authoritative nameservers.

A query for the child NS then returns the child zone's apex NS in the
answer section. Admission skips ``parent_ns_incomplete`` and
``ns_set_mismatch`` when that section is set and either the parent zone's
own NS overlaps ``service_ns``, or the zone is already in the catalog.
Vanity hostnames for the same servers do not overlap ``service_ns``.
DS and signature checks still run. A referral in the authority section
is always compared.
"""

import dns.rrset
import pytest

from dns_host.catalogfile import Catalog
from dns_host.chain import authenticate_parent
from dns_host.dnskey_cache import get_process_cache
from tests.conftest import post

_EXTRA = "ns.other.example."


def _share_parent_nameserver(env):
    """Parent-zone NS overlaps ``service_ns`` by one shared nameserver."""

    shared = env.lab.parent_ns[0]
    env.settings.service_ns = [shared, *env.lab.service_ns]


def _put_child_ns(env, targets, section):
    referral = dns.rrset.from_text(
        env.lab.apex,
        300,
        "IN",
        "NS",
        *[item if isinstance(item, str) else item.to_text() for item in targets],
    )
    env.lab._put(env.lab.apex, "NS", None, referral, None, section=section)
    for server in env.lab.parent_ns:
        env.lab._put(env.lab.apex, "NS", server, referral, None, section=section)


def _service_names(env):
    return [name.to_text() for name in env.settings.service_ns]


def _child_targets(env, shape):
    """NS names a co-hosted or foreign parent would return for the child.

    ``incomplete`` omits a service nameserver. ``extra`` adds a name the
    uploaded apex does not have. Either shape fails the parent NS checks
    when those checks run.
    """

    original = [name.to_text() for name in env.lab.service_ns]
    if shape == "incomplete":
        # After co-hosting, the shared parent nameserver is a service NS
        # and is absent from this list. Without co-hosting, one service NS
        # is absent.
        if env.settings.service_ns[0] == env.lab.parent_ns[0]:
            return original
        return original[:1]
    return _service_names(env) + [_EXTRA]


def _upload(env, *, tamper=None, ns_names=None, serial=None):
    kwargs = {"ns_names": ns_names if ns_names is not None else _service_names(env)}
    if tamper is not None:
        kwargs["tamper"] = tamper
    if serial is not None:
        kwargs["serial"] = serial
    return post(env, env.lab.zone(**kwargs))


def _parent_ns_separate_from_service(env):
    parent = {name.canonicalize() for name in env.lab.parent_ns}
    service = {name.canonicalize() for name in env.settings.service_ns}
    assert not parent & service


def _host_zone(env):
    """Install the zone so the next upload updates a catalog member.

    The parent zone's NS names stay distinct from ``service_ns``.
    """

    _parent_ns_separate_from_service(env)
    response = post(env, env.lab.zone())
    assert response.status_code == 201, response.get_json()
    catalog = Catalog(env.settings)
    catalog.load()
    assert catalog.has(env.lab.apex.to_text())
    env.lab.calls.clear()


def _update_serial(env) -> int:
    return env.clock.t + 10


@pytest.mark.parametrize("shape", ["incomplete", "extra"])
def test_cohosted_answer_ns_skips_parent_ns_checks(env, shape):
    _share_parent_nameserver(env)
    _put_child_ns(env, _child_targets(env, shape), "answer")
    response = _upload(env)
    assert response.status_code == 201, response.get_json()
    assert any(call["type"] == "DS" and call["name"] == env.lab.apex.to_text() for call in env.lab.calls)


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_cohosted_authority_referral_still_checks_ns(env, shape, status, error):
    _share_parent_nameserver(env)
    _put_child_ns(env, _child_targets(env, shape), "authority")
    response = _upload(env)
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_unhosted_nonoverlapping_answer_ns_still_checks_ns(env, shape, status, error):
    _parent_ns_separate_from_service(env)
    catalog = Catalog(env.settings)
    catalog.load()
    assert not catalog.has(env.lab.apex.to_text())
    _put_child_ns(env, _child_targets(env, shape), "answer")
    response = _upload(env)
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error


@pytest.mark.parametrize("shape", ["incomplete", "extra"])
def test_already_hosted_vanity_answer_ns_skips_parent_ns_checks(env, shape):
    _host_zone(env)
    _put_child_ns(env, _child_targets(env, shape), "answer")
    response = _upload(env, serial=_update_serial(env))
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["catalogUpdated"] is False
    assert any(call["type"] == "DS" and call["name"] == env.lab.apex.to_text() for call in env.lab.calls)


@pytest.mark.parametrize(
    ("shape", "status", "error"),
    [
        ("incomplete", 403, "parent_ns_incomplete"),
        ("extra", 422, "ns_set_mismatch"),
    ],
)
def test_already_hosted_authority_referral_still_checks_ns(env, shape, status, error):
    _host_zone(env)
    _put_child_ns(env, _child_targets(env, shape), "authority")
    response = _upload(env, serial=_update_serial(env))
    assert response.status_code == status, response.get_json()
    assert response.get_json()["error"] == error


@pytest.mark.parametrize(
    ("ds", "error"),
    [
        ("missing", "parent_ds_missing"),
        ("mismatch", "parent_ds_mismatch"),
    ],
)
def test_already_hosted_vanity_answer_ns_still_checks_ds(env, ds, error):
    _host_zone(env)
    env.lab.publish(ds=ds)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    response = _upload(env, serial=_update_serial(env))
    assert response.status_code == 403, response.get_json()
    assert response.get_json()["error"] == error


def test_already_hosted_vanity_answer_ns_still_verifies_signatures(env):
    _host_zone(env)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    response = _upload(
        env,
        serial=_update_serial(env),
        tamper=f"_auth.7e9a2f4c8b1d.{env.lab.apex.to_text()}",
    )
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "zone_validation_failed"


def test_already_hosted_vanity_answer_ns_still_requires_apex_service_ns(env):
    _host_zone(env)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    response = _upload(
        env,
        ns_names=[env.lab.service_ns[0].to_text()],
        serial=_update_serial(env),
    )
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "apex_ns_incomplete"
    assert env.lab.calls == []


def test_cohosted_answer_ns_still_requires_apex_service_ns(env):
    _share_parent_nameserver(env)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    response = _upload(env, ns_names=[env.lab.service_ns[0].to_text()])
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "apex_ns_incomplete"
    assert env.lab.calls == []


@pytest.mark.parametrize(
    ("ds", "error"),
    [
        ("missing", "parent_ds_missing"),
        ("mismatch", "parent_ds_mismatch"),
    ],
)
def test_cohosted_answer_ns_still_checks_ds(env, ds, error):
    env.lab.publish(ds=ds)
    _share_parent_nameserver(env)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    response = _upload(env)
    assert response.status_code == 403, response.get_json()
    assert response.get_json()["error"] == error


def test_cohosted_answer_ns_still_verifies_signatures(env):
    _share_parent_nameserver(env)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    response = _upload(env, tamper=f"_auth.7e9a2f4c8b1d.{env.lab.apex.to_text()}")
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "zone_validation_failed"


def test_walk_records_the_section_and_the_parent_zone_ns(env):
    get_process_cache().clear()
    _share_parent_nameserver(env)
    _put_child_ns(env, _child_targets(env, "incomplete"), "answer")
    delegation = authenticate_parent(env.lab, env.settings, env.lab.apex)
    assert delegation.ns_from_answer is True
    parent = {name.canonicalize() for name in delegation.parent_zone_ns}
    service = {name.canonicalize() for name in env.settings.service_ns}
    assert parent & service

    get_process_cache().clear()
    _put_child_ns(env, _child_targets(env, "incomplete"), "authority")
    referral = authenticate_parent(env.lab, env.settings, env.lab.apex)
    assert referral.ns_from_answer is False
    assert {name.canonicalize() for name in referral.parent_zone_ns} & service
