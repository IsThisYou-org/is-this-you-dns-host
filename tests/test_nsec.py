"""NSEC denial of existence for an uploaded zone (RFC 4034 / RFC 4035)."""

import shutil
import subprocess

import dns.name
import dns.query
import dns.rdatatype
import dns.zone

from dns_host.denial import canonical_order
from dns_host.dns_server import DnsServer
from dns_host.zonesign import sign_rrset
from tests.conftest import post


def test_canonical_order_follows_rfc_4034():
    # RFC 4034 section 6.1. The list there is already in canonical order.
    texts = [
        "example.",
        "a.example.",
        "yljkjljk.a.example.",
        "Z.a.example.",
        "zABC.a.EXAMPLE.",
        "z.example.",
        r"\001.z.example.",
        "*.z.example.",
        r"\200.z.example.",
    ]
    shuffled = [dns.name.from_text(item) for item in reversed(texts)]
    ordered = [name.canonicalize() for name in canonical_order(shuffled)]
    expected = [dns.name.from_text(item).canonicalize() for item in texts]
    assert ordered == expected


def _chain_zone(env):
    apex = env.lab.apex.to_text()
    # a.z sorts after z, not before www. b has no records of its own.
    return env.lab.zone(
        nsec3=False,
        extras=[
            (f"www.{apex}", "A", ["192.0.2.10"]),
            (f"z.{apex}", "A", ["192.0.2.11"]),
            (f"a.z.{apex}", "TXT", ['"under-z"']),
            (f"a.b.{apex}", "TXT", ['"under-b"']),
        ],
    )


def _served(env):
    server = DnsServer(env.settings, env.store)
    server.start()
    try:
        messages = dns.query.xfr(
            "127.0.0.1",
            env.lab.apex.to_text(),
            port=server.port,
            timeout=2,
            relativize=False,
        )
        found = []
        for message in messages:
            for rrset in message.answer:
                for rdata in rrset:
                    found.append((
                        rrset.name.to_text(),
                        dns.rdatatype.to_text(rrset.rdtype),
                        rdata.to_text(),
                    ))
        return found
    finally:
        server.stop()


def _nsec_next(records):
    found = {}
    for name, rdtype, text in records:
        if rdtype == "NSEC":
            found[name] = text.split()[0]
    return found


def test_nsec_zone_with_empty_non_terminal_is_accepted_and_served(env):
    apex = env.lab.apex.to_text()
    response = post(env, _chain_zone(env))
    assert response.status_code == 201, response.get_json()
    assert env.lab.calls
    records = _served(env)
    assert _nsec_next(records) == {
        apex: f"a.b.{apex}",
        f"a.b.{apex}": f"www.{apex}",
        f"www.{apex}": f"z.{apex}",
        f"z.{apex}": f"a.z.{apex}",
        f"a.z.{apex}": apex,
    }
    assert f"b.{apex}" not in _nsec_next(records)
    for _name, rdtype, text in records:
        if rdtype == "NSEC":
            assert "NSEC" in text.split()
            assert "RRSIG" in text.split()
    assert any(rdtype == "RRSIG" and text.startswith("NSEC ") for _name, rdtype, text in records)
    assert not any(rdtype in ("NSEC3", "NSEC3PARAM") for _name, rdtype, _text in records)


def test_apex_dname_nsec_zone_is_served(env):
    apex = env.lab.apex.to_text()
    body = env.lab.zone(nsec3=False, extras=[(apex, "DNAME", ["elsewhere.example."])])
    response = post(env, body)
    assert response.status_code == 201, response.get_json()
    records = _served(env)
    assert (apex, "DNAME", "elsewhere.example.") in records
    nsec_owners = {name for name, rdtype, _text in records if rdtype == "NSEC"}
    assert nsec_owners == {apex}
    assert any(rdtype == "RRSIG" and text.startswith("NSEC ") for _name, rdtype, text in records)


def _rewrite_nsec(body, owner, transform):
    for item in body["rrsets"]:
        if item["type"] == "NSEC" and item["name"] == owner:
            item["rrdatas"] = [transform(item["rrdatas"][0])]


def _drop_nsec_at(body, owner):
    kept = []
    for item in body["rrsets"]:
        if item["name"] == owner and item["type"] == "NSEC":
            continue
        if item["name"] == owner and item["type"] == "RRSIG":
            datas = [rdata for rdata in item["rrdatas"] if not rdata.startswith("NSEC ")]
            if not datas:
                continue
            item = dict(item, rrdatas=datas)
        kept.append(item)
    body["rrsets"] = kept


def _drop_types(body, types):
    kept = []
    for item in body["rrsets"]:
        if item["type"] in types:
            continue
        if item["type"] == "RRSIG":
            datas = [rdata for rdata in item["rrdatas"] if rdata.split()[0] not in types]
            if not datas:
                continue
            item = dict(item, rrdatas=datas)
        kept.append(item)
    body["rrsets"] = kept


def _append_signed(body, env, rdtype, rdata, owner=None):
    owner_name = env.lab.apex if owner is None else dns.name.from_text(owner)
    rrset = dns.rrset.from_text(owner_name, 300, "IN", rdtype, rdata)
    signature = sign_rrset(
        rrset,
        env.lab.child_zsk_priv,
        env.lab.child_zsk,
        env.lab.apex,
        env.lab.inception,
        env.clock.t + 7 * 86400,
    )
    body["rrsets"].append({
        "kind": "dns#resourceRecordSet",
        "name": owner_name.to_text(),
        "type": rdtype,
        "ttl": 300,
        "rrdatas": [item.to_text() for item in rrset],
    })
    body["rrsets"].append({
        "kind": "dns#resourceRecordSet",
        "name": owner_name.to_text(),
        "type": "RRSIG",
        "ttl": 300,
        "rrdatas": [signature.to_text()],
    })


def test_broken_nsec_next_is_rejected(env):
    apex = env.lab.apex.to_text()
    body = _chain_zone(env)
    _rewrite_nsec(body, apex, lambda rdata: " ".join([apex, *rdata.split()[1:]]))
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "nsec_chain_broken",
        "message":
        f"NSEC at {apex.rstrip('.')} points at {apex.rstrip('.')}, not a.b.{apex.rstrip('.')}",
    }
    assert env.lab.calls == []


def test_wrong_nsec_bitmap_is_rejected(env):
    apex = env.lab.apex.to_text()
    body = _chain_zone(env)
    _rewrite_nsec(body, apex, lambda rdata: rdata + " AAAA")
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    body_json = response.get_json()
    assert body_json == {
        "error": "nsec_chain_broken",
        "message": f"NSEC type bitmap at {apex.rstrip('.')} has extra AAAA",
    }
    assert env.lab.calls == []


def test_nsec_bitmap_without_nsec_bit_is_rejected(env):
    apex = env.lab.apex.to_text()
    body = _chain_zone(env)
    _rewrite_nsec(body, apex, lambda rdata: " ".join(part for part in rdata.split() if part != "NSEC"))
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    body_json = response.get_json()
    assert body_json == {
        "error": "nsec_chain_broken",
        "message": f"NSEC type bitmap at {apex.rstrip('.')} is missing NSEC",
    }
    assert env.lab.calls == []


def test_missing_nsec_name_is_rejected(env):
    apex = env.lab.apex.to_text()
    body = _chain_zone(env)
    _drop_nsec_at(body, f"www.{apex}")
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "nsec_chain_broken",
        "message":
        f"NSEC set for {apex.rstrip('.')} is missing www.{apex.rstrip('.')}",
    }
    assert env.lab.calls == []


def test_nsec_at_an_empty_non_terminal_is_rejected(env):
    apex = env.lab.apex.to_text()
    body = _chain_zone(env)
    _append_signed(body, env, "NSEC", f"{apex} RRSIG NSEC", owner=f"b.{apex}")
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "nsec_chain_broken",
        "message":
        f"NSEC set for {apex.rstrip('.')} has extra b.{apex.rstrip('.')}",
    }
    assert env.lab.calls == []


def test_mixed_nsec_and_nsec3param_is_rejected(env):
    body = _chain_zone(env)
    _append_signed(body, env, "NSEC3PARAM", "1 0 0 -")
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    message = response.get_json()["message"]
    assert response.get_json()["error"] == "mixed_denial"
    assert "NSEC3PARAM at user.example" in message
    assert "user.example." not in message
    assert message.endswith("are both present")
    assert env.lab.calls == []


def test_mixed_nsec3_and_nsec_is_rejected(env):
    apex = env.lab.apex.to_text()
    body = env.lab.zone()
    _append_signed(body, env, "NSEC", f"{apex} A RRSIG NSEC")
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "mixed_denial"
    assert "NSEC at user.example " in response.get_json()["message"]
    assert "user.example." not in response.get_json()["message"]
    assert "NSEC3 at" in response.get_json()["message"]
    assert env.lab.calls == []


def test_zone_with_neither_scheme_is_rejected(env):
    body = env.lab.zone()
    _drop_types(body, {"NSEC3", "NSEC3PARAM"})
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json() == {
        "error": "bad_nsec3param",
        "message": "NSEC3PARAM at user.example is missing, and the zone has no NSEC chain",
    }
    assert env.lab.calls == []


def _corrupt_signature(rdata):
    parts = rdata.split()
    signature = parts[-1]
    for index in range(len(signature) - 1, -1, -1):
        if signature[index].isalnum():
            replacement = "A" if signature[index] != "A" else "B"
            signature = signature[:index] + replacement + signature[index + 1:]
            break
    parts[-1] = signature
    return " ".join(parts)


def test_nsec_rrsig_is_verified(env):
    body = _chain_zone(env)
    corrupted = False
    for item in body["rrsets"]:
        if item["type"] != "RRSIG":
            continue
        datas = []
        for rdata in item["rrdatas"]:
            if not corrupted and rdata.startswith("NSEC "):
                datas.append(_corrupt_signature(rdata))
                corrupted = True
            else:
                datas.append(rdata)
        item["rrdatas"] = datas
    assert corrupted
    response = post(env, body)
    assert response.status_code == 422, response.get_json()
    assert response.get_json()["error"] == "zone_validation_failed"


def _zone_to_document(loaded, origin):
    rrsets = []
    for name, node in loaded.nodes.items():
        for rdataset in node.rdatasets:
            rrsets.append({
                "kind": "dns#resourceRecordSet",
                "name": name.to_text(),
                "type": dns.rdatatype.to_text(rdataset.rdtype),
                "ttl": int(rdataset.ttl),
                "rrdatas": [rdata.to_text(origin=origin, relativize=False) for rdata in rdataset],
            })
    return rrsets


def test_ldns_signed_nsec_zone_is_accepted(env, tmp_path):
    signer = shutil.which("ldns-signzone")
    keygen = shutil.which("ldns-keygen")
    assert signer and keygen, "ldns-signzone is required to sign the NSEC fixture"
    apex = env.lab.apex.to_text()
    ksk = subprocess.check_output(
        [keygen, "-a", "ECDSAP256SHA256", "-r", "/dev/urandom", "-k", "user.example"],
        cwd=tmp_path,
        text=True,
    ).strip()
    zsk = subprocess.check_output(
        [keygen, "-a", "ECDSAP256SHA256", "-r", "/dev/urandom", "user.example"],
        cwd=tmp_path,
        text=True,
    ).strip()
    serial = env.clock.t
    (tmp_path / "zonefile").write_text(
        "\n".join([
            "$ORIGIN user.example.",
            "$TTL 300",
            f"@ IN SOA ns1.svc.test. hostmaster.user.example. {serial} 3600 600 864000 300",
            "@ IN NS ns1.svc.test.",
            "@ IN NS ns2.svc.test.",
            "www IN A 192.0.2.1",
            'a.b IN TXT "below-ent"',
            "",
        ]),
        encoding="utf-8",
    )
    signed = subprocess.run(
        [
            signer,
            "-i",
            str(env.clock.t - 120),
            "-e",
            str(env.clock.t + 14 * 86400),
            "-o",
            apex,
            "-f",
            "signed.zone",
            "zonefile",
            ksk,
            zsk,
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert signed.returncode == 0, signed.stderr
    origin = env.lab.apex
    loaded = dns.zone.from_file(
        str(tmp_path / "signed.zone"),
        origin=origin,
        relativize=False,
        check_origin=False,
    )
    rrsets = _zone_to_document(loaded, origin)
    assert any(item["type"] == "NSEC" for item in rrsets)
    assert not any(item["type"] in ("NSEC3", "NSEC3PARAM") for item in rrsets)
    dnskeys = loaded.get_rdataset(origin, dns.rdatatype.DNSKEY)
    ksks = [rdata for rdata in dnskeys if int(rdata.flags) == 257]
    assert len(ksks) == 1
    env.lab.child_ksk = ksks[0]
    env.lab.publish()
    response = post(env, {
        "kind": "dnsauth#signedZone",
        "apex": apex,
        "rrsets": rrsets,
    })
    assert response.status_code == 201, response.get_json()
    records = _served(env)
    assert _nsec_next(records) == {
        apex: f"a.b.{apex}",
        f"a.b.{apex}": f"www.{apex}",
        f"www.{apex}": apex,
    }
    assert f"b.{apex}" not in _nsec_next(records)
    assert any(name == f"www.{apex}" and rdtype == "A" for name, rdtype, _text in records)
