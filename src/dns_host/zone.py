"""Parse an upload document into dnspython RRsets and persist them by wire."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import dns.rrset

from dns_host.errors import ApiError
from dns_host.explain import name_text
from dns_host.names import name_in_bailiwick, normalise_apex, normalise_name
from dns_host.rrtypes import admission_block_reason, parse_type, rdata_from_text

RRSIG = dns.rdatatype.RRSIG


@dataclass
class ParsedZone:
    apex: dns.name.Name
    rrsets: dict[tuple[dns.name.Name, int], dns.rrset.RRset] = field(default_factory=dict)
    sigs: dict[tuple[dns.name.Name, int], dns.rrset.RRset] = field(default_factory=dict)

    def get(self, rdtype, name=None):
        owner = self.apex if name is None else name
        return self.rrsets.get((owner, int(rdtype)))

    def soa_rdata(self):
        rrset = self.get(dns.rdatatype.SOA)
        if rrset is None or len(rrset) != 1:
            return None
        return list(rrset)[0]

    def apex_ns_names(self) -> list:
        rrset = self.get(dns.rdatatype.NS)
        if rrset is None:
            return []
        return [rdata.target for rdata in rrset]

    def ksks(self) -> list:
        rrset = self.get(dns.rdatatype.DNSKEY)
        if rrset is None:
            return []
        return [key for key in rrset if (int(key.flags) & 0x0101) == 0x0101]

    def rrsig_expiries(self) -> list[int]:
        expiries = []
        for rrset in self.sigs.values():
            for sig in rrset:
                expiries.append(int(sig.expiration))
        return expiries

    def to_document(self) -> dict:
        grouped: dict[tuple[str, str], dict] = {}
        for (name, _rdtype), rrset in self.rrsets.items():
            _add_group(grouped, rrset)
        for (name, covered), rrset in self.sigs.items():
            _add_group(grouped, rrset)
        rrsets = [grouped[key] for key in sorted(grouped)]
        return {"apex": self.apex.to_text(), "rrsets": rrsets}

    def axfr_rrsets(self) -> list:
        """SOA first, then every other RRset including RRSIGs. No trailing SOA."""

        ordered = []
        soa = self.get(dns.rdatatype.SOA)
        if soa is not None:
            ordered.append(soa)
        rest = []
        for key in sorted(self.rrsets, key=_sort_key):
            if key[1] == int(dns.rdatatype.SOA):
                continue
            rest.append(self.rrsets[key])
        for key in sorted(self.sigs, key=_sort_key):
            rest.append(self.sigs[key])
        ordered.extend(rest)
        return ordered


def _sort_key(key):
    name, rdtype = key
    return (tuple(reversed(name.canonicalize().labels)), int(rdtype))


def _group_key(rrset: dns.rrset.RRset) -> tuple:
    type_text = dns.rdatatype.to_text(rrset.rdtype)
    if int(rrset.rdtype) == int(RRSIG):
        covered = int(next(iter(rrset)).type_covered)
        return (rrset.name.to_text(), type_text, covered)
    return (rrset.name.to_text(), type_text)


def _add_group(grouped: dict, rrset: dns.rrset.RRset) -> None:
    type_text = dns.rdatatype.to_text(rrset.rdtype)
    map_key = _group_key(rrset)
    bucket = grouped.get(map_key)
    wires = [base64.b64encode(rdata.to_wire()).decode("ascii") for rdata in rrset]
    if bucket is None:
        grouped[map_key] = {
            "name": rrset.name.to_text(),
            "type": type_text,
            "ttl": int(rrset.ttl),
            "wire": wires,
        }
        return
    if int(bucket["ttl"]) != int(rrset.ttl):
        raise ValueError(f"{name_text(rrset.name)} {type_text} has TTL {int(bucket['ttl'])} "
                         f"and TTL {int(rrset.ttl)}")
    bucket["wire"].extend(wires)


def _store_sigs(parsed: ParsedZone, name: dns.name.Name, ttl: int, rdatas: list) -> None:
    """Keep one signature RRset per covered type, each with its own TTL.

    A rollover may add another signature for the same covered type. Those
    combine when the TTL matches and are rejected when it does not.
    """

    by_covered: dict[int, list] = {}
    for rdata in rdatas:
        by_covered.setdefault(int(rdata.type_covered), []).append(rdata)
    for covered, group in by_covered.items():
        sig_key = (name, covered)
        existing = parsed.sigs.get(sig_key)
        if existing is None:
            parsed.sigs[sig_key] = dns.rrset.from_rdata(name, ttl, *group)
            continue
        if int(existing.ttl) != int(ttl):
            covered_name = dns.rdatatype.to_text(covered)
            raise ApiError(
                422,
                "duplicate_rrset",
                f"RRSIG covering {covered_name} at {name_text(name)} has TTL "
                f"{int(existing.ttl)} and TTL {int(ttl)}",
            )
        parsed.sigs[sig_key] = dns.rrset.from_rdata(name, ttl, *list(existing), *group)


def document_to_zone(apex: dns.name.Name, document: dict) -> ParsedZone:
    parsed = ParsedZone(apex=apex)
    for item in document["rrsets"]:
        rdtype = parse_type(item["type"])
        name = normalise_name(item["name"])
        ttl = int(item["ttl"])
        rdatas = []
        for encoded in item["wire"]:
            wire = base64.b64decode(encoded)
            rdatas.append(dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire)))
        if rdtype == RRSIG:
            _store_sigs(parsed, name, ttl, rdatas)
        else:
            parsed.rrsets[(name, int(rdtype))] = dns.rrset.from_rdata(name, ttl, *rdatas)
    return parsed


# Produced by signing. DNSKEY is published data and counts. NSEC3PARAM is
# the zone's denial parameter and counts. These three do not.
_UNCOUNTED_TYPES = frozenset({
    int(dns.rdatatype.RRSIG),
    int(dns.rdatatype.NSEC),
    int(dns.rdatatype.NSEC3),
})


def _counts_toward_zone_size(type_value) -> bool:
    """False only for RRSIG, NSEC and NSEC3. DNSKEY counts."""

    if isinstance(type_value, bool) or not isinstance(type_value, (int, str)):
        return True
    if isinstance(type_value, int):
        return type_value not in _UNCOUNTED_TYPES
    text = type_value.strip()
    if not text:
        return True
    if text.isdigit():
        return int(text) not in _UNCOUNTED_TYPES
    try:
        rdtype = dns.rdatatype.from_text(text)
    except Exception:
        return True
    return int(rdtype) not in _UNCOUNTED_TYPES


def submitted_record_count(body: object) -> int | None:
    """How many data resource records the upload contains.

    Each ``rrdatas`` entry is one record, except ``RRSIG``, ``NSEC``, and
    ``NSEC3``. ``DNSKEY`` counts. The type is read from the RRset's ``type``
    field. Rdata is not parsed and signatures are not checked. Returns None
    when the body is not a zone document, so the parser can report the
    structural error.
    """

    if not isinstance(body, dict):
        return None
    rrsets = body.get("rrsets")
    if not isinstance(rrsets, list):
        return None
    total = 0
    for item in rrsets:
        if not isinstance(item, dict):
            continue
        if not _counts_toward_zone_size(item.get("type")):
            continue
        rrdatas = item.get("rrdatas")
        if isinstance(rrdatas, list):
            total += len(rrdatas)
    return total


def parse_upload(body: dict, url_apex: dns.name.Name) -> ParsedZone:
    if not isinstance(body, dict):
        raise ApiError(400, "bad_request", f"body must be a JSON object, not {type(body).__name__}")
    kind = body.get("kind")
    if kind != "dnsauth#signedZone":
        if kind is None:
            raise ApiError(400, "bad_request", 'kind is missing; it must be "dnsauth#signedZone"')
        raise ApiError(400, "bad_request", f"kind {kind!r} must be \"dnsauth#signedZone\"")
    missing = [name for name in ("apex", "rrsets") if name not in body]
    if missing:
        if len(missing) == 1:
            raise ApiError(400, "bad_request", f"{missing[0]} is required")
        raise ApiError(400, "bad_request", "apex and rrsets are required")
    apex = normalise_apex(body["apex"])
    if apex != url_apex:
        raise ApiError(
            400,
            "bad_request",
            f"apex {name_text(body['apex'])} does not match the URL apex {name_text(url_apex)}",
        )
    rrsets = body["rrsets"]
    if not isinstance(rrsets, list):
        raise ApiError(400, "bad_request", f"rrsets must be an array, not {type(rrsets).__name__}")
    parsed = ParsedZone(apex=apex)
    seen: set[tuple[dns.name.Name, int]] = set()
    for index, item in enumerate(rrsets):
        if not isinstance(item, dict):
            raise ApiError(400, "bad_request", f"rrsets[{index}] must be an object, not {type(item).__name__}")
        item_kind = item.get("kind")
        if item_kind != "dns#resourceRecordSet":
            if item_kind is None:
                raise ApiError(400, "bad_request", f"rrsets[{index}].kind is missing; it must be "
                               "\"dns#resourceRecordSet\"")
            raise ApiError(400, "bad_request", f"rrsets[{index}].kind {item_kind!r} must be "
                           "\"dns#resourceRecordSet\"")
        for field_name in ("name", "type", "ttl", "rrdatas"):
            if field_name not in item:
                raise ApiError(400, "bad_request", f"rrsets[{index}] is missing {field_name}")
        try:
            owner = normalise_name(item["name"], what=f"rrsets[{index}].name")
        except ApiError:
            raise
        if not name_in_bailiwick(owner, apex):
            raise ApiError(
                422,
                "name_out_of_bailiwick",
                f"{name_text(owner)} is not at or below apex {name_text(apex)}",
            )
        try:
            rdtype = parse_type(str(item["type"]))
        except Exception as exc:
            raise ApiError(
                400,
                "bad_request",
                f"rrsets[{index}].type {item['type']!r} is not a DNS type",
            ) from exc
        blocked = admission_block_reason(rdtype, owner)
        if blocked is not None:
            raise ApiError(422, "type_not_allowed", blocked)
        if not isinstance(item["ttl"], int) or isinstance(item["ttl"], bool) or item["ttl"] < 0:
            raise ApiError(
                400,
                "bad_request",
                f"rrsets[{index}].ttl {item['ttl']!r} must be a non-negative integer",
            )
        datas = item["rrdatas"]
        if not isinstance(datas, list):
            raise ApiError(
                400,
                "bad_request",
                f"rrsets[{index}].rrdatas must be an array, not {type(datas).__name__}",
            )
        if not datas:
            raise ApiError(400, "bad_request", f"rrsets[{index}].rrdatas must be a non-empty array")
        key = (owner, int(rdtype))
        # RRSIG is one RRset per covered type, and a rollover may repeat that
        # covered type. The signature path merges matching TTLs itself.
        if rdtype != RRSIG:
            if key in seen:
                raise ApiError(
                    422,
                    "duplicate_rrset",
                    f"duplicate {dns.rdatatype.to_text(rdtype)} RRset at {name_text(owner)}",
                )
            seen.add(key)
        rdatas = []
        texts = set()
        for data in datas:
            if not isinstance(data, str) or not data.strip():
                raise ApiError(400, "bad_request", f"rrsets[{index}].rrdatas must be strings")
            if data in texts:
                shown = data if len(data) <= 80 else data[:77] + "..."
                raise ApiError(
                    400,
                    "bad_request",
                    f"rrsets[{index}] {dns.rdatatype.to_text(rdtype)} "
                    f"contains duplicate rdata {shown!r}",
                )
            texts.add(data)
            try:
                rdatas.append(rdata_from_text(rdtype, data, origin=apex))
            except Exception as exc:
                shown = data if len(data) <= 80 else data[:77] + "..."
                raise ApiError(
                    400,
                    "bad_request",
                    f"rrsets[{index}] {dns.rdatatype.to_text(rdtype)} rdata "
                    f"{shown!r} did not parse: {exc}",
                ) from exc
        if rdtype == RRSIG:
            _store_sigs(parsed, owner, int(item["ttl"]), rdatas)
        else:
            parsed.rrsets[key] = dns.rrset.from_rdata(owner, int(item["ttl"]), *rdatas)
    return parsed
