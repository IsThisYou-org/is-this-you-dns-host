"""Offline denial-of-existence checks.

A zone uses one scheme. NSEC3 (RFC 5155 / RFC 9276) requires hash algorithm
1, flags 0 (Opt-Out off), iterations 0, and an empty salt. That chain covers
every authoritative owner name and every empty non-terminal, and is a single
cycle. NSEC (RFC 4034 / RFC 4035) exists only at owner names that hold
RRsets, including the apex, and not at an empty non-terminal. The bitmap
lists NSEC, RRSIG, and the data types at that name. The chain is one cycle
in canonical DNS order (RFC 4034 section 6.1), and the last NSEC points
back at the apex.
"""

from __future__ import annotations

import dns.name
import dns.rdatatype
import dns.dnssec

from dns_host.errors import ApiError
from dns_host.explain import join_names, name_text, set_difference
from dns_host.rrtypes import type_name

NSEC3 = dns.rdatatype.NSEC3
NSEC = dns.rdatatype.NSEC
RRSIG = dns.rdatatype.RRSIG
NSEC3PARAM = dns.rdatatype.NSEC3PARAM


def _fail(error: str, message: str) -> ApiError:
    return ApiError(422, error, message)


def zone_names_and_ents(owners: set[dns.name.Name], apex: dns.name.Name) -> set[dns.name.Name]:
    names = set(owners)
    names.add(apex)
    for name in list(owners):
        parent = name.parent()
        while parent != apex and parent.is_subdomain(apex):
            names.add(parent)
            parent = parent.parent()
    return names


def hash_label(name: dns.name.Name, salt: bytes, iterations: int, algorithm: int) -> str:
    hashed = dns.dnssec.nsec3_hash(name, salt, iterations, algorithm)
    return hashed.rstrip("=").upper()


def bitmap_types(windows) -> set[int]:
    found: set[int] = set()
    for window, bitmap in windows:
        for index, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    found.add(window * 256 + index * 8 + bit)
    return found


def expected_types(present: set[int]) -> set[int]:
    """Types that belong in an NSEC3 bitmap for an original owner name.

    A name that has data is signed, so the RRSIG bit is set. An empty
    non-terminal has an empty bitmap. NSEC3 itself lives at the hashed name
    and is not part of this set.
    """

    types = {int(item) for item in present if int(item) not in (int(NSEC3), int(RRSIG), int(NSEC))}
    if types:
        types.add(int(RRSIG))
    return types


def expected_nsec_types(present: set[int]) -> set[int]:
    """Types in an NSEC bitmap at an owner name that holds data.

    RFC 4035 section 2.3: the bitmap lists the RRsets at that name,
    including the NSEC record itself and the RRSIG records that cover it.
    """

    types = {int(item) for item in present if int(item) not in (int(NSEC), int(RRSIG), int(NSEC3))}
    types.add(int(NSEC))
    types.add(int(RRSIG))
    return types


def nsec_covered_names(owners: set[dns.name.Name], apex: dns.name.Name) -> set[dns.name.Name]:
    """Authoritative owner names that hold RRsets, plus the apex.

    An empty non-terminal is not included. RFC 4034 section 4 and RFC 4035
    section 2.3 place an NSEC only at a name that has data.
    """

    names = set(owners)
    names.add(apex)
    return names


def canonical_order(names) -> list[dns.name.Name]:
    """RFC 4034 section 6.1: labels compared from the right, as octet strings."""

    return sorted(names, key=lambda name: tuple(reversed(name.canonicalize().labels)))


def _salt_text(salt: bytes) -> str:
    if not salt:
        return "empty"
    return salt.hex()


def _param_problems(record) -> list[str]:
    problems = []
    if int(record.algorithm) != 1:
        problems.append(f"algorithm {int(record.algorithm)} is not 1")
    if int(record.flags) != 0:
        problems.append(f"flags {int(record.flags)} is not 0 (Opt-Out must be off)")
    if int(record.iterations) != 0:
        problems.append(f"iterations {int(record.iterations)} is not 0")
    if record.salt != b"":
        problems.append(f"salt {_salt_text(record.salt)} is not empty")
    return problems


def _type_difference(actual: set[int], expected: set[int]) -> str:
    missing = [type_name(item) for item in expected - actual]
    extra = [type_name(item) for item in actual - expected]
    return set_difference(missing, extra)


def check_nsec3(apex: dns.name.Name, owners_types: dict[dns.name.Name, set[int]], nsec3_rrsets, param) -> None:
    apex_text = name_text(apex)
    if param is None:
        raise _fail("bad_nsec3param", f"NSEC3PARAM at {apex_text} is missing")
    if len(param) != 1:
        raise _fail(
            "bad_nsec3param",
            f"NSEC3PARAM at {apex_text} has {len(param)} records; exactly one is required",
        )
    nsec3param = list(param)[0]
    problems = _param_problems(nsec3param)
    if problems:
        raise _fail("bad_nsec3param", f"NSEC3PARAM at {apex_text} " + "; ".join(problems))
    covered = zone_names_and_ents(set(owners_types), apex)
    by_hash: dict[str, object] = {}
    for rrset in nsec3_rrsets:
        shown = name_text(rrset.name)
        if rrset.name.parent() != apex or len(rrset.name) != len(apex) + 1:
            raise _fail("nsec3_chain_broken", f"NSEC3 {shown} is not a single label under {apex_text}")
        if len(rrset) != 1:
            raise _fail(
                "nsec3_chain_broken",
                f"NSEC3 {shown} has {len(rrset)} records; exactly one is required",
            )
        record = list(rrset)[0]
        problems = _param_problems(record)
        if problems:
            raise _fail("nsec3_chain_broken", f"NSEC3 {shown} " + "; ".join(problems))
        label = rrset.name.labels[0].decode("ascii").upper()
        if label in by_hash:
            raise _fail("nsec3_chain_broken", f"duplicate NSEC3 hash {label} under {apex_text}")
        by_hash[label] = record

    expected_hashes: dict[str, dns.name.Name] = {}
    for name in covered:
        label = hash_label(name, b"", 0, 1)
        if label in expected_hashes:
            other = expected_hashes[label]
            raise _fail(
                "nsec3_chain_broken",
                f"NSEC3 hash {label} collides for {name_text(other)} and {name_text(name)}",
            )
        expected_hashes[label] = name
    if set(expected_hashes) != set(by_hash):
        missing = [expected_hashes[label] for label in set(expected_hashes) - set(by_hash)]
        extra = sorted(set(by_hash) - set(expected_hashes))
        parts = []
        if missing:
            parts.append("is missing " + join_names(missing))
        if extra:
            parts.append("has extra hash " + ", ".join(extra))
        raise _fail("nsec3_chain_broken", f"NSEC3 set for {apex_text} " + " and ".join(parts))
    for label, name in expected_hashes.items():
        record = by_hash[label]
        present = owners_types.get(name, set())
        actual = bitmap_types(record.windows)
        expected = expected_types(present)
        if actual != expected:
            raise _fail(
                "nsec3_chain_broken",
                f"NSEC3 type bitmap for {name_text(name)} {_type_difference(actual, expected)}",
            )
        nxt = record._next_text().rstrip("=").upper()
        if nxt not in by_hash:
            raise _fail(
                "nsec3_chain_broken",
                f"NSEC3 at {name_text(name)} next hash {nxt} is not in the chain",
            )
    if not by_hash:
        raise _fail("nsec3_chain_broken", f"NSEC3 chain for {apex_text} is empty")
    start = next(iter(by_hash))
    seen: set[str] = set()
    current = start
    while current not in seen:
        seen.add(current)
        current = by_hash[current]._next_text().rstrip("=").upper()
    if seen != set(by_hash) or current != start:
        raise _fail(
            "nsec3_chain_broken",
            f"NSEC3 chain for {apex_text} is not a single closed chain; "
            f"it visits {len(seen)} of {len(by_hash)} hashes and returns to {current}, not {start}",
        )


def check_nsec(apex: dns.name.Name, owners_types: dict[dns.name.Name, set[int]], nsec_by_name) -> None:
    apex_text = name_text(apex)
    covered = nsec_covered_names(set(owners_types), apex)
    if set(nsec_by_name) != covered:
        missing = covered - set(nsec_by_name)
        extra = set(nsec_by_name) - covered
        raise _fail(
            "nsec_chain_broken",
            f"NSEC set for {apex_text} {set_difference(missing, extra)}",
        )
    names = canonical_order(covered)
    if not names:
        raise _fail("nsec_chain_broken", f"NSEC chain for {apex_text} is empty")
    for index, name in enumerate(names):
        record = nsec_by_name[name]
        shown = name_text(name)
        if len(record) != 1:
            raise _fail(
                "nsec_chain_broken",
                f"NSEC at {shown} has {len(record)} records; exactly one is required",
            )
        nsec = list(record)[0]
        nxt = names[(index + 1) % len(names)]
        if nsec.next.canonicalize() != nxt.canonicalize():
            actual = name_text(nsec.next)
            if nxt.canonicalize() == apex.canonicalize():
                raise _fail(
                    "nsec_chain_broken",
                    f"NSEC at {shown} points at {actual}, not the apex {apex_text}",
                )
            raise _fail(
                "nsec_chain_broken",
                f"NSEC at {shown} points at {actual}, not {name_text(nxt)}",
            )
        present = owners_types.get(name, set())
        actual_types = bitmap_types(nsec.windows)
        expected = expected_nsec_types(present)
        if actual_types != expected:
            raise _fail(
                "nsec_chain_broken",
                f"NSEC type bitmap at {shown} {_type_difference(actual_types, expected)}",
            )
    # Each record points at the next name in canonical order, and the last
    # points at the first. That is one closed cycle. The apex sorts first.
    if names[0].canonicalize() != apex.canonicalize():
        raise _fail(
            "nsec_chain_broken",
            f"NSEC chain for {apex_text} starts at {name_text(names[0])}, not the apex",
        )
