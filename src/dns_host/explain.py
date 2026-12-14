"""Phrases shared by admission and parent-walk error messages.

A message names the record or field, the value that failed, and the
server that answered when a DNS response is involved. Every DNS name in
a message goes through ``name_text``.
"""

from __future__ import annotations

import dns.dnssec
import dns.name


def name_text(name) -> str:
    """DNS name as a person reads it in a message.

    The trailing dot is omitted. The root is ``the root``.
    """

    if isinstance(name, dns.name.Name):
        if name == dns.name.root:
            return "the root"
        text = name.to_text()
    else:
        text = str(name).strip()
        if text == ".":
            return "the root"
    if text.endswith("."):
        return text[:-1]
    return text


def join_names(names) -> str:
    return ", ".join(sorted({name_text(item) for item in names}))


def join_servers(servers) -> str:
    found = []
    for server in servers or []:
        if not server:
            continue
        text = name_text(server).strip()
        if text and text not in found:
            found.append(text)
    return ", ".join(found)


def who_answered(response, servers=None) -> str | None:
    """The server that produced ``response``, or the servers that were asked."""

    if response is not None:
        responder = getattr(response, "responder", None)
        if responder and str(responder).strip():
            return name_text(str(responder).strip())
        asked = getattr(response, "asked", None)
        text = join_servers(asked)
        if text:
            return text
    text = join_servers(servers)
    return text or None


def answered_clause(who) -> str:
    if not who:
        return ""
    return f" (answered by {who})"


def asked_clause(servers) -> str:
    text = join_servers(servers)
    if not text:
        return ""
    return f" (asked {text})"


def server_clause(response=None, servers=None, *, failed: bool = False) -> str:
    """Name who answered, or who was asked when the lookup did not succeed."""

    if response is not None:
        responder = getattr(response, "responder", None)
        if responder and str(responder).strip():
            return answered_clause(str(responder).strip())
        asked = getattr(response, "asked", None)
        if asked:
            servers = asked
    text = join_servers(servers)
    if not text:
        return ""
    if failed:
        return f" (asked {text})"
    return answered_clause(text)


def ds_summary(ds_records) -> str:
    items = sorted((int(ds.key_tag), int(ds.algorithm), int(ds.digest_type)) for ds in ds_records or [])
    if not items:
        return "none"
    return ", ".join(f"{tag} (alg {alg}, digest {digest})" for tag, alg, digest in items)


def dnskey_summary(keys) -> str:
    items = sorted((int(dns.dnssec.key_id(key)), int(key.algorithm)) for key in keys or [])
    if not items:
        return "none"
    return ", ".join(f"{tag} (alg {alg})" for tag, alg in items)


def set_difference(missing, extra) -> str:
    """``is missing a`` / ``has extra b`` / both, for a set comparison."""

    parts = []
    if missing:
        parts.append("is missing " + join_names(missing))
    if extra:
        parts.append("has extra " + join_names(extra))
    if not parts:
        return "does not match"
    return " and ".join(parts)
