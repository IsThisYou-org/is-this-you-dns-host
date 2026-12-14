"""Upload admission: validate, store, then NOTIFY.

Catalog changes are notified before the member zone.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from dns_host.catalogfile import Catalog
from dns_host.errors import ApiError
from dns_host.explain import name_text
from dns_host.logutil import log
from dns_host.names import allow_domain_error
from dns_host.spool import encode_job, submit
from dns_host.pipeline import (
    ds_matches,
    next_expire_hint,
    offline_checks,
    parent_checks,
    verify_signatures,
)
from dns_host.zone import parse_upload, submitted_record_count

# Only failures that depend on the parent alone are cached per apex. A DS or
# NS set mismatch also depends on the uploaded zone, so a corrected upload
# must be checked again rather than given the earlier answer.
_PARENT_CACHE_ERRORS = {
    "parent_ns_incomplete",
    "parent_ds_missing",
    "parent_chain_invalid",
    "parent_lookup_unavailable",
}


def admit(body: dict, url_apex, settings, store, lookup, _notifier, client_ip: str) -> tuple[dict, int]:
    # Same gate as the HTTP handler, before the catalog, the database, or
    # any parent lookup. The handler returns earlier so a refused URL does
    # not reach this function.
    if not settings.domain_allowed(url_apex):
        error = allow_domain_error(url_apex)
        shown = url_apex.to_text() if hasattr(url_apex, "to_text") else str(url_apex)
        log("info", "zone rejected", apex=shown, error=error.error, message=error.message)
        raise error
    try:
        # Record count, then how often this apex may be submitted. Both run
        # before the catalog, rdata parsing, DNSSEC, and any parent lookup.
        _reject_oversized_zone(body, settings)
        _enforce_zone_update_rate(settings, store, url_apex.to_text())
        # The API's serial check fails fast from the catalog the controller
        # publishes. The controller checks the serial again when it takes the
        # spool file. NOTIFY is the UDP process, not this function.
        catalog = Catalog(settings)
        catalog.load()
        held_serial = catalog.serial_of(url_apex.to_text())
        already_hosted = catalog.has(url_apex.to_text())
        catalog_updated = not already_hosted
        zone = parse_upload(body, url_apex)
        # RRset and name caps need a parsed document. Body size and the per-IP
        # limit are enforced by the HTTP layer before parse.
        serial = offline_checks(zone, settings, held_serial)
        cached = store.negative_get(url_apex.to_text(), settings.now())
        if cached is not None:
            raise ApiError(cached.http_status, cached.reason, cached.message)
        _enforce_parent_budget(settings, store, client_ip)
        if not store.allow_rate(
                f"parent:{client_ip}",
                settings.parent_query_budget,
                settings.parent_query_window_seconds,
                settings.now(),
        ):
            raise _rate_limited(
                "parent lookup budget exceeded "
                f"({settings.parent_query_budget} per "
                f"{settings.parent_query_window_seconds} seconds)",
                limit="parent_query_budget",
                rate=_rate(settings.parent_query_budget, settings.parent_query_window_seconds),
            )
        lookup_started = time.perf_counter()
        try:
            delegation = parent_checks(zone, settings, lookup)
            # The parent name is known here. Stop a flood of submissions
            # under that parent before the DS re-check or signature work.
            parent_name = delegation.parent_zone.to_text()
            _enforce_parent_submit(settings, store, parent_name)
            _enforce_parent_cap(settings, store, parent_name, url_apex.to_text())
            matched = ds_matches(zone, delegation, settings, lookup)
        except ApiError as exc:
            _remember_parent_failure(store, settings, url_apex.to_text(), exc)
            raise
        finally:
            store.incr("parent_lookup_ms_sum", int((time.perf_counter() - lookup_started) * 1000))
            store.incr("parent_lookup_ms_count")
        crypto_started = time.perf_counter()
        verify_signatures(zone, matched, settings.now())
        store.incr("validate_ms_sum", int((time.perf_counter() - crypto_started) * 1000))
        store.incr("validate_ms_count")
        expiries = zone.rrsig_expiries()
        soa = zone.soa_rdata()
        soa_rrset = zone.get(dns_soa())
        submit(
            _spool_dir(settings),
            encode_job(
                apex=url_apex.to_text(),
                serial=serial,
                expires_at=max(expiries),
                parent_zone=delegation.parent_zone.to_text(),
                soa=soa.to_text(),
                soa_ttl=int(soa_rrset.ttl) if soa_rrset is not None else 300,
                document=zone.to_document(),
            ),
        )
        store.remember_parent_day(
            delegation.parent_zone.to_text(),
            url_apex.to_text(),
            datetime.fromtimestamp(settings.now(), timezone.utc).strftime("%Y-%m-%d"),
        )
        store.incr("upload_ok")
        log(
            "info",
            "zone accepted",
            apex=url_apex.to_text(),
            serial=serial,
            client_ip=client_ip,
            catalog_updated=catalog_updated,
        )
        payload = {
            "apex": url_apex.to_text(),
            "serial": serial,
            "catalogUpdated": catalog_updated,
            "nextExpireHint": next_expire_hint(zone),
        }
        return payload, (201 if catalog_updated else 200)
    except ApiError as exc:
        store.incr(f"upload_fail_{exc.error}")
        if exc.limit:
            # One line. ``rate limited`` for a rate, ``zone rejected`` for
            # the record cap. Fields the client does not need stay off the
            # HTTP body.
            log(
                "info",
                "rate limited" if exc.error == "rate_limited" else "zone rejected",
                apex=url_apex.to_text(),
                client_ip=client_ip,
                error=exc.error,
                limit=exc.limit,
                records=exc.records,
                rate=exc.rate,
                parent=exc.parent,
            )
        else:
            log(
                "info",
                "zone rejected",
                apex=url_apex.to_text(),
                error=exc.error,
                client_ip=client_ip,
                message=exc.message,
            )
        raise


def _reject_oversized_zone(body, settings) -> None:
    """Refuse a zone with more than ``max_records`` data RRs.

    ``RRSIG``, ``NSEC``, and ``NSEC3`` are not counted. ``DNSKEY`` is. The
    check runs before rdata parsing, DNSSEC validation, and parent lookups.
    """

    count = submitted_record_count(body)
    if count is None or count <= settings.max_records:
        return
    raise ApiError(
        413,
        "zone_too_big",
        f"zone is too big: {count} data records exceeds "
        f"max_records {settings.max_records}",
        limit="max_records",
        records=count,
    )


def _enforce_zone_update_rate(settings, store, apex: str) -> None:
    """How often one zone name may be submitted.

    Uses the same SQLite ``rate_limit`` table as the per-IP upload limit.
    ``0`` disables it. A rejection does not parse the zone or query the
    parent.
    """

    if store.allow_rate(
            f"zone:{apex}",
            settings.zone_update_limit,
            settings.zone_update_window_seconds,
            settings.now(),
    ):
        return
    raise _rate_limited(
        "zone update rate limit exceeded for "
        f"{name_text(apex)} ({settings.zone_update_limit} per "
        f"{settings.zone_update_window_seconds} seconds)",
        limit="zone_update_limit",
        rate=_rate(settings.zone_update_limit, settings.zone_update_window_seconds),
    )


def _enforce_parent_submit(settings, store, parent_zone: str) -> None:
    """How often submissions under one parent zone are accepted.

    Distinct from ``apexes_per_parent_per_day``, which counts distinct
    apexes on a UTC day and is off unless configured. The bucket is
    separate from the per-IP parent-lookup budget.
    """

    if store.allow_rate(
            f"parent-zone:{parent_zone}",
            settings.parent_submit_limit,
            settings.parent_submit_window_seconds,
            settings.now(),
    ):
        return
    raise _rate_limited(
        "parent zone submission rate limit exceeded for "
        f"{name_text(parent_zone)} ({settings.parent_submit_limit} per "
        f"{settings.parent_submit_window_seconds} seconds)",
        limit="parent_submit_limit",
        rate=_rate(settings.parent_submit_limit, settings.parent_submit_window_seconds),
        parent=parent_zone,
    )


def _enforce_parent_budget(settings, store, client_ip: str) -> None:
    """Stage 10 re-checks the per-IP parent budget without consuming it.

    The token is consumed only when a lookup is about to be sent. A negative
    cache hit does not spend budget. The upload rate limit still applies.
    """

    if settings.parent_query_budget <= 0:
        return
    # Peek by attempting a zero-cost read of the bucket via a dry count.
    # ``allow_rate`` consumes a token, so the real consume happens immediately
    # before the lookup, after the cache check. This function only rejects
    # when the bucket is already exhausted.
    if _bucket_exhausted(
            store,
            f"parent:{client_ip}",
            settings.parent_query_budget,
            settings.parent_query_window_seconds,
            settings.now(),
    ):
        raise _rate_limited(
            "parent lookup budget exceeded "
            f"({settings.parent_query_budget} per "
            f"{settings.parent_query_window_seconds} seconds)",
            limit="parent_query_budget",
            rate=_rate(settings.parent_query_budget, settings.parent_query_window_seconds),
        )


def _bucket_exhausted(store, bucket: str, limit: int, window: int, now: int) -> bool:
    with store._read() as conn:
        row = conn.execute(
            "SELECT window_start, count FROM rate_limit WHERE bucket = ?",
            (bucket, ),
        ).fetchone()
    if row is None or now >= int(row["window_start"]) + window:
        return False
    return int(row["count"]) >= limit


def _remember_parent_failure(store, settings, apex: str, exc: ApiError) -> None:
    if exc.error not in _PARENT_CACHE_ERRORS:
        return
    store.negative_put(
        apex,
        exc.error,
        exc.status,
        exc.message,
        settings.now() + settings.negative_cache_ttl_seconds,
    )


def _enforce_parent_cap(settings, store, parent_zone: str, apex: str) -> None:
    cap = settings.apexes_per_parent_per_day
    if cap <= 0:
        return
    day = datetime.fromtimestamp(settings.now(), timezone.utc).strftime("%Y-%m-%d")
    if store.parent_day_has(parent_zone, apex, day):
        return
    if store.count_parent_day(parent_zone, day) >= cap:
        raise _rate_limited(
            f"distinct apex cap for parent {name_text(parent_zone)} has been reached "
            f"today ({cap} per day)",
            limit="apexes_per_parent_per_day",
            rate=f"{cap}/day",
            parent=parent_zone,
        )


def _rate(limit: int, window: int) -> str:
    return f"{limit}/{window}s"


def _rate_limited(message: str, **fields) -> ApiError:
    return ApiError(429, "rate_limited", message, **fields)


def dns_soa():
    import dns.rdatatype

    return dns.rdatatype.SOA


def _spool_dir(settings):
    del settings
    from dns_host.config import data_dir

    return data_dir() / "spool"
