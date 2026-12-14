"""Flask HTTP API: zone upload, health, metrics."""

from __future__ import annotations

import ipaddress
import json
import logging

import dns.message
import dns.query
import dns.rdatatype
import dns.rcode
from flask import Flask, jsonify, request

from dns_host.admit import admit
from dns_host.catalog import catalog_soa
from dns_host.config import DNS_BIND, DNS_PORT, Settings
from dns_host.doh import DohClient
from dns_host.errors import ApiError
from dns_host.healthlog import SkipSuccessfulHealth
from dns_host.logutil import log
from dns_host.names import allow_domain_error, normalise_apex
from dns_host.notify import UdpNotifier
from dns_host.storage import Store

_LOOPBACK = {"127.0.0.1", "::1"}


def create_app(settings: Settings | None = None, lookup=None, store: Store | None = None, notifier=None) -> Flask:
    settings = settings or Settings.load()
    if store is None:
        store = Store(settings.db_path)
    store.ensure_catalog(settings.now())
    if lookup is None:
        lookup = DohClient(settings.resolver_base_url, settings.doh_timeout_seconds)
    if notifier is None:
        notifier = UdpNotifier(settings, store)

    app = Flask("dns_host")
    _install_health_filter()
    app.config["MAX_CONTENT_LENGTH"] = settings.max_body_bytes
    app.config["settings"] = settings
    app.config["store"] = store
    app.config["lookup"] = lookup
    app.config["notifier"] = notifier

    @app.get("/")
    def index():
        return jsonify(service="is-this-you-dns-host")

    @app.get("/health")
    def health():
        from dns_host.catalogfile import Catalog

        catalog = Catalog(settings)
        catalog.load()
        serial = catalog.serial or store.catalog_serial()
        body = {
            "status": "ok",
            "catalogZone": settings.catalog_zone.to_text(),
            "catalogSerial": serial,
            "dns": "skipped",
        }
        if not settings.health_check_dns:
            return jsonify(body)
        if _dns_soa_ok(settings):
            body["dns"] = "ok"
            return jsonify(body)
        body["status"] = "degraded"
        body["dns"] = "down"
        log("error", "health check failed", path=request.path, dns="down")
        return jsonify(body), 503

    @app.get("/config")
    def service_config():
        """Public nameserver list. Unauthenticated; not under /v1."""

        response = jsonify(ns=[name.to_text() for name in settings.service_ns])
        response.headers["Cache-Control"] = "public, max-age=300"
        return response

    @app.get("/metrics")
    def metrics():
        from dns_host.nsd_metrics import PROMETHEUS_CONTENT_TYPE, render_metrics

        body, status = render_metrics()
        return body, status, {"Content-Type": PROMETHEUS_CONTENT_TYPE}

    @app.post("/v1/zones/<path:apex>")
    def upload(apex: str):
        # First check. The URL apex is enough: a refused name is not read,
        # validated, stored, or looked up in DNS.
        if not settings.domain_allowed(apex):
            error = allow_domain_error(apex)
            log("info", "zone rejected", apex=apex, error=error.error, message=error.message)
            return jsonify(error.as_dict()), error.status
        client_ip = _client_ip()
        try:
            raw = _read_body(settings)
        except _PayloadTooLarge:
            return jsonify(error="payload_too_large", message=_body_too_large(settings)), 413
        if not store.allow_rate(
                f"upload:{client_ip}",
                settings.rate_limit_requests,
                settings.rate_limit_window_seconds,
                settings.now(),
        ):
            store.incr("upload_fail_rate_limited")
            try:
                shown = normalise_apex(apex).to_text()
            except ApiError:
                shown = apex
            log(
                "info",
                "rate limited",
                apex=shown,
                client_ip=client_ip,
                error="rate_limited",
                limit="rate_limit_requests",
                rate=(f"{settings.rate_limit_requests}/"
                      f"{settings.rate_limit_window_seconds}s"),
            )
            return jsonify(
                error="rate_limited",
                message=("upload rate limit exceeded "
                         f"({settings.rate_limit_requests} per "
                         f"{settings.rate_limit_window_seconds} seconds)"),
            ), 429
        content_type = request.content_type or ""
        if not content_type.startswith("application/json"):
            if not content_type:
                detail = "Content-Type is missing; it must be application/json"
            else:
                detail = (f"Content-Type {content_type!r} must be "
                          "application/json")
            return jsonify(error="bad_request", message=detail), 400
        try:
            url_apex = normalise_apex(apex)
        except ApiError as exc:
            return jsonify(exc.as_dict()), exc.status
        try:
            body = json.loads(raw.decode("utf-8"))
        except UnicodeDecodeError:
            store.incr("upload_fail_bad_request")
            return jsonify(error="bad_request", message="body is not UTF-8 JSON"), 400
        except json.JSONDecodeError as exc:
            store.incr("upload_fail_bad_request")
            return jsonify(
                error="bad_request",
                message=(f"body is not JSON: {exc.msg} at line {exc.lineno} "
                         f"column {exc.colno}"),
            ), 400
        try:
            payload, status = admit(body, url_apex, settings, store, lookup, notifier, client_ip)
        except ApiError as exc:
            return jsonify(exc.as_dict()), exc.status
        return jsonify(payload), status

    @app.get("/int/zones/meta")
    def zones_meta():
        zones = []
        for row in store.list_zones():
            zones.append({
                "apex": row.apex,
                "serial": row.serial,
                "rrsig_max_expiry": row.rrsig_max_expiry,
                "rrsig_min_expiry": row.rrsig_min_expiry,
                "parent_ok": row.parent_ok,
                "parent_drift_since": row.parent_drift_since,
                "parent_zone": row.parent_zone,
            })
        return jsonify(zones=zones, catalogSerial=store.catalog_serial())

    @app.post("/int/zones/drop")
    def drop_zones():
        body = request.get_json(silent=True) or {}
        apexes = body.get("apexes") or []
        reason = str(body.get("reason") or "dropped")
        if not isinstance(apexes, list):
            return jsonify(
                error="bad_request",
                message=("apexes must be a non-empty list, not "
                         f"{type(apexes).__name__}"),
            ), 400
        if not apexes:
            return jsonify(error="bad_request", message="apexes must be a non-empty list"), 400
        from dns_host.controller import Controller

        controller = Controller(settings, store, notifier)
        dropped = []
        for apex in apexes:
            serial = controller.remove(str(apex), settings.now())
            if serial is None:
                continue
            store.incr("zones_dropped")
            log("error", "zone dropped", apex=str(apex), reason=reason, catalog_serial=serial)
            try:
                notifier.notify(settings.catalog_zone.to_text(), catalog_soa(settings, serial))
            except Exception as exc:
                log("warning", "catalog NOTIFY after drop failed", apex=str(apex), error=str(exc))
            dropped.append(str(apex))
        return jsonify(dropped=dropped)

    @app.post("/int/zones/parent-state")
    def parent_state():
        body = request.get_json(silent=True) or {}
        apex = body.get("apex")
        if not apex:
            return jsonify(error="bad_request", message="apex is missing"), 400
        drift = body.get("drift_since")
        if drift is not None:
            drift = int(drift)
        store.set_parent_state(str(apex), now=settings.now(), ok=bool(body.get("ok")), drift_since=drift)
        return jsonify(ok=True)

    app.add_url_rule("/ext/health", endpoint="ext_health", view_func=health, methods=["GET"])
    app.add_url_rule("/int/health", endpoint="int_health", view_func=health, methods=["GET"])
    app.add_url_rule("/ext/config", endpoint="ext_config", view_func=service_config, methods=["GET"])
    app.add_url_rule("/int/metrics", endpoint="int_metrics", view_func=metrics, methods=["GET"])
    app.add_url_rule("/ext/v1/zones/<path:apex>", endpoint="ext_upload", view_func=upload, methods=["POST"])

    @app.errorhandler(413)
    def too_large(_exc):
        return jsonify(error="payload_too_large", message=_body_too_large(settings)), 413

    @app.errorhandler(404)
    def not_found(_exc):
        path = getattr(request, "path", "") or ""
        return jsonify(error="not_found", message=f"path {path} was not found"), 404

    return app


def _install_health_filter() -> None:
    logger = logging.getLogger("werkzeug")
    if any(isinstance(item, SkipSuccessfulHealth) for item in logger.filters):
        return
    logger.addFilter(SkipSuccessfulHealth())


def _body_too_large(settings: Settings) -> str:
    limit = settings.max_body_bytes
    length = request.content_length
    if isinstance(length, int) and not isinstance(length, bool) and length >= 0:
        return (f"request body of {length} bytes exceeds "
                f"max_body_bytes {limit}")
    return f"request body exceeds max_body_bytes {limit}"


def _read_body(settings: Settings) -> bytes:
    length = request.content_length
    if length is not None and length > settings.max_body_bytes:
        raise _PayloadTooLarge()
    data = request.get_data(cache=False, as_text=False) or b""
    if len(data) > settings.max_body_bytes:
        raise _PayloadTooLarge()
    return data


class _PayloadTooLarge(Exception):
    pass


def _client_ip() -> str:
    """Address used for the per-IP submission limit.

    gunicorn only accepts connections from the in-container nginx, which is
    on loopback. That nginx writes the client address into ``X-Real-IP``
    after its real-ip module has applied ``X-Forwarded-For``. The module
    does that only when the immediate peer is in ``trusted_proxies``. A
    client that connects straight to nginx cannot choose the address by
    sending either header: with no trusted proxy, ``$remote_addr`` stays the
    TCP peer, and that is what nginx copies.

    This process does not read ``X-Forwarded-For`` itself. gunicorn's peer
    is always loopback, never the external proxy, so gating that header on
    ``trusted_proxies`` here would collapse every client onto ``127.0.0.1``.
    """

    remote = request.remote_addr or ""
    if _is_loopback(remote):
        forwarded = (request.headers.get("X-Real-IP") or "").strip()
        if forwarded:
            return forwarded
    return remote


def _is_loopback(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_loopback


def _dns_soa_ok(settings: Settings) -> bool:
    try:
        query = dns.message.make_query(settings.catalog_zone, dns.rdatatype.SOA)
        response = dns.query.udp(query, DNS_BIND, port=DNS_PORT, timeout=0.5)
    except Exception:
        return False
    return response.rcode() == dns.rcode.NOERROR and any(rrset.rdtype == dns.rdatatype.SOA
                                                         for rrset in response.answer)
