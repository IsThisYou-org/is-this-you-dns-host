"""Zone-master controller. One process owns the catalog and the zone files.

It polls the spool, takes the oldest non-empty file, and ignores empty
files, directories and hidden names. The SOA serial is checked again here:
the API's check only fails fast. The spooled document is stored as the
per-zone JSON file and as SQLite metadata. A drop job removes that zone
immediately. Zones whose signatures have been expired for more than the
grace period are removed.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from dns_host.catalogfile import Catalog, Member
from dns_host.config import data_dir
from dns_host.errors import ApiError
from dns_host.logutil import log
from dns_host.names import allow_domain_error, normalise_apex
from dns_host.notifyplan import plan_notifies, send_plan
from dns_host.nsdconf import remove_nsd_member_zonefile
from dns_host.spool import DROP_MAGIC, decode_drop, decode_job, pending
from dns_host.wireaxfr import catalog_tcp_bytes
from dns_host.zone import document_to_zone


class Controller:

    def __init__(self, settings, store, notifier=None):
        self.settings = settings
        self.store = store
        self.notifier = notifier
        self.catalog = Catalog(settings)
        self._spool_mtime = None

    @property
    def spool_dir(self) -> Path:
        return data_dir() / "spool"

    def ensure_catalog(self) -> None:
        self.catalog.load()
        if self.catalog.path.is_file():
            self._write_catalog_wire()
            return
        self.catalog.serial = 0
        self.catalog.zones = {}
        self.catalog.save(self.settings.now())
        self._write_catalog_wire()

    def serve_forever(self) -> None:
        self.ensure_catalog()
        while True:
            try:
                self.run_once()
            except Exception as exc:
                log("error", "zone controller failed", error=str(exc))
            time.sleep(0.5)

    def run_once(self) -> list[str]:
        self.catalog.load()
        before = self.catalog.snapshot()
        changed = False
        # Unlink a drop only after catalog.json is saved. A crash before
        # that leaves the job for the next poll.
        applied_drops: list[Path] = []
        for path in pending(self.spool_dir):
            if self._consume(path, applied_drops):
                changed = True
        if self._age_out():
            changed = True
        if not changed:
            return []
        # Member metadata (SOA serial, expiry) lives in catalog.json, but
        # the catalog zone RRs are only membership PTRs plus the catalog
        # SOA/NS/version. A content update of an existing member must not
        # bump the catalog serial or NOTIFY the catalog.
        bump = _membership_changed(before, self.catalog)
        self.catalog.save(self.settings.now(), bump=bump)
        if bump:
            self._write_catalog_wire()
        messages = plan_notifies(self.settings, before, self.catalog)
        send_plan(self.notifier, messages)
        for path in applied_drops:
            path.unlink(missing_ok=True)
        return [zone for zone, _soa in messages]

    def remove(self, apex: str, now: int) -> int | None:
        self.catalog.load()
        had = apex in self.catalog.zones
        if not self._forget_member(apex, now):
            return None
        if had:
            self.catalog.save(now)
            self._write_catalog_wire()
        return self.catalog.serial

    def _is_catalog_zone(self, apex: str) -> bool:
        catalog = self.settings.catalog_zone
        if catalog is None or not isinstance(apex, str):
            return False
        if apex == catalog.to_text():
            return True
        try:
            return normalise_apex(apex) == catalog
        except ApiError:
            return False

    def _forget_member(self, apex: str, now: int) -> bool:
        """Drop one member from memory, SQLite, zone files, and NSD.

        Does not rewrite ``catalog.json``. Returns True when the zone was
        hosted. The catalog zone itself is never removed. A negative-cache
        entry for a hosted apex is deleted so the next upload is not refused
        from a stale parent-check failure.
        """

        if self._is_catalog_zone(apex):
            log("error", "refusing to drop the catalog zone", apex=apex)
            return False
        had = apex in self.catalog.zones
        if had:
            log("error", "removing zone from the catalog", apex=apex)
            self.catalog.zones.pop(apex, None)
        deleted = self.store.delete_zone(apex, now)
        if not had and deleted is None:
            return False
        self.store.negative_delete(apex)
        remove_nsd_member_zonefile(apex)
        return True

    def _consume(self, path: Path, applied_drops: list[Path]) -> bool:
        try:
            data = path.read_bytes()
        except OSError as exc:
            log("warning",
                "dropping unreadable spool file",
                path=str(path),
                error=str(exc))
            path.unlink(missing_ok=True)
            return False
        if data.startswith(DROP_MAGIC):
            return self._consume_drop(path, data, applied_drops)
        try:
            job = decode_job(path, data)
        except Exception as exc:
            log("warning",
                "dropping unreadable spool file",
                path=str(path),
                error=str(exc))
            path.unlink(missing_ok=True)
            return False
        if not self.settings.domain_allowed(job.apex):
            error = allow_domain_error(job.apex)
            log("error",
                "zone not installed",
                apex=job.apex,
                error=error.error,
                message=error.message)
            path.unlink(missing_ok=True)
            return False
        held = self.catalog.serial_of(job.apex)
        if held is not None and job.serial <= held:
            # The API accepted this upload, so not installing it is an error.
            log(
                "error",
                "accepted zone not installed: SOA serial is not higher",
                apex=job.apex,
                serial=job.serial,
                held=held,
            )
            path.unlink(missing_ok=True)
            return False
        try:
            self._remember_sqlite(job)
        except Exception as exc:
            # Leaving the file would retry it every poll for ever.
            log("error",
                "accepted zone not installed",
                apex=job.apex,
                serial=job.serial,
                error=str(exc))
            path.unlink(missing_ok=True)
            return False
        self.catalog.zones[job.apex] = Member(
            apex=job.apex,
            serial=job.serial,
            soa=job.soa,
            ttl=job.soa_ttl,
            expires_at=job.expires_at,
            parent_zone=job.parent_zone,
        )
        path.unlink(missing_ok=True)
        log("info",
            "zone installed from spool",
            apex=job.apex,
            serial=job.serial)
        return True

    def _consume_drop(self, path: Path, data: bytes,
                      applied_drops: list[Path]) -> bool:
        try:
            apex = normalise_apex(decode_drop(data)).to_text()
        except (ValueError, ApiError) as exc:
            log("warning",
                "dropping unreadable spool file",
                path=str(path),
                error=str(exc))
            path.unlink(missing_ok=True)
            return False
        refused = self._is_catalog_zone(apex)
        removed = self._forget_member(apex, self.settings.now())
        if refused or not removed:
            path.unlink(missing_ok=True)
            if not refused:
                log("warning",
                    "drop ignored",
                    apex=apex,
                    reason="zone not hosted")
            return False
        applied_drops.append(path)
        self.store.incr("zones_dropped")
        log("error", "zone dropped", apex=apex, reason="operator drop")
        return True

    def _remember_sqlite(self, job) -> None:
        import dns.name

        zone = document_to_zone(dns.name.from_text(job.apex), job.document)
        expiries = zone.rrsig_expiries()
        if expiries:
            min_expiry, max_expiry = min(expiries), max(expiries)
        else:
            min_expiry = max_expiry = job.expires_at
        self.store.replace_zone(
            apex=job.apex,
            serial=job.serial,
            document=job.document,
            now=self.settings.now(),
            rrsig_min_expiry=min_expiry,
            rrsig_max_expiry=max_expiry,
            parent_zone=job.parent_zone or ".",
        )

    def _age_out(self) -> bool:
        now = self.settings.now()
        limit = self.settings.grace_seconds
        removed = []
        for apex, member in list(self.catalog.zones.items()):
            if member.expires_at and now > int(member.expires_at) + limit:
                removed.append(apex)
        if not removed:
            return False
        for apex in removed:
            self._forget_member(apex, now)
            log("error",
                "zone aged out",
                apex=apex,
                reason="rrsig grace elapsed")
        return True

    def _write_catalog_wire(self) -> None:
        blob = catalog_tcp_bytes(self.settings, self.catalog.serial,
                                 self.catalog.member_names())
        atomic_write_bytes(self.catalog.wire_path, blob)


def _membership_changed(before: tuple, catalog) -> bool:
    _serial, old_zones = before
    return {apex for apex, _member_serial in old_zones} != set(catalog.zones)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / f".{path.name}.{os.getpid()}.tmp"
    temporary.write_bytes(data)
    os.replace(temporary, path)


def main() -> None:
    from dns_host.config import Settings, log_effective
    from dns_host.storage import Store

    settings = Settings.load()
    settings.require_service_ns()
    log_effective(settings)
    from dns_host.shard import migrate_flat_zone_files

    migrate_flat_zone_files(data_dir() / "zones")
    store = Store(settings.db_path)
    store.ensure_catalog(settings.now())
    Controller(settings, store).serve_forever()


if __name__ == "__main__":
    main()
