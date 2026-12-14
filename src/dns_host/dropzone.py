"""Operator command: drop hosted zones immediately.

The zone controller owns the catalog, the zone files, and SQLite. This
command only writes a spool job and waits until that process has removed
the zone, so it does not race the controller. It is not an HTTP route.
The container root is read-only; the spool is on the ``/opt/data`` volume.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from dns_host.catalogfile import Catalog
from dns_host.config import data_dir
from dns_host.errors import ApiError
from dns_host.explain import name_text
from dns_host.names import normalise_apex
from dns_host.spool import encode_drop, submit

# The controller polls the spool every half second.
DROP_WAIT_SECONDS = 30.0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or any(item in ("-h", "--help") for item in args):
        print("usage: drop-zone <apex> [<apex> ...]", file=sys.stderr)
        return 0 if args else 1
    from dns_host.config import Settings
    from dns_host.storage import Store

    settings = Settings.load()
    store = Store(settings.db_path)
    return drop_names(settings, store, args)


def drop_names(
    settings,
    store,
    names: list[str],
    *,
    apply=None,
    wait_seconds: float = DROP_WAIT_SECONDS,
) -> int:
    """Normalise ``names``, queue a drop for each hosted zone, and wait.

    An invalid name or the catalog zone drops nothing. A name that is not
    hosted is reported; other names on the command are still dropped.
    Returns 0 only when every requested name was dropped.
    """

    apexes, errors = _parse_names(settings, names)
    if errors:
        for line in errors:
            print(line, flush=True)
        return 1
    failures = 0
    queued: list[tuple[str, Path]] = []
    for apex in apexes:
        if not _is_hosted(settings, store, apex):
            print(f"{apex} is not hosted", flush=True)
            failures += 1
            continue
        queued.append((apex, submit(data_dir() / "spool", encode_drop(apex))))
    if queued and apply is not None:
        apply()
    for apex, path in queued:
        if _wait_until_dropped(path, apex, settings, wait_seconds):
            print(f"dropped {apex}", flush=True)
            continue
        if path.exists():
            print(f"{apex} was not dropped: still queued for the controller", flush=True)
        else:
            print(f"{apex} was not dropped: still in the catalog", flush=True)
        failures += 1
    return 1 if failures else 0


def _parse_names(settings, names: list[str]) -> tuple[list[str], list[str]]:
    apexes: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    catalog = settings.catalog_zone
    for raw in names:
        try:
            name = normalise_apex(raw)
        except ApiError as exc:
            errors.append(f"invalid name {raw!r}: {exc.message}")
            continue
        if catalog is not None and name == catalog:
            errors.append(f"refusing to drop the catalog zone {name_text(name)}")
            continue
        apex = name.to_text()
        if apex in seen:
            continue
        seen.add(apex)
        apexes.append(apex)
    return apexes, errors


def _is_hosted(settings, store, apex: str) -> bool:
    catalog = Catalog(settings)
    catalog.load()
    if catalog.has(apex):
        return True
    return store.get_zone(apex) is not None


def _wait_until_dropped(path: Path, apex: str, settings, timeout: float) -> bool:
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        if _zone_is_gone(path, apex, settings):
            return True
        if deadline - time.monotonic() <= 0:
            return False
        time.sleep(min(0.05, deadline - time.monotonic()))


def _zone_is_gone(path: Path, apex: str, settings) -> bool:
    if path.exists():
        return False
    catalog = Catalog(settings)
    catalog.load()
    return not catalog.has(apex)


if __name__ == "__main__":
    raise SystemExit(main())
