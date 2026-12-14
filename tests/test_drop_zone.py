"""Operator force-drop: spool job, controller, catalog NOTIFY, and the CLI."""

import json
import stat
from pathlib import Path

from dns_host.app import create_app
from dns_host.catalogfile import Catalog
from dns_host.config import Settings, data_dir
from dns_host.controller import Controller
from dns_host.dropzone import drop_names, main
from dns_host.names import normalise_name
from dns_host.notify import RecordingNotifier
from dns_host.nsdconf import nsd_member_zonefile, remove_nsd_member_zonefile
from dns_host.spool import DROP_MAGIC, decode_drop, encode_drop, encode_job, pending, submit
from dns_host.storage import Store
from dns_host.zonesync import member_path


def test_drop_hosted_zone_updates_catalog_storage_nsd_and_notifies(tmp_path, monkeypatch, capsys):
    settings, store, notifier, controller = _world(tmp_path, monkeypatch)
    _install(settings, controller, "user.example.")
    _install(settings, controller, "other.example.", serial=11)
    now = settings.now()
    store.negative_put("user.example.", "parent_ds_missing", 403, "no ds", now + 60)
    store.negative_put("other.example.", "parent_ds_missing", 403, "keep", now + 60)
    assert store.negative_get("user.example.", now) is not None
    user_json = member_path(data_dir() / "zones", "user.example.")
    other_json = member_path(data_dir() / "zones", "other.example.")
    assert user_json.is_file() and other_json.is_file()
    user_nsd = _write_nsd_copy("user.example.")
    other_nsd = _write_nsd_copy("other.example.")
    assert user_nsd.parts[-3:] == ("u", "s", "user.example.zone")
    assert other_nsd.parts[-3:] == ("o", "t", "other.example.zone")
    catalog = Catalog(settings)
    catalog.load()
    serial_before = catalog.serial
    wire_before = catalog.wire_path.read_bytes()
    notifier.zones.clear()

    code = drop_names(settings, store, ["User.Example.", "user.example", "user.example."], apply=controller.run_once)
    out = capsys.readouterr().out

    assert code == 0
    assert out.strip() == "dropped user.example."
    assert store.counter("zones_dropped") == 1
    assert store.get_zone("user.example.") is None
    assert store.get_zone("other.example.") is not None
    assert store.negative_get("user.example.", now) is None
    assert store.negative_get("other.example.", now) is not None
    assert not user_json.exists()
    assert other_json.is_file()
    assert not user_nsd.exists()
    assert other_nsd.is_file()
    catalogue = json.loads((data_dir() / "zones" / "catalogue.json").read_text(encoding="utf-8"))
    assert [item["apex"] for item in catalogue["zones"]] == ["other.example."]
    catalog.load()
    assert list(catalog.zones) == ["other.example."]
    assert "user.example." not in catalog.path.read_text(encoding="utf-8")
    assert catalog.serial > serial_before
    assert catalog.wire_path.read_bytes() != wire_before
    assert notifier.zones == [settings.catalog_zone.to_text()]
    assert pending(data_dir() / "spool") == []


def test_drop_of_a_missing_zone_is_nonzero(tmp_path, monkeypatch, capsys):
    settings, store, _notifier, _controller = _world(tmp_path, monkeypatch)
    code = drop_names(settings, store, ["Missing.Example", "missing.example."])
    out = capsys.readouterr().out
    assert code == 1
    assert out.strip() == "missing.example. is not hosted"
    assert pending(data_dir() / "spool") == []


def test_invalid_name_drops_nothing(tmp_path, monkeypatch, capsys):
    settings, store, _notifier, controller = _world(tmp_path, monkeypatch)
    _install(settings, controller, "user.example.")
    code = drop_names(settings, store, ["user.example.", "not a name", "*.example."], apply=controller.run_once)
    out = capsys.readouterr().out
    assert code == 1
    assert "invalid name 'not a name'" in out
    assert "invalid name '*.example.'" in out
    assert "dropped" not in out
    assert store.get_zone("user.example.") is not None
    assert pending(data_dir() / "spool") == []


def test_catalog_zone_is_refused(tmp_path, monkeypatch, capsys):
    settings, store, notifier, controller = _world(tmp_path, monkeypatch)
    _install(settings, controller, "user.example.")
    catalog = Catalog(settings)
    catalog.load()
    serial_before = catalog.serial
    code = drop_names(settings,
                      store, ["user.example.", "Catalog.Svc.Test", "catalog.svc.test."],
                      apply=controller.run_once)
    out = capsys.readouterr().out
    assert code == 1
    assert "refusing to drop the catalog zone catalog.svc.test" in out
    assert "catalog.svc.test." not in out
    assert "dropped" not in out
    assert store.get_zone("user.example.") is not None
    catalog.load()
    assert catalog.serial == serial_before
    assert "user.example." in catalog.zones
    assert pending(data_dir() / "spool") == []

    notifier.zones.clear()
    submit(data_dir() / "spool", encode_drop("Catalog.Svc.Test"))
    assert controller.run_once() == []
    assert notifier.zones == []
    catalog.load()
    assert catalog.serial == serial_before
    assert store.get_zone("user.example.") is not None
    assert pending(data_dir() / "spool") == []


def test_unapplied_drop_stays_queued(tmp_path, monkeypatch, capsys):
    settings, store, _notifier, controller = _world(tmp_path, monkeypatch)
    _install(settings, controller, "user.example.")
    code = drop_names(settings, store, ["User.Example"], wait_seconds=0)
    out = capsys.readouterr().out
    assert code == 1
    assert out.strip() == ("user.example. was not dropped: still queued for the controller")
    assert store.get_zone("user.example.") is not None
    files = pending(data_dir() / "spool")
    assert len(files) == 1
    blob = files[0].read_bytes()
    assert blob.startswith(DROP_MAGIC)
    assert decode_drop(blob) == "user.example."


def test_nsd_member_zonefile_uses_the_character_pattern():
    root = Path("/opt/data/nsd/zones")
    assert nsd_member_zonefile(root, "User.Example.") == root / "u" / "s" / "user.example.zone"
    assert nsd_member_zonefile(root, "a.example.") == root / "a" / "." / "a.example.zone"


def test_remove_nsd_zonefile_unlinks_a_dot_component(tmp_path):
    zones = tmp_path / "zones"
    target = zones / "a" / "a.example.zone"
    target.parent.mkdir(parents=True)
    target.write_text("copy", encoding="utf-8")
    remove_nsd_member_zonefile("a.example.", zones)
    assert not target.exists()


def test_drop_is_not_on_the_public_http_api(tmp_path, monkeypatch):
    monkeypatch.setattr("dns_host.config.DATA_DIR", tmp_path)
    settings = Settings(
        service_ns=[normalise_name("ns1.example.net.")],
        catalog_zone=normalise_name("catalog.svc.test."),
        health_check_dns=False,
    )
    store = Store(settings.db_path)
    app = create_app(settings, lookup=object(), store=store, notifier=RecordingNotifier())
    public = [rule.rule for rule in app.url_map.iter_rules() if not rule.rule.startswith("/int/")]
    assert not any("drop" in rule for rule in public)


def test_usage_and_help(capsys):
    assert main([]) == 1
    assert "usage: drop-zone" in capsys.readouterr().err
    assert main(["--help"]) == 0
    assert "usage: drop-zone" in capsys.readouterr().err


def test_operator_entry_and_docs():
    root = Path(__file__).resolve().parents[1]
    script = root / "bin" / "drop-zone"
    text = script.read_text(encoding="utf-8")
    assert "python3 -m dns_host.dropzone" in text
    assert script.stat().st_mode & stat.S_IXUSR
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert "/usr/local/bin/drop-zone" in dockerfile
    readme = (root / "README.md").read_text(encoding="utf-8")
    docker_readme = (root / "docker-README.md").read_text(encoding="utf-8")
    assert "docker exec dns-host drop-zone" in readme
    assert "docker exec dns-host drop-zone" in docker_readme
    assert "grace_days" in readme


def _world(tmp_path, monkeypatch, now=1_700_000_000):
    monkeypatch.setattr("dns_host.config.DATA_DIR", tmp_path)
    clock = {"t": now}

    def now_fn():
        return clock["t"]

    settings = Settings(
        service_ns=[normalise_name("ns1.example.net.")],
        catalog_zone=normalise_name("catalog.svc.test."),
        catalog_rname=normalise_name("hostmaster.svc.test."),
        now_fn=now_fn,
    )
    store = Store(settings.db_path)
    store.ensure_catalog(now)
    notifier = RecordingNotifier()
    controller = Controller(settings, store, notifier=notifier)
    return settings, store, notifier, controller


def _install(settings, controller, apex, serial=10):
    submit(data_dir() / "spool", _job(apex, serial, settings.now() + 86400 * 365))
    controller.run_once()


def _job(apex: str, serial: int, expires_at: int) -> bytes:
    soa = f"ns1.example.net. hostmaster.{apex} {serial} 3600 600 864000 300"
    return encode_job(
        apex=apex,
        serial=serial,
        expires_at=expires_at,
        parent_zone="example.",
        soa=soa,
        soa_ttl=300,
        document={
            "apex": apex,
            "rrsets": []
        },
    )


def _write_nsd_copy(apex: str) -> Path:
    path = nsd_member_zonefile(data_dir() / "nsd" / "zones", apex)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("nsd copy\n", encoding="utf-8")
    return path
