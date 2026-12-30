import json
import sys

import smoke_test


app = smoke_test.app


def test_load_config_bootstraps_from_example(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"
    example = {"host": "127.0.0.1", "port": 9090}
    (tmp_path / "config.example.json").write_text(
        json.dumps(example), encoding="utf-8")
    monkeypatch.setattr(app, "CONFIG_FILE", str(cfg_path))

    cfg = app.load_config()

    assert cfg_path.exists()
    assert cfg["host"] == "127.0.0.1"
    assert cfg["port"] == 9090


def test_load_display_format_bootstraps_from_example(tmp_path, monkeypatch):
    fmt_path = tmp_path / "display_format.json"
    example = {"columns": [
        {"field": "status", "label": "Status", "width": 60, "visible": True},
    ]}
    (tmp_path / "display_format.example.json").write_text(
        json.dumps(example), encoding="utf-8")
    monkeypatch.setattr(app, "DISPLAY_FORMAT_FILE", str(fmt_path))

    fmt = app.load_display_format()

    assert fmt_path.exists()
    fields = [c["field"] for c in fmt["columns"]]
    assert fields[0] == "status"
    assert "lastTargetProg" in fields


def test_device_storage_creates_empty_db(tmp_path):
    db_path = tmp_path / "nested" / "devices_db.json"

    storage = app.DeviceStorage(str(db_path))

    assert storage.get_all_devices() == []
    data = json.loads(db_path.read_text(encoding="utf-8"))
    assert data == {"devices": []}


def test_default_backup_includes_avrisp_cfg():
    entries = [
        {"path": "/avrisp_cfg.json", "type": "file"},
        {"path": "/config_sys.json", "type": "file"},
        {"path": "/_version_fs.json", "type": "file"},
        {"path": "/style.css", "type": "file"},
    ]
    selected = app._select_snapshot_files(entries, {
        "include_patterns": app.BACKUP_DEFAULT_INCLUDE,
        "exclude_patterns": app.BACKUP_DEFAULT_EXCLUDE,
    })
    paths = [e["path"] for e in selected]
    assert "/avrisp_cfg.json" in paths
    assert "/config_sys.json" in paths
    assert "/_version_fs.json" not in paths
    assert "/style.css" not in paths


def test_load_config_migrates_legacy_backup_patterns(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({
        "backup": {
            "include_patterns": ["/config_*.json", "/avrisp.json"],
            "exclude_patterns": ["/_version_fs.json", "/*_cfg.json"],
        },
    }), encoding="utf-8")
    monkeypatch.setattr(app, "CONFIG_FILE", str(cfg_path))

    cfg = app.load_config()

    include = cfg["backup"]["include_patterns"]
    exclude = cfg["backup"]["exclude_patterns"]
    assert "/avrisp_cfg.json" in include
    assert "/avrisp.json" not in include
    assert "/*_cfg.json" not in exclude


def test_super_broadcast_falls_back_without_ifaddr(monkeypatch):
    calls = []
    listener = app.UdpListener(app.device_storage)
    monkeypatch.setitem(sys.modules, "ifaddr", None)
    monkeypatch.setattr(listener, "udp_tx_simple_broadcast",
                        lambda message, port: calls.append((message, port)))

    count = listener.udp_tx_super_broadcast("hello", 40001)

    assert calls == [("hello", 40001)]
    assert count == 1
