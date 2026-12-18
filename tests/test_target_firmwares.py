import os
import json
import shutil

import pytest

import smoke_test


app = smoke_test.app


@pytest.fixture(autouse=True)
def target_env():
    target_dir = os.path.join(smoke_test.TEST_DIR, "target_firmware")
    shutil.rmtree(target_dir, ignore_errors=True)
    os.makedirs(target_dir, exist_ok=True)
    shutil.rmtree(app.TARGET_PROJECTS_DIR, ignore_errors=True)
    shutil.rmtree(app.TARGET_DELETED_DIR, ignore_errors=True)
    os.makedirs(app.TARGET_PROJECTS_DIR, exist_ok=True)
    app.config["firmware_dirs"] = [{"path": target_dir, "delete_old_versions": False}]
    app.config["target_ingest"] = {"poll_interval_s": 2}
    assert app.save_config(app.config)
    app._TARGET_INGEST_SNAPSHOT.clear()
    app._TARGET_INGEST_STATUS.clear()
    app._TARGET_INGEST_WAKEUP.clear()
    app.device_storage.clear_all()
    yield target_dir


def _write_hex(path, text=":00000001FF\n"):
    with open(path, "w", encoding="ascii") as f:
        f.write(text)


def test_page_and_menu(target_env):
    client = app.app.test_client()
    r = client.get("/target-firmwares")
    assert r.status_code == 200
    assert b"Target Firmwares" in r.data
    assert client.get("/devices").status_code == 200


def test_version_increment_keeps_leading_zero(target_env):
    assert app.increment_version("0.00") == "0.01"
    assert app.increment_version("1.0.09") == "1.0.10"
    assert app.increment_version("15") == "16"


def test_create_duplicate_and_length(target_env):
    card = app.create_target_project("ATmega328P", "MyAVRProj", "1.0.0")
    assert card["version"] == "1.0.0"
    assert app.find_target_project("ATmega328P", "MyAVRProj") is not None
    assert os.path.isfile(app._target_card_path("ATmega328P", "MyAVRProj"))

    with pytest.raises(ValueError, match="already exists"):
        app.create_target_project("ATmega328P", "MyAVRProj", "1.0.1")

    with pytest.raises(ValueError, match="длиннее"):
        app.create_target_project("ATmega328P", "Project_Name_16X", "1.0.0")


def test_project_name_allows_dash_and_underscore(target_env):
    app.create_target_project("AVR", "Proj_Name-1", "1.0.0")
    assert app.find_target_project("AVR", "Proj_Name-1") is not None
    assert app.find_target_project("AVR", "proj_name-1") is not None
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("AVR", "Proj_Name-1", src)
    assert rec["version"] == "1.0.1"
    assert rec["filename"] == "AVR-Proj_Name-1-1.0.1.hex"
    assert app.latest_target_firmware("AVR", "Proj_Name-1")["filename"] == rec["filename"]

    with pytest.raises(ValueError, match="already exists"):
        app.create_target_project("AVR", "Proj_Name-1", "1.0.0")
    with pytest.raises(ValueError, match=r"\[A-Za-z0-9_-\]"):
        app.create_target_project("AVR", "Bad Name", "1.0.0")
    with pytest.raises(ValueError, match=r"\[A-Za-z0-9_-\]"):
        app.create_target_project("AVR", "Bad.Name", "1.0.0")
    # chip по-прежнему допускает только буквы, цифры и подчёркивание.
    with pytest.raises(ValueError, match="chip"):
        app.create_target_project("Bad-Chip", "Proj", "1.0.0")


def test_upload_increment_name_and_delete(target_env):
    app.create_target_project("ATmega328P", "MyAVRProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src, ":100000000102030405060708090A0B0C0D0E0F1078\n:00000001FF\n")

    rec = app.add_target_file("ATmega328P", "MyAVRProj", src)
    assert rec["version"] == "1.0.1"
    assert rec["filename"] == "ATmega328P-MyAVRProj-1.0.1.hex"
    assert len(rec["filename"]) == 30
    assert os.path.isfile(os.path.join(target_env, rec["filename"]))
    assert rec["md5"]
    assert app.find_target_project("ATmega328P", "MyAVRProj")["version"] == "1.0.1"

    files = app.target_files_for_project("ATmega328P", "MyAVRProj")
    assert [f["version"] for f in files] == ["1.0.1"]
    assert app.latest_target_firmware("ATmega328P", "MyAVRProj")["version"] == "1.0.1"

    app.delete_target_file("ATmega328P", "MyAVRProj", rec["filename"])
    assert not os.path.exists(os.path.join(target_env, rec["filename"]))
    # Удаление файла не откатывает выданную версию.
    assert app.find_target_project("ATmega328P", "MyAVRProj")["version"] == "1.0.1"


def test_manifest_policy_and_version(target_env):
    app.create_target_project("ATmega328P", "MyAVRProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "MyAVRProj", src)

    mac = "58:2A:BD:00:00:01"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "TargetDevice", "deviceSerial": "T01",
        "ip": "127.0.0.1", "target": "esp32-isp-progclient",
    })
    client = app.app.test_client()

    # По умолчанию обновление целевого МК запрещено.
    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=MyAVRProj&ver=1.0.0&mac={mac}")
    assert r.status_code == 200
    assert r.get_json()["has_file"] is False

    app.device_storage.set_update_policy(mac, target=True)
    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=MyAVRProj&ver=1.0.0&mac={mac}")
    data = r.get_json()
    assert data["has_file"] is True
    assert data["version"] == "1.0.1"
    assert data["filename"] == rec["filename"]
    assert data["md5"] == rec["md5"]
    assert data["url"] == "/firmware/" + rec["filename"]

    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=MyAVRProj&ver=1.0.1&mac={mac}")
    assert r.get_json()["has_file"] is False

    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=MyAVRProj&ver=9.9.9&mac={mac}")
    assert r.get_json()["has_file"] is False


def test_manifest_and_report_ignore_chip_case(target_env):
    """Устройство может слать chip/project в другом регистре, чем карточка."""
    app.create_target_project("Atmega328P", "CaseProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("Atmega328P", "CaseProj", src)

    mac = "58:2A:BD:00:00:04"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "CaseDevice", "deviceSerial": "C04",
        "ip": "127.0.0.4", "target": "esp32-isp-progclient",
    })
    app.device_storage.set_update_policy(mac, target=True)
    client = app.app.test_client()

    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=caseproj&ver=&mac={mac}")
    data = r.get_json()
    assert data["has_file"] is True
    assert data["chip"] == "Atmega328P"
    assert data["project"] == "CaseProj"
    assert data["filename"] == rec["filename"]

    # Отчёт в другом регистре принимается и пишется в лог карточки.
    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "CASEPROJ",
        "version": rec["version"], "filename": rec["filename"],
        "event": "downloaded", "ok": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)

    # Пустой version (старый клиент) выводится из имени файла.
    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "CaseProj",
        "version": "", "filename": rec["filename"],
        "event": "flashed", "ok": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)

    log = app._read_target_log("Atmega328P", "CaseProj")
    assert len(log["events"]) == 2
    assert log["events"][0]["chip"] == "Atmega328P"
    assert log["events"][0]["project"] == "CaseProj"
    assert log["events"][1]["version"] == rec["version"]


def test_cleanup_preserves_target_policy(target_env):
    from datetime import datetime, timedelta, timezone
    mac = "58:2A:BD:00:00:02"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "OldTarget", "deviceSerial": "T02",
        "ip": "127.0.0.2", "target": "esp32-isp-progclient",
    })
    dev = app.device_storage.get_device_by_mac(mac)
    dev.lastSeen = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    app.device_storage._save()
    app.device_storage.set_update_policy(mac, target=True)
    dev.lastSeen = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    app.device_storage._save()
    app.device_storage.cleanup_old()
    assert app.device_storage.get_device_by_mac(mac) is not None


def test_auto_ingest_waits_for_stable_file(target_env, monkeypatch):
    import time
    app.create_target_project("ATmega328P", "MyAVRProj", "1.0.0")
    src = os.path.join(target_env, "build.hex")
    _write_hex(src, ":100000000102030405060708090A0B0C0D0E0F1078\n:00000001FF\n")
    past = time.time() - 5
    os.utime(src, (past, past))
    # Не даём set_target_ingest сразу заполнить снимок: проверяем именно ожидание.
    monkeypatch.setattr(app, "TARGET_INGEST_MIN_AGE_S", 999.0)
    app.set_target_ingest("ATmega328P", "MyAVRProj", True, src)
    monkeypatch.setattr(app, "TARGET_INGEST_MIN_AGE_S", 2.0)

    app.target_ingest_once()
    assert app.target_files_for_project("ATmega328P", "MyAVRProj") == []
    status = app._TARGET_INGEST_STATUS[("ATmega328P", "MyAVRProj")]
    assert status["error"] == "waiting for stable file"
    assert status["last_file"] == "build.hex"

    app.target_ingest_once()
    files = app.target_files_for_project("ATmega328P", "MyAVRProj")
    assert len(files) == 1
    assert files[0]["version"] == "1.0.1"

    # Тот же MD5 на следующем проходе не создаёт новую версию.
    app.target_ingest_once()
    assert len(app.target_files_for_project("ATmega328P", "MyAVRProj")) == 1


def test_auto_ingest_fast_start_for_stable_file(target_env):
    import time
    app.create_target_project("ATmega328P", "FastStart", "1.0.0")
    src = os.path.join(target_env, "fast.hex")
    _write_hex(src, ":100000000102030405060708090A0B0C0D0E0F1078\n:00000001FF\n")
    past = time.time() - 5
    os.utime(src, (past, past))
    app.set_target_ingest("ATmega328P", "FastStart", True, src)
    assert ("ATmega328P", "FastStart") in app._TARGET_INGEST_SNAPSHOT

    app.target_ingest_once()
    files = app.target_files_for_project("ATmega328P", "FastStart")
    assert len(files) == 1
    assert files[0]["version"] == "1.0.1"
    assert app._TARGET_INGEST_STATUS[("ATmega328P", "FastStart")]["error"] == ""


def test_auto_ingest_watches_single_file_dates_and_changes(target_env):
    import time
    app.create_target_project("ATmega328P", "WatchProj", "1.0.0")
    src = os.path.join(target_env, "watch.hex")
    _write_hex(src, ":00000001FF\n")
    past = time.time() - 5
    os.utime(src, (past, past))
    app.set_target_ingest("ATmega328P", "WatchProj", True, src)
    key = ("ATmega328P", "WatchProj")

    app.target_ingest_once()
    app.target_ingest_once()
    files = app.target_files_for_project("ATmega328P", "WatchProj")
    assert len(files) == 1
    rec = files[0]
    assert rec["source_created"] and rec["source_modified"] and rec["ingested_at"]
    st = os.stat(src)
    assert app._TARGET_INGEST_SNAPSHOT[key] == (
        st.st_size, st.st_mtime_ns, app._file_created_ns(st))

    # Даты сохраняются в карточке и отдаются в API.
    card = app.find_target_project("ATmega328P", "WatchProj")
    assert rec["filename"] in card["files_meta"]
    client = app.app.test_client()
    api_card = client.get("/api/target-firmwares").get_json()["cards"][0]
    api_file = api_card["files"][0]
    assert api_file["source_created"] == rec["source_created"]
    assert api_file["source_modified"] == rec["source_modified"]
    assert api_file["ingested_at"] == rec["ingested_at"]

    # Изменение размера/mtime запускает новый цикл стабильности и новую версию.
    _write_hex(src, ":100000000102030405060708090A0B0C0D0E0F1078\n:00000001FF\n")
    os.utime(src, (past + 1, past + 1))
    app.target_ingest_once()
    assert len(app.target_files_for_project("ATmega328P", "WatchProj")) == 1
    assert app._TARGET_INGEST_STATUS[key]["error"] == "waiting for stable file"
    app.target_ingest_once()
    files = app.target_files_for_project("ATmega328P", "WatchProj")
    assert [f["version"] for f in files] == ["1.0.2", "1.0.1"]

    # Изменилась только дата правки, содержимое то же — MD5-дубликат пропускается.
    os.utime(src, (past + 2, past + 2))
    app.target_ingest_once()
    app.target_ingest_once()
    assert len(app.target_files_for_project("ATmega328P", "WatchProj")) == 2


def test_auto_ingest_rejects_directory_bad_ext_and_missing_file(target_env):
    app.create_target_project("ATmega328P", "CheckProj", "1.0.0")
    with pytest.raises(ValueError, match="point to a file"):
        app.set_target_ingest("ATmega328P", "CheckProj", True, target_env)
    bad = os.path.join(target_env, "source.txt")
    _write_hex(bad, "text")
    with pytest.raises(ValueError, match="only \\.hex, \\.bin or \\.binary"):
        app.set_target_ingest("ATmega328P", "CheckProj", True, bad)

    missing = os.path.join(target_env, "missing.hex")
    with pytest.raises(ValueError, match="file not found"):
        app.set_target_ingest("ATmega328P", "CheckProj", True, missing)
    assert app.find_target_project("ATmega328P", "CheckProj")["auto_ingest"] == {
        "enabled": False, "path": ""
    }

    # Старый путь-папка в карточке даёт ошибку в статусе, а не молчаливое сканирование.
    app.set_target_ingest("ATmega328P", "CheckProj", False, "")
    card = app.find_target_project("ATmega328P", "CheckProj")
    card["auto_ingest"] = {"enabled": True, "path": target_env}
    app._save_card(card)
    app.target_ingest_once()
    assert app._TARGET_INGEST_STATUS[("ATmega328P", "CheckProj")]["error"] == "not a file"


def test_binary_source_ingested_and_uploaded_as_bin(target_env):
    import time
    from io import BytesIO
    app.create_target_project("ATmega328P", "BinProj", "1.0.0")
    src = os.path.join(target_env, "fw.binary")
    payload = b"\x01\x02\x03\x04\x05"
    with open(src, "wb") as f:
        f.write(payload)
    past = time.time() - 5
    os.utime(src, (past, past))
    app.set_target_ingest("ATmega328P", "BinProj", True, src)

    app.target_ingest_once()
    app.target_ingest_once()
    files = app.target_files_for_project("ATmega328P", "BinProj")
    assert len(files) == 1
    assert files[0]["filename"] == "ATmega328P-BinProj-1.0.1.bin"
    assert files[0]["ext"] == "bin"
    assert os.path.isfile(os.path.join(target_env, files[0]["filename"]))
    assert not os.path.exists(os.path.join(target_env, "ATmega328P-BinProj-1.0.1.binary"))

    client = app.app.test_client()
    r = client.get("/firmware/ATmega328P-BinProj-1.0.1.bin")
    assert r.status_code == 200 and r.data == payload
    r.close()

    r = client.post("/api/target-firmwares/upload", data={
        "chip": "ATmega328P",
        "project": "BinProj",
        "last_modified": "1700000000000",
        "file": (BytesIO(b"\xAA\xBB\xCC"), "manual.binary"),
    }, content_type="multipart/form-data")
    assert r.status_code == 200, (r.status_code, r.data)
    data = r.get_json()
    assert data["success"] is True
    rec = data["file"]
    assert rec["version"] == "1.0.2"
    assert rec["filename"] == "ATmega328P-BinProj-1.0.2.bin"
    assert rec["source_created"] == ""
    assert rec["source_modified"] == app._ts_to_iso(1700000000)
    assert rec["ingested_at"]
    assert os.path.isfile(os.path.join(target_env, rec["filename"]))


def test_file_dates_fallback_rename_and_delete(target_env):
    app.create_target_project("ATmega328P", "DatesProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "DatesProj", src)

    # Legacy-файл без files_meta: fallback ingested_at из mtime, даты исходника пустые.
    card = app.find_target_project("ATmega328P", "DatesProj")
    card["files_meta"] = {}
    app._save_card(card)
    files = app.target_files_for_project("ATmega328P", "DatesProj")
    assert files[0]["source_created"] == ""
    assert files[0]["source_modified"] == ""
    assert files[0]["ingested_at"] != ""

    # Переименование переносит метаданные на новое имя файла.
    card["files_meta"] = {
        rec["filename"]: {
            "source_created": "2026-01-01T00:00:00+00:00",
            "source_modified": "2026-01-02T00:00:00+00:00",
            "ingested_at": "2026-01-03T00:00:00+00:00",
        }
    }
    app._save_card(card)
    result = app.rename_target_project("ATmega328P", "DatesProj", "DtsRen")
    new_name = "ATmega328P-DtsRen-1.0.1.hex"
    assert new_name in result["card"]["files_meta"]
    assert rec["filename"] not in result["card"]["files_meta"]
    renamed = app.target_files_for_project("ATmega328P", "DtsRen")[0]
    assert renamed["source_created"] == "2026-01-01T00:00:00+00:00"
    assert renamed["source_modified"] == "2026-01-02T00:00:00+00:00"
    assert renamed["ingested_at"] == "2026-01-03T00:00:00+00:00"

    # Удаление файла убирает его метаданные.
    app.delete_target_file("ATmega328P", "DtsRen", new_name)
    renamed_card = app.find_target_project("ATmega328P", "DtsRen")
    assert new_name not in renamed_card["files_meta"]


def test_report_events_and_log_file(target_env):
    app.create_target_project("ATmega328P", "MyAVRProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "MyAVRProj", src)

    mac = "58:2A:BD:00:00:03"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "TargetDevice", "deviceSerial": "T03",
        "ip": "127.0.0.3", "target": "esp32-isp-progclient",
    })
    client = app.app.test_client()
    payload = {
        "mac": mac, "chip": "ATmega328P", "project": "MyAVRProj",
        "version": rec["version"], "filename": rec["filename"],
    }

    events = [
        {"event": "downloaded", "ok": True},
        {"event": "flashed", "ok": True},
        {"event": "downloaded", "ok": True},
        {"event": "flashed", "ok": False, "error": "verify failed"},
    ]
    for item in events:
        r = client.post("/api/target-firmwares/report", json={**payload, **item})
        assert r.status_code == 200, (r.status_code, r.data)
        assert r.get_json()["success"]

    log = app._read_target_log("ATmega328P", "MyAVRProj")
    assert len(log["events"]) == 4
    assert log["events"][0]["event"] == "downloaded"
    assert log["events"][0]["deviceName"] == "TargetDevice"
    assert log["events"][-1]["ok"] is False
    assert log["events"][-1]["error"] == "verify failed"

    data = client.get("/api/target-firmwares").get_json()
    card = data["cards"][0]
    assert card["event_count"] == 4
    assert len(card["recent_events"]) == 3
    assert card["recent_events"][0]["event"] == "flashed"
    assert card["recent_events"][0]["ok"] is False
    assert card["last_download"]["event"] == "downloaded"
    assert card["last_flash"]["ok"] is False
    assert card["last_flash"]["error"] == "verify failed"
    assert card["log_url"].startswith("/target-firmwares/log/")

    log_resp = client.get(card["log_url"])
    assert log_resp.status_code == 200
    assert len(log_resp.get_json()["events"]) == 4

    r = client.post("/api/target-firmwares/report", json={
        **payload, "project": "Missing", "event": "downloaded", "ok": True,
    })
    assert r.status_code == 404


def test_delete_card_moves_everything_to_deleted(target_env):
    app.create_target_project("ATmega328P", "MyAVRProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "MyAVRProj", src)
    card_path = app._target_card_path("ATmega328P", "MyAVRProj")
    log_path = app._target_log_path("ATmega328P", "MyAVRProj")
    app._append_target_event("ATmega328P", "MyAVRProj", {
        "event": "downloaded", "ok": True, "version": rec["version"],
        "filename": rec["filename"],
    })

    # Вторая копия файла в другом firmware_dirs тоже должна переехать.
    second_dir = os.path.join(smoke_test.TEST_DIR, "target_firmware_extra")
    shutil.rmtree(second_dir, ignore_errors=True)
    os.makedirs(second_dir, exist_ok=True)
    shutil.copyfile(os.path.join(target_env, rec["filename"]),
                    os.path.join(second_dir, rec["filename"]))
    app.config["firmware_dirs"].append({"path": second_dir, "delete_old_versions": False})
    assert app.save_config(app.config)

    client = app.app.test_client()
    r = client.post("/api/target-firmwares/delete-card", json={
        "chip": "ATmega328P", "project": "MyAVRProj",
    })
    assert r.status_code == 200, (r.status_code, r.data)
    data = r.get_json()
    assert data["success"] is True
    assert data["files"] == 2
    assert app.find_target_project("ATmega328P", "MyAVRProj") is None
    assert not os.path.exists(card_path)
    assert not os.path.exists(log_path)
    assert not os.path.exists(os.path.join(target_env, rec["filename"]))
    assert not os.path.exists(os.path.join(second_dir, rec["filename"]))

    dest = data["folder"]
    assert os.path.isfile(os.path.join(dest, "card.json"))
    assert os.path.isfile(os.path.join(dest, "log.json"))
    assert len(os.listdir(os.path.join(dest, "firmware"))) == 2


def test_legacy_target_projects_migrate_once(target_env):
    shutil.rmtree(app.TARGET_PROJECTS_DIR, ignore_errors=True)
    app._migrate_legacy_target_projects([{
        "chip": "ATmega328P",
        "project": "Legacy",
        "version": "1.0.0",
        "auto_ingest": {"enabled": False, "path": ""},
    }])
    card = app.find_target_project("ATmega328P", "Legacy")
    assert card is not None
    assert card["version"] == "1.0.0"
    assert os.path.isfile(app._target_card_path("ATmega328P", "Legacy"))

    # Повторный перенос не дублирует и не перезаписывает каталог.
    app._migrate_legacy_target_projects([{
        "chip": "ATmega328P", "project": "Other", "version": "1",
    }])
    assert app.find_target_project("ATmega328P", "Other") is None


def test_pause_freezes_manifest_and_ingest(target_env):
    app.create_target_project("ATmega328P", "PauseProj", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "PauseProj", src)

    mac = "58:2A:BD:00:00:05"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "PauseDevice", "deviceSerial": "P05",
        "ip": "127.0.0.5", "target": "esp32-isp-progclient",
    })
    app.device_storage.set_update_policy(mac, target=True)
    client = app.app.test_client()

    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=PauseProj&ver=1.0.0&mac={mac}")
    assert r.get_json()["has_file"] is True

    r = client.post("/api/target-firmwares/pause", json={
        "chip": "ATmega328P", "project": "PauseProj", "paused": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)
    assert r.get_json()["success"] is True
    assert app.find_target_project("ATmega328P", "PauseProj")["paused"] is True
    with open(app._target_card_path("ATmega328P", "PauseProj"), encoding="utf-8") as f:
        assert json.load(f)["paused"] is True

    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=PauseProj&ver=1.0.0&mac={mac}")
    assert r.get_json()["has_file"] is False

    # Автоподхват на паузе пропускает карточку со статусом paused.
    ingest_src = os.path.join(target_env, "build_paused.hex")
    _write_hex(ingest_src, ":100000000102030405060708090A0B0C0D0E0F1078\n:00000001FF\n")
    past = 1
    os.utime(ingest_src, (past, past))
    app.set_target_ingest("ATmega328P", "PauseProj", True, ingest_src)
    app.target_ingest_once()
    status = app._TARGET_INGEST_STATUS[("ATmega328P", "PauseProj")]
    assert status["error"] == "paused"
    assert status["last_file"] == ""
    assert status["stable"] is False
    assert len(app.target_files_for_project("ATmega328P", "PauseProj")) == 1

    # Ручная загрузка на паузе остаётся доступной.
    upload_src = os.path.join(target_env, "manual.hex")
    _write_hex(upload_src, ":100000000102030405060708090A0B0C0D0E0F1078\n:00000001FF\n")
    rec2 = app.add_target_file("ATmega328P", "PauseProj", upload_src)
    assert rec2["version"] == "1.0.2"

    r = client.post("/api/target-firmwares/pause", json={
        "chip": "ATmega328P", "project": "PauseProj", "paused": False,
    })
    assert r.status_code == 200
    assert app.find_target_project("ATmega328P", "PauseProj")["paused"] is False
    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=PauseProj&ver=1.0.1&mac={mac}")
    assert r.get_json()["has_file"] is True


def test_latest_devices_summary(target_env):
    app.create_target_project("ATmega328P", "LatestDev", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    old_rec = app.add_target_file("ATmega328P", "LatestDev", src)
    new_rec = app.add_target_file("ATmega328P", "LatestDev", src)

    mac_a = "58:2A:BD:00:00:0A"
    mac_b = "58:2A:BD:00:00:0B"
    app.device_storage.update_device({
        "mac": mac_a, "deviceName": "DevA", "deviceSerial": "A",
        "ip": "127.0.0.10", "target": "esp32-isp-progclient",
    })
    app.device_storage.update_device({
        "mac": mac_b, "deviceName": "DevB", "deviceSerial": "B",
        "ip": "127.0.0.11", "target": "esp32-isp-progclient",
    })
    client = app.app.test_client()

    # Старая версия — в latest_devices не попадает.
    r = client.post("/api/target-firmwares/report", json={
        "mac": mac_a, "chip": "ATmega328P", "project": "LatestDev",
        "version": old_rec["version"], "filename": old_rec["filename"],
        "event": "downloaded", "ok": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)

    for mac, event, ok, error in [
        (mac_a, "downloaded", True, ""),
        (mac_a, "flashed", True, ""),
        (mac_b, "downloaded", True, ""),
        (mac_b, "flashed", False, "verify failed"),
    ]:
        r = client.post("/api/target-firmwares/report", json={
            "mac": mac, "chip": "ATmega328P", "project": "LatestDev",
            "version": new_rec["version"], "filename": new_rec["filename"],
            "event": event, "ok": ok, "error": error,
        })
        assert r.status_code == 200, (r.status_code, r.data)

    data = client.get("/api/target-firmwares").get_json()
    card = data["cards"][0]
    latest_devices = card["latest_devices"]
    assert len(latest_devices) == 2
    by_mac = {d["mac"]: d for d in latest_devices}
    # Для устройства берётся последнее событие по времени.
    assert by_mac[mac_a]["event"] == "flashed" and by_mac[mac_a]["ok"] is True
    assert by_mac[mac_b]["event"] == "flashed" and by_mac[mac_b]["ok"] is False
    assert by_mac[mac_b]["error"] == "verify failed"
    assert by_mac[mac_a]["deviceName"] == "DevA"
    assert by_mac[mac_a]["ip"] == "127.0.0.10"
    assert all(d["version"] == new_rec["version"] for d in latest_devices)


def test_report_saves_last_target_prog_on_device(target_env):
    app.create_target_project("ATmega328P", "DevProg", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "DevProg", src)

    mac = "58:2A:BD:00:00:0C"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "ProgDevice", "deviceSerial": "C",
        "ip": "127.0.0.12", "target": "esp32-isp-progclient",
    })
    client = app.app.test_client()

    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "DevProg",
        "version": rec["version"], "filename": rec["filename"],
        "event": "downloaded", "ok": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)
    dev = app.device_storage.get_device_by_mac(mac)
    tp = dev.lastTargetProg
    assert tp["event"] == "downloaded"
    assert tp["chip"] == "ATmega328P" and tp["project"] == "DevProg"
    assert tp["version"] == rec["version"] and tp["filename"] == rec["filename"]
    assert tp["ok"] is True and tp["error"] == "" and tp["timestamp"]

    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "DevProg",
        "version": rec["version"], "filename": rec["filename"],
        "event": "flashed", "ok": False, "error": "verify failed",
    })
    assert r.status_code == 200, (r.status_code, r.data)
    devices = client.get("/api/devices").get_json()["devices"]
    tp = [d for d in devices if d["mac"] == mac][0]["lastTargetProg"]
    assert tp["event"] == "flashed" and tp["ok"] is False
    assert tp["error"] == "verify failed"

    # Старые записи devices_db.json без lastTargetProg загружаются.
    old_db = os.path.join(target_env, "old_devices_db.json")
    with open(old_db, "w", encoding="utf-8") as f:
        json.dump({"devices": [{
            "mac": "AA:BB:CC:DD:EE:FF", "deviceName": "LegacyDev",
            "ip": "127.0.0.99", "lastSeen": "2026-01-01T00:00:00+00:00",
        }]}, f)
    storage = app.DeviceStorage(old_db)
    legacy = storage.get_device_by_mac("AA:BB:CC:DD:EE:FF")
    assert legacy is not None and legacy.lastTargetProg == {}


def test_load_display_format_adds_missing_last_target_prog(target_env, monkeypatch):
    fmt_path = os.path.join(target_env, "display_format_test.json")
    with open(fmt_path, "w", encoding="utf-8") as f:
        json.dump({"columns": [{"field": "status", "label": "Status", "visible": True}]}, f)
    monkeypatch.setattr(app, "DISPLAY_FORMAT_FILE", fmt_path)
    fmt = app.load_display_format()
    fields = [c["field"] for c in fmt["columns"]]
    assert fields[0] == "status"
    assert "lastTargetProg" in fields
    assert any(c["field"] == "lastTargetProg" and c["label"] == "Target Prog"
               and c["visible"] is True for c in fmt["columns"])
    # Загрузка не перезаписывает файл.
    with open(fmt_path, encoding="utf-8") as f:
        saved = json.load(f)
    assert [c["field"] for c in saved["columns"]] == ["status"]


def test_save_ingest_clears_stale_status_and_wakes_worker(target_env):
    app.create_target_project("ATmega328P", "IngProj", "1.0.0")
    app._TARGET_INGEST_STATUS[("ATmega328P", "IngProj")] = {
        "last_check": "old", "last_file": "old.bin", "error": "old error", "stable": False,
    }
    assert not app._TARGET_INGEST_WAKEUP.is_set()
    client = app.app.test_client()
    r = client.post("/api/target-firmwares/ingest", json={
        "chip": "ATmega328P", "project": "IngProj", "enabled": False, "path": "",
    })
    assert r.status_code == 200, (r.status_code, r.data)
    assert ("ATmega328P", "IngProj") not in app._TARGET_INGEST_STATUS
    assert app._TARGET_INGEST_WAKEUP.is_set()
    data = client.get("/api/target-firmwares").get_json()
    card = next(c for c in data["cards"] if c["project"] == "IngProj")
    assert card["ingest_status"] == {}
    assert card["auto_ingest"] == {"enabled": False, "path": ""}


def test_ingest_api_requires_existing_file_and_pick_file(target_env, monkeypatch):
    app.create_target_project("ATmega328P", "PickProj", "1.0.0")
    client = app.app.test_client()
    missing = os.path.join(target_env, "missing.hex")
    r = client.post("/api/target-firmwares/ingest", json={
        "chip": "ATmega328P", "project": "PickProj",
        "enabled": True, "path": missing,
    })
    assert r.status_code == 400
    assert "file not found" in r.get_json()["error"]
    assert app.find_target_project("ATmega328P", "PickProj")["auto_ingest"] == {
        "enabled": False, "path": ""
    }

    picked = os.path.join(target_env, "picked.hex")
    _write_hex(picked)
    monkeypatch.setattr(app, "_browse_file_dialog", lambda initial_path="": picked)
    r = client.post("/api/target-firmwares/pick-file", json={"path": ""})
    assert r.status_code == 200, (r.status_code, r.data)
    data = r.get_json()
    assert data["success"] is True and data["path"] == picked

    monkeypatch.setattr(app, "_browse_file_dialog", lambda initial_path="": None)
    r = client.post("/api/target-firmwares/pick-file", json={"path": picked})
    assert r.status_code == 200
    assert r.get_json()["success"] is False


def test_rename_updates_connected_programmer_devices_immediately(target_env, monkeypatch):
    app.create_target_project("ATmega328P", "DevRen", "1.0.0")
    mac = "58:2A:BD:00:00:0E"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "ProgDev", "deviceSerial": "P",
        "ip": "127.0.0.14", "target": "esp32-isp-progclient",
    })
    calls = []

    class FakeResp:
        def __init__(self, status_code=200, text=""):
            self.status_code = status_code
            self.text = text

    def fake_get(url, **kwargs):
        calls.append(("GET", url, kwargs.get("auth")))
        if url.endswith("/project/info"):
            return FakeResp(200, "progproj|DevRen|input\nprogchip|ATmega328P|select\n")
        if "/project/save?" in url:
            return FakeResp(200, "OK")
        if url.endswith("/progclient/info"):
            return FakeResp(200, "enabled|checked|chk\n")
        return FakeResp(404, "")

    def fake_post(url, **kwargs):
        calls.append(("POST", url, kwargs.get("auth")))
        if url.endswith("/progclient/check"):
            return FakeResp(200, '{"success":true}')
        return FakeResp(404, "")

    monkeypatch.setattr(app.requests, "get", fake_get)
    monkeypatch.setattr(app.requests, "post", fake_post)
    client = app.app.test_client()
    r = client.post("/api/target-firmwares/rename", json={
        "chip": "ATmega328P", "project": "DevRen", "new_project": "Dev-Renamed_2",
    })
    assert r.status_code == 200, (r.status_code, r.data)
    data = r.get_json()
    assert data["success"] is True
    updates = data["device_updates"]
    assert len(updates) == 1
    assert updates[0]["status"] == "updated"
    assert updates[0]["checkTriggered"] is True
    assert any(m == "GET" and "/project/save?" in u and "progproj=Dev-Renamed_2" in u
               for m, u, _auth in calls)
    assert any(m == "POST" and u.endswith("/progclient/check") for m, u, _auth in calls)
    assert app.find_target_project("ATmega328P", "Dev-Renamed_2") is not None
    assert app.find_target_project("ATmega328P", "DevRen") is None


def test_rename_project_preserves_history(target_env, monkeypatch):
    monkeypatch.setattr(app, "_sync_progclient_devices_rename", lambda *a, **k: [])
    app.create_target_project("ATmega328P", "TestOlolo", "1.0.0")
    src = os.path.join(target_env, "source.hex")
    _write_hex(src)
    rec = app.add_target_file("ATmega328P", "TestOlolo", src)
    old_card_path = app._target_card_path("ATmega328P", "TestOlolo")
    old_log_path = app._target_log_path("ATmega328P", "TestOlolo")

    mac = "58:2A:BD:00:00:0D"
    app.device_storage.update_device({
        "mac": mac, "deviceName": "RenameDevice", "deviceSerial": "D",
        "ip": "127.0.0.13", "target": "esp32-isp-progclient",
    })
    app.device_storage.set_update_policy(mac, target=True)
    client = app.app.test_client()

    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "TestOlolo",
        "version": rec["version"], "filename": rec["filename"],
        "event": "downloaded", "ok": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)
    dev = app.device_storage.get_device_by_mac(mac)
    assert dev.lastTargetProg["project"] == "TestOlolo"

    r = client.post("/api/target-firmwares/rename", json={
        "chip": "ATmega328P", "project": "TestOlolo", "new_project": "Nice-Proj",
    })
    assert r.status_code == 200, (r.status_code, r.data)
    data = r.get_json()
    assert data["success"] is True
    assert data["renamed_files"] == 1
    assert data["card"]["project"] == "Nice-Proj"
    assert data["card"]["version"] == rec["version"]

    # Старые файлы исчезли, новые созданы.
    assert app.find_target_project("ATmega328P", "TestOlolo") is None
    card = app.find_target_project("ATmega328P", "Nice-Proj")
    assert card is not None and card["paused"] is False
    new_filename = "ATmega328P-Nice-Proj-1.0.1.hex"
    assert not os.path.exists(old_card_path)
    assert not os.path.exists(old_log_path)
    assert os.path.isfile(app._target_card_path("ATmega328P", "Nice-Proj"))
    assert os.path.isfile(app._target_log_path("ATmega328P", "Nice-Proj"))
    assert not os.path.exists(os.path.join(target_env, rec["filename"]))
    assert os.path.isfile(os.path.join(target_env, new_filename))

    # История лога переписана на новое имя.
    log = app._read_target_log("ATmega328P", "Nice-Proj")
    assert len(log["events"]) == 1
    assert log["events"][0]["project"] == "Nice-Proj"
    assert log["events"][0]["filename"] == new_filename

    # lastTargetProg устройства переведён на новое имя.
    dev = app.device_storage.get_device_by_mac(mac)
    assert dev.lastTargetProg["project"] == "Nice-Proj"
    assert dev.lastTargetProg["filename"] == new_filename

    # Манифест работает по новому имени; отчёт по старому — 404.
    r = client.get(f"/prog-manifest.json?chip=ATmega328P&project=Nice-Proj&ver=1.0.0&mac={mac}")
    mdata = r.get_json()
    assert mdata["has_file"] is True and mdata["filename"] == new_filename
    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "TestOlolo",
        "version": rec["version"], "filename": rec["filename"],
        "event": "downloaded", "ok": True,
    })
    assert r.status_code == 404
    r = client.post("/api/target-firmwares/report", json={
        "mac": mac, "chip": "ATmega328P", "project": "Nice-Proj",
        "version": rec["version"], "filename": new_filename,
        "event": "flashed", "ok": True,
    })
    assert r.status_code == 200, (r.status_code, r.data)

    # Конфликт имён и недопустимое имя отклоняются.
    app.create_target_project("ATmega328P", "OtherPrj", "1.0.0")
    r = client.post("/api/target-firmwares/rename", json={
        "chip": "ATmega328P", "project": "Nice-Proj", "new_project": "OtherPrj",
    })
    assert r.status_code == 409
    r = client.post("/api/target-firmwares/rename", json={
        "chip": "ATmega328P", "project": "Nice-Proj", "new_project": "bad name",
    })
    assert r.status_code == 400


def test_load_config_migrates_legacy_key(target_env, monkeypatch):
    shutil.rmtree(app.TARGET_PROJECTS_DIR, ignore_errors=True)
    legacy_path = os.path.join(smoke_test.TEST_DIR, "legacy_config.json")
    with open(legacy_path, "w", encoding="utf-8") as f:
        json.dump({
            "host": "127.0.0.1",
            "port": 18080,
            "firmware_dirs": [{"path": target_env, "delete_old_versions": False}],
            "target_projects": [{
                "chip": "ATmega328P",
                "project": "LegacyLoad",
                "version": "1.0.0",
                "auto_ingest": {"enabled": False, "path": ""},
            }],
        }, f)
    monkeypatch.setattr(app, "CONFIG_FILE", legacy_path)

    cfg = app.load_config()
    assert "target_projects" not in cfg
    assert app.find_target_project("ATmega328P", "LegacyLoad") is not None
    with open(legacy_path, encoding="utf-8") as f:
        saved = json.load(f)
    assert "target_projects" not in saved
