import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from focus import api
from focus.auth import Identity, digest
from focus.db import Base, engine_for

DOMAIN = {"type": "domain", "value": "YouTube.COM.", "matching_mode": "domain_and_subdomains"}
PACKAGE = {"type": "android_package", "value": "com.google.android.youtube", "matching_mode": "exact"}
OWNER = {"Authorization": "Bearer owner"}
OTHER = {"Authorization": "Bearer other"}


@pytest.fixture
def focus(tmp_path, monkeypatch):
    url = os.getenv("FOCUS_TEST_DATABASE_URL", f"sqlite:///{tmp_path / 'focus.db'}")
    engine = engine_for(url)
    # Point FOCUS_TEST_DATABASE_URL only at a dedicated test database.
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    monkeypatch.setattr(Identity, "subject", lambda _identity, token: f"test:{token}")
    with TestClient(api.create_app(url)) as client:
        yield client, engine
    engine.dispose()


def code(client, owner=OWNER):
    response = client.post("/v1/devices/pairing", headers=owner)
    assert response.status_code == 201
    return response.json()["token"]


def enroll(client, pairing, platform="windows"):
    return client.post("/v1/devices/enroll", json={"token": pairing, "name": platform, "platform": platform})


def paired(client, platform="windows", owner=OWNER):
    response = enroll(client, code(client, owner), platform)
    assert response.status_code == 201
    result = response.json()
    return result["device_id"], {"Authorization": f"Bearer {result['credential']}"}


def start(client, ids, key="start", rules=None, owner=OWNER):
    return client.post("/v1/sessions", json={
        "device_ids": ids, "duration_seconds": 1800, "rules": rules if rules is not None else [DOMAIN],
    }, headers={**owner, "Idempotency-Key": key})


def get_policy(client, credential):
    response = client.get("/v1/devices/me/policy", headers=credential)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    return response.json()


def test_account_boundaries_and_revocation(focus):
    client, engine = focus
    phone, phone_auth = paired(client, "android")
    assert client.get("/v1/devices", headers=OTHER).json() == []
    assert start(client, [phone], owner=OTHER).status_code == 404
    assert client.delete(f"/v1/devices/{phone}", headers=OTHER).status_code == 404
    assert client.get("/v1/devices/me/policy", headers=OWNER).status_code == 401
    with engine.connect() as db:
        stored = db.execute(text("SELECT credential_hash FROM devices")).scalar_one()
    assert stored == digest(phone_auth["Authorization"].split()[1])
    assert client.delete(f"/v1/devices/{phone}", headers=OWNER).status_code == 204
    assert client.get("/v1/devices/me/policy", headers=phone_auth).status_code == 401


def test_pairing_code_single_use_expiry_and_rate_limit(focus, monkeypatch):
    client, _ = focus
    fake_time = [1_760_000_000]
    monkeypatch.setattr(api, "now", lambda: fake_time[0])
    pairing = code(client)
    barrier = Barrier(2)

    def redeem():
        barrier.wait()
        return enroll(client, pairing).status_code

    with ThreadPoolExecutor(2) as workers:
        assert sorted(result.result() for result in [workers.submit(redeem) for _ in range(2)]) == [201, 400]

    expired = code(client)
    fake_time[0] += 300
    assert enroll(client, expired).status_code == 400
    for _ in range(19):
        assert enroll(client, expired).status_code == 400
    assert enroll(client, expired).status_code == 429


def test_policy_delivery_cancellation_and_health(focus):
    client, _ = focus
    phone, phone_auth = paired(client, "android")
    pc, pc_auth = paired(client)
    guest, guest_auth = paired(client)
    assert get_policy(client, phone_auth)["state"] == "INACTIVE"
    result = start(client, [phone, pc], rules=[DOMAIN, PACKAGE])
    assert result.status_code == 201, result.text
    created = result.json()
    assert {row["status"] for row in created["delivery"]} == {"pending"}
    assert start(client, [pc, phone], rules=[PACKAGE, DOMAIN]).json() == created
    assert start(client, [pc], key="start").status_code == 409
    assert start(client, [pc], key="different").status_code == 409

    phone_policy = get_policy(client, phone_auth)
    pc_policy = get_policy(client, pc_auth)
    assert len(phone_policy["rules"]) == 2 and len(pc_policy["rules"]) == 1
    assert pc_policy["rules"][0]["value"] == "youtube.com"
    assert get_policy(client, guest_auth)["state"] == "INACTIVE"
    assert client.post("/v1/devices/me/ack", headers=phone_auth, json={
        "policy_version": phone_policy["policy_version"], "status": "partial", "errors": {"network": "VPN disabled"},
    }).status_code == 204
    assert client.post("/v1/devices/me/heartbeat", headers=phone_auth, json={
        "active_version": phone_policy["policy_version"], "app": "ready", "network": "unavailable",
        "observed_at": 1_760_000_000,
    }).status_code == 204
    current = client.get("/v1/sessions/current", headers=OWNER).json()
    assert {row["status"] for row in current["delivery"]} == {"partial", "pending"}
    phone_health = next(device for device in client.get("/v1/devices", headers=OWNER).json() if device["id"] == phone)
    assert phone_health["fresh"] and phone_health["health"]["network"] == "unavailable"

    end_path = f"/v1/sessions/{created['id']}/end"
    assert client.post(end_path, headers=OTHER).status_code == 404
    ended = client.post(end_path, headers=OWNER).json()
    assert ended["state"] == "ENDED"
    assert client.post(end_path, headers=OWNER).json() == ended
    updated = get_policy(client, pc_auth)
    assert updated["policy_version"] == pc_policy["policy_version"] + 1
    assert updated["ttl_seconds"] == 0 and updated["rules"] == []
    assert client.post("/v1/devices/me/ack", headers=pc_auth, json={
        "policy_version": pc_policy["policy_version"], "status": "applied",
    }).status_code == 409
    assert start(client, [pc], "next").status_code == 201
    assert get_policy(client, pc_auth)["policy_version"] == updated["policy_version"] + 1


def test_concurrent_start_and_expiry(focus, monkeypatch):
    client, _ = focus
    fake_time = [1_760_000_000]
    monkeypatch.setattr(api, "now", lambda: fake_time[0])
    pc, auth = paired(client)
    barrier = Barrier(2)

    def race(key):
        barrier.wait()
        return start(client, [pc], key).status_code

    with ThreadPoolExecutor(2) as workers:
        assert sorted(result.result() for result in [workers.submit(race, key) for key in ("one", "two")]) == [201, 409]
    first = get_policy(client, auth)
    fake_time[0] += 50
    assert get_policy(client, auth)["ttl_seconds"] == first["ttl_seconds"] - 50
    fake_time[0] += 1800
    assert get_policy(client, auth)["ttl_seconds"] == 0
    assert start(client, [pc], "after-expiry").status_code == 201
    assert get_policy(client, auth)["policy_version"] == first["policy_version"] + 2


def test_invalid_target_and_rule(focus):
    client, _ = focus
    pc, _ = paired(client)
    assert start(client, [pc], rules=[PACKAGE]).status_code == 422
    assert start(client, [pc], rules=[{**DOMAIN, "value": "https://example.com"}]).status_code == 422
    assert start(client, [pc, pc]).status_code == 422
