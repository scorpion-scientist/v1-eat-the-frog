import asyncio
import json
import logging
import secrets
from contextlib import asynccontextmanager, suppress
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session as Database
from starlette.concurrency import run_in_threadpool

from .auth import Identity, digest
from .contract import Ack, Enroll, Heartbeat, PolicySnapshot, Start
from .db import (
    Account, Delivery, Device, DevicePolicy, IdempotencyKey, PairingToken, RateWindow,
    Rule, Session, SessionDevice, database_url, engine_for, iso, now,
)


def upsert(db: Database, model):
    return (sqlite_insert if db.bind.dialect.name == "sqlite" else postgres_insert)(model)


def begin_write(db: Database):
    # PostgreSQL uses row locks. Local SQLite takes its single writer lock up front.
    if db.bind.dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))


def rate_limit(db: Database, scope: str, limit: int):
    window = now() // 60
    insert = upsert(db, RateWindow).values(scope=scope, window=window, count=1)
    count = db.scalar(insert.on_conflict_do_update(
        index_elements=["scope", "window"], set_={"count": RateWindow.count + 1},
    ).returning(RateWindow.count))
    if count > limit:
        raise HTTPException(429, "Too many pairing attempts", headers={"Retry-After": "60"})


def publish(db: Database, device: Device, session: Session, rules: list[dict]):
    # Both cancellation and activation get a new version scoped to the device.
    # Keep the desired snapshot and its pending delivery in the same transaction.
    device.policy_version += 1
    policy = db.get(DevicePolicy, device.id)
    if policy is None:
        policy = DevicePolicy(device_id=device.id)
        db.add(policy)
    policy.policy_version = device.policy_version
    policy.session_id = session.id
    policy.state = session.state
    policy.issued_at = now()
    policy.expires_at = session.expires_at
    policy.rules = rules
    db.add(Delivery(
        device_id=device.id, session_id=session.id, policy_version=device.policy_version,
        status="pending", errors={},
    ))


def end_session(db: Database, session: Session):
    if session.state == "ENDED":
        return
    session.state = "ENDED"
    devices = db.scalars(
        select(Device).join(SessionDevice).where(
            SessionDevice.session_id == session.id, Device.revoked_at.is_(None),
        ).order_by(Device.id).with_for_update(of=Device)
    )
    for device in devices:
        publish(db, device, session, [])


def current_session(db: Database, owner: Account) -> Session | None:
    session = db.scalar(select(Session).where(
        Session.account_id == owner.id, Session.state == "ACTIVE",
    ))
    if session and session.expires_at <= now():
        end_session(db, session)
        return None
    return session


def session_status(db: Database, session: Session) -> dict:
    deliveries = db.execute(
        select(Device, Delivery).join(Delivery, Delivery.device_id == Device.id)
        .where(Delivery.session_id == session.id, Delivery.policy_version == Device.policy_version)
        .order_by(Device.id)
    )
    return {
        "id": session.id, "state": session.state, "starts_at": iso(session.starts_at),
        "expires_at": iso(session.expires_at),
        "delivery": [
            {"device_id": device.id, "name": device.name, "desired_version": delivery.policy_version,
             "status": "revoked" if device.revoked_at else delivery.status,
             "applied_at": iso(delivery.applied_at), "errors": delivery.errors}
            for device, delivery in deliveries
        ],
    }


def create_app(url: str | None = None) -> FastAPI:
    engine = engine_for(url or database_url())
    identity = Identity()

    def reconcile_expiry():
        with Database(engine) as db:
            begin_write(db)
            # Lock the account first, in the same order as start and cancellation.
            owners = db.scalars(
                select(Account).join(Session).where(
                    Session.state == "ACTIVE", Session.expires_at <= now(),
                ).order_by(Account.id).with_for_update(of=Account, skip_locked=True)
            ).all()
            for owner in owners:
                current_session(db, owner)
            db.commit()
            begin_write(db)
            # Keep short-lived pairing credentials and attempt counters only
            # for the windows in which they can still be used.
            db.execute(delete(PairingToken).where(PairingToken.expires_at < now() - 300))
            db.execute(delete(RateWindow).where(RateWindow.window < now() // 60 - 2))
            db.commit()

    @asynccontextmanager
    async def lifespan(_app):
        async def sweep():
            while True:
                await asyncio.sleep(15)
                try:
                    await run_in_threadpool(reconcile_expiry)
                except Exception:
                    logging.getLogger(__name__).exception("Could not reconcile expired sessions")

        task = asyncio.create_task(sweep())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="Eat the Frog", version="1.0", lifespan=lifespan)
    auth = HTTPBearer(auto_error=False)

    @app.middleware("http")
    async def never_cache(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def database():
        with Database(engine, expire_on_commit=False) as db:
            yield db

    Db = Annotated[Database, Depends(database)]
    Auth = Annotated[HTTPAuthorizationCredentials | None, Depends(auth)]

    def bearer(credential: Auth) -> str:
        if not credential or len(credential.credentials) > 8192:
            raise HTTPException(401, "Bearer credential required", headers={"WWW-Authenticate": "Bearer"})
        return credential.credentials

    def account(db: Db, credential: Annotated[str, Depends(bearer)]) -> Account:
        subject = identity.subject(credential)
        begin_write(db)
        db.execute(upsert(db, Account).values(id=str(uuid4()), auth_subject=subject)
                   .on_conflict_do_nothing(index_elements=["auth_subject"]))
        return db.scalar(select(Account).where(Account.auth_subject == subject).with_for_update())

    def agent(db: Db, credential: Annotated[str, Depends(bearer)]) -> Device:
        begin_write(db)
        device = db.scalar(select(Device).where(
            Device.credential_hash == digest(credential), Device.revoked_at.is_(None),
        ).with_for_update())
        if not device:
            raise HTTPException(401, "Invalid device credential", headers={"WWW-Authenticate": "Bearer"})
        return device

    Owner = Annotated[Account, Depends(account)]
    Agent = Annotated[Device, Depends(agent)]

    @app.get("/healthz")
    def health(db: Db):
        db.execute(text("SELECT 1"))
        return {"status": "ok"}

    @app.post("/v1/devices/pairing", status_code=201)
    def pairing(db: Db, owner: Owner):
        rate_limit(db, f"create:{owner.id}", 8)
        token = secrets.token_urlsafe(16)
        expiry = now() + 300
        db.add(PairingToken(token_hash=digest(token), account_id=owner.id, expires_at=expiry))
        db.commit()
        return {"token": token, "expires_at": iso(expiry)}

    @app.post("/v1/devices/enroll", status_code=201)
    def enroll(body: Enroll, request: Request, db: Db):
        begin_write(db)
        # Commit the IP counter even when redemption fails.
        ip = request.client.host if request.client else "unknown"
        rate_limit(db, f"redeem:{digest(ip)}", 20)
        db.commit()
        begin_write(db)
        token = db.scalar(select(PairingToken).where(
            PairingToken.token_hash == digest(body.token),
        ).with_for_update())
        if not token or token.consumed_at is not None or token.expires_at <= now():
            raise HTTPException(400, "Pairing code expired, used or invalid")
        credential = secrets.token_urlsafe(32)
        device = Device(
            id=str(uuid4()), account_id=token.account_id, name=body.name, platform=body.platform,
            credential_hash=digest(credential), policy_version=0,
        )
        token.consumed_at = now()
        db.add(device)
        db.commit()
        return {"device_id": device.id, "credential": credential}

    @app.get("/v1/devices")
    def devices(db: Db, owner: Owner):
        current_session(db, owner)
        rows = db.scalars(select(Device).where(
            Device.account_id == owner.id, Device.revoked_at.is_(None),
        ).order_by(Device.name, Device.id)).all()
        result = [{
            "id": row.id, "name": row.name, "platform": row.platform,
            "desired_version": row.policy_version, "last_seen": iso(row.last_seen),
            "fresh": row.last_seen is not None and now() - row.last_seen <= 45,
            "health": row.health,
        } for row in rows]
        db.commit()
        return result

    @app.delete("/v1/devices/{device_id}", status_code=204)
    def revoke(device_id: UUID, db: Db, owner: Owner):
        device = db.scalar(select(Device).where(
            Device.id == str(device_id), Device.account_id == owner.id,
        ).with_for_update())
        if not device:
            raise HTTPException(404, "Device not found")
        device.revoked_at = device.revoked_at or now()
        db.commit()
        return Response(status_code=204)

    @app.post("/v1/sessions", status_code=201)
    def start(
        body: Start, db: Db, owner: Owner,
        key: Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=128)],
    ):
        rules = sorted((rule.model_dump() for rule in body.rules), key=lambda rule: (rule["type"], rule["value"]))
        targets = sorted(map(str, body.device_ids))
        request_hash = digest(json.dumps([targets, body.duration_seconds, rules], sort_keys=True))
        saved = db.get(IdempotencyKey, (owner.id, key, "start"))
        if saved:
            if saved.request_hash != request_hash:
                raise HTTPException(409, "Idempotency key already used for different settings")
            return saved.response
        if current_session(db, owner):
            raise HTTPException(409, "A focus session is already active")
        # Lock targeted devices in ID order. The account lock serializes competing starts.
        selected = db.scalars(select(Device).where(
            Device.id.in_(targets), Device.account_id == owner.id, Device.revoked_at.is_(None),
        ).order_by(Device.id).with_for_update()).all()
        if len(selected) != len(targets):
            raise HTTPException(404, "One or more devices are unavailable")
        device_rules = [
            (device, [rule for rule in rules if rule["type"] == "domain" or device.platform == "android"])
            for device in selected
        ]
        if any(not applicable for _, applicable in device_rules):
            raise HTTPException(422, "Every selected device needs at least one supported rule")

        timestamp = now()
        session = Session(id=str(uuid4()), account_id=owner.id, state="ACTIVE",
                          starts_at=timestamp, expires_at=timestamp + body.duration_seconds)
        db.add(session)
        db.flush()
        for rule in rules:
            db.add(Rule(id=str(uuid4()), session_id=session.id, **rule))
        for device, applicable in device_rules:
            db.add(SessionDevice(session_id=session.id, device_id=device.id))
            publish(db, device, session, applicable)
        db.flush()
        result = session_status(db, session)
        db.add(IdempotencyKey(account_id=owner.id, key=key, operation="start",
                              request_hash=request_hash, response=result))
        db.commit()
        return result

    @app.get("/v1/sessions/current")
    def current(db: Db, owner: Owner):
        session = current_session(db, owner)
        if session is None:
            # Retain the most recent end so the controller can show outstanding cancellations.
            session = db.scalar(select(Session).where(
                Session.account_id == owner.id, Session.state == "ENDED",
            ).order_by(Session.starts_at.desc(), Session.id.desc()).limit(1))
        result = session_status(db, session) if session else None
        db.commit()
        return result

    @app.post("/v1/sessions/{session_id}/end")
    def end(session_id: UUID, db: Db, owner: Owner):
        session = db.get(Session, str(session_id))
        if not session or session.account_id != owner.id:
            raise HTTPException(404, "Session not found")
        end_session(db, session)
        result = session_status(db, session)
        db.commit()
        return result

    @app.get("/v1/devices/me/policy", response_model=PolicySnapshot)
    def policy(db: Db, device: Agent):
        snapshot = db.get(DevicePolicy, device.id)
        timestamp = now()
        if snapshot is None:
            return {"schema_version": 1, "device_id": device.id, "policy_version": 0,
                    "session_id": None, "state": "INACTIVE", "issued_at": iso(timestamp),
                    "server_time": iso(timestamp), "expires_at": None, "ttl_seconds": 0, "rules": []}
        ttl = max(0, snapshot.expires_at - timestamp) if snapshot.state == "ACTIVE" else 0
        # If the sweep hasn't run yet, report zero TTL at the same version.
        # Agents never apply this expired snapshot.
        return {"schema_version": 1, "device_id": device.id, "policy_version": snapshot.policy_version,
                "session_id": snapshot.session_id, "state": snapshot.state,
                "issued_at": iso(snapshot.issued_at), "server_time": iso(timestamp),
                "expires_at": iso(snapshot.expires_at), "ttl_seconds": ttl, "rules": snapshot.rules}

    @app.post("/v1/devices/me/ack", status_code=204)
    def acknowledge(body: Ack, db: Db, device: Agent):
        if body.policy_version != device.policy_version:
            raise HTTPException(409, "Policy version is no longer current")
        delivery = db.get(Delivery, (device.id, body.policy_version))
        if delivery:
            if any(len(message) > 240 for message in body.errors.values()):
                raise HTTPException(422, "Enforcer errors must be at most 240 characters")
            if delivery.applied_at is None or delivery.status != body.status or delivery.errors != body.errors:
                delivery.applied_at = now()
            delivery.status = body.status
            delivery.errors = body.errors
        db.commit()
        return Response(status_code=204)

    @app.post("/v1/devices/me/heartbeat", status_code=204)
    def heartbeat(body: Heartbeat, db: Db, device: Agent):
        if body.active_version is not None and body.active_version > device.policy_version:
            raise HTTPException(409, "Unknown active version")
        device.last_seen = now()
        device.health = body.model_dump()
        db.commit()
        return Response(status_code=204)

    return app


app = create_app()
