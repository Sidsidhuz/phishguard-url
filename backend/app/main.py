import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import joblib
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import ModelVersion, URLRecord, Verdict, ListEntry, init_db
from .features import extract_features, normalize_url, reasons_for
from .task2 import CACHE, classify

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = Path(os.environ.get("MODEL_PATH", ROOT / "ml" / "artifacts" / "task2-002.joblib"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.engine = init_db()
    app.state.model_bundle = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None
    yield
    app.state.engine.dispose()


app = FastAPI(title="CEHPOINT Phishing Link Checker", lifespan=lifespan)


class CheckRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        try:
            return normalize_url(value)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc


class CheckResponse(BaseModel):
    verdict: str
    risk_score: float
    reasons: list[str]
    model_version: str


class PolicyRequest(BaseModel):
    host: str
    kind: str
    include_subdomains: bool = False

    @field_validator("host")
    @classmethod
    def valid_host(cls, value):
        normalized = normalize_url("https://" + value.strip().lower())
        host = urlsplit(normalized).hostname
        if not host or value.strip().lower().rstrip(".") != host:
            raise ValueError("Provide only a fully qualified hostname")
        return host

    @field_validator("kind")
    @classmethod
    def valid_kind(cls, value):
        if value not in ("allow", "block"):
            raise ValueError("kind must be allow or block")
        return value


def require_admin(key: str | None):
    import secrets
    expected = os.environ.get("ADMIN_API_KEY")
    if not expected or not key or not secrets.compare_digest(expected, key):
        raise HTTPException(status_code=403, detail="Administrator key required")


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": app.state.model_bundle is not None}


@app.post("/api/v1/check", response_model=CheckResponse)
def check(request: CheckRequest):
    bundle = app.state.model_bundle
    if bundle is None:
        raise HTTPException(status_code=503, detail="Baseline model is not trained yet")
    with Session(app.state.engine) as session:
        verdict, risk, reasons = classify(bundle, session, request.url)
        result = CheckResponse(verdict=verdict, risk_score=round(risk, 6), reasons=reasons, model_version=bundle["version"])
        record = session.scalar(select(URLRecord).where(URLRecord.normalized_url == request.url))
        if record is None:
            record = URLRecord(normalized_url=request.url, host=urlsplit(request.url).hostname or "")
            session.add(record)
            session.flush()
        version = session.scalar(select(ModelVersion).where(ModelVersion.version == bundle["version"]))
        if version is None:
            version = ModelVersion(version=bundle["version"], artifact_path=str(MODEL_PATH), active=True)
            session.add(version)
            session.flush()
        session.add(Verdict(url_id=record.id, model_version_id=version.id, verdict=result.verdict, risk_score=result.risk_score, reasons_json=json.dumps(result.reasons)))
        session.commit()
    return result


@app.put("/api/v1/admin/list-entry")
def put_list_entry(request: PolicyRequest, x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    with Session(app.state.engine) as session:
        entry = session.scalar(select(ListEntry).where(ListEntry.host == request.host, ListEntry.kind == request.kind))
        if entry is None:
            entry = ListEntry(host=request.host, kind=request.kind)
            session.add(entry)
        entry.include_subdomains = request.include_subdomains
        session.commit()
    CACHE.clear()
    return {"host": request.host, "kind": request.kind, "include_subdomains": request.include_subdomains}


@app.delete("/api/v1/admin/list-entry/{kind}/{host}")
def delete_list_entry(kind: str, host: str, x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    if kind not in ("allow", "block"):
        raise HTTPException(status_code=422, detail="Invalid list kind")
    try:
        host = PolicyRequest(host=host, kind=kind).host
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    with Session(app.state.engine) as session:
        entry = session.scalar(select(ListEntry).where(ListEntry.host == host, ListEntry.kind == kind))
        if entry:
            session.delete(entry)
            session.commit()
    CACHE.clear()
    return {"removed": bool(entry)}
