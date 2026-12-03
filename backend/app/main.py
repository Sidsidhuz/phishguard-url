import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import joblib
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import ModelVersion, URLRecord, Verdict, init_db
from .features import extract_features, normalize_url, reasons_for

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = Path(os.environ.get("MODEL_PATH", ROOT / "ml" / "artifacts" / "baseline.joblib"))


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


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": app.state.model_bundle is not None}


@app.post("/api/v1/check", response_model=CheckResponse)
def check(request: CheckRequest):
    bundle = app.state.model_bundle
    if bundle is None:
        raise HTTPException(status_code=503, detail="Baseline model is not trained yet")
    risk = float(bundle["model"].predict_proba([extract_features(request.url)])[0, 1])
    verdict = "phishing" if risk >= 0.5 else "safe"
    reasons = reasons_for(request.url)
    if verdict == "phishing" and reasons == ["No strong suspicious URL patterns were detected."]:
        reasons = ["The baseline model found a URL pattern similar to phishing examples in its training data."]
    result = CheckResponse(verdict=verdict, risk_score=round(risk, 6), reasons=reasons, model_version=bundle["version"])
    with Session(app.state.engine) as session:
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
