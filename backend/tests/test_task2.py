import os
import sys
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from app.database import ListEntry, init_db
from app.features import FEATURE_NAMES, brand_lookalike, extract_features
from app.task2 import CACHE, classify, score


def test_features_are_deterministic_and_detect_lookalike():
    assert len(FEATURE_NAMES) == len(extract_features("https://example.com/"))
    assert extract_features("HTTPS://EXAMPLE.COM") == extract_features("https://example.com/")
    assert brand_lookalike("paypa1.com")
    assert not brand_lookalike("paypal.com")


class FakeModel:
    calls = 0
    def predict_proba(self, values):
        self.calls += 1
        return [[0.2, 0.8]]


def test_cache_and_policy_precedence_and_boundaries():
    engine = init_db("sqlite:///:memory:")
    model = FakeModel()
    bundle = {"model": model, "version": "test", "threshold": .5}
    CACHE.clear()
    url = "https://mail.example.com/"
    with Session(engine) as session:
        assert classify(bundle, session, url)[0] == "phishing"
        assert classify(bundle, session, url)[0] == "phishing"
        assert model.calls == 1
        session.add(ListEntry(host="example.com", kind="block", include_subdomains=True))
        session.commit()
        assert classify(bundle, session, url)[0] == "blocked"
        assert classify(bundle, session, "https://notexample.com/")[0] == "phishing"
        session.add(ListEntry(host="mail.example.com", kind="allow"))
        session.commit()
        assert classify(bundle, session, url)[0] == "safe"
        CACHE.clear()
        assert not CACHE
    engine.dispose()


def test_admin_key_is_required(monkeypatch):
    from fastapi import HTTPException
    from app.main import require_admin
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    with pytest.raises(HTTPException):
        require_admin(None)
    monkeypatch.setenv("ADMIN_API_KEY", "test-only-secret")
    with pytest.raises(HTTPException):
        require_admin("wrong")
    require_admin("test-only-secret")


def test_admin_mutation_invalidates_cache(monkeypatch):
    from app import main
    monkeypatch.setenv("ADMIN_API_KEY", "test-only-secret")
    main.app.state.engine = init_db("sqlite:///:memory:")
    CACHE[("old", "https://example.com/")] = (0, (0.8, ["old"]))
    payload = main.PolicyRequest(host="example.com", kind="allow", include_subdomains=True)
    assert main.put_list_entry(payload, x_admin_key="test-only-secret")["kind"] == "allow"
    assert not CACHE
    with Session(main.app.state.engine) as session:
        assert classify({"model": FakeModel(), "version": "test"}, session, "https://mail.example.com/")[0] == "safe"
    assert main.delete_list_entry("allow", "example.com", x_admin_key="test-only-secret")["removed"]
    with Session(main.app.state.engine) as session:
        assert classify({"model": FakeModel(), "version": "test"}, session, "https://mail.example.com/")[0] == "phishing"
    main.app.state.engine.dispose()
