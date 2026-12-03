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
    assert extract_features("https://www.example.com/") == extract_features("https://example.com/")
    assert extract_features("https://www.example.com/", canonicalize_www=False) != extract_features("https://example.com/", canonicalize_www=False)
    assert brand_lookalike("paypa1.com")
    assert not brand_lookalike("paypal.com")


def test_explain_respects_feature_direction():
    from app.task2 import explain
    class HttpSensitiveModel:
        def predict_proba(self, rows):
            # High risk when https == 0 (index 12) or subdomain_count == 0 (index 10)
            out = []
            for row in rows:
                risk = 0.9 if (row[12] == 0 or row[10] == 0) else 0.1
                out.append([1 - risk, risk])
            return out

    medians = [0.0] * len(FEATURE_NAMES)
    medians[10] = 1.0  # subdomain_count median = 1
    medians[12] = 1.0  # https median = 1
    bundle = {
        "model": HttpSensitiveModel(),
        "version": "test-dir",
        "threshold": 0.5,
        "feature_names": FEATURE_NAMES,
        "feature_medians": medians,
        "canonicalize_www": True,
    }
    reasons_bare = explain(bundle, "https://example.com/", 0.9)
    assert "The domain contains multiple subdomains." not in reasons_bare
    reasons_http = explain(bundle, "http://sub.example.com/", 0.9)
    assert "The link uses unencrypted HTTP instead of HTTPS." in reasons_http


def test_task2_replacement_treats_benign_bare_domains_as_safe():
    import joblib
    artifact = ROOT / "ml" / "artifacts" / "task2-002.joblib"
    if not artifact.exists():
        pytest.skip("Run python scripts/train_task2_v2.py first")
    bundle = joblib.load(artifact)
    engine = init_db("sqlite:///:memory:")
    CACHE.clear()
    with Session(engine) as session:
        for domain in ("google.com", "microsoft.com", "wikipedia.org", "openai.com", "github.com", "example.com"):
            verdict, risk, _ = classify(bundle, session, f"https://{domain}/")
            assert verdict == "safe", f"{domain} scored {risk}"
    engine.dispose()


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
