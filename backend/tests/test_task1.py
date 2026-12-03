import importlib
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import inspect

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.database import init_db
from app.features import extract_features, normalize_url


@pytest.mark.parametrize("bad", ["", "javascript:alert(1)", "https://", "https://user:pass@example.com", "https://example.com/a b", "http://example.com:bad"])
def test_invalid_urls(bad):
    with pytest.raises(ValueError):
        normalize_url(bad)


def test_normalization_and_features():
    assert normalize_url("HTTPS://Example.COM:443/path#fragment") == "https://example.com/path"
    assert extract_features("https://example.com/") == extract_features("HTTPS://EXAMPLE.COM")


def test_database_schema():
    engine = init_db("sqlite:///:memory:")
    assert {"urls", "verdicts", "users", "list_entries", "false_positive_reports", "model_versions", "model_evaluation_metrics"} <= set(inspect(engine).get_table_names())
    engine.dispose()


def test_endpoint_validation_without_model():
    main = importlib.import_module("app.main")
    main.app.state.model_bundle = None
    assert main.health() == {"status": "ok", "model_loaded": False}
    with pytest.raises(ValidationError):
        main.CheckRequest(url="javascript:alert(1)")
    with pytest.raises(HTTPException) as exc:
        main.check(main.CheckRequest(url="https://example.com"))
    assert exc.value.status_code == 503


def test_preparation_missing_input():
    from scripts.prepare_data import prepare
    with pytest.raises(FileNotFoundError):
        prepare(ROOT / ".test-tmp" / "missing.zip", ROOT / ".test-tmp" / "output")


def test_preparation_deduplicates_and_maps_labels():
    from scripts.prepare_data import prepare
    import tempfile
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        folder = Path(folder)
        source = folder / "input.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("data.csv", "URL,label\nhttps://one.example/,0\nHTTPS://ONE.EXAMPLE,0\nhttps://two.example/,1\nhttps://three.example/,1\nhttps://four.example/,0\njavascript:bad,0\n")
        info = prepare(source, folder / "out")
        assert info["counts"]["prepared_rows"] == 4
        assert info["counts"]["phishing"] == 2
        assert info["counts"]["benign"] == 2
        assert info["counts"]["duplicate_rows"] == 1
        assert info["counts"]["invalid_rows"] == 1
