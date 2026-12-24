"""Helm chart: connection URLs with credentials belong in the Secret only."""
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[2] / "charts" / "aegis" / "templates"


def test_database_and_redis_urls_render_only_into_secret():
    configmap = (TEMPLATES / "configmap.yaml").read_text(encoding="utf-8")
    secret = (TEMPLATES / "secret.yaml").read_text(encoding="utf-8")
    deployment = (TEMPLATES / "deployment-brain.yaml").read_text(encoding="utf-8")
    assert "DATABASE_URL" not in configmap
    assert "REDIS_URL" not in configmap
    assert "DATABASE_URL" in secret
    assert "REDIS_URL" in secret
    assert "configMapRef" in deployment
    assert "secretRef" in deployment
