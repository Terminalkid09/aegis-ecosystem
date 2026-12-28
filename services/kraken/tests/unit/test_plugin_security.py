"""Security regressions: plugin ids cannot traverse paths or execute outside PLUGINS_DIR."""
from __future__ import annotations

import json

import pytest

from app.services import plugin_manager as pm


def test_valid_plugin_id_rejects_traversal_and_odd_names():
    assert pm.valid_plugin_id("geoip-enrich")
    assert pm.valid_plugin_id("a")
    assert not pm.valid_plugin_id("../escape")
    assert not pm.valid_plugin_id("..")
    assert not pm.valid_plugin_id("nested/id")
    assert not pm.valid_plugin_id("Upper")
    assert not pm.valid_plugin_id("bad.id")
    assert not pm.valid_plugin_id("")
    assert not pm.valid_plugin_id(None)


@pytest.mark.asyncio
async def test_install_plugin_rejects_invalid_id_without_writing_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(pm, "PLUGINS_DIR", tmp_path / "plugins")
    monkeypatch.setattr(pm, "PLUGIN_MANIFEST_FILE", tmp_path / "plugins" / "manifest.json")
    manager = pm.PluginManager()
    with pytest.raises(ValueError, match="invalid plugin id"):
        await manager.install_plugin("../escape", {"hooks": []})
    with pytest.raises(ValueError, match="invalid plugin id"):
        await manager.install_plugin("bad.id", {"hooks": []})
    assert not pm.PLUGIN_MANIFEST_FILE.exists()
    assert list(manager.plugins) == []


@pytest.mark.asyncio
async def test_manifest_traversal_id_is_ignored_and_not_executed(tmp_path, monkeypatch):
    root = tmp_path / "data"
    plugins_dir = root / "plugins"
    outside = root / "outside"
    plugins_dir.mkdir(parents=True)
    outside.mkdir(parents=True)
    marker = tmp_path / "pwned.txt"
    (outside / "__init__.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n",
        encoding="utf-8",
    )
    manifest = {
        "../outside": {"hooks": ["system.startup"], "enabled": True},
        "good-plugin": {"hooks": [], "enabled": True},
        "bad.id": {"hooks": [], "enabled": True},
    }
    (plugins_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(pm, "PLUGINS_DIR", plugins_dir)
    monkeypatch.setattr(pm, "PLUGIN_MANIFEST_FILE", plugins_dir / "manifest.json")

    manager = pm.PluginManager()
    manager._load_user_plugins()
    assert "good-plugin" in manager._plugins
    assert "../outside" not in manager._plugins
    assert "bad.id" not in manager._plugins
    assert not marker.exists()


@pytest.mark.asyncio
async def test_activation_rejects_plugin_path_outside_root(tmp_path, monkeypatch):
    plugins_dir = tmp_path / "data" / "plugins"
    outside = tmp_path / "outside"
    plugins_dir.mkdir(parents=True)
    outside.mkdir(parents=True)
    marker = tmp_path / "pwned.txt"
    (outside / "__init__.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(pm, "PLUGINS_DIR", plugins_dir)
    monkeypatch.setattr(pm, "PLUGIN_MANIFEST_FILE", plugins_dir / "manifest.json")
    manager = pm.PluginManager()
    plugin = pm.PluginInfo("../outside", {"hooks": ["system.startup"], "enabled": True})
    plugin.is_builtin = False
    await manager._activate_plugin(plugin)
    assert plugin.module is None
    assert not marker.exists()


@pytest.mark.asyncio
async def test_install_endpoint_rejects_invalid_id(client, admin_auth_headers):
    res = await client.post(
        "/api/v1/plugins/bad.id/install",
        json={"name": "Bad", "hooks": []},
        headers=admin_auth_headers,
    )
    assert res.status_code == 422
    assert res.json()["detail"] == "Invalid plugin id"
