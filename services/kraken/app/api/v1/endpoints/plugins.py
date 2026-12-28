from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from app.services.plugin_manager import plugin_manager, HOOK_POINTS, valid_plugin_id
from app.services.audit import record_audit
from app.core.event_bus import event_bus
from app.core.rbac import role_of
from app.api.v1.endpoints.deps import require_permission
from app.db.session import get_db

router = APIRouter(prefix="/plugins", tags=["plugins"])


@router.get("/")
async def list_plugins(_=Depends(require_permission("plugins:manage"))):
    return [p.to_dict() for p in plugin_manager.plugins]


@router.get("/hooks")
async def list_hooks(_=Depends(require_permission("plugins:manage"))):
    return {
        "hook_points": HOOK_POINTS,
        "active_hooks": {
            event: list(event_bus.get_subscribed_plugins(event))
            for event in HOOK_POINTS
        },
    }


@router.post("/{pid}/enable")
async def enable_plugin(
    pid: str,
    admin=Depends(require_permission("plugins:manage")),
    db: AsyncSession = Depends(get_db),
):
    plugin = await plugin_manager.enable_plugin(pid)
    if not plugin:
        raise HTTPException(status_code=404, detail="Plugin not found")
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="plugin.enable",
        target_type="plugin", target_id=pid,
    )
    await db.commit()
    return plugin.to_dict()


@router.post("/{pid}/disable")
async def disable_plugin(
    pid: str,
    admin=Depends(require_permission("plugins:manage")),
    db: AsyncSession = Depends(get_db),
):
    plugin = await plugin_manager.disable_plugin(pid)
    if not plugin:
        raise HTTPException(status_code=404, detail="Plugin not found")
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="plugin.disable",
        target_type="plugin", target_id=pid,
    )
    await db.commit()
    return plugin.to_dict()


@router.put("/{pid}/config")
async def update_plugin_config(
    pid: str,
    config: dict,
    admin=Depends(require_permission("plugins:manage")),
    db: AsyncSession = Depends(get_db),
):
    plugin = plugin_manager.update_config(pid, config)
    if not plugin:
        raise HTTPException(status_code=404, detail="Plugin not found")
    # Only the changed key names are audited, never their values.
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="plugin.config",
        target_type="plugin", target_id=pid,
        detail={"config_keys": sorted(str(k) for k in config.keys())[:50]},
    )
    await db.commit()
    return plugin.to_dict()


@router.post("/{pid}/install")
async def install_plugin(
    pid: str,
    manifest: dict,
    admin=Depends(require_permission("plugins:manage")),
    db: AsyncSession = Depends(get_db),
):
    if not valid_plugin_id(pid):
        raise HTTPException(status_code=422, detail="Invalid plugin id")
    try:
        plugin = await plugin_manager.install_plugin(pid, manifest)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if not plugin:
        raise HTTPException(status_code=409, detail="Plugin already exists")
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="plugin.install",
        target_type="plugin", target_id=pid,
        detail={"manifest_keys": sorted(str(k) for k in manifest.keys())[:50]},
    )
    await db.commit()
    return plugin.to_dict()


@router.delete("/{pid}")
async def uninstall_plugin(
    pid: str,
    admin=Depends(require_permission("plugins:manage")),
    db: AsyncSession = Depends(get_db),
):
    success = await plugin_manager.uninstall_plugin(pid)
    if not success:
        raise HTTPException(status_code=404, detail="Plugin not found or is built-in")
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="plugin.uninstall",
        target_type="plugin", target_id=pid,
    )
    await db.commit()
    return {"status": "uninstalled", "plugin_id": pid}
