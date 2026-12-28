from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
from app.database.connection import get_db
from app.database.models import Playbook, PlaybookAction, PlaybookExecution, Alert
from app.core.deps import get_current_user
from app.services.playbook_engine import (
    describe_action, evaluate_action_autonomy, normalize_autonomy,
    decide_playbook_execution, PlaybookApprovalPermissionError,
    PlaybookApprovalStateError,
)
from pydantic import BaseModel, Field

router = APIRouter(tags=["Playbooks"])


def _require_playbook_operator(user, admin_only: bool = False):
    allowed = {"admin"} if admin_only else {"admin", "analyst"}
    if (user.role or "user").lower() not in allowed:
        raise HTTPException(status_code=403, detail="Playbook changes require analyst or admin role")

class PlaybookActionCreate(BaseModel):
    action_type: str
    target: str
    params: Optional[dict] = None
    autonomy: str = "recommended"
    order: int = 0


class ApprovalDecisionRequest(BaseModel):
    decision: str
    reason: Optional[str] = Field(default=None, max_length=500)

class PlaybookCreate(BaseModel):
    name: str
    description: Optional[str] = None
    is_active: bool = True
    trigger_event_type: Optional[str] = None
    trigger_severity: Optional[str] = None
    trigger_process_name: Optional[str] = None
    trigger_condition: Optional[str] = None
    actions: List[PlaybookActionCreate] = []

class PlaybookUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None
    trigger_event_type: Optional[str] = None
    trigger_severity: Optional[str] = None
    trigger_process_name: Optional[str] = None
    trigger_condition: Optional[str] = None

@router.get("/playbooks")
async def list_playbooks(db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    result = await db.execute(select(Playbook).order_by(Playbook.name))
    playbooks = []
    for p in result.scalars().all():
        actions_result = await db.execute(
            select(PlaybookAction).where(PlaybookAction.playbook_id == p.id).order_by(PlaybookAction.order)
        )
        actions = []
        for a in actions_result.scalars().all():
            gate = evaluate_action_autonomy(a.action_type, getattr(a, "autonomy", "recommended"))
            actions.append({
                "id": a.id, "action_type": a.action_type, "target": a.target,
                "params": a.params, "order": a.order, "autonomy": gate["autonomy"],
                "risk": gate["risk"], "reversible": gate["reversible"],
                "approver": gate["approver"], "auto_eligible": gate["auto_eligible"],
            })
        playbooks.append({
            "id": p.id,
            "name": p.name,
            "description": p.description,
            "is_active": p.is_active,
            "trigger_event_type": p.trigger_event_type,
            "trigger_severity": p.trigger_severity,
            "trigger_process_name": p.trigger_process_name,
            "trigger_condition": p.trigger_condition,
            "actions": actions,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        })
    return playbooks

@router.post("/playbooks")
async def create_playbook(data: PlaybookCreate, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    _require_playbook_operator(_user)
    existing = await db.execute(select(Playbook).where(Playbook.name == data.name))
    if existing.scalars().first():
        raise HTTPException(status_code=400, detail="Playbook with this name already exists")
    # AEGIS-SEC-003 / D7: `script` eseguiva shell sul server Brain. Non e'
    # piu' un'azione disponibile, nemmeno per un admin con flag legacy.
    if any((a.action_type or "").lower() == "script" for a in data.actions):
        raise HTTPException(
            status_code=400,
            detail="Playbook 'script' actions were removed in 4.1; use a named action",
        )
    validated_actions = []
    for a in data.actions:
        try:
            autonomy = normalize_autonomy(a.autonomy)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        gate = evaluate_action_autonomy(a.action_type, autonomy)
        if autonomy == "auto" and gate["decision"] != "allow_auto":
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Autonomy 'auto' is not allowed for action '{a.action_type}': "
                    f"approval required ({gate['reason']})"
                ),
            )
        validated_actions.append((a, autonomy))
    
    playbook = Playbook(
        name=data.name,
        description=data.description,
        is_active=data.is_active,
        trigger_event_type=data.trigger_event_type,
        trigger_severity=data.trigger_severity,
        trigger_process_name=data.trigger_process_name,
        trigger_condition=data.trigger_condition,
    )
    db.add(playbook)
    await db.flush()

    for i, (a, autonomy) in enumerate(validated_actions):
        action = PlaybookAction(
            playbook_id=playbook.id,
            action_type=a.action_type,
            target=a.target,
            params=a.params,
            autonomy=autonomy,
            order=a.order or i,
        )
        db.add(action)

    await db.commit()
    await db.refresh(playbook)
    return {"id": playbook.id, "name": playbook.name, "detail": "Playbook created"}

@router.put("/playbooks/{playbook_id}")
async def update_playbook(playbook_id: int, data: PlaybookUpdate, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    _require_playbook_operator(_user)
    playbook = await db.get(Playbook, playbook_id)
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    
    if data.name is not None:
        playbook.name = data.name
    if data.description is not None:
        playbook.description = data.description
    if data.is_active is not None:
        playbook.is_active = data.is_active
    if data.trigger_event_type is not None:
        playbook.trigger_event_type = data.trigger_event_type
    if data.trigger_severity is not None:
        playbook.trigger_severity = data.trigger_severity
    if data.trigger_process_name is not None:
        playbook.trigger_process_name = data.trigger_process_name
    if data.trigger_condition is not None:
        playbook.trigger_condition = data.trigger_condition
    
    await db.commit()
    return {"detail": "Playbook updated"}

@router.delete("/playbooks/{playbook_id}")
async def delete_playbook(playbook_id: int, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    _require_playbook_operator(_user, admin_only=True)
    playbook = await db.get(Playbook, playbook_id)
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    await db.delete(playbook)
    await db.commit()
    return {"detail": "Playbook deleted"}

def _execution_out(e) -> dict:
    result = e.result if isinstance(e.result, dict) else {}
    return {
        "id": e.id,
        "playbook_id": e.playbook_id,
        "alert_id": e.alert_id,
        "triggered_by": e.triggered_by,
        "status": e.status,
        "approval": result.get("approval") if isinstance(result.get("approval"), dict) else None,
        "result": e.result,
        "started_at": e.started_at.isoformat() if e.started_at else None,
        "completed_at": e.completed_at.isoformat() if e.completed_at else None,
    }


@router.get("/playbook-executions")
async def list_executions(limit: int = 50, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    result = await db.execute(
        select(PlaybookExecution).order_by(PlaybookExecution.started_at.desc()).limit(limit)
    )
    return [_execution_out(e) for e in result.scalars().all()]


@router.post("/playbook-executions/{execution_id}/approval")
async def decide_execution(
    execution_id: int,
    payload: ApprovalDecisionRequest,
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
):
    """Approva o rifiuta un'esecuzione playbook in attesa (analyst/admin).

    Additivo: l'approvazione esplicita e' registrata nell'audit e l'esecuzione
    parte solo dopo la decisione; una seconda decisione identica e' idempotente.
    """
    _require_playbook_operator(_user)
    try:
        execution = await decide_playbook_execution(
            db, execution_id, payload.decision,
            actor_id=_user.id, actor_username=_user.username,
            actor_role=_user.role or "user", reason=payload.reason,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PlaybookApprovalPermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except PlaybookApprovalStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return _execution_out(execution)


class DryRunRequest(BaseModel):
    alert_id: int


@router.post("/playbooks/{playbook_id}/dry-run")
async def dry_run_playbook(playbook_id: int, payload: DryRunRequest,
                           db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    """Simula un playbook su un alert reale: zero effetti collaterali.

    Valuta trigger e azioni (con rischio/approvatore/rollback), registra
    l'esecuzione come `dry_run` per audit. Operatore analyst/admin.
    """
    _require_playbook_operator(_user)
    playbook = await db.get(Playbook, playbook_id)
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    alert = await db.get(Alert, payload.alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    from app.services.playbook_engine import _matches_trigger
    from sqlalchemy import select as _select
    acts = (await db.execute(
        _select(PlaybookAction).where(PlaybookAction.playbook_id == playbook.id)
        .order_by(PlaybookAction.order))).scalars().all()
    matched = bool(playbook.is_active) and _matches_trigger(playbook, alert)
    would = [{
        "action_type": a.action_type, "target": a.target, "params": a.params,
        "order": a.order, **describe_action(a.action_type),
    } for a in acts] if matched else []
    if matched:
        db.add(PlaybookExecution(
            playbook_id=playbook.id, alert_id=alert.id,
            triggered_by=_user.id, status="dry_run",
            result={"dry_run": True, "actions": would},
        ))
        await db.commit()
    return {"matched": matched, "dry_run": True, "actions": would}
