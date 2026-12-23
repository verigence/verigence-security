"""Usage detail per person (product owner, 23 Dec 2026): off for everyone; SuperAdmin switches it on person by
person and is the only one who can read it."""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from verigence_security.api.platform_dependencies import platform_session
from verigence_security.api.v2_human_dependencies import security_human_actor
from verigence_security.core.errors import security_error
from verigence_security.services.usage_watch import UsageDetailOff, UsageWatchService
from verigence_security.services.v2_human_actor import HumanActorContext

router = APIRouter(prefix="/security/v1/admin/usage-detail", tags=["Usage detail"])


class PersonIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


def _require_super_admin(actor: HumanActorContext) -> None:
    if not actor.is_super_admin:
        raise security_error("PERMISSION_DENIED")


@router.get("")
def people(
    actor: HumanActorContext = Depends(security_human_actor),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    _require_super_admin(actor)
    return {"people": UsageWatchService(session).people()}


@router.put("/users/{userId}")
def set_person(
    userId: UUID,
    body: PersonIn,
    request: Request,
    actor: HumanActorContext = Depends(security_human_actor),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    _require_super_admin(actor)
    try:
        UsageWatchService(session).set_person(
            user_id=str(userId),
            enabled=body.enabled,
            actor_user_id=actor.user_id,
            correlation_id=request.state.correlation_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"userId": str(userId), "enabled": body.enabled}


@router.get("/users/{userId}/report")
def report(
    userId: UUID,
    start: Annotated[date, Query(alias="from")],
    end: Annotated[date, Query(alias="to")],
    actor: HumanActorContext = Depends(security_human_actor),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    _require_super_admin(actor)
    try:
        return UsageWatchService(session).report(user_id=str(userId), start=start, end=end)
    except UsageDetailOff as exc:
        raise HTTPException(status_code=409, detail="Usage detail is not on for this person") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
