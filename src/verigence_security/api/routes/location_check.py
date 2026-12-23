"""Registered-location check per person (product owner, 23 Dec 2026): SuperAdmin only."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from verigence_security.api.platform_dependencies import platform_session
from verigence_security.api.v2_human_dependencies import security_human_actor
from verigence_security.core.errors import security_error
from verigence_security.services.location_check import LocationCheckService
from verigence_security.services.v2_human_actor import HumanActorContext

router = APIRouter(prefix="/security/v1/admin/location-check/users/{userId}", tags=["Location check"])


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class LocationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=2, max_length=80, pattern=r"\S.*\S")
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    radiusM: int = Field(default=500, ge=100, le=50000)


def _super_admin(actor: HumanActorContext = Depends(security_human_actor)) -> HumanActorContext:
    if not actor.is_super_admin:
        raise security_error("PERMISSION_DENIED")
    return actor


@router.get("")
def view(
    userId: UUID,
    actor: HumanActorContext = Depends(_super_admin),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    return LocationCheckService(session).view(str(userId))


@router.put("")
def set_person(
    userId: UUID,
    body: CheckIn,
    request: Request,
    actor: HumanActorContext = Depends(_super_admin),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    service = LocationCheckService(session)
    try:
        service.set_person(user_id=str(userId), enabled=body.enabled, actor_user_id=actor.user_id,
                           correlation_id=request.state.correlation_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return service.view(str(userId))


@router.post("/locations", status_code=201)
def add_location(
    userId: UUID,
    body: LocationIn,
    request: Request,
    actor: HumanActorContext = Depends(_super_admin),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    service = LocationCheckService(session)
    try:
        service.add_location(user_id=str(userId), label=body.label, latitude=body.latitude,
                             longitude=body.longitude, radius_m=body.radiusM, actor_user_id=actor.user_id,
                             correlation_id=request.state.correlation_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return service.view(str(userId))


@router.delete("/locations/{locationId}")
def remove_location(
    userId: UUID,
    locationId: UUID,
    request: Request,
    actor: HumanActorContext = Depends(_super_admin),
    session: Session = Depends(platform_session),
) -> dict[str, Any]:
    service = LocationCheckService(session)
    try:
        service.remove_location(user_id=str(userId), location_id=str(locationId), actor_user_id=actor.user_id,
                                correlation_id=request.state.correlation_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return service.view(str(userId))
