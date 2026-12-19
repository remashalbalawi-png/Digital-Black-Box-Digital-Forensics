from fastapi import APIRouter

from app.api.routes import (
    audit,
    auth,
    registration,
    collectors,
    cases,
    dashboard,
    detections,
    events,
    health,
    ingest,
    integrity,
    roles,
    sources,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(registration.router)
api_router.include_router(dashboard.router)
api_router.include_router(detections.router)
api_router.include_router(users.router)
api_router.include_router(roles.router)
api_router.include_router(audit.router)
api_router.include_router(collectors.router)
api_router.include_router(cases.router)
api_router.include_router(sources.router)
api_router.include_router(events.router)
api_router.include_router(integrity.router)
api_router.include_router(ingest.router)
