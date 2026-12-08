from fastapi import APIRouter

from app.api.v1 import (
    agents,
    classification_reporting,
    complaint_intelligence,
    complaints,
    intelligence,
    investigations,
    orchestrator,
    payment_intelligence,
    reports,
    system,
    threat_intelligence,
    website_investigation,
)

api_v1_router = APIRouter()
api_v1_router.include_router(system.router)
api_v1_router.include_router(complaints.router)
api_v1_router.include_router(investigations.router)
api_v1_router.include_router(intelligence.router)
api_v1_router.include_router(agents.router)
api_v1_router.include_router(complaint_intelligence.router)
api_v1_router.include_router(threat_intelligence.router)
api_v1_router.include_router(website_investigation.router)
api_v1_router.include_router(payment_intelligence.router)
api_v1_router.include_router(classification_reporting.router)
api_v1_router.include_router(orchestrator.router)
api_v1_router.include_router(reports.router)
