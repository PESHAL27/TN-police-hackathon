from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.database.session import get_db
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    AgentDefinitionResponse,
    AgentLogResponse,
    AgentStatusResponse,
)

router = APIRouter(prefix="/agents", tags=["Agents"])


@router.get("", response_model=List[AgentDefinitionResponse])
def list_agents() -> List[AgentDefinitionResponse]:
    return [AgentDefinitionResponse(**agent) for agent in SIX_AGENT_DEFINITIONS]


@router.get("/status", response_model=List[AgentStatusResponse])
def get_agents_status(db: Session = Depends(get_db)) -> List[AgentStatusResponse]:
    """
    Report actual stored standby/execution state for each of the 6 agents.
    Does not simulate AI execution.
    """
    repo = CyberPatrolRepository(db)
    logs = repo.list_agent_logs()
    latest_by_name = {}
    for log in logs:
        if log.agent_name not in latest_by_name:
            latest_by_name[log.agent_name] = log

    statuses: List[AgentStatusResponse] = []
    for agent in SIX_AGENT_DEFINITIONS:
        latest = latest_by_name.get(agent["name"])
        statuses.append(
            AgentStatusResponse(
                agent_id=agent["agent_id"],
                agent_name=agent["name"],
                status=latest.status if latest else "Idle",
                current_task=latest.current_task if latest else "Standby — LangGraph workflow not yet active",
                last_execution=latest.executed_at if latest else None,
                execution_mode=agent["execution_mode"],
            )
        )
    return statuses


@router.get("/logs", response_model=List[AgentLogResponse])
def list_agent_logs(
    agent_name: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[AgentLogResponse]:
    repo = CyberPatrolRepository(db)
    return repo.list_agent_logs(agent_name=agent_name)
