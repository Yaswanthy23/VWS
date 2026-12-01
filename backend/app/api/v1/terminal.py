from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, WebSocket, status
from app.api.deps import (
    get_terminal_service,
    get_client_ip,
    require_permission,
)
from app.core.auth_context import SessionAuthContext
from app.models.domain import TerminalTicketResponse
from app.services.terminal_service import TerminalService

router = APIRouter()


@router.post(
    "/{id}/terminal/ticket",
    response_model=TerminalTicketResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue a short-lived single-use ticket for a browser terminal WebSocket session",
)
async def create_terminal_ticket(
    id: int = Path(..., description="VM ID", ge=1),
    client_ip: str = Depends(get_client_ip),
    auth_ctx: SessionAuthContext = Depends(require_permission("terminal:ticket")),
    terminal_service: TerminalService = Depends(get_terminal_service),
):
    return await terminal_service.create_terminal_ticket(
        vm_id=id,
        user_id=str(auth_ctx.user.id),
        client_ip=client_ip,
        session_token_id=auth_ctx.session.token_id,
    )


@router.websocket("/{id}/terminal/ws")
async def terminal_websocket_endpoint(
    websocket: WebSocket,
    id: int = Path(..., description="VM ID", ge=1),
    ticket: str = Query(..., description="Single-use terminal ticket"),
    user_id: Optional[str] = Query(None, description="Optional user ID verification"),
    terminal_service: TerminalService = Depends(get_terminal_service),
):
    client_ip = websocket.client.host if websocket.client else "127.0.0.1"
    await terminal_service.handle_websocket_session(
        websocket=websocket,
        vm_id=id,
        ticket_str=ticket,
        user_id=user_id,
        client_ip=client_ip,
    )
