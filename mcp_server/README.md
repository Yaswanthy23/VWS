# VWS Read-Only MCP Server (`vws-mcp`, Phase MCP-02)

Independent Python Model Context Protocol (MCP) server providing **strictly read-only** access to VWS via the existing FastAPI REST API (`http://127.0.0.1:8000`).

## Architecture & Security Guarantees
- **No direct SQLite access**, **no direct `vmrun.exe` execution**, and **no filesystem/shell access**.
- **Per-caller Bearer token forwarding**: forwards the authenticated user's JWT Bearer token to FastAPI on every request. Never stores a shared administrator token.
- **Streamable HTTP (`127.0.0.1:8001/mcp`)**: wrapped with `BearerAuthMiddleware`, rejecting unauthenticated HTTP requests with `401 Unauthorized` before MCP dispatch.
- **Local `stdio` transport**: reads the caller's per-user token from the `VWS_MCP_TOKEN` environment variable (never hardcode or commit tokens).

## Pinned Dependencies (`requirements.txt`)
- `mcp==1.12.4`
- `httpx==0.28.1`
- `pydantic==2.10.4`
- `pydantic-settings==2.7.0`
- `uvicorn==0.34.0`

## Running Locally

### 1. Streamable HTTP (`127.0.0.1:8001`)
```powershell
cd C:\mini-cloud\mcp_server
.\.venv\Scripts\python.exe -m vws_mcp.server --transport streamable-http --host 127.0.0.1 --port 8001
```

### 2. Local `stdio` (Per-User Token)
Obtain a short-lived JWT from `POST http://127.0.0.1:8000/api/v1/auth/login` for your own VWS user account, pass it via environment variable `VWS_MCP_TOKEN` in your MCP client config (never commit it to `.env` or Git), and launch:
```powershell
$env:VWS_MCP_TOKEN = "<your-jwt>"
C:\mini-cloud\mcp_server\.venv\Scripts\python.exe -m vws_mcp.server --transport stdio
```

## Running Tests
```powershell
cd C:\mini-cloud\mcp_server
.\.venv\Scripts\python.exe -m pytest -q
```
