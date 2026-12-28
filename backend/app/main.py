from contextlib import asynccontextmanager
from urllib.parse import urlencode
from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.v1.router import api_router
from app.core.config import settings
from app.models.domain import DCRRegisterRequest, DCRRegisterResponse
from app.services.mcp_oauth_service import (
    MCP_OAUTH_SCOPE,
    get_registered_client,
    register_dynamic_client,
    resolve_mcp_resource,
    resolve_oauth_issuer,
    validate_client_redirect_uri,
    validate_code_challenge,
    validate_resource_parameter,
)
from app.core.database import init_db
from app.core.exceptions import (
    NotFoundError,
    ConflictError,
    ValidationError,
    SecurityValidationError,
    PathNotAllowedError,
    VMNotFoundError,
    VMAlreadyRegisteredError,
    HypervisorExecutionError,
    VMOperationTimeoutError,
    HypervisorNotFoundError,
    InvalidVMXError,
    VMOperationInProgressError,
    ConfirmationRequiredError,
    VMAlreadyRunningError,
    VMNotRunningError,
    OwnershipProtectionError,
)
from app.core.logging import setup_logging, logger


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    setup_logging(
        debug=settings.DEBUG,
        log_file=settings.LOG_FILE_PATH,
        max_bytes=settings.LOG_MAX_BYTES,
        backup_count=settings.LOG_BACKUP_COUNT,
    )
    logger.info("Initializing MiniCloud Remote VM Console backend...")
    init_db()
    logger.info("Database initialized. Allowed VM directories: %s", settings.ALLOWED_VM_DIRECTORIES)

    # Bootstrap initial admin if credentials are provided in settings
    if settings.INITIAL_ADMIN_USERNAME and settings.INITIAL_ADMIN_PASSWORD:
        from app.core.database import SessionLocal
        from app.core.bootstrap import bootstrap_initial_admin
        with SessionLocal() as db:
            bootstrap_initial_admin(
                db,
                username=settings.INITIAL_ADMIN_USERNAME,
                password=settings.INITIAL_ADMIN_PASSWORD,
                require_credentials=False,
            )

    # P5.5 / P6.3.8 / P7.2: Initialize installation orchestrator & image builder safely.
    # Missing VMware must not crash the FastAPI app; VM operations will return 503 until configured.
    from app.services.worker_runtime import (
        initialize_worker_runtime,
        recover_worker_runtime,
        shutdown_worker_runtime,
    )

    try:
        initialize_worker_runtime()
        await recover_worker_runtime()
        logger.info("Installation orchestrator & image builder initialized.")
    except HypervisorNotFoundError as exc:
        logger.warning(
            "VMware Workstation not available at startup (%s). "
            "VMware-dependent background workers were not started; VM operations are disabled.",
            exc.message,
        )

    if not (settings.ENCRYPTION_KEY or "").strip():
        logger.warning("ENCRYPTION_KEY is not configured; SSH credential operations will fail until configured.")
    if not (settings.AUTH_SECRET_KEY or "").strip():
        logger.warning("AUTH_SECRET_KEY is not configured; user login/JWT issuance will fail until configured.")
    if settings.DEBUG:
        logger.warning("DEBUG mode is enabled; set DEBUG=false in backend/.env for production deployments.")
    if settings.INITIAL_ADMIN_PASSWORD == "AdminPassword2026!":
        logger.warning("Default INITIAL_ADMIN_PASSWORD detected in configuration; rotate and clear after initial bootstrap.")

    from app.services.retention_scheduler import retention_scheduler

    if settings.RETENTION_ENABLED:
        await retention_scheduler.start()
    else:
        logger.info("[retention] Periodic database retention is disabled via RETENTION_ENABLED=false.")

    yield

    # Shutdown
    await retention_scheduler.stop()
    logger.info("Shutting down MiniCloud backend. Cancelling installation & image build tasks...")
    await shutdown_worker_runtime()
    logger.info("Closing active terminal sessions...")
    from app.core.terminal_registry import terminal_registry
    await terminal_registry.close_all()
    logger.info("MiniCloud backend shutdown complete.")


app = FastAPI(
    title="MiniCloud - Remote VM Management Console",
    description="FastAPI Backend for VMware Workstation VM lifecycle management",
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
    openapi_url="/openapi.json" if settings.DEBUG else None,
)

# CORS configuration (explicit origins only — never wildcard with credentials)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global Exception Handlers
@app.exception_handler(NotFoundError)
async def not_found_handler(request: Request, exc: NotFoundError):
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"error": exc.__class__.__name__, "message": exc.message, "details": exc.details},
    )


@app.exception_handler(ConflictError)
async def conflict_handler(request: Request, exc: ConflictError):
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"error": exc.__class__.__name__, "message": exc.message, "details": exc.details},
    )


@app.exception_handler(ValidationError)
async def validation_handler(request: Request, exc: ValidationError):
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"error": exc.__class__.__name__, "message": exc.message, "details": exc.details},
    )


@app.exception_handler(PathNotAllowedError)
async def path_not_allowed_handler(request: Request, exc: PathNotAllowedError):
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"error": "PathNotAllowed", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(SecurityValidationError)
async def security_validation_handler(request: Request, exc: SecurityValidationError):
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"error": "SecurityValidationError", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(VMNotFoundError)
async def vm_not_found_handler(request: Request, exc: VMNotFoundError):
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"error": "VMNotFound", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(VMAlreadyRegisteredError)
async def vm_already_registered_handler(request: Request, exc: VMAlreadyRegisteredError):
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"error": "VMAlreadyRegistered", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(VMOperationInProgressError)
async def vm_in_progress_handler(request: Request, exc: VMOperationInProgressError):
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"error": "VMOperationInProgress", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(OwnershipProtectionError)
async def ownership_protection_handler(request: Request, exc: OwnershipProtectionError):
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"error": "OwnershipProtectionError", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(ConfirmationRequiredError)
async def confirmation_required_handler(request: Request, exc: ConfirmationRequiredError):
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"error": "ConfirmationRequired", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(VMAlreadyRunningError)
async def vm_already_running_handler(request: Request, exc: VMAlreadyRunningError):
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"error": "VMAlreadyRunning", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(VMNotRunningError)
async def vm_not_running_handler(request: Request, exc: VMNotRunningError):
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"error": "VMNotRunning", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(VMOperationTimeoutError)
async def vm_timeout_handler(request: Request, exc: VMOperationTimeoutError):
    return JSONResponse(
        status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        content={"error": "VMOperationTimeout", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(HypervisorNotFoundError)
async def hypervisor_not_found_handler(request: Request, exc: HypervisorNotFoundError):
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"error": "HypervisorNotFound", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(HypervisorExecutionError)
async def hypervisor_execution_handler(request: Request, exc: HypervisorExecutionError):
    return JSONResponse(
        status_code=status.HTTP_502_BAD_GATEWAY,
        content={"error": "HypervisorExecutionError", "message": exc.message, "details": exc.details},
    )


@app.exception_handler(InvalidVMXError)
async def invalid_vmx_handler(request: Request, exc: InvalidVMXError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"error": "InvalidVMXFile", "message": exc.message, "details": exc.details},
    )


# Mount API routers
app.include_router(api_router, prefix="/api")


@app.get("/health", tags=["Health"])
async def health_check():
    return {"status": "ok", "app": "mini-cloud-backend", "version": "0.1.0"}


@app.get("/.well-known/oauth-protected-resource", tags=["OAuth Metadata"])
async def oauth_protected_resource_metadata(request: Request):
    issuer = resolve_oauth_issuer(request)
    resource = resolve_mcp_resource(request)
    return {
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [MCP_OAUTH_SCOPE],
    }


@app.get("/.well-known/oauth-authorization-server", tags=["OAuth Metadata"])
async def oauth_authorization_server_metadata(request: Request):
    issuer = resolve_oauth_issuer(request)
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/api/v1/auth/mcp/token",
        "registration_endpoint": f"{issuer}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [MCP_OAUTH_SCOPE],
    }


@app.post("/oauth/register", response_model=DCRRegisterResponse, status_code=status.HTTP_201_CREATED, tags=["OAuth DCR"])
async def oauth_dynamic_client_register(
    request: Request,
    body: DCRRegisterRequest,
    db: Session = Depends(get_db),
):
    """RFC 7591 Dynamic Client Registration for public Antigravity PKCE clients."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    return register_dynamic_client(db=db, req=body, client_ip=client_ip)


@app.get("/oauth/authorize", tags=["OAuth Authorization"])
async def oauth_authorize_redirect(
    request: Request,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    resource: str | None = None,
    scope: str = MCP_OAUTH_SCOPE,
    db: Session = Depends(get_db),
):
    """Standard OAuth 2.1 GET authorization endpoint redirecting to /mcp-authorize consent UI."""
    if response_type != "code":
        return JSONResponse(status_code=400, content={"error": "unsupported_response_type", "message": "response_type must be 'code'."})
    if code_challenge_method != "S256":
        return JSONResponse(status_code=400, content={"error": "invalid_request", "message": "code_challenge_method must be 'S256'."})
    if not state or len(state) < 8 or len(state) > 256:
        return JSONResponse(status_code=400, content={"error": "invalid_request", "message": "state must be 8..256 characters."})
    clean_scope = (scope or MCP_OAUTH_SCOPE).strip()
    if clean_scope != MCP_OAUTH_SCOPE:
        return JSONResponse(status_code=400, content={"error": "invalid_scope", "message": f"Only scope '{MCP_OAUTH_SCOPE}' is permitted."})

    client = get_registered_client(db, client_id)
    validated_redirect = validate_client_redirect_uri(client, redirect_uri)
    validated_challenge = validate_code_challenge(code_challenge)
    validated_resource = validate_resource_parameter(resource, resolve_mcp_resource(request))

    params = {
        "client_id": client.client_id,
        "redirect_uri": validated_redirect,
        "code_challenge": validated_challenge,
        "code_challenge_method": "S256",
        "state": state,
        "scope": clean_scope,
    }
    if validated_resource:
        params["resource"] = validated_resource

    return RedirectResponse(url=f"/mcp-authorize?{urlencode(params)}", status_code=status.HTTP_302_FOUND)
