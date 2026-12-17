from fastapi import APIRouter
from app.api.v1.auth import router as auth_router
from app.api.v1.vms import router as vms_router
from app.api.v1.discovery import router as discovery_router
from app.api.v1.audit import router as audit_router
from app.api.v1.ssh import router as ssh_router
from app.api.v1.terminal import router as terminal_router
from app.api.v1.installation import router as installation_router
from app.api.v1.images import router as images_router
from app.api.v1.system import router as system_router

api_router = APIRouter(prefix="/v1")
api_router.include_router(auth_router, prefix="/auth", tags=["Authentication"])
api_router.include_router(vms_router)
api_router.include_router(discovery_router)
api_router.include_router(audit_router)
api_router.include_router(ssh_router, prefix="/vms", tags=["VM SSH"])
api_router.include_router(terminal_router, prefix="/vms", tags=["VM Terminal"])
api_router.include_router(installation_router)
api_router.include_router(images_router)
api_router.include_router(system_router)

