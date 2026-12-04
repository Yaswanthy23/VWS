from fastapi import Depends, Request, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmware_workstation import VMwareWorkstationDriver
from app.providers.base_ssh import BaseSSHProvider
from app.providers.asyncssh_provider import AsyncSSHProvider
from app.core.auth import AuthenticatedUser
from app.core.auth_context import SessionAuthContext, get_role_permissions
from app.core.exceptions import AuthenticationError
from app.core.logging import logger
from app.core.token_service import verify_access_token
from app.services.session_service import validate_session
from app.services.vm_service import VMService
from app.services.discovery_service import DiscoveryService
from app.services.credential_service import CredentialService
from app.services.terminal_service import TerminalService
from app.services.provisioning_service import VMProvisioningService
from app.services.image_service import ImageService

# Driver singleton instance for the app
_driver_instance: BaseHypervisorDriver | None = None
_ssh_provider_instance: BaseSSHProvider | None = None


async def get_current_session_user(
    request: Request,
    db: Session = Depends(get_db),
) -> SessionAuthContext:
    """
    Dedicated Stage 3 dependency for persistent SQLite-backed JWT session authentication.
    1. Extracts and verifies the HS256 JWT access token.
    2. Validates the persistent session record in SQLite (expiry, revocation).
    3. Resolves the active user record and authoritatively derives permissions from the current database state.
    4. Fails closed if the database is unavailable or the session is revoked.
    """
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = auth_header[7:].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token cannot be empty.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 1. Cryptographic JWT Verification (signature, algorithm, issuer, audience, exp, claims)
    try:
        payload = verify_access_token(token)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception as exc:
        logger.warning("Unexpected JWT decode failure: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or unparseable access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 2. Persistent SQLite Session Validation (revocation, expiry, active user check)
    jti = payload.get("jti")
    try:
        session, user = validate_session(db, jti)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception as exc:
        logger.error("Database error during session validation: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error during session validation.",
        )

    # 3. Derive permissions directly from live database user role
    permissions = get_role_permissions(user.role)

    return SessionAuthContext(
        user=user,
        session=session,
        token_claims=payload,
        permissions=permissions,
    )


def require_permission(permission: str):
    """
    Dependency factory verifying that the authenticated session user possesses
    the required permission.
    Returns SessionAuthContext if permitted, raises HTTP 403 if forbidden.
    """
    async def dependency(
        auth_ctx: SessionAuthContext = Depends(get_current_session_user),
    ) -> SessionAuthContext:
        if not auth_ctx.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: User '{auth_ctx.username}' lacks required permission '{permission}'.",
            )
        return auth_ctx
    return dependency


# Re-export get_current_user pointing to the session authenticator
get_current_user = get_current_session_user


def get_hypervisor_driver() -> BaseHypervisorDriver:
    global _driver_instance
    if _driver_instance is None:
        _driver_instance = VMwareWorkstationDriver()
    return _driver_instance


def set_hypervisor_driver(driver: BaseHypervisorDriver) -> None:
    """Used in testing to inject mock drivers."""
    global _driver_instance
    _driver_instance = driver


def get_ssh_provider() -> BaseSSHProvider:
    global _ssh_provider_instance
    if _ssh_provider_instance is None:
        _ssh_provider_instance = AsyncSSHProvider()
    return _ssh_provider_instance


def set_ssh_provider(provider: BaseSSHProvider | None) -> None:
    """Used in testing to inject mock SSH providers."""
    global _ssh_provider_instance
    _ssh_provider_instance = provider


def get_vm_service(
    driver: BaseHypervisorDriver = Depends(get_hypervisor_driver),
) -> VMService:
    return VMService(driver=driver)


def get_discovery_service(
    driver: BaseHypervisorDriver = Depends(get_hypervisor_driver),
) -> DiscoveryService:
    return DiscoveryService(driver=driver)


def get_provisioning_service(
    driver: BaseHypervisorDriver = Depends(get_hypervisor_driver),
) -> VMProvisioningService:
    return VMProvisioningService(driver=driver)


def get_credential_service(
    db: Session = Depends(get_db),
) -> CredentialService:
    return CredentialService(db=db)


def get_terminal_service(
    db: Session = Depends(get_db),
    ssh_provider: BaseSSHProvider = Depends(get_ssh_provider),
    driver: BaseHypervisorDriver = Depends(get_hypervisor_driver),
) -> TerminalService:
    return TerminalService(db=db, ssh_provider=ssh_provider, driver=driver)


def get_image_service(
    db: Session = Depends(get_db),
    driver: BaseHypervisorDriver = Depends(get_hypervisor_driver),
) -> ImageService:
    return ImageService(db=db, driver=driver)


def get_client_ip(request: Request) -> str:
    if request.client:
        return request.client.host
    return "127.0.0.1"
