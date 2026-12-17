class MiniCloudException(Exception):
    """Base exception for all mini-cloud application errors."""
    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}


class NotFoundError(MiniCloudException):
    """Raised when a requested resource is not found."""
    pass


class ConflictError(MiniCloudException):
    """Raised when an operation conflicts with the current state of a resource."""
    pass


class ValidationError(MiniCloudException):
    """Raised when input validation fails."""
    pass


class AuthenticationError(MiniCloudException):
    """Raised when authentication credentials are missing or invalid."""
    pass


class AuthorizationError(MiniCloudException):
    """Raised when an authenticated user lacks permission for an action."""
    pass


class OwnershipProtectionError(AuthorizationError):
    """Raised when an operation is blocked because a VM is not VWS_MANAGED."""
    pass



class SecurityValidationError(ValidationError):
    """Raised when an input or path fails security validation."""
    pass


class PathNotAllowedError(SecurityValidationError):
    """Raised when a VM path is outside the explicitly allowed directories."""
    pass


class VMNotFoundError(NotFoundError):
    """Raised when a requested VM is not found in the database or filesystem."""
    pass


class VMAlreadyRegisteredError(ConflictError):
    """Raised when trying to register a VM that is already tracked in the database."""
    pass


class HypervisorNotFoundError(MiniCloudException):
    """Raised when vmrun or hypervisor CLI cannot be located."""
    pass


class HypervisorExecutionError(MiniCloudException):
    """Raised when vmrun execution fails or returns an error."""
    pass


class VMOperationTimeoutError(HypervisorExecutionError):
    """Raised when a VM lifecycle command exceeds its configured timeout."""
    pass


class InvalidVMXError(MiniCloudException):
    """Raised when a .vmx file is malformed, missing, or cannot be parsed."""
    pass


class VMAlreadyRunningError(HypervisorExecutionError):
    """Raised when attempting to start an already running VM."""
    pass


class VMNotRunningError(HypervisorExecutionError):
    """Raised when attempting a power-off/reset/suspend on a VM that is not running."""
    pass


class MigrationError(MiniCloudException):
    """Raised when a database schema migration encounters an irreconcilable data conflict."""
    pass


class VMOperationInProgressError(MiniCloudException):
    """Raised when another lifecycle operation is already running on the same VM."""
    pass


class ConfirmationRequiredError(SecurityValidationError):
    """Raised when a hard/destructive lifecycle operation lacks explicit confirmation."""
    pass


class ConfigurationError(MiniCloudException):
    """Raised when an application configuration or bootstrap prerequisite is invalid or missing."""
    pass

