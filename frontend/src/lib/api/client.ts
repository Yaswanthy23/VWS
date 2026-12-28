/**
 * MiniCloud Typed API Client
 *
 * Provides end-to-end typed HTTP communication with the MiniCloud FastAPI backend.
 * Integrates with AuthProvider for bearer authentication without localStorage persistence.
 */

import { getAuthProvider, InMemoryAuthProvider } from "../auth";
import type {
  AuditLogResponse,
  DiscoveryResponse,
  HealthResponse,
  LoginRequest,
  LoginResponse,
  LogoutResponse,
  MCPAuthorizeRequest,
  MCPAuthorizeResponse,
  OAuthClientInfoResponse,
  MachineImageListResponse,
  MachineImageResponse,
  PowerActionRequest,
  RegisterVMRequest,
  SSHTestConnectionRequest,
  SSHTestConnectionResponse,
  StartVMRequest,
  StopVMRequest,
  SuspendVMRequest,
  HardResetRequest,
  TerminalTicketResponse,
  UserInfoResponse,
  VMCredentialCreateRequest,
  VMCredentialDeleteResponse,
  VMCredentialResponse,
  VMResponse,
  HostResourceInfoResponse,
  HostInventoryResponse,
  ProvisionVMRequest,
  ProvisionVMResponse,
  ReadinessReportResponse,
  UpdateVMHardwareRequest,
  VMOwnershipUpdateRequest,
  VMInstallationDetailResponse,
} from "../../types/api";

export class ApiError extends Error {
  public readonly status: number;
  public readonly errorCode?: string;
  public readonly details?: Record<string, unknown> | null;
  public readonly isNetworkError: boolean;

  constructor(params: {
    message: string;
    status: number;
    errorCode?: string;
    details?: Record<string, unknown> | null;
    isNetworkError?: boolean;
  }) {
    super(params.message);
    this.name = "ApiError";
    this.status = params.status;
    this.errorCode = params.errorCode;
    this.details = params.details;
    this.isNetworkError = params.isNetworkError ?? false;
    Object.setPrototypeOf(this, ApiError.prototype);
  }
}

export interface ApiClientConfig {
  baseUrl?: string;
  wsBaseUrl?: string;
  fetchFn?: typeof fetch;
}

export class ApiClient {
  private readonly _configuredBaseUrl?: string;
  private readonly _configuredWsBaseUrl?: string;
  private readonly fetchFn: typeof fetch;

  constructor(config: ApiClientConfig = {}) {
    this._configuredBaseUrl = config.baseUrl;
    this._configuredWsBaseUrl = config.wsBaseUrl;
    this.fetchFn = config.fetchFn || (typeof window !== "undefined" ? window.fetch.bind(window) : fetch);
  }

  public get baseUrl(): string {
    if (this._configuredBaseUrl !== undefined) {
      return this._configuredBaseUrl.replace(/\/+$/, "");
    }
    const envUrl = process.env.NEXT_PUBLIC_API_URL?.trim();
    const isBrowser = typeof window !== "undefined" && Boolean(window.location?.hostname);
    const host = isBrowser ? window.location.hostname : "";
    const isLoopbackBrowser = host === "localhost" || host === "127.0.0.1" || host === "::1";
    const isLoopbackEnv = Boolean(envUrl && /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(envUrl));

    if (envUrl && !(isBrowser && !isLoopbackBrowser && isLoopbackEnv)) {
      if (envUrl === "/" || envUrl.toLowerCase() === "same-origin") {
        return "";
      }
      return envUrl.replace(/\/+$/, "");
    }
    if (isBrowser) {
      const proto = window.location.protocol || "http:";
      if (window.location.port === "3000") {
        return `${proto}//${host}:8000`;
      }
      return window.location.origin.replace(/\/+$/, "");
    }
    return "http://127.0.0.1:8000";
  }

  public get wsBaseUrl(): string {
    if (this._configuredWsBaseUrl !== undefined) {
      return this._configuredWsBaseUrl.replace(/\/+$/, "");
    }
    const envWsUrl = process.env.NEXT_PUBLIC_WS_URL?.trim();
    const isBrowser = typeof window !== "undefined" && Boolean(window.location?.hostname);
    const host = isBrowser ? window.location.hostname : "";
    const isLoopbackBrowser = host === "localhost" || host === "127.0.0.1" || host === "::1";
    const isLoopbackWsEnv = Boolean(envWsUrl && /^wss?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(envWsUrl));

    if (envWsUrl && !(isBrowser && !isLoopbackBrowser && isLoopbackWsEnv)) {
      return envWsUrl.replace(/\/+$/, "");
    }
    const resolvedBase = this.baseUrl;
    if (resolvedBase) {
      return resolvedBase.replace(/^http/, "ws");
    }
    if (typeof window !== "undefined" && window.location?.origin) {
      return window.location.origin.replace(/^http/, "ws").replace(/\/+$/, "");
    }
    return "ws://127.0.0.1:8000";
  }

  private async request<T>(
    endpoint: string,
    options: RequestInit = {}
  ): Promise<T> {
    const url = `${this.baseUrl}${endpoint.startsWith("/") ? endpoint : `/${endpoint}`}`;

    const authHeaders = await getAuthProvider().getAuthHeaders();
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...authHeaders,
      ...((options.headers as Record<string, string>) || {}),
    };

    if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }

    let response: Response;
    try {
      response = await this.fetchFn(url, {
        credentials: "include",
        ...options,
        headers,
      });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Network request failed";
      throw new ApiError({
        message: `Failed to connect to backend server at ${this.baseUrl}: ${message}`,
        status: 0,
        isNetworkError: true,
      });
    }

    if (response.status === 204) {
      return undefined as unknown as T;
    }

    let data: unknown;
    const contentType = response.headers.get("content-type");
    if (contentType && contentType.includes("application/json")) {
      try {
        data = await response.json();
      } catch {
        data = null;
      }
    } else {
      const text = await response.text();
      data = { message: text };
    }

    if (!response.ok) {
      let errorMessage = `HTTP Error ${response.status}: ${response.statusText}`;
      let errorCode: string | undefined = undefined;
      let details: Record<string, unknown> | null = null;

      if (data && typeof data === "object") {
        const errorPayload = data as {
          error?: string;
          message?: string;
          detail?: string | Array<{ loc?: (string | number)[]; msg: string }>;
          details?: Record<string, unknown>;
        };

        errorCode = errorPayload.error;
        if (typeof errorPayload.message === "string") {
          errorMessage = errorPayload.message;
        } else if (typeof errorPayload.detail === "string") {
          errorMessage = errorPayload.detail;
        } else if (Array.isArray(errorPayload.detail) && errorPayload.detail.length > 0) {
          errorMessage = errorPayload.detail.map((d) => d.msg).join(", ");
        }
        details = errorPayload.details || null;
      }

      if (
        response.status === 401 &&
        !endpoint.includes("/auth/login") &&
        !endpoint.includes("/auth/session")
      ) {
        const provider = getAuthProvider();
        if (provider instanceof InMemoryAuthProvider) {
          provider.notifyUnauthorized();
        }
      }

      throw new ApiError({
        message: errorMessage,
        status: response.status,
        errorCode,
        details,
      });
    }

    return data as T;
  }

  // ==========================================
  // Authentication & Session API (F5.1)
  // ==========================================
  public readonly auth = {
    login: async (req: LoginRequest): Promise<LoginResponse> => {
      return this.request<LoginResponse>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify(req),
      });
    },

    getMe: async (): Promise<UserInfoResponse> => {
      return this.request<UserInfoResponse>("/api/v1/auth/me", {
        method: "GET",
      });
    },

    restoreSession: async (): Promise<LoginResponse> => {
      return this.request<LoginResponse>("/api/v1/auth/session", {
        method: "GET",
      });
    },

    logout: async (): Promise<LogoutResponse> => {
      return this.request<LogoutResponse>("/api/v1/auth/logout", {
        method: "POST",
      });
    },

    mcpAuthorize: async (payload: MCPAuthorizeRequest): Promise<MCPAuthorizeResponse> => {
      return this.request<MCPAuthorizeResponse>("/api/v1/auth/mcp/authorize", {
        method: "POST",
        headers: {
          "X-Requested-With": "XMLHttpRequest",
        },
        body: JSON.stringify(payload),
      });
    },

    getMcpClientInfo: async (clientId: string): Promise<OAuthClientInfoResponse> => {
      return this.request<OAuthClientInfoResponse>(
        `/api/v1/auth/mcp/client-info?client_id=${encodeURIComponent(clientId)}`,
        { method: "GET" }
      );
    },
  };

  // ==========================================
  // Health API
  // ==========================================
  public readonly health = {
    check: async (): Promise<HealthResponse> => {
      return this.request<HealthResponse>("/health", { method: "GET" });
    },
  };

  // ==========================================
  // Discovery API
  // ==========================================
  public readonly discovery = {
    scan: async (maxDepth: number = 5): Promise<DiscoveryResponse> => {
      return this.request<DiscoveryResponse>(
        `/api/v1/discovery/scan?max_depth=${encodeURIComponent(maxDepth)}`,
        { method: "GET" }
      );
    },
  };

  // ==========================================
  // Virtual Machines Lifecycle API
  // ==========================================
  public readonly vms = {
    list: async (sync: boolean = true): Promise<VMResponse[]> => {
      return this.request<VMResponse[]>(
        `/api/v1/vms?sync=${encodeURIComponent(sync)}`,
        { method: "GET" }
      );
    },

    register: async (payload: RegisterVMRequest): Promise<VMResponse> => {
      return this.request<VMResponse>("/api/v1/vms/register", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    },

    getProvisionHostInfo: async (): Promise<HostResourceInfoResponse> => {
      return this.request<HostResourceInfoResponse>(
        "/api/v1/vms/provision/host-info",
        { method: "GET" }
      );
    },

    provision: async (payload: ProvisionVMRequest): Promise<ProvisionVMResponse> => {
      return this.request<ProvisionVMResponse>("/api/v1/vms/provision", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    },

    get: async (vmId: number, sync: boolean = true): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}?sync=${encodeURIComponent(sync)}`,
        { method: "GET" }
      );
    },

    start: async (vmId: number, req: StartVMRequest = {}): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/start`,
        {
          method: "POST",
          body: JSON.stringify(req),
        }
      );
    },

    stop: async (vmId: number, req: StopVMRequest = {}): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/stop`,
        {
          method: "POST",
          body: JSON.stringify(req),
        }
      );
    },

    restart: async (vmId: number): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/restart`,
        {
          method: "POST",
          body: JSON.stringify({}),
        }
      );
    },

    reset: async (vmId: number, req: HardResetRequest = {}): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/reset`,
        {
          method: "POST",
          body: JSON.stringify(req),
        }
      );
    },

    suspend: async (vmId: number, req: SuspendVMRequest = {}): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/suspend`,
        {
          method: "POST",
          body: JSON.stringify(req),
        }
      );
    },

    getStatus: async (vmId: number): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/status`,
        { method: "GET" }
      );
    },

    power: async (vmId: number, req: PowerActionRequest): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/power`,
        {
          method: "POST",
          body: JSON.stringify(req),
        }
      );
    },

    updateHardware: async (
      vmId: number,
      payload: UpdateVMHardwareRequest
    ): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/hardware`,
        {
          method: "PATCH",
          body: JSON.stringify(payload),
        }
      );
    },

    unregister: async (vmId: number, deleteFiles: boolean = false): Promise<void> => {
      return this.request<void>(
        `/api/v1/vms/${encodeURIComponent(vmId)}?delete_files=${encodeURIComponent(deleteFiles)}`,
        { method: "DELETE" }
      );
    },

    updateOwnership: async (
      vmId: number,
      payload: VMOwnershipUpdateRequest
    ): Promise<VMResponse> => {
      return this.request<VMResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/ownership`,
        {
          method: "PATCH",
          body: JSON.stringify(payload),
        }
      );
    },
  };

  // ==========================================
  // SSH Credentials & Connectivity API
  // ==========================================
  public readonly ssh = {
    getCredentials: async (vmId: number): Promise<VMCredentialResponse> => {
      return this.request<VMCredentialResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/ssh/credentials`,
        { method: "GET" }
      );
    },

    saveCredentials: async (
      vmId: number,
      payload: VMCredentialCreateRequest
    ): Promise<VMCredentialResponse> => {
      return this.request<VMCredentialResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/ssh/credentials`,
        {
          method: "POST",
          body: JSON.stringify(payload),
        }
      );
    },

    deleteCredentials: async (vmId: number): Promise<VMCredentialDeleteResponse> => {
      return this.request<VMCredentialDeleteResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/ssh/credentials`,
        { method: "DELETE" }
      );
    },

    testConnection: async (
      vmId: number,
      payload?: SSHTestConnectionRequest
    ): Promise<SSHTestConnectionResponse> => {
      return this.request<SSHTestConnectionResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/ssh/test`,
        {
          method: "POST",
          body: JSON.stringify(payload || {}),
        }
      );
    },

    trustHostKey: async (
      vmId: number
    ): Promise<{ success: boolean; message: string; host: string; fingerprint: string }> => {
      return this.request<{ success: boolean; message: string; host: string; fingerprint: string }>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/ssh/trust-host-key`,
        { method: "POST" }
      );
    },
  };

  // ==========================================
  // Terminal Tickets & WebSocket API
  // ==========================================
  public readonly terminal = {
    /**
     * Issues a single-use short-lived terminal ticket for WebSocket authentication.
     * Note: Ticket is single-use, expires in configured TTL (default 60s),
     * and MUST be kept in-memory only (never stored in web storage).
     */
    createTicket: async (vmId: number): Promise<TerminalTicketResponse> => {
      return this.request<TerminalTicketResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/terminal/ticket`,
        { method: "POST" }
      );
    },

    /**
     * Constructs the WebSocket endpoint URL with the ticket query parameter.
     *
     * Architectural Limitation Note:
     * The FastAPI backend endpoint (/api/v1/vms/{id}/terminal/ws) requires the ticket
     * as an HTTP query parameter during the initial WebSocket upgrade handshake:
     * `ws://127.0.0.1:8000/api/v1/vms/{id}/terminal/ws?ticket={ticket}`.
     * It does not currently accept the ticket inside an initial data frame payload.
     * Clients must discard the ticket immediately after connection establishment.
     */
    getWebSocketUrl: (vmId: number, ticket: string): string => {
      const base = this.wsBaseUrl;
      const cleanTicket = encodeURIComponent(ticket.trim());
      return `${base}/api/v1/vms/${encodeURIComponent(vmId)}/terminal/ws?ticket=${cleanTicket}`;
    },
  };

  // ==========================================
  // Installation Orchestrator API (P5.5)
  // ==========================================
  public readonly installation = {
    get: async (vmId: number): Promise<VMInstallationDetailResponse> => {
      return this.request<VMInstallationDetailResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/installation`,
        { method: "GET" }
      );
    },

    retry: async (vmId: number): Promise<VMInstallationDetailResponse> => {
      return this.request<VMInstallationDetailResponse>(
        `/api/v1/vms/${encodeURIComponent(vmId)}/installation/retry`,
        { method: "POST" }
      );
    },
  };

  // ==========================================
  // Machine Images API (P6.4-C)
  // ==========================================
  public readonly images = {
    list: async (): Promise<MachineImageListResponse> => {
      return this.request<MachineImageListResponse>("/api/v1/images", {
        method: "GET",
      });
    },

    get: async (imageId: number): Promise<MachineImageResponse> => {
      return this.request<MachineImageResponse>(
        `/api/v1/images/${encodeURIComponent(imageId)}`,
        { method: "GET" }
      );
    },
  };

  // ==========================================
  // System Host Discovery & Readiness (P7.2)
  // ==========================================
  public readonly system = {
    getHostInventory: async (): Promise<HostInventoryResponse> => {
      return this.request<HostInventoryResponse>("/api/v1/system/host-inventory", {
        method: "GET",
      });
    },

    getReadiness: async (): Promise<ReadinessReportResponse> => {
      return this.request<ReadinessReportResponse>("/api/v1/system/readiness", {
        method: "GET",
      });
    },
  };

  // ==========================================
  // Immutable Audit Logs API
  // ==========================================
  public readonly audit = {
    getLogs: async (limit: number = 50): Promise<AuditLogResponse[]> => {
      return this.request<AuditLogResponse[]>(
        `/api/v1/audit/logs?limit=${encodeURIComponent(limit)}`,
        { method: "GET" }
      );
    },
  };
}

// Global default API client instance
export const apiClient = new ApiClient();
