/**
 * MiniCloud Authentication Abstraction
 *
 * Security Requirements:
 * - No hardcoded Bearer tokens, user IDs, or roles.
 * - No arbitrary client-supplied user/role spoofing headers (e.g., X-User-Id, X-User-Role).
 * - No persistence of tokens or secrets in browser localStorage or sessionStorage.
 * - Clean interface adaptable to OAuth2, OIDC, NextAuth, or session cookies.
 */

export interface UserInfo {
  id?: number | string;
  userId?: string;
  username: string;
  role?: string;
  roles?: string[];
  permissions: string[];
  isActive?: boolean;
}

/**
 * Checks whether a user has a specific permission.
 * Wildcard permission '*' grants access to all operations.
 * Relies strictly on backend-provided permissions without duplicating matrices.
 */
export function hasPermission(user: UserInfo | null | undefined, permission: string): boolean {
  if (!user || !user.permissions || !Array.isArray(user.permissions)) {
    return false;
  }
  if (user.permissions.includes("*")) {
    return true;
  }
  return user.permissions.includes(permission);
}

export interface AuthProvider {
  /**
   * Retrieves the current authentication bearer token, if available.
   */
  getToken(): Promise<string | null> | string | null;

  /**
   * Generates standard HTTP headers required for authenticated requests.
   * If no token is available, returns an empty headers object.
   */
  getAuthHeaders(): Promise<Record<string, string>> | Record<string, string>;

  /**
   * Returns whether a valid user session or token currently exists in memory.
   */
  isAuthenticated(): boolean;

  /**
   * Returns current user identity metadata if authenticated.
   */
  getUser(): UserInfo | null;

  /**
   * Sets in-memory session token and user info.
   */
  setSession?(token: string | null, user: UserInfo | null): void;

  /**
   * Clears in-memory session token and user info.
   */
  clearSession?(): void;

  /**
   * Subscribes to authentication state changes (in-memory only).
   */
  subscribe?(listener: (user: UserInfo | null) => void): () => void;

  /**
   * Subscribes to unauthorized 401 events.
   */
  onUnauthorized?(listener: () => void): () => void;
}

type SessionChangeListener = (user: UserInfo | null) => void;
type UnauthorizedListener = () => void;

/**
 * In-memory authentication provider.
 * Tokens and user info reside strictly in process memory; never stored in web storage.
 */
export class InMemoryAuthProvider implements AuthProvider {
  private token: string | null = null;
  private user: UserInfo | null = null;
  private listeners: Set<SessionChangeListener> = new Set();
  private unauthorizedListeners: Set<UnauthorizedListener> = new Set();

  constructor(initialToken: string | null = null, initialUser: UserInfo | null = null) {
    this.token = initialToken;
    this.user = initialUser;
  }

  public setSession(token: string | null, user: UserInfo | null = null): void {
    this.token = token;
    // Normalize role / roles and id / userId for unified consumption
    if (user) {
      const normalizedRole = user.role || (user.roles && user.roles[0]) || "viewer";
      const normalizedRoles = user.roles || (user.role ? [user.role] : ["viewer"]);
      const normalizedId = user.id ?? user.userId ?? 0;
      this.user = {
        ...user,
        id: normalizedId,
        userId: String(normalizedId),
        role: normalizedRole,
        roles: normalizedRoles,
      };
    } else {
      this.user = null;
    }
    this.notifyListeners();
  }

  public clearSession(): void {
    this.token = null;
    this.user = null;
    this.notifyListeners();
  }

  public getToken(): string | null {
    return this.token;
  }

  public getAuthHeaders(): Record<string, string> {
    if (this.token) {
      return {
        Authorization: `Bearer ${this.token}`,
      };
    }
    return {};
  }

  public isAuthenticated(): boolean {
    return this.token !== null;
  }

  public getUser(): UserInfo | null {
    return this.user;
  }

  public subscribe(listener: SessionChangeListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public onUnauthorized(listener: UnauthorizedListener): () => void {
    this.unauthorizedListeners.add(listener);
    return () => {
      this.unauthorizedListeners.delete(listener);
    };
  }

  public notifyUnauthorized(): void {
    this.clearSession();
    this.unauthorizedListeners.forEach((listener) => {
      try {
        listener();
      } catch {
        // Suppress listener failure
      }
    });
  }

  private notifyListeners(): void {
    this.listeners.forEach((listener) => {
      try {
        listener(this.user);
      } catch {
        // Suppress listener failure
      }
    });
  }
}

// Global active auth provider instance (defaults to an in-memory provider)
let activeAuthProvider: AuthProvider = new InMemoryAuthProvider();

export function getAuthProvider(): AuthProvider {
  return activeAuthProvider;
}

export function setAuthProvider(provider: AuthProvider): void {
  activeAuthProvider = provider;
}
