"use client";

import React, {
  createContext,
  useContext,
  useEffect,
  useState,
  useCallback,
  useMemo,
} from "react";
import {
  getAuthProvider,
  hasPermission as checkPermission,
  InMemoryAuthProvider,
  type UserInfo,
} from "./auth";
import { apiClient, ApiError } from "./api/client";
import type { LoginRequest, LoginResponse } from "../types/api";

export interface AuthContextType {
  user: UserInfo | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  isBootstrapping: boolean;
  error: string | null;
  login: (credentials: LoginRequest) => Promise<LoginResponse>;
  logout: () => Promise<void>;
  hasPermission: (permission: string) => boolean;
  clearError: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const provider = getAuthProvider();
  const [user, setUser] = useState<UserInfo | null>(provider.getUser());
  const [token, setToken] = useState<string | null>(
    typeof provider.getToken === "function"
      ? (provider.getToken() as string | null)
      : null
  );
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isBootstrapping, setIsBootstrapping] = useState<boolean>(
    !provider.isAuthenticated()
  );
  const [error, setError] = useState<string | null>(null);

  // Restore in-memory session from HttpOnly cookie on initial mount / page refresh
  useEffect(() => {
    if (provider.isAuthenticated()) {
      setIsBootstrapping(false);
      return;
    }
    let cancelled = false;
    apiClient.auth
      .restoreSession()
      .then((response) => {
        if (cancelled) return;
        if (typeof provider.setSession === "function") {
          provider.setSession(response.access_token, response.user);
        }
        setUser(response.user);
        setToken(response.access_token);
      })
      .catch(() => {
        // No active HttpOnly session cookie — user remains unauthenticated
      })
      .finally(() => {
        if (!cancelled) {
          setIsBootstrapping(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [provider]);

  // Synchronize state with provider's in-memory changes
  useEffect(() => {
    if (provider instanceof InMemoryAuthProvider) {
      const unsubscribe = provider.subscribe((updatedUser) => {
        setUser(updatedUser);
        setToken(provider.getToken());
      });

      const unsubUnauthorized = provider.onUnauthorized(() => {
        setUser(null);
        setToken(null);
        setError("Your session has expired or is invalid. Please log in again.");
      });

      return () => {
        unsubscribe();
        unsubUnauthorized();
      };
    }
    return undefined;
  }, [provider]);

  const login = useCallback(
    async (credentials: LoginRequest): Promise<LoginResponse> => {
      setIsLoading(true);
      setError(null);
      try {
        const response = await apiClient.auth.login(credentials);
        if (typeof provider.setSession === "function") {
          provider.setSession(response.access_token, response.user);
        }
        setUser(response.user);
        setToken(response.access_token);
        return response;
      } catch (err: unknown) {
        let msg = "Authentication failed. Please check your credentials.";
        if (err instanceof ApiError) {
          msg = err.message;
        } else if (err instanceof Error) {
          msg = err.message;
        }
        setError(msg);
        throw err;
      } finally {
        setIsLoading(false);
      }
    },
    [provider]
  );

  const logout = useCallback(async (): Promise<void> => {
    setIsLoading(true);
    try {
      if (provider.isAuthenticated()) {
        await apiClient.auth.logout();
      }
    } catch {
      // Gracefully clear local in-memory session even if backend logout fails
    } finally {
      if (typeof provider.clearSession === "function") {
        provider.clearSession();
      }
      setUser(null);
      setToken(null);
      setIsLoading(false);
    }
  }, [provider]);

  const hasPermissionCallback = useCallback(
    (permission: string): boolean => {
      return checkPermission(user, permission);
    },
    [user]
  );

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  const value = useMemo<AuthContextType>(
    () => ({
      user,
      token,
      isAuthenticated: !!token && !!user,
      isLoading,
      isBootstrapping,
      error,
      login,
      logout,
      hasPermission: hasPermissionCallback,
      clearError,
    }),
    [user, token, isLoading, isBootstrapping, error, login, logout, hasPermissionCallback, clearError]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextType {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}
