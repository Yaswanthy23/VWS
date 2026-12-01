"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Server, ShieldCheck, Eye, EyeOff } from "lucide-react";
import { useAuth } from "@/lib/AuthContext";
import { Input } from "@/components/ui/Input";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";
import { ApiError } from "@/lib/api/client";

export default function LoginPage() {
  const router = useRouter();
  const { login, error: contextError, clearError } = useAuth();

  const [username, setUsername] = useState<string>("");
  const [password, setPassword] = useState<string>("");
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const displayError = localError || contextError;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    clearError();

    const cleanUsername = username.trim();
    if (!cleanUsername) {
      setLocalError("Please enter your username.");
      return;
    }
    if (!password) {
      setLocalError("Please enter your password.");
      return;
    }

    setLoading(true);
    try {
      await login({ username: cleanUsername, password });
      router.replace("/");
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          setLocalError("Invalid username or password. Please try again.");
        } else if (err.status === 429) {
          setLocalError(err.message || "Too many failed attempts. Account temporarily locked out.");
        } else {
          setLocalError(err.message);
        }
      } else if (err instanceof Error) {
        setLocalError(err.message);
      } else {
        setLocalError("An unexpected error occurred during authentication.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-100 flex flex-col justify-center items-center p-4">
      <div className="w-full max-w-md">
        {/* Brand & Header */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-blue-600 text-white shadow-md shadow-blue-500/20 mb-4">
            <Server className="w-7 h-7" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            VWS Console
          </h1>
          <div className="flex items-center justify-center gap-2 mt-1.5">
            <span className="text-xs font-mono bg-slate-200/80 text-slate-700 px-2 py-0.5 rounded border border-slate-300">
              VMware Workstation
            </span>
            <span className="text-xs text-slate-500">v0.1.0</span>
          </div>
          <p className="text-sm text-slate-600 mt-2">
            VMware Workstation Virtualization System
          </p>
        </div>

        {/* Login Card */}
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 sm:p-8">
          <h2 className="text-lg font-semibold text-slate-900 mb-1">
            Sign In to Console
          </h2>
          <p className="text-xs text-slate-500 mb-6">
            Enter your credentials to access virtual machine management and terminals.
          </p>

          {displayError && (
            <div className="mb-5">
              <Alert type="error" title="Authentication Error">
                <span>{displayError}</span>
              </Alert>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <Input
                label="Username"
                id="username"
                name="username"
                type="text"
                autoComplete="username"
                autoFocus
                disabled={loading}
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  if (displayError) {
                    setLocalError(null);
                    clearError();
                  }
                }}
                placeholder="e.g. admin or operator"
              />
            </div>

            <div>
              <Input
                label="Password"
                id="password"
                name="password"
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                disabled={loading}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (displayError) {
                    setLocalError(null);
                    clearError();
                  }
                }}
                placeholder="Enter password"
                rightElement={
                  <button
                    type="button"
                    tabIndex={-1}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="text-slate-400 hover:text-slate-600 focus:outline-none p-1 transition-colors cursor-pointer"
                    title={showPassword ? "Hide password" : "Show password"}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? (
                      <EyeOff className="w-4 h-4 text-slate-500" />
                    ) : (
                      <Eye className="w-4 h-4 text-slate-400" />
                    )}
                  </button>
                }
              />
            </div>

            <div className="pt-2">
              <Button
                type="submit"
                variant="primary"
                size="md"
                loading={loading}
                className="w-full justify-center shadow-sm"
              >
                Sign In
              </Button>
            </div>

            <div className="mt-3 p-2.5 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-500 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <span className="font-medium text-slate-600">Default Admin:</span>
              <span className="font-mono text-[11px] text-slate-700 select-all">admin / AdminPassword2026!</span>
            </div>
          </form>
        </div>

        {/* Security Notice */}
        <div className="mt-6 text-center text-xs text-slate-500 flex items-center justify-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-emerald-600 inline" />
          <span>In-Memory JWT Sessions • Zero Storage Footprint</span>
        </div>
      </div>
    </div>
  );
}
