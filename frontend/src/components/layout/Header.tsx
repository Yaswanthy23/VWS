"use client";

import React, { useEffect, useState } from "react";
import { Server, CheckCircle2, AlertCircle, RefreshCw, LogOut } from "lucide-react";
import { apiClient } from "@/lib/api/client";
import { useAuth } from "@/lib/AuthContext";

export function Header() {
  const [backendStatus, setBackendStatus] = useState<"checking" | "online" | "offline">("checking");
  const [apiVersion, setApiVersion] = useState<string | null>(null);
  const [loggingOut, setLoggingOut] = useState<boolean>(false);

  const { user, logout } = useAuth();

  const checkHealth = async () => {
    setBackendStatus("checking");
    try {
      const res = await apiClient.health.check();
      if (res && res.status === "ok") {
        setBackendStatus("online");
        setApiVersion(res.version);
      } else {
        setBackendStatus("offline");
      }
    } catch {
      setBackendStatus("offline");
    }
  };

  useEffect(() => {
    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
    } finally {
      setLoggingOut(false);
    }
  };

  const role = user?.role || (user?.roles && user.roles[0]) || "viewer";

  return (
    <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between sticky top-0 z-30">
      {/* Brand & Subtitle */}
      <div className="flex items-center space-x-3">
        <div className="w-9 h-9 rounded-lg bg-blue-600 text-white flex items-center justify-center shadow-sm">
          <Server className="w-5 h-5" />
        </div>
        <div>
          <div className="flex items-center space-x-2">
            <span className="font-semibold text-slate-900 text-base tracking-tight">VWS</span>
            <span className="text-xs bg-slate-100 text-slate-600 px-2 py-0.5 rounded border border-slate-200 font-mono">
              Workstation Pro
            </span>
          </div>
          <p className="text-xs text-slate-500">VMware Workstation Virtualization System</p>
        </div>
      </div>

      {/* Status & Session Meta */}
      <div className="flex items-center space-x-4">
        {/* Backend Health Pill */}
        <button
          onClick={checkHealth}
          title="Click to re-check backend status"
          className="flex items-center space-x-2 px-3 py-1.5 rounded-full text-xs font-medium border transition-colors bg-white hover:bg-slate-50 cursor-pointer"
        >
          {backendStatus === "checking" && (
            <>
              <RefreshCw className="w-3.5 h-3.5 text-amber-500 animate-spin" />
              <span className="text-slate-600">Connecting...</span>
            </>
          )}
          {backendStatus === "online" && (
            <>
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
              <span className="text-slate-700">
                Backend Online {apiVersion ? `(v${apiVersion})` : ""}
              </span>
            </>
          )}
          {backendStatus === "offline" && (
            <>
              <AlertCircle className="w-3.5 h-3.5 text-rose-600" />
              <span className="text-rose-700">Backend Disconnected</span>
            </>
          )}
        </button>

        {/* User Identity & Logout */}
        {user && (
          <div className="flex items-center space-x-3 border-l border-slate-200 pl-4">
            <div className="flex items-center space-x-2 text-xs">
              <div className="w-7 h-7 rounded-full bg-slate-100 text-slate-700 flex items-center justify-center font-semibold text-xs border border-slate-200">
                {user.username.slice(0, 2).toUpperCase()}
              </div>
              <div className="flex flex-col">
                <span className="font-semibold text-slate-800 text-xs leading-none">
                  {user.username}
                </span>
                <span className="text-[10px] text-slate-500 capitalize mt-0.5">
                  <span
                    className={`inline-block px-1 py-0.2 rounded font-medium ${
                      role === "admin"
                        ? "bg-purple-100 text-purple-700"
                        : role === "operator"
                        ? "bg-blue-100 text-blue-700"
                        : "bg-slate-100 text-slate-600"
                    }`}
                  >
                    {role}
                  </span>
                </span>
              </div>
            </div>

            <button
              onClick={handleLogout}
              disabled={loggingOut}
              title="Sign Out (Revoke in-memory session)"
              className="flex items-center space-x-1 px-2.5 py-1.5 rounded-md text-xs font-medium text-slate-600 hover:text-rose-600 hover:bg-rose-50 border border-slate-200 hover:border-rose-200 transition-colors cursor-pointer disabled:opacity-50"
            >
              <LogOut className={`w-3.5 h-3.5 ${loggingOut ? "animate-spin" : ""}`} />
              <span>{loggingOut ? "Signing out..." : "Sign Out"}</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
