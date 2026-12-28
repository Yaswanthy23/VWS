"use client";

import React, { useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";
import { RefreshCw } from "lucide-react";
import { useAuth } from "@/lib/AuthContext";
import { isSafeReturnPath } from "@/lib/mcpOAuth";
import { Header } from "@/components/layout/Header";
import { Sidebar } from "@/components/layout/Sidebar";

export function AuthGuard({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isBootstrapping } = useAuth();
  const pathname = usePathname();
  const router = useRouter();

  const isLoginPage = pathname === "/login";
  const isStandaloneTerminal = /^\/vms\/[^/]+\/terminal\/?$/.test(pathname);

  useEffect(() => {
    if (isBootstrapping) return;
    if (!isLoginPage && !isAuthenticated) {
      if (pathname === "/mcp-authorize" && typeof window !== "undefined") {
        const fullTarget = `${pathname}${window.location.search}`;
        if (isSafeReturnPath(fullTarget)) {
          router.replace(`/login?next=${encodeURIComponent(fullTarget)}`);
          return;
        }
      }
      router.replace("/login");
    } else if (isLoginPage && isAuthenticated) {
      if (typeof window !== "undefined") {
        const nextParam = new URLSearchParams(window.location.search).get("next");
        if (isSafeReturnPath(nextParam)) {
          router.replace(nextParam);
          return;
        }
      }
      router.replace("/");
    }
  }, [isBootstrapping, isLoginPage, isAuthenticated, pathname, router]);

  if (isBootstrapping) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center bg-slate-50 p-6">
        <div className="flex items-center space-x-2 text-slate-600 text-sm">
          <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
          <span>Restoring session...</span>
        </div>
      </div>
    );
  }

  // Login page gets a standalone, full-viewport layout without sidebar/header
  if (isLoginPage) {
    if (isAuthenticated) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-slate-100">
          <div className="flex items-center space-x-2 text-slate-500 text-sm">
            <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
            <span>Redirecting to console dashboard...</span>
          </div>
        </div>
      );
    }
    return <main className="min-h-screen bg-slate-100">{children}</main>;
  }

  // Protected pages require an active in-memory session
  if (!isAuthenticated) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center bg-slate-50 p-6">
        <div className="flex flex-col items-center space-y-3 max-w-sm text-center">
          <div className="w-10 h-10 rounded-full bg-blue-100 text-blue-600 flex items-center justify-center">
            <RefreshCw className="w-5 h-5 animate-spin" />
          </div>
          <h2 className="text-base font-semibold text-slate-800">
            Authentication Required
          </h2>
          <p className="text-xs text-slate-500">
            Redirecting to login to establish an in-memory session...
          </p>
        </div>
      </div>
    );
  }

  if (isStandaloneTerminal) {
    return <main className="min-h-screen bg-slate-950">{children}</main>;
  }

  // Authenticated dashboard layout
  return (
    <div className="flex flex-col min-h-screen">
      <Header />
      <div className="flex flex-1">
        <Sidebar />
        <main className="flex-1 overflow-y-auto p-6 md:p-8 bg-slate-50">
          <div className="max-w-7xl mx-auto">{children}</div>
        </main>
      </div>
    </div>
  );
}
