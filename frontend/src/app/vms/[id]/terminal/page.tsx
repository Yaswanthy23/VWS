"use client";

import React, { useEffect, useState, useCallback } from "react";
import { useParams, useRouter } from "next/navigation";
import { AlertCircle, RefreshCw } from "lucide-react";
import { apiClient, ApiError } from "@/lib/api/client";
import { VMResponse } from "@/types/api";
import { TerminalContainer } from "@/components/terminal/TerminalContainer";
import { Button } from "@/components/ui/Button";

export default function StandaloneTerminalPage() {
  const params = useParams();
  const router = useRouter();
  const vmId = Number(params.id);

  const [vm, setVm] = useState<VMResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchVM = useCallback(async () => {
    if (!vmId || Number.isNaN(vmId)) {
      setError("Invalid Virtual Machine ID.");
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.vms.get(vmId);
      setVm(data);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Failed to load virtual machine details.");
      }
    } finally {
      setLoading(false);
    }
  }, [vmId]);

  useEffect(() => {
    void fetchVM();
  }, [fetchVM]);

  useEffect(() => {
    if (vm?.name) {
      document.title = `${vm.name} - Terminal | VWS`;
    } else {
      document.title = "Browser Terminal | VWS";
    }
  }, [vm?.name]);

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-300 flex items-center justify-center p-6">
        <div className="flex items-center space-x-2 text-sm font-mono">
          <RefreshCw className="w-4 h-4 animate-spin text-blue-500" />
          <span>Loading VM terminal...</span>
        </div>
      </div>
    );
  }

  if (error || !vm) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-200 flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-slate-900 border border-slate-800 rounded-lg p-6 space-y-4">
          <div className="flex items-center space-x-2 text-rose-400">
            <AlertCircle className="w-5 h-5" />
            <h1 className="text-base font-semibold">Terminal Unavailable</h1>
          </div>
          <p className="text-sm text-slate-400">
            {error || "Could not load the requested virtual machine."}
          </p>
          <div className="flex items-center space-x-2 pt-2">
            <Button variant="primary" size="sm" onClick={() => void fetchVM()}>
              Retry
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => router.push(`/vms/${vmId}`)}
            >
              Open VM Details
            </Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="h-screen w-screen bg-slate-950 flex flex-col overflow-hidden">
      <div className="flex-1 min-h-0 flex flex-col">
        <TerminalContainer
          vmId={vm.id}
          vmName={vm.name}
          vmStatus={vm.status}
          isStandaloneWindow={true}
          onNavigateToSsh={() => router.push(`/vms/${vm.id}?tab=ssh`)}
          onStatusChange={setVm}
        />
      </div>
    </div>
  );
}
