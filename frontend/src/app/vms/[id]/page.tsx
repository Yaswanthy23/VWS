"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import {
  ArrowLeft,
  AlertCircle,
  ExternalLink,
  RefreshCw,
  Server,
  Key,
  Terminal,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";
import { VMDetailsCard } from "@/components/vms/VMDetailsCard";
import { LifecycleControls } from "@/components/vms/LifecycleControls";
import { InstallationProgressPanel } from "@/components/vms/InstallationProgressPanel";
import { SSHCredentialCard } from "@/components/ssh/SSHCredentialCard";
import { TerminalContainer } from "@/components/terminal/TerminalContainer";
import { apiClient, ApiError } from "@/lib/api/client";
import { openTerminalWindow } from "@/lib/terminalClipboard";
import type { VMResponse } from "@/types/api";

type TabKey = "overview" | "ssh" | "terminal";

export default function VMDetailPage() {
  const params = useParams();
  const router = useRouter();

  const idStr = Array.isArray(params?.id) ? params.id[0] : (params?.id as string);
  const vmId = parseInt(idStr, 10);

  const [vm, setVm] = useState<VMResponse | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const fetchVM = useCallback(
    async (isManualRefresh: boolean = false) => {
      if (isNaN(vmId)) {
        setError(`Invalid VM ID: "${idStr}". ID must be a numeric integer.`);
        setLoading(false);
        return;
      }

      if (isManualRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);

      try {
        const data = await apiClient.vms.get(vmId, true);
        setVm(data);
      } catch (err: unknown) {
        if (err instanceof ApiError) {
          if (err.status === 404) {
            setError(`Virtual machine #${vmId} was not found in the inventory.`);
          } else if (err.status === 403) {
            setError(`Permission Denied (403): You do not have permission to view virtual machine #${vmId}.`);
          } else {
            setError(err.message);
          }
        } else {
          setError("Failed to connect to backend server.");
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [vmId, idStr]
  );

  useEffect(() => {
    fetchVM(false);
  }, [fetchVM]);

  const handleStatusChange = (updatedVM: VMResponse) => {
    setVm(updatedVM);
  };

  return (
    <div className="space-y-6">
      {/* Top Breadcrumb & Navigation */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-2 text-xs text-slate-500">
          <Link
            href="/"
            className="hover:text-blue-600 transition-colors flex items-center space-x-1"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Virtual Machines</span>
          </Link>
          <span>/</span>
          <span className="font-semibold text-slate-800">
            {vm ? vm.name : `VM #${idStr}`}
          </span>
        </div>

        <Link href="/">
          <Button variant="ghost" size="sm" icon={<ArrowLeft className="w-3.5 h-3.5" />}>
            Back to Inventory
          </Button>
        </Link>
      </div>

      {/* Main View Area */}
      {loading ? (
        <div className="bg-white border border-slate-200 rounded-lg p-16 text-center shadow-xs">
          <div className="flex flex-col items-center justify-center space-y-3">
            <RefreshCw className="w-7 h-7 text-blue-600 animate-spin" />
            <h3 className="text-sm font-semibold text-slate-800">
              Loading Virtual Machine #{idStr}...
            </h3>
            <p className="text-xs text-slate-500">
              Querying database and synchronizing hypervisor status
            </p>
          </div>
        </div>
      ) : error ? (
        <div className="space-y-4">
          <Alert type="error" title="Unable to Load VM Details">
            {error}
          </Alert>
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center shadow-xs">
            <AlertCircle className="w-10 h-10 text-rose-500 mx-auto mb-3" />
            <h4 className="text-sm font-semibold text-slate-800">Virtual Machine Unavailable</h4>
            <p className="text-xs text-slate-500 max-w-sm mx-auto mt-1 mb-4">
              The requested VM may have been removed, unregistered, or the backend service is currently unreachable.
            </p>
            <div className="flex items-center justify-center space-x-3">
              <Button variant="primary" size="sm" onClick={() => fetchVM(false)}>
                Retry
              </Button>
              <Button variant="outline" size="sm" onClick={() => router.push("/")}>
                Return to Dashboard
              </Button>
            </div>
          </div>
        </div>
      ) : vm ? (
        <div className="space-y-6">
          {/* Navigation Tabs Bar */}
          <div className="border-b border-slate-200">
            <nav className="flex space-x-4" aria-label="Tabs">
              <button
                onClick={() => setActiveTab("overview")}
                className={`flex items-center space-x-2 py-3 px-3 border-b-2 text-xs font-medium transition-colors ${
                  activeTab === "overview"
                    ? "border-blue-600 text-blue-600 font-semibold"
                    : "border-transparent text-slate-500 hover:text-slate-700 hover:border-slate-300"
                }`}
              >
                <Server className="w-4 h-4" />
                <span>Overview & Power</span>
              </button>

              <button
                onClick={() => setActiveTab("ssh")}
                className={`flex items-center space-x-2 py-3 px-3 border-b-2 text-xs font-medium transition-colors ${
                  activeTab === "ssh"
                    ? "border-blue-600 text-blue-600 font-semibold"
                    : "border-transparent text-slate-500 hover:text-slate-700 hover:border-slate-300"
                }`}
              >
                <Key className="w-4 h-4" />
                <span>SSH Credentials</span>
              </button>

              <button
                onClick={() => {
                  const win = openTerminalWindow(vm.id);
                  if (!win) {
                    setActiveTab("terminal");
                  }
                }}
                title="Open Browser Terminal in a new browser tab (click again to open multiple terminals)"
                className={`flex items-center space-x-2 py-3 px-3 border-b-2 text-xs font-medium transition-colors ${
                  activeTab === "terminal"
                    ? "border-blue-600 text-blue-600 font-semibold"
                    : "border-transparent text-slate-500 hover:text-slate-700 hover:border-slate-300"
                }`}
              >
                <Terminal className="w-4 h-4" />
                <span>Browser Terminal</span>
                <ExternalLink className="w-3 h-3 opacity-70" />
              </button>
            </nav>
          </div>

          {/* Active Tab View */}
          {activeTab === "overview" && (
            <div className="space-y-6">
              <VMDetailsCard
                vm={vm}
                onRefresh={() => fetchVM(true)}
                refreshing={refreshing}
                onVMUpdated={handleStatusChange}
                onVMDeleted={() => router.push("/")}
              />
              <InstallationProgressPanel vmId={vm.id} />
              <LifecycleControls
                vm={vm}
                onStatusChange={handleStatusChange}
                disabled={refreshing}
              />
            </div>
          )}

          {activeTab === "ssh" && (
            <SSHCredentialCard vmId={vm.id} vmName={vm.name} />
          )}

          {activeTab === "terminal" && (
            <TerminalContainer
              vmId={vm.id}
              vmName={vm.name}
              vmStatus={vm.status}
              onNavigateToSsh={() => setActiveTab("ssh")}
              onStatusChange={handleStatusChange}
            />
          )}
        </div>
      ) : null}
    </div>
  );
}
