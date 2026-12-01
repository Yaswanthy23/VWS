"use client";

import React, { useState } from "react";
import { Compass, ShieldCheck, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";
import { DiscoveryResults } from "@/components/discovery/DiscoveryResults";
import { apiClient, ApiError } from "@/lib/api/client";
import type { DiscoveryResponse, VMResponse } from "@/types/api";

export default function DiscoveryPage() {
  const [maxDepth, setMaxDepth] = useState<number>(5);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [discoveryData, setDiscoveryData] = useState<DiscoveryResponse | null>(null);

  const handleScan = async () => {
    setLoading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      const data = await apiClient.discovery.scan(maxDepth);
      setDiscoveryData(data);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setError("Permission Denied (403): You do not have permission to scan storage directories.");
        } else {
          setError(err.message);
        }
      } else {
        setError("Failed to complete storage scan. Verify backend service is reachable.");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleVMRegistered = (registeredVM: VMResponse) => {
    setSuccessMessage(
      `Successfully registered "${registeredVM.name}" (ID #${registeredVM.id}) into inventory!`
    );
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <Compass className="w-6 h-6 text-blue-600" />
            <span>Virtual Machine Discovery</span>
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Search approved hypervisor storage directories for existing <code>.vmx</code> configurations.
          </p>
        </div>

        {/* Scan Actions */}
        <div className="flex items-center gap-3 bg-white p-2 rounded-lg border border-slate-200 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-slate-600 pl-2">
            <span className="font-medium">Depth:</span>
            <select
              value={maxDepth}
              onChange={(e) => setMaxDepth(Number(e.target.value))}
              className="bg-slate-50 border border-slate-300 rounded px-2 py-1 text-xs font-mono text-slate-800 focus:outline-none focus:ring-1 focus:ring-blue-500"
            >
              {[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map((d) => (
                <option key={d} value={d}>
                  {d} {d === 5 ? "(Default)" : ""}
                </option>
              ))}
            </select>
          </div>

          <Button
            variant="primary"
            onClick={handleScan}
            loading={loading}
            icon={<RefreshCw className="w-4 h-4" />}
          >
            Scan Storage Directories
          </Button>
        </div>
      </div>

      {/* Security & Read-Only Notice */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 shadow-xs flex items-start gap-3">
        <ShieldCheck className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-600 leading-relaxed">
          <strong className="text-slate-800 font-semibold">Strict Read-Only Discovery:</strong> Scanning
          inspects filesystem storage for <code>.vmx</code> files without modifying virtual disk states,
          executing VMware lifecycle commands, or automatically registering records. You retain full control to
          review and confirm VM registration.
        </div>
      </div>

      {/* Messages */}
      {error && (
        <Alert type="error" title="Discovery Error">
          {error}
        </Alert>
      )}

      {successMessage && (
        <Alert type="success" title="VM Registered">
          {successMessage}
        </Alert>
      )}

      {/* Results View */}
      <DiscoveryResults
        discoveryData={discoveryData}
        loading={loading}
        onVMRegistered={handleVMRegistered}
      />
    </div>
  );
}
