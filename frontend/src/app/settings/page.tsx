"use client";

import React, { useEffect, useState } from "react";
import { Sliders, HardDrive, Disc, Cpu, RefreshCw } from "lucide-react";
import { Alert } from "@/components/ui/Alert";
import { apiClient, ApiError } from "@/lib/api/client";
import type { HostResourceInfoResponse } from "@/types/api";

export default function SettingsPage() {
  const [info, setInfo] = useState<HostResourceInfoResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiClient.vms
      .getProvisionHostInfo()
      .then(setInfo)
      .catch((err: unknown) => {
        setError(
          err instanceof ApiError ? err.message : "Failed to load host settings."
        );
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
          <Sliders className="w-5 h-5 text-blue-600" />
          <span>Settings & Storage</span>
        </h1>
        <p className="text-xs text-slate-500 mt-1">
          Host compute limits, approved VM storage directories, and ISO image repositories.
        </p>
      </div>

      {error && <Alert type="error">{error}</Alert>}

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-lg p-12 text-center text-xs text-slate-500 flex items-center justify-center gap-2">
          <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
          <span>Loading host configuration...</span>
        </div>
      ) : info ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2 border-b border-slate-100 pb-2">
              <Cpu className="w-4 h-4 text-blue-600" />
              <span>Host Compute Limits</span>
            </h2>
            <dl className="text-xs space-y-2">
              <div className="flex justify-between">
                <dt className="text-slate-500">Host Logical CPUs</dt>
                <dd className="font-mono font-semibold text-slate-800">{info.cpu_count}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Max Safe VM vCPUs</dt>
                <dd className="font-mono font-semibold text-slate-800">{info.max_safe_cpus}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Total Host Memory</dt>
                <dd className="font-mono font-semibold text-slate-800">{info.total_memory_mb} MB</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Max Safe VM Memory</dt>
                <dd className="font-mono font-semibold text-slate-800">{info.max_safe_memory_mb} MB</dd>
              </div>
            </dl>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2 border-b border-slate-100 pb-2">
              <HardDrive className="w-4 h-4 text-blue-600" />
              <span>Approved VM Storage Directories</span>
            </h2>
            <ul className="space-y-2 text-xs">
              {info.storage_directories.map((dir) => (
                <li key={dir.path} className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                  <div className="font-mono text-slate-800 break-all">{dir.path}</div>
                  <div className="text-slate-500 mt-0.5">
                    {dir.free_gb} GB free / {dir.total_gb} GB total
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-3 md:col-span-2">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2 border-b border-slate-100 pb-2">
              <Disc className="w-4 h-4 text-blue-600" />
              <span>Available Installation ISOs ({info.available_isos.length})</span>
            </h2>
            {info.available_isos.length === 0 ? (
              <p className="text-xs text-slate-500">No ISO files found in approved ISO directories.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {info.available_isos.map((iso) => (
                  <li key={iso.path} className="flex items-center justify-between p-2.5 bg-slate-50 border border-slate-200 rounded">
                    <span className="font-mono text-slate-800 break-all">{iso.path}</span>
                    <span className="font-mono text-slate-500 shrink-0 ml-4">
                      {(iso.size_mb / 1024).toFixed(2)} GB
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
