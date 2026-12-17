"use client";

import React, { useEffect, useState } from "react";
import {
  Sliders,
  HardDrive,
  Disc,
  Cpu,
  RefreshCw,
  Server,
  Network,
  ShieldCheck,
  AlertTriangle,
  XCircle,
  CheckCircle2,
} from "lucide-react";
import { Alert } from "@/components/ui/Alert";
import { apiClient, ApiError } from "@/lib/api/client";
import type {
  HostInventoryResponse,
  HostResourceInfoResponse,
  ReadinessReportResponse,
} from "@/types/api";

export default function SettingsPage() {
  const [info, setInfo] = useState<HostResourceInfoResponse | null>(null);
  const [inventory, setInventory] = useState<HostInventoryResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessReportResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      apiClient.vms.getProvisionHostInfo().then(setInfo).catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : "Failed to load host settings.");
      }),
      Promise.all([
        apiClient.system.getHostInventory(),
        apiClient.system.getReadiness(),
      ])
        .then(([inv, rdy]) => {
          setInventory(inv);
          setReadiness(rdy);
        })
        .catch((err: unknown) => {
          setDiagError(
            err instanceof ApiError
              ? err.message
              : "Host diagnostics and readiness require administrator permissions."
          );
        }),
    ]).finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
          <Sliders className="w-5 h-5 text-blue-600" />
          <span>Settings &amp; Storage</span>
        </h1>
        <p className="text-xs text-slate-500 mt-1">
          Host diagnostics, deployment readiness, compute limits, approved VM storage, and ISOs.
        </p>
      </div>

      {error && <Alert type="error">{error}</Alert>}
      {diagError && !error && <Alert type="warning">{diagError}</Alert>}

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-lg p-12 text-center text-xs text-slate-500 flex items-center justify-center gap-2">
          <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
          <span>Loading host configuration and diagnostics...</span>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Deployment Readiness Section */}
          {readiness && (
            <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-blue-600" />
                  <span>Deployment Readiness</span>
                </h2>
                <div className="flex items-center gap-2">
                  <span
                    className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                      readiness.overall_status === "PASS"
                        ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                        : readiness.overall_status === "WARN"
                        ? "bg-amber-50 text-amber-700 border-amber-200"
                        : "bg-rose-50 text-rose-700 border-rose-200"
                    }`}
                  >
                    {readiness.overall_status === "PASS" ? (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    ) : readiness.overall_status === "WARN" ? (
                      <AlertTriangle className="w-3.5 h-3.5" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5" />
                    )}
                    Overall: {readiness.overall_status}
                  </span>
                  <span className="text-xs text-slate-500">
                    VM Ops: {readiness.can_run_vm_operations ? "Enabled" : "Blocked"}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {readiness.checks.map((chk) => (
                  <div
                    key={chk.id}
                    className={`p-3 rounded border text-xs space-y-1 ${
                      chk.status === "PASS"
                        ? "bg-slate-50 border-slate-200"
                        : chk.status === "WARN"
                        ? "bg-amber-50/60 border-amber-200"
                        : "bg-rose-50/70 border-rose-200"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-800">
                        {chk.id}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          chk.status === "PASS"
                            ? "bg-emerald-100 text-emerald-800"
                            : chk.status === "WARN"
                            ? "bg-amber-100 text-amber-800"
                            : "bg-rose-100 text-rose-800"
                        }`}
                      >
                        {chk.status}
                      </span>
                    </div>
                    <div className="text-slate-700">{chk.message}</div>
                    {chk.remediation && (
                      <div className="text-[11px] text-slate-600 bg-white/70 border border-slate-200/70 rounded px-2 py-1">
                        <span className="font-semibold">Action: </span>
                        {chk.remediation}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Host Discovery Inventory */}
          {inventory && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-3">
                <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2 border-b border-slate-100 pb-2">
                  <Server className="w-4 h-4 text-blue-600" />
                  <span>Host System &amp; VMware Workstation</span>
                </h2>
                <dl className="text-xs space-y-2">
                  <div className="flex justify-between gap-4">
                    <dt className="text-slate-500">Hostname</dt>
                    <dd className="font-mono font-semibold text-slate-800">{inventory.hostname}</dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-slate-500">Operating System</dt>
                    <dd className="font-mono text-slate-800 text-right">
                      {inventory.os_edition || inventory.os_name} ({inventory.architecture})
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-slate-500">CPU</dt>
                    <dd className="font-mono text-slate-800 text-right truncate">
                      {inventory.cpu_model || `${inventory.cpu_logical_processors} logical cores`}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-slate-500">Memory Utilization</dt>
                    <dd className="font-mono text-slate-800">
                      {inventory.memory_available_mb} MB free / {inventory.memory_total_mb} MB (
                      {inventory.memory_utilization_percent}% used)
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-slate-500">VMware Status</dt>
                    <dd className="font-mono font-semibold text-slate-800">
                      {inventory.vmware.installed
                        ? `Installed${inventory.vmware.version ? ` (v${inventory.vmware.version})` : ""}`
                        : "Not Installed"}
                    </dd>
                  </div>
                </dl>

                {inventory.vmware.services.length > 0 && (
                  <div className="pt-2 border-t border-slate-100 space-y-1.5">
                    <div className="text-[11px] font-semibold text-slate-600 uppercase">
                      VMware Services
                    </div>
                    <div className="space-y-1">
                      {inventory.vmware.services.map((svc) => (
                        <div key={svc.name} className="flex justify-between text-xs">
                          <span className="text-slate-700">{svc.display_name}</span>
                          <span
                            className={`font-mono font-semibold ${
                              svc.status === "RUNNING" ? "text-emerald-700" : "text-amber-700"
                            }`}
                          >
                            {svc.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2 border-b border-slate-100 pb-2 mb-2">
                    <Network className="w-4 h-4 text-blue-600" />
                    <span>Network Adapters ({inventory.network_adapters.length})</span>
                  </h2>
                  <ul className="space-y-1.5 text-xs max-h-40 overflow-y-auto pr-1">
                    {inventory.network_adapters.map((nic) => (
                      <li
                        key={`${nic.name}-${nic.description}`}
                        className="flex items-center justify-between p-2 rounded bg-slate-50 border border-slate-200 gap-2"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-slate-800 truncate">
                            {nic.name}{" "}
                            <span className="text-[10px] font-mono px-1 py-0.5 rounded bg-slate-200 text-slate-700">
                              {nic.adapter_type}
                            </span>
                          </div>
                          {nic.ipv4_addresses.length > 0 && (
                            <div className="font-mono text-[11px] text-slate-500">
                              {nic.ipv4_addresses.join(", ")}
                            </div>
                          )}
                        </div>
                        <span
                          className={`font-mono text-[11px] font-semibold shrink-0 ${
                            nic.status === "UP" ? "text-emerald-700" : "text-slate-500"
                          }`}
                        >
                          {nic.status}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3 className="text-xs font-semibold text-slate-700 mb-1.5">
                    Host Storage Volumes ({inventory.storage_volumes.length})
                  </h3>
                  <ul className="space-y-1.5 text-xs">
                    {inventory.storage_volumes.map((vol) => (
                      <li
                        key={vol.mount}
                        className="flex justify-between p-2 rounded bg-slate-50 border border-slate-200"
                      >
                        <span className="font-mono font-semibold text-slate-800">
                          {vol.mount} {vol.filesystem ? `(${vol.filesystem})` : ""}
                        </span>
                        <span className="font-mono text-slate-600">
                          {vol.free_gb} GB free / {vol.total_gb} GB
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}

          {/* Existing Compute Limits, Approved Storage & ISOs */}
          {info && (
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
          )}
        </div>
      )}
    </div>
  );
}
