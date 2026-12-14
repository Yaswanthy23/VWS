"use client";

import React, { useEffect, useState, useCallback } from "react";
import {
  CheckCircle,
  XCircle,
  Loader,
  Clock,
  Terminal,
  RefreshCw,
  ChevronDown,
  ChevronRight,
} from "lucide-react";
import { apiClient, ApiError } from "@/lib/api/client";
import { formatInstallationDiagnostic } from "@/lib/provisioning/goldenImage";
import type { VMInstallationDetailResponse, InstallationStatus } from "@/types/api";

// ─── Status badge config ───────────────────────────────────────────────────

const STATUS_CONFIG: Record<
  InstallationStatus,
  { label: string; color: string; icon: React.ReactNode; terminal: boolean }
> = {
  INSTALLATION_PENDING: {
    label: "Pending",
    color: "text-slate-500 bg-slate-50 border-slate-200",
    icon: <Clock className="w-3.5 h-3.5" />,
    terminal: false,
  },
  INSTALLER_BOOTING: {
    label: "Booting Installer",
    color: "text-blue-600 bg-blue-50 border-blue-200",
    icon: <Loader className="w-3.5 h-3.5 animate-spin" />,
    terminal: false,
  },
  INSTALLING: {
    label: "Installing Ubuntu",
    color: "text-amber-600 bg-amber-50 border-amber-200",
    icon: <Loader className="w-3.5 h-3.5 animate-spin" />,
    terminal: false,
  },
  REBOOTING: {
    label: "Rebooting",
    color: "text-purple-600 bg-purple-50 border-purple-200",
    icon: <Loader className="w-3.5 h-3.5 animate-spin" />,
    terminal: false,
  },
  VERIFYING_GUEST: {
    label: "Verifying SSH",
    color: "text-teal-600 bg-teal-50 border-teal-200",
    icon: <Loader className="w-3.5 h-3.5 animate-spin" />,
    terminal: false,
  },
  READY: {
    label: "Ready",
    color: "text-emerald-700 bg-emerald-50 border-emerald-200",
    icon: <CheckCircle className="w-3.5 h-3.5" />,
    terminal: true,
  },
  FAILED: {
    label: "Failed",
    color: "text-rose-700 bg-rose-50 border-rose-200",
    icon: <XCircle className="w-3.5 h-3.5" />,
    terminal: true,
  },
};

// ─── Helpers ──────────────────────────────────────────────────────────────

function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

// ─── Progress stepper ─────────────────────────────────────────────────────

const STEPS: Array<{ key: InstallationStatus; label: string }> = [
  { key: "INSTALLATION_PENDING", label: "Queued" },
  { key: "INSTALLER_BOOTING", label: "Booting" },
  { key: "INSTALLING", label: "Installing" },
  { key: "REBOOTING", label: "Rebooting" },
  { key: "VERIFYING_GUEST", label: "Verifying SSH" },
  { key: "READY", label: "Ready" },
];

const STEP_INDEX: Record<InstallationStatus, number> = {
  INSTALLATION_PENDING: 0,
  INSTALLER_BOOTING: 1,
  INSTALLING: 2,
  REBOOTING: 3,
  VERIFYING_GUEST: 4,
  READY: 5,
  FAILED: -1,
};

function ProgressStepper({ status }: { status: InstallationStatus }) {
  const current = STEP_INDEX[status] ?? -1;
  const failed = status === "FAILED";

  return (
    <div className="flex items-center gap-0 w-full mt-3 mb-1">
      {STEPS.map((step, idx) => {
        const done = !failed && current > idx;
        const active = !failed && current === idx;
        const isFailed = failed;

        return (
          <React.Fragment key={step.key}>
            <div className="flex flex-col items-center flex-1 min-w-0">
              <div
                className={`w-6 h-6 rounded-full flex items-center justify-center border-2 text-xs font-bold transition-all ${
                  isFailed && idx === current
                    ? "border-rose-500 bg-rose-100 text-rose-600"
                    : done
                    ? "border-emerald-500 bg-emerald-500 text-white"
                    : active
                    ? "border-blue-600 bg-blue-600 text-white"
                    : "border-slate-200 bg-white text-slate-400"
                }`}
              >
                {done ? (
                  <CheckCircle className="w-3 h-3" />
                ) : (
                  <span>{idx + 1}</span>
                )}
              </div>
              <span
                className={`text-xs mt-1 text-center truncate max-w-full px-0.5 ${
                  done || active ? "text-slate-700 font-medium" : "text-slate-400"
                }`}
              >
                {step.label}
              </span>
            </div>
            {idx < STEPS.length - 1 && (
              <div
                className={`h-0.5 flex-1 mx-0.5 transition-all ${
                  !failed && current > idx ? "bg-emerald-400" : "bg-slate-200"
                }`}
              />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────

interface InstallationProgressPanelProps {
  vmId: number;
}

const POLL_INTERVAL_MS = 10_000; // 10 seconds

export function InstallationProgressPanel({ vmId }: InstallationProgressPanelProps) {
  const [data, setData] = useState<VMInstallationDetailResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [retrying, setRetrying] = useState(false);
  const [expanded, setExpanded] = useState(true);

  const isTerminal =
    data?.status === "READY" || data?.status === "FAILED";

  const fetchStatus = useCallback(async () => {
    try {
      const result = await apiClient.installation.get(vmId);
      setData(result);
      setError(null);
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 404) {
        // No installation record — panel should not be shown
        setData(null);
        setError(null);
      } else {
        setError(
          err instanceof ApiError ? err.message : "Failed to fetch installation status"
        );
      }
    } finally {
      setLoading(false);
    }
  }, [vmId]);

  useEffect(() => {
    fetchStatus();
  }, [fetchStatus]);

  // Poll while non-terminal
  useEffect(() => {
    if (isTerminal) return;
    const timer = setInterval(fetchStatus, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [fetchStatus, isTerminal]);

  // Don't render if no installation record
  if (!loading && !data && !error) return null;

  const cfg = data ? STATUS_CONFIG[data.status] : null;

  return (
    <div className="bg-white border border-slate-200 rounded-lg shadow-xs overflow-hidden">
      {/* Header */}
      <div
        className="flex items-center justify-between px-4 py-3 border-b border-slate-100 cursor-pointer select-none"
        onClick={() => setExpanded((v) => !v)}
      >
        <div className="flex items-center gap-2">
          <Terminal className="w-4 h-4 text-slate-500" />
          <span className="text-sm font-semibold text-slate-800">
            Ubuntu Autoinstall Progress
          </span>
          {cfg && (
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border text-xs font-medium ${cfg.color}`}
            >
              {cfg.icon}
              {cfg.label}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {!isTerminal && !loading && (
            <button
              onClick={(e) => {
                e.stopPropagation();
                fetchStatus();
              }}
              className="p-1 rounded hover:bg-slate-100 transition-colors"
              title="Refresh"
            >
              <RefreshCw className="w-3.5 h-3.5 text-slate-400" />
            </button>
          )}
          {expanded ? (
            <ChevronDown className="w-4 h-4 text-slate-400" />
          ) : (
            <ChevronRight className="w-4 h-4 text-slate-400" />
          )}
        </div>
      </div>

      {/* Body */}
      {expanded && (
        <div className="px-4 py-4 space-y-4">
          {loading ? (
            <div className="flex items-center gap-2 text-sm text-slate-500">
              <Loader className="w-4 h-4 animate-spin" />
              Loading installation status…
            </div>
          ) : error ? (
            <div className="text-sm text-rose-600 flex items-start gap-2">
              <XCircle className="w-4 h-4 mt-0.5 flex-shrink-0" />
              {error}
            </div>
          ) : data ? (
            <>
              {/* Progress stepper */}
              {data.status !== "FAILED" && (
                <ProgressStepper status={data.status} />
              )}

              {/* Phase detail */}
              {data.phase_detail && (
                <div className="text-xs text-slate-600 bg-slate-50 border border-slate-100 rounded px-3 py-2">
                  {data.phase_detail}
                </div>
              )}

              {/* Error message & retry */}
              {data.status === "FAILED" && (
                <div className="space-y-2">
                  {data.error_message && (() => {
                    const diag = formatInstallationDiagnostic(data.error_message);
                    return (
                      <div className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded px-3 py-2.5 space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-rose-900">{diag.title}</span>
                          {diag.code && (
                            <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 border border-rose-200">
                              {diag.code}
                            </span>
                          )}
                        </div>
                        <div>{diag.message}</div>
                        {diag.hint && (
                          <div className="text-[11px] text-rose-800 bg-white/70 border border-rose-200/70 rounded px-2 py-1.5">
                            <span className="font-semibold">Next step: </span>
                            {diag.hint}
                          </div>
                        )}
                      </div>
                    );
                  })()}
                  <button
                    onClick={async () => {
                      setRetrying(true);
                      setError(null);
                      try {
                        const updated = await apiClient.installation.retry(vmId);
                        setData(updated);
                      } catch (err: unknown) {
                        setError(
                          err instanceof ApiError
                            ? err.message
                            : "Failed to retry installation"
                        );
                      } finally {
                        setRetrying(false);
                      }
                    }}
                    disabled={retrying}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 cursor-pointer"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${retrying ? "animate-spin" : ""}`} />
                    <span>{retrying ? "Resuming..." : "Retry / Resume Monitoring"}</span>
                  </button>
                </div>
              )}

              {/* Metadata grid */}
              <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-600">
                <div>
                  <span className="text-slate-400 font-medium">Hostname</span>
                  <div className="font-mono text-slate-700">{data.hostname}</div>
                </div>
                <div>
                  <span className="text-slate-400 font-medium">Username</span>
                  <div className="font-mono text-slate-700">{data.username}</div>
                </div>
                <div>
                  <span className="text-slate-400 font-medium">Started</span>
                  <div className="text-slate-700">{formatDate(data.created_at)}</div>
                </div>
                {data.completed_at && (
                  <div>
                    <span className="text-slate-400 font-medium">Completed</span>
                    <div className="text-slate-700">{formatDate(data.completed_at)}</div>
                  </div>
                )}
                <div>
                  <span className="text-slate-400 font-medium">Last Updated</span>
                  <div className="text-slate-700">{formatDate(data.updated_at)}</div>
                </div>
                <div>
                  <span className="text-slate-400 font-medium">Instance ID</span>
                  <div className="font-mono text-slate-500 truncate">{data.instance_id}</div>
                </div>
              </div>

              {/* Success message */}
              {data.status === "READY" && (
                <div className="flex items-center gap-2 text-xs text-emerald-700 bg-emerald-50 border border-emerald-200 rounded px-3 py-2">
                  <CheckCircle className="w-4 h-4 flex-shrink-0" />
                  Ubuntu Server installed successfully. You can now connect via the Browser Terminal tab.
                </div>
              )}
            </>
          ) : null}
        </div>
      )}
    </div>
  );
}
