"use client";

import React, { useState } from "react";
import {
  Play,
  Square,
  RefreshCw,
  Pause,
  PowerOff,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";
import { ConfirmationModal, type DestructiveActionType } from "./ConfirmationModal";
import { apiClient, ApiError } from "@/lib/api/client";
import { useAuth } from "@/lib/AuthContext";
import type { VMResponse } from "@/types/api";

export interface LifecycleControlsProps {
  vm: VMResponse;
  onStatusChange: (updatedVM: VMResponse) => void;
  disabled?: boolean;
}

export function LifecycleControls({
  vm,
  onStatusChange,
  disabled = false,
}: LifecycleControlsProps) {
  const { hasPermission } = useAuth();
  const canControl = hasPermission("vm:control");

  const [activeAction, setActiveAction] = useState<string | null>(null);
  const [confirmModalAction, setConfirmModalAction] = useState<DestructiveActionType | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const isBusy = activeAction !== null || disabled || !canControl;

  const executeAction = async (actionName: string, actionFn: () => Promise<VMResponse>) => {
    if (isBusy && !canControl) return;

    setActiveAction(actionName);
    setError(null);
    setSuccess(null);

    try {
      const updatedVM = await actionFn();
      setSuccess(`Operation "${actionName}" completed successfully. Runtime state is now ${updatedVM.status.toUpperCase()}.`);
      onStatusChange(updatedVM);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setError(`Permission Denied (403): You do not have permission to execute lifecycle actions.`);
        } else if (err.status === 409) {
          setError(`Conflict: ${err.message}`);
        } else if (err.status === 504) {
          setError(
            `Operation timed out (${err.message}). The hypervisor runtime state may be indeterminate. Please refresh VM status.`
          );
        } else if (err.status === 502) {
          setError(`Hypervisor execution error: ${err.message}`);
        } else {
          setError(err.message);
        }
      } else {
        setError(`Failed to execute "${actionName}". An unexpected client error occurred.`);
      }
    } finally {
      setActiveAction(null);
    }
  };

  // Handlers for operations (all power-changing actions prompt Yes/No confirmation)
  const handleStart = () => {
    setConfirmModalAction("start");
  };

  const handleGracefulStop = () => {
    setConfirmModalAction("graceful_stop");
  };

  const handleGracefulRestart = () => {
    setConfirmModalAction("graceful_restart");
  };

  const handleSuspend = () => {
    setConfirmModalAction("suspend");
  };

  const handleConfirmDestructive = async () => {
    if (!confirmModalAction) return;

    const actionType = confirmModalAction;
    setConfirmModalAction(null);

    if (actionType === "start") {
      await executeAction("Start VM (Headless)", () =>
        apiClient.vms.start(vm.id, { gui: false })
      );
    } else if (actionType === "graceful_stop") {
      await executeAction("Graceful Stop", () =>
        apiClient.vms.stop(vm.id, { mode: "soft", confirm: false })
      );
    } else if (actionType === "graceful_restart") {
      await executeAction("Graceful Restart", () =>
        apiClient.vms.restart(vm.id)
      );
    } else if (actionType === "suspend") {
      await executeAction("Suspend VM", () =>
        apiClient.vms.suspend(vm.id, { mode: "soft" })
      );
    } else if (actionType === "hard_stop") {
      await executeAction("Hard Stop", () =>
        apiClient.vms.stop(vm.id, { mode: "hard", confirm: true })
      );
    } else if (actionType === "hard_reset") {
      await executeAction("Hard Reset", () =>
        apiClient.vms.reset(vm.id, { confirm: true })
      );
    }
  };

  const handleStatusRefresh = async () => {
    executeAction("Query Status", () => apiClient.vms.getStatus(vm.id));
  };

  const status = vm.status;

  return (
    <div className="bg-white border border-slate-200 rounded-lg shadow-xs overflow-hidden">
      {/* Header */}
      <div className="px-6 py-4 border-b border-slate-200 bg-slate-50/50 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Lifecycle & Power Management
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Execute ACPI and hypervisor power operations. Virtual machines start headlessly in the background.
          </p>
        </div>
      </div>

      {/* Main Controls Area */}
      <div className="p-6 space-y-6">
        {/* Outcome Alerts */}
        {error && (
          <Alert type="error" title="Lifecycle Operation Error">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <span>{error}</span>
              <Button
                variant="outline"
                size="sm"
                onClick={handleStatusRefresh}
                className="bg-white text-rose-700 border-rose-300 hover:bg-rose-50 shrink-0"
              >
                Refresh Runtime Status
              </Button>
            </div>
          </Alert>
        )}

        {success && (
          <Alert type="success" title="Action Completed">
            {success}
          </Alert>
        )}

        {status === "unknown" && (
          <Alert type="warning" title="Indeterminate Runtime Status">
            The hypervisor reported an unknown status for this VM. Try refreshing the runtime status or review the VMware host console.
          </Alert>
        )}

        {!canControl && (
          <div className="text-xs bg-amber-50 border border-amber-200 text-amber-800 rounded-md p-3 flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0" />
            <span>
              Read-Only Access: Lifecycle actions require operator or administrator permissions (<code>vm:control</code>).
            </span>
          </div>
        )}

        {/* Control Button Groups */}
        <div className="space-y-4">
          <div>
            <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-3">
              Standard Lifecycle Operations (ACPI / Graceful)
            </div>
            <div className="flex flex-wrap items-center gap-3">
              {/* START / RESUME */}
              {(status === "stopped" || status === "suspended" || status === "unknown") && (
                <Button
                  variant="primary"
                  onClick={handleStart}
                  loading={activeAction === "Start VM"}
                  disabled={isBusy}
                  icon={<Play className="w-4 h-4" />}
                >
                  {status === "suspended" ? "Resume Virtual Machine" : "Start Virtual Machine"}
                </Button>
              )}

              {/* GRACEFUL STOP */}
              {status === "running" && (
                <Button
                  variant="outline"
                  onClick={handleGracefulStop}
                  loading={activeAction === "Graceful Stop"}
                  disabled={isBusy}
                  icon={<Square className="w-4 h-4 text-slate-700" />}
                >
                  Graceful ACPI Stop
                </Button>
              )}

              {/* GRACEFUL RESTART */}
              {status === "running" && (
                <Button
                  variant="outline"
                  onClick={handleGracefulRestart}
                  loading={activeAction === "Graceful Restart"}
                  disabled={isBusy}
                  icon={<RefreshCw className="w-4 h-4 text-slate-700" />}
                >
                  Graceful Restart (Cycle)
                </Button>
              )}

              {/* SUSPEND */}
              {status === "running" && (
                <Button
                  variant="outline"
                  onClick={handleSuspend}
                  loading={activeAction === "Suspend VM"}
                  disabled={isBusy}
                  icon={<Pause className="w-4 h-4 text-amber-600" />}
                >
                  Suspend State
                </Button>
              )}

              {/* SYNC / STATUS REFRESH */}
              <Button
                variant="ghost"
                onClick={handleStatusRefresh}
                loading={activeAction === "Query Status"}
                disabled={isBusy}
                icon={<RefreshCw className="w-4 h-4 text-slate-500" />}
                title="Query VMware hypervisor for latest runtime state"
              >
                Check Status
              </Button>
            </div>
          </div>

          {/* DESTRUCTIVE / FORCEFUL OPERATIONS */}
          {(status === "running" || status === "suspended" || status === "unknown") && (
            <div className="pt-4 border-t border-slate-200">
              <div className="flex items-center justify-between mb-3">
                <div className="text-[11px] font-semibold text-rose-600 uppercase tracking-wider">
                  Emergency / Forceful Operations (Confirmation Required)
                </div>
                <span className="text-[11px] text-slate-400">
                  Use only when guest OS is non-responsive
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Button
                  variant="danger"
                  onClick={() => setConfirmModalAction("hard_stop")}
                  disabled={isBusy}
                  icon={<PowerOff className="w-4 h-4" />}
                >
                  Hard Stop (Power Cut)
                </Button>

                {status === "running" && (
                  <Button
                    variant="outline"
                    onClick={() => setConfirmModalAction("hard_reset")}
                    disabled={isBusy}
                    className="border-rose-300 text-rose-700 hover:bg-rose-50 focus:ring-rose-400"
                    icon={<RotateCcw className="w-4 h-4 text-rose-600" />}
                  >
                    Hard Reset
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Confirmation Modal for Hard Stop / Reset */}
      <ConfirmationModal
        isOpen={confirmModalAction !== null}
        onClose={() => setConfirmModalAction(null)}
        onConfirm={handleConfirmDestructive}
        actionType={confirmModalAction || "hard_stop"}
        vmName={vm.name}
        loading={isBusy}
      />
    </div>
  );
}
