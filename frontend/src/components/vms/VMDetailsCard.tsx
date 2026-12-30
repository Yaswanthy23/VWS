"use client";

import React, { useState } from "react";
import {
  Server,
  Cpu,
  HardDrive,
  Database,
  Calendar,
  Clock,
  FileCode,
  Copy,
  Check,
  RefreshCw,
  Sliders,
  Trash2,
  AlertTriangle,
  Shield,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";
import { useAuth } from "@/lib/AuthContext";
import { apiClient, ApiError } from "@/lib/api/client";
import type { VMOwnershipStatus, VMResponse } from "@/types/api";

export interface VMDetailsCardProps {
  vm: VMResponse;
  onRefresh: () => void;
  refreshing: boolean;
  onVMUpdated?: (updated: VMResponse) => void;
  onVMDeleted?: () => void;
}

export function VMDetailsCard({
  vm,
  onRefresh,
  refreshing,
  onVMUpdated,
  onVMDeleted,
}: VMDetailsCardProps) {
  const { hasPermission } = useAuth();
  const canEditHardware = hasPermission("vm:create");
  const canDeleteVM = hasPermission("vm:unregister");
  const canManageOwnership = hasPermission("vm:ownership");

  const [copied, setCopied] = useState<boolean>(false);

  // Ownership reclassification modal state (admin-only via vm:ownership)
  const [ownershipOpen, setOwnershipOpen] = useState<boolean>(false);
  const [ownershipInput, setOwnershipInput] = useState<VMOwnershipStatus>(
    vm.ownership_status ?? "UNCLASSIFIED"
  );
  const [ownershipReason, setOwnershipReason] = useState<string>("");
  const [savingOwnership, setSavingOwnership] = useState<boolean>(false);
  const [ownershipError, setOwnershipError] = useState<string | null>(null);

  // Edit Hardware modal state
  const [editOpen, setEditOpen] = useState<boolean>(false);
  const [cpusInput, setCpusInput] = useState<number>(vm.cpus);
  const [memoryInput, setMemoryInput] = useState<number>(vm.memory_mb);
  const [diskInput, setDiskInput] = useState<number>(vm.disk_gb || 20);
  const [savingHardware, setSavingHardware] = useState<boolean>(false);
  const [hardwareError, setHardwareError] = useState<string | null>(null);

  // Delete / Unregister modal state
  const [deleteOpen, setDeleteOpen] = useState<boolean>(false);
  const [deleteFiles, setDeleteFiles] = useState<boolean>(false);
  const [deleteConfirmStep, setDeleteConfirmStep] = useState<boolean>(false);
  const [deleting, setDeleting] = useState<boolean>(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const openOwnershipModal = () => {
    setOwnershipInput(vm.ownership_status ?? "UNCLASSIFIED");
    setOwnershipReason("");
    setOwnershipError(null);
    setOwnershipOpen(true);
  };

  const handleSaveOwnership = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingOwnership(true);
    setOwnershipError(null);
    try {
      const updated = await apiClient.vms.updateOwnership(vm.id, {
        ownership_status: ownershipInput,
        reason: ownershipReason.trim() ? ownershipReason.trim() : null,
      });
      setOwnershipOpen(false);
      onVMUpdated?.(updated);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setOwnershipError(err.message);
      } else {
        setOwnershipError("Failed to update VM ownership status.");
      }
    } finally {
      setSavingOwnership(false);
    }
  };

  const isStopped = vm.status === "stopped";

  const copyPath = () => {
    navigator.clipboard.writeText(vm.vmx_path);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const openEditModal = () => {
    setCpusInput(vm.cpus);
    setMemoryInput(vm.memory_mb);
    setDiskInput(vm.disk_gb || 20);
    setHardwareError(null);
    setEditOpen(true);
  };

  const handleSaveHardware = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingHardware(true);
    setHardwareError(null);
    try {
      const payload: { cpus?: number; memory_mb?: number; disk_gb?: number } = {
        cpus: cpusInput,
        memory_mb: memoryInput,
      };
      if (vm.disk_gb != null && diskInput !== vm.disk_gb) {
        payload.disk_gb = diskInput;
      } else if (vm.disk_gb == null && diskInput > 0) {
        payload.disk_gb = diskInput;
      }
      const updated = await apiClient.vms.updateHardware(vm.id, payload);
      onVMUpdated?.(updated);
      setEditOpen(false);
    } catch (err: unknown) {
      setHardwareError(
        err instanceof ApiError ? err.message : "Failed to update VM hardware."
      );
    } finally {
      setSavingHardware(false);
    }
  };

  const handleDeleteVM = async () => {
    setDeleting(true);
    setDeleteError(null);
    try {
      await apiClient.vms.unregister(vm.id, deleteFiles);
      setDeleteOpen(false);
      onVMDeleted?.();
    } catch (err: unknown) {
      setDeleteError(
        err instanceof ApiError ? err.message : "Failed to delete virtual machine."
      );
    } finally {
      setDeleting(false);
    }
  };

  const formatDate = (isoStr: string) => {
    try {
      const date = new Date(isoStr);
      return date.toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return isoStr;
    }
  };

  const ramFormatted =
    vm.memory_mb >= 1024
      ? `${(vm.memory_mb / 1024).toFixed(1)} GB (${vm.memory_mb} MB)`
      : `${vm.memory_mb} MB`;

  return (
    <div className="space-y-6">
      {/* Top Banner & Status Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start space-x-4">
          <div className="w-12 h-12 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center shrink-0 border border-blue-100">
            <Server className="w-6 h-6" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-bold text-slate-900 tracking-tight">
                {vm.name}
              </h1>
              <Badge status={vm.status} />
              {vm.ownership_status && (
                <span
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium border ${
                    vm.ownership_status === "VWS_MANAGED"
                      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                      : vm.ownership_status === "PROTECTED_EXTERNAL"
                      ? "bg-amber-50 text-amber-800 border-amber-200"
                      : "bg-slate-100 text-slate-700 border-slate-200"
                  }`}
                >
                  <Shield className="w-3 h-3" />
                  <span>{vm.ownership_status}</span>
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {vm.description || "No description provided for this virtual machine."}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-end md:self-auto">
          {canManageOwnership && (
            <Button
              variant="outline"
              size="sm"
              onClick={openOwnershipModal}
              disabled={refreshing}
              icon={<Shield className="w-3.5 h-3.5 text-blue-600" />}
              title="Reclassify VM ownership status (Admin only)"
            >
              Ownership
            </Button>
          )}

          {canEditHardware && (
            <Button
              variant="outline"
              size="sm"
              onClick={openEditModal}
              disabled={!isStopped || refreshing}
              icon={<Sliders className="w-3.5 h-3.5 text-slate-600" />}
              title={
                isStopped
                  ? "Modify CPU, RAM, or expand virtual disk"
                  : "Power off VM before editing hardware"
              }
            >
              Edit Hardware
            </Button>
          )}

          {canDeleteVM && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setDeleteFiles(false);
                setDeleteConfirmStep(false);
                setDeleteError(null);
                setDeleteOpen(true);
              }}
              disabled={refreshing}
              icon={<Trash2 className="w-3.5 h-3.5 text-rose-600" />}
              className="text-rose-600 border-rose-200 hover:bg-rose-50"
            >
              Delete VM
            </Button>
          )}

          <Button
            variant="outline"
            size="sm"
            onClick={onRefresh}
            loading={refreshing}
            icon={<RefreshCw className="w-3.5 h-3.5 text-slate-600" />}
            title="Sync runtime status directly from VMware hypervisor"
          >
            Refresh Status
          </Button>
        </div>
      </div>

      {/* Grid of Detailed Specs */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Specifications Card */}
        <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Hardware & Platform
            </h3>
            {canEditHardware && !isStopped && (
              <span className="text-[11px] text-amber-600">
                Stop VM to edit CPU, RAM, or disk
              </span>
            )}
          </div>
          <dl className="grid grid-cols-1 gap-3 text-xs">
            <div className="flex items-center justify-between py-1 border-b border-slate-50">
              <dt className="text-slate-500 flex items-center space-x-1.5">
                <Cpu className="w-3.5 h-3.5 text-slate-400" />
                <span>Processors (vCPU)</span>
              </dt>
              <dd className="font-semibold text-slate-800">{vm.cpus} Cores</dd>
            </div>

            <div className="flex items-center justify-between py-1 border-b border-slate-50">
              <dt className="text-slate-500 flex items-center space-x-1.5">
                <HardDrive className="w-3.5 h-3.5 text-slate-400" />
                <span>Configured Memory</span>
              </dt>
              <dd className="font-semibold text-slate-800">{ramFormatted}</dd>
            </div>

            <div className="flex items-center justify-between py-1 border-b border-slate-50">
              <dt className="text-slate-500 flex items-center space-x-1.5">
                <Database className="w-3.5 h-3.5 text-slate-400" />
                <span>Virtual Disk (Primary)</span>
              </dt>
              <dd className="font-semibold text-slate-800">
                {vm.disk_gb != null ? `${vm.disk_gb} GB` : "—"}
              </dd>
            </div>

            <div className="flex items-center justify-between py-1 border-b border-slate-50">
              <dt className="text-slate-500 flex items-center space-x-1.5">
                <Server className="w-3.5 h-3.5 text-slate-400" />
                <span>Guest Operating System</span>
              </dt>
              <dd className="font-mono text-slate-800 font-medium">
                {vm.guest_os || "other"}
              </dd>
            </div>

            <div className="flex items-center justify-between py-1">
              <dt className="text-slate-500">Inventory VM ID</dt>
              <dd className="font-mono text-slate-800 font-medium">#{vm.id}</dd>
            </div>
          </dl>
        </div>

        {/* Hypervisor Storage & Metadata Card */}
        <div className="bg-white border border-slate-200 rounded-lg p-6 shadow-xs space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 border-b border-slate-100 pb-3">
            Storage & Audit Metadata
          </h3>
          <dl className="grid grid-cols-1 gap-3 text-xs">
            {/* VMX Path with Copy */}
            <div className="space-y-1.5 py-1 border-b border-slate-50">
              <dt className="text-slate-500 flex items-center justify-between">
                <span className="flex items-center space-x-1.5">
                  <FileCode className="w-3.5 h-3.5 text-slate-400" />
                  <span>VMX Configuration File</span>
                </span>
                <button
                  onClick={copyPath}
                  className="text-[11px] text-blue-600 hover:text-blue-700 flex items-center space-x-1 cursor-pointer"
                  title="Copy path to clipboard"
                >
                  {copied ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-600" />
                      <span className="text-emerald-600">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </dt>
              <dd className="p-2 bg-slate-50 border border-slate-200 rounded font-mono text-[11px] text-slate-800 break-all select-all">
                {vm.vmx_path}
              </dd>
            </div>

            <div className="flex items-center justify-between py-1 border-b border-slate-50">
              <dt className="text-slate-500 flex items-center space-x-1.5">
                <Calendar className="w-3.5 h-3.5 text-slate-400" />
                <span>Registered At</span>
              </dt>
              <dd className="font-mono text-slate-700">{formatDate(vm.created_at)}</dd>
            </div>

            <div className="flex items-center justify-between py-1">
              <dt className="text-slate-500 flex items-center space-x-1.5">
                <Clock className="w-3.5 h-3.5 text-slate-400" />
                <span>Last Synchronized</span>
              </dt>
              <dd className="font-mono text-slate-700">{formatDate(vm.updated_at)}</dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Edit Hardware Modal */}
      {editOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl max-w-md w-full p-6 space-y-4">
            <h3 className="text-base font-bold text-slate-900">
              Modify Hardware — {vm.name}
            </h3>
            <p className="text-xs text-slate-500">
              Update vCPU count, memory (MB), or expand the virtual disk (GB). Disks can only be expanded, not shrunk.
            </p>

            {hardwareError && <Alert type="error">{hardwareError}</Alert>}

            <form onSubmit={handleSaveHardware} className="space-y-4 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Processors (vCPU)
                </label>
                <input
                  type="number"
                  min={1}
                  max={64}
                  value={cpusInput}
                  onChange={(e) => setCpusInput(Number(e.target.value))}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                  required
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Memory (MB, multiple of 4)
                </label>
                <input
                  type="number"
                  min={128}
                  max={65536}
                  step={4}
                  value={memoryInput}
                  onChange={(e) => setMemoryInput(Number(e.target.value))}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                  required
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Virtual Disk (GB{vm.disk_gb != null ? `, min ${vm.disk_gb} GB` : ""})
                </label>
                <input
                  type="number"
                  min={vm.disk_gb || 1}
                  max={2048}
                  value={diskInput}
                  onChange={(e) => setDiskInput(Number(e.target.value))}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setEditOpen(false)}
                  disabled={savingHardware}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  loading={savingHardware}
                >
                  Save Changes
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete / Unregister Modal */}
      {deleteOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl max-w-md w-full p-6 space-y-4">
            <div className="flex items-center space-x-2 text-rose-600">
              <AlertTriangle className="w-5 h-5" />
              <h3 className="text-base font-bold text-slate-900">
                Remove Virtual Machine — {vm.name}
              </h3>
            </div>

            {deleteError && <Alert type="error">{deleteError}</Alert>}

            {!deleteConfirmStep ? (
              <>
                <div className="space-y-3 text-xs text-slate-600">
                  <label className="flex items-start space-x-2.5 p-3 rounded-lg border border-slate-200 cursor-pointer hover:bg-slate-50">
                    <input
                      type="radio"
                      name="deleteMode"
                      checked={!deleteFiles}
                      onChange={() => setDeleteFiles(false)}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-slate-800">
                        Unregister from VWS only
                      </div>
                      <div className="text-slate-500">
                        Removes the VM from the VWS inventory; files remain on host disk.
                      </div>
                    </div>
                  </label>

                  <label
                    className={`flex items-start space-x-2.5 p-3 rounded-lg border cursor-pointer ${
                      isStopped
                        ? "border-rose-200 hover:bg-rose-50/50"
                        : "border-slate-200 opacity-60 cursor-not-allowed"
                    }`}
                  >
                    <input
                      type="radio"
                      name="deleteMode"
                      checked={deleteFiles}
                      disabled={!isStopped}
                      onChange={() => setDeleteFiles(true)}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-rose-700">
                        Delete VM permanently from disk
                      </div>
                      <div className="text-slate-500">
                        {isStopped
                          ? "Permanently deletes the VM directory (.vmx, .vmdk, logs) from disk."
                          : "Stop the VM before deleting its files from disk."}
                      </div>
                    </div>
                  </label>
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => setDeleteOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    onClick={() => setDeleteConfirmStep(true)}
                    className="bg-rose-600 hover:bg-rose-700 text-white"
                  >
                    Continue
                  </Button>
                </div>
              </>
            ) : (
              <>
                <div className="p-3.5 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-800 space-y-1">
                  <p className="font-semibold text-rose-900">
                    Are you sure you want to {deleteFiles ? "permanently delete" : "unregister"} &quot;{vm.name}&quot;?
                  </p>
                  <p className="text-rose-700">
                    {deleteFiles
                      ? "This will permanently erase the VM folder, virtual disk (.vmdk), and configuration (.vmx) from the host disk. This cannot be undone."
                      : "This will remove the VM from VWS inventory while keeping its files on disk."}
                  </p>
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setDeleteConfirmStep(false)}
                    disabled={deleting}
                  >
                    No, Go Back
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    loading={deleting}
                    onClick={handleDeleteVM}
                    className="bg-rose-600 hover:bg-rose-700 text-white"
                  >
                    {deleteFiles ? "Yes, Delete Permanently" : "Yes, Unregister VM"}
                  </Button>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Admin-Only Ownership Reclassification Modal */}
      {ownershipOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4">
          <div className="bg-white rounded-xl border border-slate-200 shadow-xl w-full max-w-md p-6 space-y-4">
            <div className="flex items-center space-x-2">
              <Shield className="w-5 h-5 text-blue-600" />
              <h3 className="text-base font-bold text-slate-900">
                VM Ownership Classification
              </h3>
            </div>
            <p className="text-xs text-slate-600">
              Control whether VWS and AI operators can manage lifecycle, hardware, and guest SSH execution for{" "}
              <span className="font-semibold text-slate-900">{vm.name}</span>.
            </p>

            {ownershipError && (
              <Alert type="error" title="Update Failed">
                {ownershipError}
              </Alert>
            )}

            <form onSubmit={handleSaveOwnership} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Ownership Status
                </label>
                <select
                  value={ownershipInput}
                  onChange={(e) => setOwnershipInput(e.target.value as VMOwnershipStatus)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="VWS_MANAGED">
                    VWS_MANAGED — Full VWS lifecycle, hardware &amp; SSH execution
                  </option>
                  <option value="UNCLASSIFIED">
                    UNCLASSIFIED — Read-only until classified
                  </option>
                  <option value="PROTECTED_EXTERNAL">
                    PROTECTED_EXTERNAL — Strictly read-only &amp; protected
                  </option>
                </select>
              </div>

              {ownershipInput === "VWS_MANAGED" && vm.ownership_status !== "VWS_MANAGED" && (
                <Alert type="warning" title="Confirm VWS Management">
                  Marking this VM as <strong>VWS_MANAGED</strong> permits lifecycle actions, hardware changes, and guest SSH command execution by authorized operators.
                </Alert>
              )}

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Audit Reason (optional)
                </label>
                <input
                  type="text"
                  maxLength={255}
                  value={ownershipReason}
                  onChange={(e) => setOwnershipReason(e.target.value)}
                  placeholder="e.g. Approved for VWS & AI operator management"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setOwnershipOpen(false)}
                  disabled={savingOwnership}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  loading={savingOwnership}
                >
                  Save Ownership
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
