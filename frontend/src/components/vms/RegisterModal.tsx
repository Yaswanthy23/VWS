"use client";

import React, { useState, useEffect } from "react";
import { Modal } from "@/components/ui/Modal";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Alert } from "@/components/ui/Alert";
import { apiClient, ApiError } from "@/lib/api/client";
import type { DiscoveredVM, VMResponse } from "@/types/api";

export interface RegisterModalProps {
  isOpen: boolean;
  onClose: () => void;
  discoveredVM?: DiscoveredVM | null;
  onSuccess: (registeredVM: VMResponse) => void;
}

export function RegisterModal({
  isOpen,
  onClose,
  discoveredVM,
  onSuccess,
}: RegisterModalProps) {
  const [name, setName] = useState<string>("");
  const [description, setDescription] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (discoveredVM) {
      setName(discoveredVM.display_name || "");
      setDescription("");
      setError(null);
    }
  }, [discoveredVM, isOpen]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!discoveredVM) return;

    setLoading(true);
    setError(null);

    try {
      const result = await apiClient.vms.register({
        vmx_path: discoveredVM.vmx_path,
        name: name.trim() || undefined,
        description: description.trim() || undefined,
      });
      onSuccess(result);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 409) {
          setError(
            err.message ||
              "This VM (.vmx path) is already registered in the inventory."
          );
        } else if (err.status === 403) {
          setError(
            err.message ||
              "The requested VMX path is outside configured allowed VM directories."
          );
        } else {
          setError(err.message);
        }
      } else {
        setError("An unexpected error occurred during VM registration.");
      }
    } finally {
      setLoading(false);
    }
  };

  if (!discoveredVM) return null;

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Register Virtual Machine"
      description="Review configuration and add this VM to the management inventory."
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button variant="primary" onClick={handleSubmit} loading={loading}>
            Register Virtual Machine
          </Button>
        </>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {error && (
          <Alert type="error" title="Registration Failed">
            {error}
          </Alert>
        )}

        {/* VMX Path - Read Only */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-slate-700">
            VMX File Path <span className="text-slate-400 font-normal">(Verified on Hypervisor)</span>
          </label>
          <div className="p-2.5 bg-slate-50 border border-slate-200 rounded-md font-mono text-xs text-slate-800 break-all select-all">
            {discoveredVM.vmx_path}
          </div>
        </div>

        {/* Display Name */}
        <Input
          label="Display Name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="e.g. Ubuntu Web Server"
          helperText="Custom friendly name in the VWS inventory."
          required
        />

        {/* Hardware Specs Preview */}
        <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg text-xs space-y-1.5">
          <div className="font-semibold text-slate-700">Discovered Specifications</div>
          <div className="grid grid-cols-2 gap-2 text-slate-600">
            <div>
              <span className="text-slate-400">Guest OS:</span> {discoveredVM.guest_os}
            </div>
            <div>
              <span className="text-slate-400">Processors:</span> {discoveredVM.cpus} vCPU
            </div>
            <div>
              <span className="text-slate-400">Memory:</span> {discoveredVM.memory_mb} MB
            </div>
            <div>
              <span className="text-slate-400">Current Status:</span>{" "}
              <span className="capitalize font-medium">{discoveredVM.status}</span>
            </div>
          </div>
        </div>

        {/* Optional Description */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-slate-700">
            Description <span className="text-slate-400 font-normal">(Optional)</span>
          </label>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            placeholder="e.g. Production staging server for API testing."
            className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md shadow-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 hover:border-slate-400"
          />
        </div>
      </form>
    </Modal>
  );
}
