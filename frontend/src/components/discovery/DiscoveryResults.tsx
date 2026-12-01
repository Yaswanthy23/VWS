"use client";

import React, { useState } from "react";
import { Folder, Cpu, HardDrive, PlusCircle, Check, AlertCircle, Server } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { RegisterModal } from "@/components/vms/RegisterModal";
import { useAuth } from "@/lib/AuthContext";
import type { DiscoveredVM, DiscoveryResponse, VMResponse } from "@/types/api";

export interface DiscoveryResultsProps {
  discoveryData: DiscoveryResponse | null;
  loading: boolean;
  onVMRegistered: (vm: VMResponse) => void;
}

export function DiscoveryResults({
  discoveryData,
  loading,
  onVMRegistered,
}: DiscoveryResultsProps) {
  const { hasPermission } = useAuth();
  const canRegister = hasPermission("vm:register");

  const [selectedVM, setSelectedVM] = useState<DiscoveredVM | null>(null);
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [locallyRegisteredPaths, setLocallyRegisteredPaths] = useState<Set<string>>(new Set());

  const handleOpenRegister = (vm: DiscoveredVM) => {
    setSelectedVM(vm);
    setIsModalOpen(true);
  };

  const handleSuccess = (registeredVM: VMResponse) => {
    // Add path to locally registered set so UI immediately reflects registration
    setLocallyRegisteredPaths((prev) => new Set(prev).add(registeredVM.vmx_path));
    onVMRegistered(registeredVM);
  };

  if (!discoveryData && !loading) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-12 text-center shadow-xs">
        <div className="w-12 h-12 rounded-full bg-slate-100 flex items-center justify-center text-slate-400 mx-auto mb-3">
          <Folder className="w-6 h-6" />
        </div>
        <h3 className="text-sm font-semibold text-slate-800">No directory scan performed yet</h3>
        <p className="text-xs text-slate-500 max-w-sm mx-auto mt-1">
          Select a search depth and click &quot;Scan Storage Directories&quot; to discover unregistered .vmx virtual machine files.
        </p>
      </div>
    );
  }

  const vms = discoveryData?.vms || [];
  const scannedDirs = discoveryData?.scanned_directories || [];
  const registeredCount = vms.filter(
    (vm) => vm.is_registered || locallyRegisteredPaths.has(vm.vmx_path)
  ).length;
  const unregisteredCount = vms.length - registeredCount;

  return (
    <div className="space-y-6">
      {/* Scan Summary Banner */}
      {discoveryData && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 shadow-xs">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h4 className="text-sm font-semibold text-slate-900">
                Storage Scan Summary
              </h4>
              <p className="text-xs text-slate-500 mt-0.5">
                Scan inspected {scannedDirs.length} configured directory trees for valid <code>.vmx</code> files.
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs">
              <span className="px-3 py-1.5 bg-slate-100 text-slate-700 rounded-md font-medium border border-slate-200">
                Found: <strong className="font-semibold text-slate-900">{vms.length}</strong>
              </span>
              <span className="px-3 py-1.5 bg-blue-50 text-blue-700 rounded-md font-medium border border-blue-200">
                Registered: <strong className="font-semibold text-blue-900">{registeredCount}</strong>
              </span>
              <span className="px-3 py-1.5 bg-emerald-50 text-emerald-700 rounded-md font-medium border border-emerald-200">
                Unregistered: <strong className="font-semibold text-emerald-900">{unregisteredCount}</strong>
              </span>
            </div>
          </div>

          {/* Directory paths list */}
          <div className="mt-3 pt-3 border-t border-slate-100 flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span className="font-medium text-slate-600">Scanned Roots:</span>
            {scannedDirs.map((dir) => (
              <span
                key={dir}
                className="font-mono text-[11px] bg-slate-50 text-slate-700 px-2 py-0.5 rounded border border-slate-200 truncate max-w-xs"
                title={dir}
              >
                {dir}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Discovered VMs Table */}
      <div className="bg-white border border-slate-200 rounded-lg shadow-xs overflow-hidden">
        <div className="p-4 border-b border-slate-200 bg-slate-50/50 flex items-center justify-between">
          <h4 className="text-sm font-semibold text-slate-800">
            Discovered Virtual Machines ({vms.length})
          </h4>
          <span className="text-[11px] text-slate-500">
            Click &quot;Register VM&quot; to review and add an unregistered VM
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-slate-500 font-medium tracking-wider uppercase text-[11px]">
                <th className="py-3 px-4">VM Display Name</th>
                <th className="py-3 px-4">Inventory Status</th>
                <th className="py-3 px-4">Runtime State</th>
                <th className="py-3 px-4">Guest OS</th>
                <th className="py-3 px-4">Hardware Specs</th>
                <th className="py-3 px-4">VMX File Path</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    <div className="flex flex-col items-center justify-center space-y-2">
                      <div className="w-6 h-6 border-2 border-blue-600 border-t-transparent rounded-full animate-spin" />
                      <span className="text-sm font-medium text-slate-600">
                        Scanning Directory Tree...
                      </span>
                      <span className="text-xs text-slate-400">
                        Recursively locating .vmx configurations up to configured depth
                      </span>
                    </div>
                  </td>
                </tr>
              ) : vms.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    <div className="flex flex-col items-center justify-center space-y-2 max-w-sm mx-auto">
                      <AlertCircle className="w-8 h-8 text-slate-300" />
                      <p className="text-sm font-semibold text-slate-700">No .vmx files found</p>
                      <p className="text-xs text-slate-500">
                        No VMware virtual machine configuration files were found in the scanned directories. Ensure your VMs are stored in approved directories.
                      </p>
                    </div>
                  </td>
                </tr>
              ) : (
                vms.map((vm) => {
                  const isRegistered =
                    vm.is_registered || locallyRegisteredPaths.has(vm.vmx_path);

                  return (
                    <tr
                      key={vm.vmx_path}
                      className="hover:bg-slate-50/80 transition-colors"
                    >
                      {/* Name */}
                      <td className="py-3 px-4">
                        <div className="flex items-center space-x-2">
                          <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          <span className="font-semibold text-slate-900">
                            {vm.display_name}
                          </span>
                        </div>
                      </td>

                      {/* Registration Status */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        {isRegistered ? (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border bg-blue-50 text-blue-700 border-blue-200">
                            <Check className="w-3 h-3 text-blue-600" />
                            <span>Registered {vm.registered_vm_id ? `(#${vm.registered_vm_id})` : ""}</span>
                          </span>
                        ) : (
                          <Badge status="unregistered">Unregistered</Badge>
                        )}
                      </td>

                      {/* Runtime State */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        <Badge status={vm.status} />
                      </td>

                      {/* Guest OS */}
                      <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                        {vm.guest_os || "other"}
                      </td>

                      {/* Hardware Specs */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center space-x-3 text-slate-600">
                          <span className="flex items-center space-x-1" title="vCPUs">
                            <Cpu className="w-3 h-3 text-slate-400" />
                            <span>{vm.cpus} vCPU</span>
                          </span>
                          <span className="flex items-center space-x-1" title="RAM">
                            <HardDrive className="w-3 h-3 text-slate-400" />
                            <span>{vm.memory_mb} MB</span>
                          </span>
                        </div>
                      </td>

                      {/* VMX Path */}
                      <td
                        className="py-3 px-4 font-mono text-[11px] text-slate-500 max-w-xs truncate"
                        title={vm.vmx_path}
                      >
                        {vm.vmx_path}
                      </td>

                      {/* Action */}
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {isRegistered ? (
                          <span
                            className="text-xs text-slate-400 cursor-default select-none"
                            title="This VM is already registered in the VWS inventory"
                          >
                            In Inventory
                          </span>
                        ) : canRegister ? (
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => handleOpenRegister(vm)}
                            icon={<PlusCircle className="w-3.5 h-3.5" />}
                          >
                            Register VM
                          </Button>
                        ) : (
                          <span
                            className="text-xs text-slate-400 italic cursor-default select-none"
                            title="Registering virtual machines requires operator or administrator permissions"
                          >
                            Read Only
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Review & Register Modal */}
      <RegisterModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        discoveredVM={selectedVM}
        onSuccess={handleSuccess}
      />
    </div>
  );
}
