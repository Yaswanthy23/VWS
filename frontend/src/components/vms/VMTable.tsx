"use client";

import React, { useState, useMemo } from "react";
import Link from "next/link";
import { Search, Filter, RefreshCw, Compass, Server, Cpu, HardDrive } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import type { VMResponse } from "@/types/api";

export interface VMTableProps {
  vms: VMResponse[];
  loading: boolean;
  onRefresh: () => void;
}

export function VMTable({ vms, loading, onRefresh }: VMTableProps) {
  const [searchTerm, setSearchTerm] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<string>("all");

  const filteredVMs = useMemo(() => {
    return vms.filter((vm) => {
      const matchesSearch =
        searchTerm === "" ||
        vm.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        vm.guest_os.toLowerCase().includes(searchTerm.toLowerCase()) ||
        vm.vmx_path.toLowerCase().includes(searchTerm.toLowerCase());

      const matchesStatus =
        statusFilter === "all" || vm.status === statusFilter;

      return matchesSearch && matchesStatus;
    });
  }, [vms, searchTerm, statusFilter]);

  return (
    <div className="bg-white border border-slate-200 rounded-lg shadow-xs overflow-hidden">
      {/* Table Controls Bar */}
      <div className="p-4 border-b border-slate-200 bg-slate-50/50 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        {/* Search Input */}
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search by name, guest OS, or path..."
            className="w-full pl-9 pr-4 py-1.5 text-xs bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 hover:border-slate-400"
          />
        </div>

        {/* Status Filter & Actions */}
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 text-xs text-slate-600 bg-white border border-slate-300 rounded-md px-2.5 py-1.5">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-transparent text-xs text-slate-700 font-medium focus:outline-none cursor-pointer"
            >
              <option value="all">All Statuses ({vms.length})</option>
              <option value="running">Running</option>
              <option value="stopped">Stopped</option>
              <option value="suspended">Suspended</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>

          <Button
            variant="outline"
            size="sm"
            onClick={onRefresh}
            loading={loading}
            icon={<RefreshCw className="w-3.5 h-3.5 text-slate-600" />}
            title="Sync VM runtime status from VMware hypervisor"
          >
            Refresh
          </Button>

          <Link href="/discovery">
            <Button
              variant="primary"
              size="sm"
              icon={<Compass className="w-3.5 h-3.5 text-white" />}
            >
              Discover VMs
            </Button>
          </Link>
        </div>
      </div>

      {/* Table Content */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="bg-slate-50 border-b border-slate-200 text-slate-500 font-medium tracking-wider uppercase text-[11px]">
              <th className="py-3 px-4">Virtual Machine</th>
              <th className="py-3 px-4">Status</th>
              <th className="py-3 px-4">Guest OS</th>
              <th className="py-3 px-4">Hardware Specs</th>
              <th className="py-3 px-4">Storage Path</th>
              <th className="py-3 px-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading && vms.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-12 text-center text-slate-400">
                  <div className="flex flex-col items-center justify-center space-y-2">
                    <RefreshCw className="w-6 h-6 animate-spin text-blue-500" />
                    <span className="text-sm font-medium text-slate-600">Loading VM Inventory...</span>
                    <span className="text-xs text-slate-400">Querying registered VMs and VMware Workstation runtime</span>
                  </div>
                </td>
              </tr>
            ) : filteredVMs.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-12 text-center text-slate-400">
                  <div className="flex flex-col items-center justify-center space-y-3 max-w-sm mx-auto">
                    <div className="w-10 h-10 rounded-full bg-slate-100 flex items-center justify-center text-slate-400">
                      <Server className="w-5 h-5" />
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-slate-700">No virtual machines found</p>
                      <p className="text-xs text-slate-500 mt-1">
                        {searchTerm || statusFilter !== "all"
                          ? "No registered VMs match the active search or status filter."
                          : "No VMs are currently registered in the database inventory. Use VM Discovery to scan approved directories."}
                      </p>
                    </div>
                    {(!searchTerm && statusFilter === "all") && (
                      <Link href="/discovery">
                        <Button size="sm" variant="primary" icon={<Compass className="w-3.5 h-3.5" />}>
                          Scan For Existing VMs
                        </Button>
                      </Link>
                    )}
                  </div>
                </td>
              </tr>
            ) : (
              filteredVMs.map((vm) => (
                <tr
                  key={vm.id}
                  className="hover:bg-slate-50/80 transition-colors group"
                >
                  {/* Name and Description */}
                  <td className="py-3 px-4">
                    <div className="flex items-center space-x-2.5">
                      <div className="w-7 h-7 rounded bg-slate-100 text-slate-600 flex items-center justify-center shrink-0 border border-slate-200">
                        <Server className="w-3.5 h-3.5" />
                      </div>
                      <div>
                        <div className="font-semibold text-slate-900 group-hover:text-blue-600 transition-colors">
                          {vm.name}
                        </div>
                        {vm.description && (
                          <p className="text-[11px] text-slate-500 line-clamp-1">{vm.description}</p>
                        )}
                      </div>
                    </div>
                  </td>

                  {/* Status Badge */}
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
                      <span className="flex items-center space-x-1" title="CPU Cores">
                        <Cpu className="w-3 h-3 text-slate-400" />
                        <span>{vm.cpus} vCPU</span>
                      </span>
                      <span className="flex items-center space-x-1" title="Memory Allocation">
                        <HardDrive className="w-3 h-3 text-slate-400" />
                        <span>{vm.memory_mb >= 1024 ? `${(vm.memory_mb / 1024).toFixed(1)} GB` : `${vm.memory_mb} MB`}</span>
                      </span>
                    </div>
                  </td>

                  {/* Storage Path */}
                  <td className="py-3 px-4 font-mono text-[11px] text-slate-500 max-w-xs truncate" title={vm.vmx_path}>
                    {vm.vmx_path}
                  </td>

                  {/* Actions Link */}
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <Link
                      href={`/vms/${vm.id}`}
                      className="text-xs font-semibold text-blue-600 hover:text-blue-800 hover:underline"
                    >
                      View Details →
                    </Link>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Table Footer */}
      <div className="p-3 bg-slate-50 border-t border-slate-200 flex items-center justify-between text-xs text-slate-500">
        <span>
          Showing {filteredVMs.length} of {vms.length} registered VMs
        </span>
        <span className="font-mono text-[11px]">
          Runtime sync enabled
        </span>
      </div>
    </div>
  );
}
