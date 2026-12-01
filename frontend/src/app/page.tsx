"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  Server,
  Compass,
  RefreshCw,
  Plus,
} from "lucide-react";
import { VMStats } from "@/components/vms/VMStats";
import { VMTable } from "@/components/vms/VMTable";
import { CreateVMWizardModal } from "@/components/vms/CreateVMWizardModal";
import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { apiClient, ApiError } from "@/lib/api/client";
import { useAuth } from "@/lib/AuthContext";
import type { ProvisionVMResponse, VMResponse } from "@/types/api";

export default function DashboardPage() {
  const { hasPermission } = useAuth();
  const canCreate = hasPermission("vm:create");
  const canRegister = hasPermission("vm:register");

  const [vms, setVMs] = useState<VMResponse[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [isCreateOpen, setIsCreateOpen] = useState<boolean>(false);
  const [provisionBanner, setProvisionBanner] = useState<string | null>(null);

  const fetchInventory = useCallback(async (sync: boolean = true) => {
    setLoading(true);
    setError(null);
    try {
      const vmList = await apiClient.vms.list(sync);
      setVMs(vmList);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setError("Permission Denied (403): You do not have permission to view virtual machines.");
        } else {
          setError(err.message);
        }
      } else {
        setError("Failed to fetch virtual machines from backend.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchInventory(true);
  }, [fetchInventory]);

  return (
    <div className="space-y-6">
      {/* Dashboard Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center gap-2.5">
            <Server className="w-6 h-6 text-blue-600" />
            <span>Virtual Machine Inventory</span>
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Real-time management and state synchronization for local VMware Workstation Pro VMs.
          </p>
        </div>

        {/* Quick Actions */}
        <div className="flex flex-wrap items-center gap-2">
          {canCreate && (
            <Button
              variant="primary"
              size="md"
              onClick={() => {
                setProvisionBanner(null);
                setIsCreateOpen(true);
              }}
              icon={<Plus className="w-4 h-4" />}
            >
              Create Virtual Machine
            </Button>
          )}
          <Link href="/discovery">
            <Button
              variant={canCreate ? "outline" : "primary"}
              size="md"
              icon={<Compass className="w-4 h-4" />}
            >
              {canRegister ? "Discover & Register VMs" : "Discover VM Storage"}
            </Button>
          </Link>
          <Button
            variant="outline"
            size="md"
            onClick={() => fetchInventory(true)}
            loading={loading}
            icon={<RefreshCw className="w-4 h-4 text-slate-600" />}
            title="Force synchronization with VMware Workstation runtime"
          >
            Sync Status
          </Button>
        </div>
      </div>

      {provisionBanner && (
        <Alert type="success" title="Virtual Machine Created">
          {provisionBanner}
        </Alert>
      )}

      {/* Error / Offline Banner */}
      {error && (
        <Alert type="error" title="Inventory Sync Error">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <span>{error}</span>
            <Button
              variant="outline"
              size="sm"
              onClick={() => fetchInventory(true)}
              className="bg-white text-rose-700 border-rose-300 hover:bg-rose-50 shrink-0"
            >
              Retry Connection
            </Button>
          </div>
        </Alert>
      )}

      {/* Status Breakdown Metrics */}
      <VMStats vms={vms} />

      {/* VM Table Section */}
      <VMTable
        vms={vms}
        loading={loading}
        onRefresh={() => fetchInventory(true)}
      />

      {/* 7-Step VM Creation Wizard (Admin Only) */}
      {canCreate && (
        <CreateVMWizardModal
          isOpen={isCreateOpen}
          onClose={() => setIsCreateOpen(false)}
          onCreated={(result: ProvisionVMResponse) => {
            const startMsg = result.started
              ? "and powered on."
              : result.start_error
              ? `(created, but auto-start failed: ${result.start_error})`
              : "and registered in inventory.";
            setProvisionBanner(`VM "${result.vm.name}" was provisioned ${startMsg}`);
            fetchInventory(true);
          }}
        />
      )}
    </div>
  );
}
