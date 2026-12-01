"use client";

import React from "react";
import {
  AlertTriangle,
  PowerOff,
  RotateCcw,
  Play,
  Square,
  RefreshCw,
  Pause,
} from "lucide-react";
import { Modal } from "@/components/ui/Modal";
import { Button } from "@/components/ui/Button";

export type DestructiveActionType =
  | "start"
  | "graceful_stop"
  | "graceful_restart"
  | "suspend"
  | "hard_stop"
  | "hard_reset";

export interface ConfirmationModalProps {
  isOpen: boolean;
  onClose: () => void;
  onConfirm: () => void;
  actionType: DestructiveActionType;
  vmName: string;
  loading: boolean;
}

const ACTION_CONFIG: Record<
  DestructiveActionType,
  {
    title: string;
    confirmLabel: string;
    description: string;
    destructive: boolean;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  start: {
    title: "Confirm Start Virtual Machine",
    confirmLabel: "Yes, Start VM",
    description: "Power on this virtual machine headlessly in the background?",
    destructive: false,
    Icon: Play,
  },
  graceful_stop: {
    title: "Confirm Graceful Stop",
    confirmLabel: "Yes, Stop VM",
    description:
      "Send a graceful ACPI shutdown signal to cleanly power off the guest operating system?",
    destructive: false,
    Icon: Square,
  },
  graceful_restart: {
    title: "Confirm Graceful Restart",
    confirmLabel: "Yes, Restart VM",
    description:
      "Send a graceful ACPI restart signal to reboot the guest operating system?",
    destructive: false,
    Icon: RefreshCw,
  },
  suspend: {
    title: "Confirm Suspend Virtual Machine",
    confirmLabel: "Yes, Suspend VM",
    description:
      "Suspend the running state of this virtual machine to disk?",
    destructive: false,
    Icon: Pause,
  },
  hard_stop: {
    title: "Confirm Hard Stop (Power Cut)",
    confirmLabel: "Yes, Force Power Cut",
    description:
      "Performing a hard power cut abruptly cuts power without allowing the guest OS to flush filesystem buffers or shut down services cleanly.",
    destructive: true,
    Icon: PowerOff,
  },
  hard_reset: {
    title: "Confirm Hard Reset",
    confirmLabel: "Yes, Force Hard Reset",
    description:
      "Performing a hard reset immediately power-cycles the virtual hardware without clean guest OS ACPI reboot sequences.",
    destructive: true,
    Icon: RotateCcw,
  },
};

export function ConfirmationModal({
  isOpen,
  onClose,
  onConfirm,
  actionType,
  vmName,
  loading,
}: ConfirmationModalProps) {
  const cfg = ACTION_CONFIG[actionType];
  const Icon = cfg.Icon;

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={cfg.title}
      maxWidth="md"
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={loading}>
            No, Cancel
          </Button>
          <Button
            variant={cfg.destructive ? "danger" : "primary"}
            onClick={onConfirm}
            loading={loading}
            icon={<Icon className="w-4 h-4" />}
          >
            {cfg.confirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {cfg.destructive ? (
          <div className="flex items-start gap-3 p-3.5 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-800">
            <AlertTriangle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <p className="font-semibold text-rose-900">
                High Risk: Potential Data Loss & Disk Corruption
              </p>
              <p className="leading-relaxed text-rose-700">
                {cfg.description}
              </p>
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-600 leading-relaxed">
            {cfg.description}
          </p>
        )}

        <div className="p-3 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-700 select-all">
          Target VM: <strong className="font-semibold text-slate-900">{vmName}</strong>
        </div>
      </div>
    </Modal>
  );
}
