import React from "react";
import { Server, Play, Square, Pause, HelpCircle } from "lucide-react";
import type { VMResponse } from "@/types/api";

export interface VMStatsProps {
  vms: VMResponse[];
}

export function VMStats({ vms }: VMStatsProps) {
  const total = vms.length;
  const running = vms.filter((vm) => vm.status === "running").length;
  const stopped = vms.filter((vm) => vm.status === "stopped").length;
  const suspended = vms.filter((vm) => vm.status === "suspended").length;
  const unknown = vms.filter((vm) => vm.status === "unknown").length;

  const statCards = [
    {
      label: "Total VMs",
      count: total,
      icon: Server,
      iconColor: "text-blue-600",
      bgColor: "bg-blue-50",
    },
    {
      label: "Running",
      count: running,
      icon: Play,
      iconColor: "text-emerald-600",
      bgColor: "bg-emerald-50",
    },
    {
      label: "Stopped",
      count: stopped,
      icon: Square,
      iconColor: "text-slate-600",
      bgColor: "bg-slate-100",
    },
    {
      label: "Suspended",
      count: suspended,
      icon: Pause,
      iconColor: "text-amber-600",
      bgColor: "bg-amber-50",
    },
    {
      label: "Unknown",
      count: unknown,
      icon: HelpCircle,
      iconColor: "text-rose-600",
      bgColor: "bg-rose-50",
    },
  ];

  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
      {statCards.map((stat) => {
        const Icon = stat.icon;
        return (
          <div
            key={stat.label}
            className="bg-white border border-slate-200 rounded-lg p-4 shadow-xs flex items-center justify-between"
          >
            <div>
              <p className="text-xs font-medium text-slate-500 uppercase tracking-wider">
                {stat.label}
              </p>
              <p className="text-2xl font-bold text-slate-900 mt-1">{stat.count}</p>
            </div>
            <div
              className={`w-9 h-9 rounded-lg ${stat.bgColor} ${stat.iconColor} flex items-center justify-center shrink-0`}
            >
              <Icon className="w-4 h-4" />
            </div>
          </div>
        );
      })}
    </div>
  );
}
