import React from "react";
import type { VMStatus } from "@/types/api";

export interface BadgeProps {
  status?: VMStatus | "registered" | "unregistered";
  variant?: "neutral" | "success" | "warning" | "danger" | "info";
  children?: React.ReactNode;
  className?: string;
}

export function Badge({ status, variant, children, className = "" }: BadgeProps) {
  let style = "bg-slate-100 text-slate-700 border-slate-200";
  let dotColor = "bg-slate-400";
  let label = children;

  if (status) {
    switch (status) {
      case "running":
        style = "bg-emerald-50 text-emerald-700 border-emerald-200";
        dotColor = "bg-emerald-500";
        label = label || "Running";
        break;
      case "stopped":
        style = "bg-slate-100 text-slate-700 border-slate-300";
        dotColor = "bg-slate-400";
        label = label || "Stopped";
        break;
      case "suspended":
        style = "bg-amber-50 text-amber-700 border-amber-200";
        dotColor = "bg-amber-500";
        label = label || "Suspended";
        break;
      case "unknown":
        style = "bg-rose-50 text-rose-700 border-rose-200";
        dotColor = "bg-rose-500";
        label = label || "Unknown";
        break;
      case "registered":
        style = "bg-blue-50 text-blue-700 border-blue-200";
        dotColor = "bg-blue-500";
        label = label || "Registered";
        break;
      case "unregistered":
        style = "bg-slate-100 text-slate-600 border-slate-200";
        dotColor = "bg-slate-400";
        label = label || "Unregistered";
        break;
    }
  } else if (variant) {
    switch (variant) {
      case "success":
        style = "bg-emerald-50 text-emerald-700 border-emerald-200";
        dotColor = "bg-emerald-500";
        break;
      case "warning":
        style = "bg-amber-50 text-amber-700 border-amber-200";
        dotColor = "bg-amber-500";
        break;
      case "danger":
        style = "bg-rose-50 text-rose-700 border-rose-200";
        dotColor = "bg-rose-500";
        break;
      case "info":
        style = "bg-blue-50 text-blue-700 border-blue-200";
        dotColor = "bg-blue-500";
        break;
      case "neutral":
      default:
        style = "bg-slate-100 text-slate-700 border-slate-200";
        dotColor = "bg-slate-400";
        break;
    }
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border ${style} ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotColor}`} />
      <span>{label}</span>
    </span>
  );
}
