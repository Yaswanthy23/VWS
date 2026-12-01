import React from "react";
import { AlertCircle, CheckCircle2, Info, AlertTriangle } from "lucide-react";

export interface AlertProps {
  type?: "info" | "success" | "warning" | "error";
  title?: string;
  children: React.ReactNode;
  className?: string;
}

export function Alert({
  type = "info",
  title,
  children,
  className = "",
}: AlertProps) {
  const typeConfig = {
    info: {
      container: "bg-blue-50 border-blue-200 text-blue-800",
      icon: <Info className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />,
      titleColor: "text-blue-900",
    },
    success: {
      container: "bg-emerald-50 border-emerald-200 text-emerald-800",
      icon: <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />,
      titleColor: "text-emerald-900",
    },
    warning: {
      container: "bg-amber-50 border-amber-200 text-amber-800",
      icon: <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />,
      titleColor: "text-amber-900",
    },
    error: {
      container: "bg-rose-50 border-rose-200 text-rose-800",
      icon: <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />,
      titleColor: "text-rose-900",
    },
  };

  const config = typeConfig[type];

  return (
    <div
      role="alert"
      className={`flex items-start gap-3 p-4 rounded-lg border text-xs ${config.container} ${className}`}
    >
      {config.icon}
      <div className="flex-1 space-y-0.5">
        {title && <h5 className={`font-semibold ${config.titleColor}`}>{title}</h5>}
        <div className="leading-relaxed">{children}</div>
      </div>
    </div>
  );
}
