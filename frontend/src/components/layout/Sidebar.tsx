"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Server,
  Compass,
  FileText,
  Sliders,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useAuth } from "@/lib/AuthContext";

interface NavItem {
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
  permission?: string;
}

const navItems: NavItem[] = [
  {
    label: "Virtual Machines",
    href: "/",
    icon: Server,
    permission: "vm:read",
  },
  {
    label: "VM Discovery",
    href: "/discovery",
    icon: Compass,
    permission: "vm:read",
  },
  {
    label: "Audit Logs",
    href: "/audit",
    icon: FileText,
    permission: "audit:read",
  },
  {
    label: "Settings & Storage",
    href: "/settings",
    icon: Sliders,
    permission: "*",
  },
];

export function Sidebar() {
  const pathname = usePathname();
  const { hasPermission, user } = useAuth();

  const role = user?.role || (user?.roles && user.roles[0]) || "viewer";

  return (
    <aside className="w-64 bg-slate-50 border-r border-slate-200 flex flex-col justify-between shrink-0 min-h-[calc(100vh-4rem)]">
      {/* Navigation Links */}
      <div className="p-4 space-y-6">
        <div>
          <div className="px-3 mb-2 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
            Management
          </div>
          <nav className="space-y-1">
            {navItems
              .filter((item) => !item.permission || hasPermission(item.permission))
              .map((item) => {
                const Icon = item.icon;
                const isActive =
                  item.href === "/"
                    ? pathname === "/" || pathname.startsWith("/vms")
                    : pathname.startsWith(item.href);

                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center justify-between px-3 py-2 rounded-md text-sm font-medium transition-all ${
                      isActive
                        ? "bg-white text-blue-700 shadow-sm border border-slate-200"
                        : "text-slate-600 hover:text-slate-900 hover:bg-slate-100"
                    }`}
                  >
                    <div className="flex items-center space-x-3">
                      <Icon
                        className={`w-4 h-4 ${
                          isActive ? "text-blue-600" : "text-slate-400"
                        }`}
                      />
                      <span>{item.label}</span>
                    </div>
                    {item.badge && (
                      <span className="text-[10px] bg-slate-200 text-slate-700 px-1.5 py-0.5 rounded font-mono">
                        {item.badge}
                      </span>
                    )}
                  </Link>
                );
              })}
          </nav>
        </div>

        {/* Console Capabilities Overview */}
        <div className="bg-white rounded-lg p-3 border border-slate-200 shadow-xs space-y-2">
          <div className="flex items-center space-x-2 text-xs font-semibold text-slate-700">
            <ShieldCheck className="w-4 h-4 text-emerald-600" />
            <span>Zero-Trust Security</span>
          </div>
          <p className="text-[11px] text-slate-500 leading-relaxed">
            Encrypted SSH credentials with key versioning and single-use WebSocket tickets.
          </p>
          <div className="pt-1 flex items-center space-x-1.5 text-[11px] text-slate-600">
            <Terminal className="w-3.5 h-3.5 text-blue-500" />
            <span>xterm.js ready</span>
          </div>
        </div>
      </div>

      {/* Footer / Version & Role Mode */}
      <div className="p-4 border-t border-slate-200 text-xs text-slate-400">
        <div className="flex items-center justify-between">
          <span>VWS Console</span>
          <span className="font-mono text-[10px] bg-slate-200/70 text-slate-600 px-1.5 py-0.5 rounded">
            v0.1.0
          </span>
        </div>
        <p className="text-[10px] text-slate-500 mt-1 capitalize font-medium">
          {role} Session Active
        </p>
      </div>
    </aside>
  );
}
