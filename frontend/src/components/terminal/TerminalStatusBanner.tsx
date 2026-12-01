"use client";

import React from "react";
import {
  AlertCircle,
  AlertTriangle,
  Info,
  Key,
  Play,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import { VMStatus } from "@/types/api";
import { Button } from "@/components/ui/Button";

export type TerminalConnectionState =
  | "Disconnected"
  | "Checking VM status"
  | "Waiting for VM startup"
  | "Detecting guest IP"
  | "Checking SSH availability"
  | "Establishing secure SSH connection"
  | "Connected"
  | "Disconnecting"
  | "Connection failed"
  | "Error"
  | "Requesting Ticket"
  | "Connecting";

export interface TerminalStatusBannerProps {
  vmStatus: VMStatus;
  hasCredentials: boolean | null;
  errorMessage: string | null;
  sessionNotice: string | null;
  connectionState?: TerminalConnectionState;
  onNavigateToSsh?: () => void;
  onClearError?: () => void;
  onClearNotice?: () => void;
  onRetry?: () => void;
  onStartVm?: () => void;
  startingVm?: boolean;
  onTrustHostKey?: () => void;
  trustingKey?: boolean;
}

export const TerminalStatusBanner: React.FC<TerminalStatusBannerProps> = ({
  vmStatus,
  hasCredentials,
  errorMessage,
  sessionNotice,
  connectionState = "Disconnected",
  onNavigateToSsh,
  onClearError,
  onClearNotice,
  onRetry,
  onStartVm,
  startingVm = false,
  onTrustHostKey,
  trustingKey = false,
}) => {
  const isVmStopped = vmStatus !== "running";
  const isHostKeyError =
    errorMessage?.includes("HostKeyNotVerifiable") ||
    errorMessage?.toLowerCase().includes("host key");
  const isGuestIpError =
    errorMessage?.toLowerCase().includes("guest ip") ||
    errorMessage?.toLowerCase().includes("vmware tools");
  const isAuthError =
    errorMessage?.toLowerCase().includes("authentication failed") ||
    errorMessage?.toLowerCase().includes("invalid username") ||
    errorMessage?.toLowerCase().includes("permission denied");

  const isConnectingProgress =
    connectionState === "Checking VM status" ||
    connectionState === "Detecting guest IP" ||
    connectionState === "Checking SSH availability" ||
    connectionState === "Establishing secure SSH connection" ||
    connectionState === "Requesting Ticket" ||
    connectionState === "Connecting";

  return (
    <div className="space-y-3">
      {/* VM Power State Precondition Warning */}
      {isVmStopped && (
        <div
          data-testid="banner-vm-stopped"
          className="bg-amber-50 border border-amber-200 rounded-md p-3.5 flex items-start justify-between space-x-3 text-amber-900 shadow-2xs"
        >
          <div className="flex items-start space-x-3">
            <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
            <div className="text-xs leading-relaxed">
              <span className="font-semibold block text-amber-950 mb-0.5">
                VM Must Be Running
              </span>
              Target virtual machine is currently{" "}
              <span className="font-semibold uppercase tracking-wider">{vmStatus}</span>.
              Interactive SSH terminal sessions require an active operating system with SSH services running.
              Please power on the VM before connecting.
            </div>
          </div>
          {onStartVm && (
            <Button
              variant="primary"
              size="sm"
              onClick={onStartVm}
              loading={startingVm}
              className="shrink-0 text-xs py-1"
              icon={<Play className="w-3.5 h-3.5" />}
            >
              Start VM (Headless)
            </Button>
          )}
        </div>
      )}

      {/* Missing SSH Credentials Warning */}
      {!isVmStopped && hasCredentials === false && (
        <div
          data-testid="banner-missing-credentials"
          className="bg-amber-50 border border-amber-200 rounded-md p-3.5 flex items-start justify-between space-x-3 text-amber-900 shadow-2xs"
        >
          <div className="flex items-start space-x-3">
            <Key className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
            <div className="text-xs leading-relaxed">
              <span className="font-semibold block text-amber-950 mb-0.5">
                SSH Credentials Required
              </span>
              No SSH credentials are configured for this virtual machine. The backend requires verified SSH authentication details to launch a terminal session.
            </div>
          </div>
          {onNavigateToSsh && (
            <Button
              variant="outline"
              size="sm"
              onClick={onNavigateToSsh}
              className="shrink-0 bg-white hover:bg-amber-100 text-amber-900 border-amber-300 text-xs py-1"
            >
              Configure Credentials
            </Button>
          )}
        </div>
      )}

      {/* Progressive Connection State Banner */}
      {!isVmStopped && isConnectingProgress && (
        <div
          data-testid="banner-connecting-progress"
          className="bg-blue-50 border border-blue-200 rounded-md p-3 flex items-center justify-between text-blue-900 shadow-2xs"
        >
          <div className="flex items-center space-x-3">
            <RefreshCw className="w-4 h-4 text-blue-600 animate-spin shrink-0" />
            <div className="text-xs font-medium">
              {connectionState === "Checking VM status" && "Checking virtual machine power state..."}
              {connectionState === "Detecting guest IP" && "Detecting guest IP address from VMware Tools..."}
              {connectionState === "Checking SSH availability" && "Testing SSH service reachability in guest OS..."}
              {connectionState === "Establishing secure SSH connection" && "Establishing encrypted terminal tunnel..."}
              {(connectionState === "Requesting Ticket" || connectionState === "Connecting") && "Connecting to terminal service..."}
            </div>
          </div>
          <span className="text-[11px] text-blue-600 font-mono">
            {connectionState}
          </span>
        </div>
      )}

      {/* Error Banner with Actionable Diagnosis & Retry */}
      {errorMessage && (
        <div
          data-testid="banner-terminal-error"
          className="bg-rose-50 border border-rose-200 rounded-md p-3.5 flex items-start justify-between space-x-3 text-rose-900 shadow-2xs"
        >
          <div className="flex items-start space-x-3">
            <AlertCircle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
            <div className="text-xs leading-relaxed">
              <span className="font-semibold block text-rose-950 mb-0.5">
                {isHostKeyError
                  ? "Strict Host-Key Verification Failed"
                  : isGuestIpError
                  ? "Guest IP Resolution Failed"
                  : isAuthError
                  ? "SSH Authentication Failed"
                  : "Terminal Connection Failed"}
              </span>
              <p className="font-mono text-[11px] bg-rose-100/70 p-1.5 rounded border border-rose-200 my-1 text-rose-800 break-all">
                {errorMessage}
              </p>
              {isHostKeyError ? (
                <p className="text-rose-700 mt-1">
                  The host key presented by the VM is untrusted or modified. Strict host-key verification
                  is enforced; automatic Trust-On-First-Use (TOFU) is prohibited. An administrator must
                  manually verify and append the public host key to <code className="bg-rose-100 px-1 rounded">data/ssh/known_hosts</code>.
                </p>
              ) : isGuestIpError ? (
                <p className="text-rose-700 mt-1">
                  VMware Tools must be active inside the guest OS to report dynamic IP addresses, or you can
                  specify a static IP address using the <strong>host_override</strong> setting in SSH Credentials.
                </p>
              ) : isAuthError ? (
                <p className="text-rose-700 mt-1">
                  The SSH username or password stored in VWS does not match this virtual machine.
                  Please update the credentials in the <strong>SSH Credentials</strong> tab.
                </p>
              ) : (
                <p className="text-rose-700 mt-1">
                  Ensure the virtual machine is powered on, guest networking is active, and an SSH service (such as OpenSSH Server) is installed and listening on port 22.
                </p>
              )}
            </div>
          </div>
          <div className="flex items-center space-x-2 shrink-0">
            {isHostKeyError && onTrustHostKey && (
              <Button
                variant="primary"
                size="sm"
                onClick={onTrustHostKey}
                loading={trustingKey}
                className="bg-rose-600 hover:bg-rose-700 text-white text-xs py-1"
                icon={<ShieldCheck className="w-3.5 h-3.5" />}
              >
                Trust & Connect
              </Button>
            )}
            {isGuestIpError && onNavigateToSsh && (
              <Button
                variant="outline"
                size="sm"
                onClick={onNavigateToSsh}
                className="bg-white hover:bg-rose-100 text-rose-900 border-rose-300 text-xs py-1"
                icon={<Key className="w-3.5 h-3.5" />}
              >
                Configure Host Override
              </Button>
            )}
            {isAuthError && onNavigateToSsh && (
              <Button
                variant="primary"
                size="sm"
                onClick={onNavigateToSsh}
                className="bg-rose-600 hover:bg-rose-700 text-white text-xs py-1"
                icon={<Key className="w-3.5 h-3.5" />}
              >
                Update SSH Credentials
              </Button>
            )}
            {onRetry && (
              <Button
                variant="outline"
                size="sm"
                onClick={onRetry}
                className="bg-white hover:bg-rose-100 text-rose-900 border-rose-300 text-xs py-1"
                icon={<RefreshCw className="w-3.5 h-3.5" />}
              >
                Retry
              </Button>
            )}
            {onClearError && (
              <button
                onClick={onClearError}
                aria-label="Dismiss error"
                className="text-rose-400 hover:text-rose-600 p-1"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>
      )}

      {/* Session Notices (e.g. Idle Timeout, Connection Notice) */}
      {sessionNotice && (
        <div
          data-testid="banner-session-notice"
          className="bg-slate-50 border border-slate-200 rounded-md p-3 flex items-start justify-between space-x-3 text-slate-800 shadow-2xs"
        >
          <div className="flex items-start space-x-3">
            <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <div className="text-xs leading-relaxed text-slate-700">
              <span className="font-semibold text-slate-900 mr-1.5">Notice:</span>
              {sessionNotice}
            </div>
          </div>
          {onClearNotice && (
            <button
              onClick={onClearNotice}
              aria-label="Dismiss notice"
              className="text-slate-400 hover:text-slate-600 p-1 shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      )}
    </div>
  );
};
