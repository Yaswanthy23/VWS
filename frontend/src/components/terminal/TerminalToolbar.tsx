"use client";

import React from "react";
import {
  AlertTriangle,
  ClipboardPaste,
  ExternalLink,
  Maximize2,
  Minimize2,
  PowerOff,
  RefreshCw,
  Terminal,
  Trash2,
  Wifi,
} from "lucide-react";
import { VMStatus } from "@/types/api";
import { Button } from "@/components/ui/Button";
import { TerminalConnectionState } from "./TerminalStatusBanner";

export interface TerminalToolbarProps {
  vmName?: string;
  connectionState: TerminalConnectionState;
  vmStatus: VMStatus;
  hasCredentials: boolean | null;
  isFullscreen: boolean;
  isStandaloneWindow?: boolean;
  terminalDimensions?: { cols: number; rows: number };
  lastPongTime?: Date | null;
  onConnect: () => void;
  onDisconnect: () => void;
  onClear: () => void;
  onPaste?: () => void;
  onOpenNewWindow?: () => void;
  onToggleFullscreen: () => void;
}

export const TerminalToolbar: React.FC<TerminalToolbarProps> = ({
  vmName,
  connectionState,
  vmStatus,
  hasCredentials,
  isFullscreen,
  isStandaloneWindow = false,
  terminalDimensions = { cols: 80, rows: 24 },
  lastPongTime,
  onConnect,
  onDisconnect,
  onClear,
  onPaste,
  onOpenNewWindow,
  onToggleFullscreen,
}) => {
  const isConnected = connectionState === "Connected";
  const isConnecting =
    connectionState === "Checking VM status" ||
    connectionState === "Detecting guest IP" ||
    connectionState === "Checking SSH availability" ||
    connectionState === "Establishing secure SSH connection" ||
    connectionState === "Requesting Ticket" ||
    connectionState === "Connecting";
  const isDisconnecting = connectionState === "Disconnecting";
  const canConnect =
    vmStatus === "running" &&
    hasCredentials === true &&
    !isConnected &&
    !isConnecting &&
    !isDisconnecting;

  // Render status badge indicator
  const renderStatusBadge = () => {
    switch (connectionState) {
      case "Connected":
        return (
          <div className="flex items-center space-x-2 bg-emerald-50 border border-emerald-200 text-emerald-800 px-2.5 py-1 rounded-full text-xs font-medium">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
            </span>
            <span>Connected</span>
            {lastPongTime && (
              <span
                title={`Heartbeat active. Last pong received at ${lastPongTime.toLocaleTimeString()}`}
                className="text-[10px] text-emerald-600 border-l border-emerald-300 pl-1.5 flex items-center space-x-1"
              >
                <Wifi className="w-2.5 h-2.5" />
                <span>Active</span>
              </span>
            )}
          </div>
        );
      case "Checking VM status":
      case "Detecting guest IP":
      case "Checking SSH availability":
      case "Establishing secure SSH connection":
      case "Requesting Ticket":
      case "Connecting":
        return (
          <div className="flex items-center space-x-2 bg-blue-50 border border-blue-200 text-blue-800 px-2.5 py-1 rounded-full text-xs font-medium">
            <RefreshCw className="w-3 h-3 animate-spin text-blue-600" />
            <span>{connectionState}...</span>
          </div>
        );
      case "Waiting for VM startup":
        return (
          <div className="flex items-center space-x-2 bg-amber-50 border border-amber-200 text-amber-800 px-2.5 py-1 rounded-full text-xs font-medium">
            <AlertTriangle className="w-3 h-3 text-amber-600" />
            <span>VM Stopped</span>
          </div>
        );
      case "Disconnecting":
        return (
          <div className="flex items-center space-x-2 bg-slate-100 border border-slate-300 text-slate-700 px-2.5 py-1 rounded-full text-xs font-medium">
            <RefreshCw className="w-3 h-3 animate-spin text-slate-500" />
            <span>Disconnecting...</span>
          </div>
        );
      case "Connection failed":
      case "Error":
        return (
          <div className="flex items-center space-x-2 bg-rose-50 border border-rose-200 text-rose-800 px-2.5 py-1 rounded-full text-xs font-medium">
            <span className="h-2 w-2 rounded-full bg-rose-500"></span>
            <span>Connection Failed</span>
          </div>
        );
      case "Disconnected":
      default:
        return (
          <div className="flex items-center space-x-2 bg-slate-100 border border-slate-200 text-slate-600 px-2.5 py-1 rounded-full text-xs font-medium">
            <span className="h-2 w-2 rounded-full bg-slate-400"></span>
            <span>Disconnected</span>
          </div>
        );
    }
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-50 border-b border-slate-200 px-4 py-2.5">
      {/* Left section: Status & Geometry */}
      <div className="flex items-center space-x-3">
        {renderStatusBadge()}

        {vmName && (
          <span className="text-xs font-semibold text-slate-700 hidden sm:inline-block">
            {vmName}
          </span>
        )}

        {/* Geometry Badge */}
        <span
          title="Terminal columns x rows"
          className="text-[11px] font-mono text-slate-500 bg-slate-200/70 border border-slate-300 px-2 py-0.5 rounded"
        >
          {terminalDimensions.cols} &times; {terminalDimensions.rows}
        </span>
      </div>

      {/* Right section: Action Buttons */}
      <div className="flex items-center space-x-2">
        {isConnected || isConnecting || isDisconnecting ? (
          <Button
            variant="outline"
            size="sm"
            onClick={onDisconnect}
            disabled={isDisconnecting}
            className="text-rose-700 hover:text-rose-800 hover:bg-rose-50 border-rose-300 text-xs py-1.5"
            icon={<PowerOff className="w-3.5 h-3.5" />}
          >
            {isDisconnecting ? "Disconnecting..." : "Disconnect"}
          </Button>
        ) : (
          <Button
            variant="primary"
            size="sm"
            onClick={onConnect}
            disabled={!canConnect}
            className="text-xs py-1.5"
            icon={<Terminal className="w-3.5 h-3.5" />}
          >
            {connectionState === "Connection failed" || connectionState === "Error"
              ? "Reconnect Terminal"
              : "Connect Terminal"}
          </Button>
        )}

        {onPaste && (
          <Button
            variant="outline"
            size="sm"
            onClick={onPaste}
            title="Paste from clipboard (Ctrl+P)"
            aria-label="Paste from clipboard"
            className="text-slate-600 hover:text-slate-800 text-xs py-1.5"
            icon={<ClipboardPaste className="w-3.5 h-3.5" />}
          >
            Paste
          </Button>
        )}

        <Button
          variant="outline"
          size="sm"
          onClick={onClear}
          title="Clear terminal screen"
          aria-label="Clear terminal screen"
          className="text-slate-600 hover:text-slate-800 text-xs py-1.5"
          icon={<Trash2 className="w-3.5 h-3.5" />}
        >
          Clear
        </Button>

        {onOpenNewWindow && (
          <Button
            variant="outline"
            size="sm"
            onClick={onOpenNewWindow}
            title="Open another terminal in a new browser tab"
            aria-label="Open new terminal tab"
            className="text-slate-600 hover:text-slate-800 text-xs py-1.5"
            icon={<ExternalLink className="w-3.5 h-3.5" />}
          >
            New Tab
          </Button>
        )}

        {!isStandaloneWindow && (
          <Button
            variant="outline"
            size="sm"
            onClick={onToggleFullscreen}
            title={isFullscreen ? "Exit Fullscreen" : "Fullscreen"}
            aria-label={isFullscreen ? "Exit Fullscreen" : "Fullscreen"}
            className="text-slate-600 hover:text-slate-800 text-xs py-1.5"
            icon={
              isFullscreen ? (
                <Minimize2 className="w-3.5 h-3.5" />
              ) : (
                <Maximize2 className="w-3.5 h-3.5" />
              )
            }
          >
            {isFullscreen ? "Exit Fullscreen" : "Fullscreen"}
          </Button>
        )}
      </div>
    </div>
  );
};
