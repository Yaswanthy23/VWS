"use client";

import React, { useState, useEffect, useRef, useCallback } from "react";
import dynamic from "next/dynamic";
import { RefreshCw } from "lucide-react";
import { VMResponse, VMStatus } from "@/types/api";
import { apiClient, ApiError } from "@/lib/api/client";
import { useAuth } from "@/lib/AuthContext";
import { openTerminalWindow } from "@/lib/terminalClipboard";
import {
  TerminalStatusBanner,
  TerminalConnectionState,
} from "./TerminalStatusBanner";
import { TerminalToolbar } from "./TerminalToolbar";
import type { XTermHandle } from "./XTermInstance";

// Dynamic import with SSR disabled for xterm.js
const XTermInstance = dynamic(() => import("./XTermInstance"), {
  ssr: false,
  loading: () => (
    <div
      data-testid="terminal-loading"
      className="w-full h-[380px] bg-slate-950 flex flex-col items-center justify-center space-y-2 text-slate-400 font-mono text-xs"
    >
      <RefreshCw className="w-5 h-5 text-blue-500 animate-spin" />
      <span>Initializing xterm.js terminal viewport...</span>
    </div>
  ),
});

export interface TerminalContainerProps {
  vmId: number;
  vmName: string;
  vmStatus: VMStatus;
  isStandaloneWindow?: boolean;
  onNavigateToSsh?: () => void;
  onStatusChange?: (updatedVM: VMResponse) => void;
}

export const TerminalContainer: React.FC<TerminalContainerProps> = ({
  vmId,
  vmName,
  vmStatus,
  isStandaloneWindow = false,
  onNavigateToSsh,
  onStatusChange,
}) => {
  const { hasPermission } = useAuth();
  const canAccessTerminal = hasPermission("terminal:ticket");
  const canManageCredentials = hasPermission("ssh:credentials:write");

  const [connectionState, setConnectionState] =
    useState<TerminalConnectionState>("Checking VM status");
  const [hasCredentials, setHasCredentials] = useState<boolean | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [isFullscreen, setIsFullscreen] = useState<boolean>(false);
  const [startingVm, setStartingVm] = useState<boolean>(false);
  const [trustingKey, setTrustingKey] = useState<boolean>(false);
  const [showPasteBox, setShowPasteBox] = useState<boolean>(false);
  const pasteBoxRef = useRef<HTMLInputElement | null>(null);
  const [dimensions, setDimensions] = useState<{ cols: number; rows: number }>({
    cols: 80,
    rows: 24,
  });
  const dimensionsRef = useRef<{ cols: number; rows: number }>({
    cols: 80,
    rows: 24,
  });
  const [lastPongTime, setLastPongTime] = useState<Date | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const xtermRef = useRef<XTermHandle | null>(null);
  const pingIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const connectingRef = useRef<boolean>(false);
  const mountedRef = useRef<boolean>(true);
  const userDisconnectedRef = useRef<boolean>(false);

  // Clean up WebSocket and timers on unmount or VM change
  useEffect(() => {
    mountedRef.current = true;
    userDisconnectedRef.current = false;

    return () => {
      mountedRef.current = false;
      connectingRef.current = false;
      if (pingIntervalRef.current) {
        clearInterval(pingIntervalRef.current);
        pingIntervalRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close(1000, "Component unmounted");
        wsRef.current = null;
      }
    };
  }, [vmId]);

  // Disconnect function
  const handleDisconnect = useCallback(() => {
    userDisconnectedRef.current = true;
    if (pingIntervalRef.current) {
      clearInterval(pingIntervalRef.current);
      pingIntervalRef.current = null;
    }
    if (wsRef.current) {
      setConnectionState("Disconnecting");
      wsRef.current.close(1000, "User disconnected");
      wsRef.current = null;
    }
    connectingRef.current = false;
    setConnectionState("Disconnected");
  }, []);

  // Main automatic connection pipeline
  const initiateConnection = useCallback(async () => {
    if (connectingRef.current || wsRef.current) {
      return;
    }

    if (!canAccessTerminal) {
      setErrorMessage("Terminal access requires operator or administrator permissions (terminal:ticket).");
      setConnectionState("Connection failed");
      return;
    }

    // Step 1: Precondition check - VM power state
    if (vmStatus !== "running") {
      setConnectionState("Waiting for VM startup");
      return;
    }

    connectingRef.current = true;
    setErrorMessage(null);
    setSessionNotice(null);

    try {
      // Step 2: Check SSH credentials existence
      setConnectionState("Checking VM status");
      try {
        await apiClient.ssh.getCredentials(vmId);
        if (!mountedRef.current) return;
        setHasCredentials(true);
      } catch (err: unknown) {
        if (!mountedRef.current) return;
        setHasCredentials(false);
        setErrorMessage("SSH credentials must be configured before opening a terminal session.");
        setConnectionState("Connection failed");
        connectingRef.current = false;
        return;
      }

      // Step 3: Detect guest IP & Check SSH reachability
      setConnectionState("Detecting guest IP");
      try {
        setConnectionState("Checking SSH availability");
        const testRes = await apiClient.ssh.testConnection(vmId, { timeout_seconds: 5 });
        if (!mountedRef.current) return;

        if (!testRes.success) {
          const lowerMsg = (testRes.message || "").toLowerCase();
          if (
            lowerMsg.includes("guest ip") ||
            lowerMsg.includes("vmware tools") ||
            lowerMsg.includes("tools")
          ) {
            setErrorMessage(
              "Could not detect VM guest IP address. Please ensure VMware Tools is running inside the guest OS, or specify a valid host_override in the VM SSH credentials."
            );
          } else if (
            lowerMsg.includes("host key") ||
            lowerMsg.includes("untrusted") ||
            lowerMsg.includes("verification failed")
          ) {
            setErrorMessage(
              testRes.message || "SSH host key verification failed: untrusted or changed host key."
            );
          } else if (
            lowerMsg.includes("authentication failed") ||
            lowerMsg.includes("invalid username") ||
            lowerMsg.includes("permission denied")
          ) {
            setErrorMessage(
              testRes.message || "SSH authentication failed: invalid username, password, or private key."
            );
          } else {
            setErrorMessage(
              `SSH service is unreachable (${testRes.message || "Connection refused"}). Please verify that an SSH server (e.g. OpenSSH) is installed, active, and accessible on port 22 in the guest OS.`
            );
          }
          setConnectionState("Connection failed");
          connectingRef.current = false;
          return;
        }
      } catch (err: unknown) {
        if (!mountedRef.current) return;
        if (err instanceof ApiError) {
          const msg = err.message || "";
          const lower = msg.toLowerCase();
          if (lower.includes("guest ip") || lower.includes("tools")) {
            setErrorMessage(
              "Could not detect VM guest IP address. Please ensure VMware Tools is running inside the guest OS, or specify a valid host_override in the VM SSH credentials."
            );
          } else if (lower.includes("host key") || lower.includes("untrusted")) {
            setErrorMessage(msg);
          } else if (lower.includes("authentication") || lower.includes("invalid username")) {
            setErrorMessage(msg);
          } else {
            setErrorMessage(`SSH reachability check failed: ${msg}`);
          }
        } else {
          setErrorMessage("Failed to verify SSH service availability on target VM.");
        }
        setConnectionState("Connection failed");
        connectingRef.current = false;
        return;
      }

      // Step 4: Acquire single-use ticket and establish WebSocket tunnel
      setConnectionState("Establishing secure SSH connection");
      const ticketResp = await apiClient.terminal.createTicket(vmId);

      if (!mountedRef.current) {
        connectingRef.current = false;
        return;
      }

      const wsUrl = apiClient.terminal.getWebSocketUrl(vmId, ticketResp.ticket);
      const ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      wsRef.current = ws;

      ws.onopen = () => {
        if (!mountedRef.current) {
          ws.close();
          return;
        }
        connectingRef.current = false;
        setConnectionState("Connected");

        // Send initial geometry
        const currentDims = dimensionsRef.current;
        if (currentDims.cols && currentDims.rows) {
          try {
            ws.send(
              JSON.stringify({
                action: "resize",
                cols: currentDims.cols,
                rows: currentDims.rows,
              })
            );
          } catch {
            // ignore
          }
        }

        // Start 30-second ping heartbeat
        if (pingIntervalRef.current) {
          clearInterval(pingIntervalRef.current);
        }
        pingIntervalRef.current = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            try {
              ws.send(JSON.stringify({ action: "ping" }));
            } catch {
              // ignore
            }
          }
        }, 30000);

        xtermRef.current?.focus();
      };

      ws.onmessage = (event: MessageEvent) => {
        if (!mountedRef.current) return;

        // Binary frame: raw SSH PTY bytes
        if (event.data instanceof ArrayBuffer) {
          xtermRef.current?.write(new Uint8Array(event.data));
          return;
        }

        // Text frame: JSON control messages
        if (typeof event.data === "string") {
          try {
            const ctrl = JSON.parse(event.data);
            if (ctrl.action === "pong") {
              setLastPongTime(new Date());
            } else if (ctrl.error) {
              setErrorMessage(ctrl.error);
            } else if (ctrl.info) {
              setSessionNotice(ctrl.info);
            }
          } catch {
            // Defensively ignore malformed JSON control frames
          }
        }
      };

      ws.onerror = () => {
        if (!mountedRef.current) return;
        connectingRef.current = false;
        setErrorMessage("Failed to establish WebSocket connection to the terminal service.");
        setConnectionState("Connection failed");
      };

      ws.onclose = (event: CloseEvent) => {
        if (!mountedRef.current) return;
        connectingRef.current = false;

        if (pingIntervalRef.current) {
          clearInterval(pingIntervalRef.current);
          pingIntervalRef.current = null;
        }
        wsRef.current = null;

        if (event.code === 1000) {
          setConnectionState("Disconnected");
        } else {
          setErrorMessage((prev) => {
            if (prev) return prev;
            if (event.code === 1008) {
              return (
                event.reason ||
                "Terminal connection rejected by policy (invalid, expired, or already used ticket)."
              );
            }
            if (event.code === 1011) {
              return (
                event.reason || "SSH connection to target virtual machine failed."
              );
            }
            return (
              event.reason
                ? `Terminal closed: ${event.reason}`
                : "Terminal connection closed unexpectedly."
            );
          });
          setConnectionState("Connection failed");
        }
      };
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      connectingRef.current = false;
      setConnectionState("Connection failed");

      if (err instanceof ApiError) {
        if (err.status === 403) {
          setErrorMessage("Permission Denied (403): You do not have permission to acquire terminal tickets.");
        } else {
          setErrorMessage(err.message);
        }
      } else if (err instanceof Error) {
        setErrorMessage(err.message);
      } else {
        setErrorMessage("An unexpected error occurred during terminal connection.");
      }
    }
  }, [vmId, vmStatus, canAccessTerminal]);

  // Automated trigger on mount or power-state change
  useEffect(() => {
    if (userDisconnectedRef.current) {
      return;
    }

    if (vmStatus === "running") {
      initiateConnection();
    } else {
      setConnectionState("Waiting for VM startup");
      if (wsRef.current) {
        wsRef.current.close(1000, "VM stopped");
        wsRef.current = null;
      }
    }
  }, [vmId, vmStatus, initiateConnection]);

  // Reconnect / manual connect handler
  const handleConnect = useCallback(() => {
    userDisconnectedRef.current = false;
    initiateConnection();
  }, [initiateConnection]);

  // Inline Start VM from terminal screen
  const handleStartVm = async () => {
    setStartingVm(true);
    setErrorMessage(null);
    try {
      const updated = await apiClient.vms.start(vmId, { gui: false });
      if (onStatusChange) {
        onStatusChange(updated);
      }
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setErrorMessage(`Failed to start VM: ${err.message}`);
      } else {
        setErrorMessage("Failed to start VM headlessly.");
      }
      setConnectionState("Connection failed");
    } finally {
      setStartingVm(false);
    }
  };

  // Trust untrusted host key presented by the VM
  const handleTrustHostKey = useCallback(async () => {
    setTrustingKey(true);
    setErrorMessage(null);
    try {
      const res = await apiClient.ssh.trustHostKey(vmId);
      setSessionNotice(res.message || "Host key successfully trusted and added to known_hosts.");
      setTrustingKey(false);
      userDisconnectedRef.current = false;
      connectingRef.current = false;
      initiateConnection();
    } catch (err: unknown) {
      setTrustingKey(false);
      const msg = err instanceof ApiError ? err.message : "Failed to trust host key";
      setErrorMessage(`Failed to trust host key: ${msg}`);
    }
  }, [vmId, initiateConnection]);

  // Data from terminal viewport to SSH stdin
  const handleData = useCallback((data: string) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(new TextEncoder().encode(data));
    }
  }, []);

  // Geometry resize handler
  const handleResize = useCallback((cols: number, rows: number) => {
    dimensionsRef.current = { cols, rows };
    setDimensions({ cols, rows });
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      try {
        wsRef.current.send(
          JSON.stringify({
            action: "resize",
            cols,
            rows,
          })
        );
      } catch {
        // ignore
      }
    }
  }, []);

  // Clear terminal screen
  const handleClear = useCallback(() => {
    xtermRef.current?.clear();
  }, []);

  // Paste clipboard text into terminal
  const handlePaste = useCallback(async () => {
    const pasted = await xtermRef.current?.paste();
    if (!pasted) {
      setShowPasteBox(true);
    }
  }, []);

  useEffect(() => {
    if (showPasteBox) {
      pasteBoxRef.current?.focus();
    }
  }, [showPasteBox]);

  // Open an additional concurrent terminal in a new browser tab
  const handleOpenNewWindow = useCallback(() => {
    const win = openTerminalWindow(vmId);
    if (!win) {
      setSessionNotice(
        "Popup blocked by browser. Please allow popups for this site to open multiple terminal tabs."
      );
    }
  }, [vmId]);

  // Toggle fullscreen mode
  const handleToggleFullscreen = useCallback(() => {
    setIsFullscreen((prev) => !prev);
    setTimeout(() => {
      xtermRef.current?.fit();
    }, 150);
  }, []);

  return (
    <div
      className={
        isStandaloneWindow
          ? "flex-1 min-h-0 flex flex-col"
          : isFullscreen
          ? "fixed inset-0 z-50 bg-slate-900 p-4 flex flex-col justify-between space-y-4"
          : "space-y-4"
      }
    >
      {/* Informative Status & Preconditions Banner */}
      <TerminalStatusBanner
        vmStatus={vmStatus}
        hasCredentials={hasCredentials}
        errorMessage={errorMessage}
        sessionNotice={sessionNotice}
        connectionState={connectionState}
        onNavigateToSsh={onNavigateToSsh}
        onClearError={() => setErrorMessage(null)}
        onClearNotice={() => setSessionNotice(null)}
        onRetry={handleConnect}
        onStartVm={handleStartVm}
        startingVm={startingVm}
        onTrustHostKey={canManageCredentials ? handleTrustHostKey : undefined}
        trustingKey={trustingKey}
      />

      {/* Terminal Viewport Container */}
      <div
        className={`bg-slate-900 overflow-hidden flex flex-col flex-1 min-h-0 ${
          isStandaloneWindow
            ? ""
            : "border border-slate-700/80 rounded-lg shadow-md"
        }`}
      >
        {/* Toolbar Header */}
        <TerminalToolbar
          vmName={vmName}
          connectionState={connectionState}
          vmStatus={vmStatus}
          hasCredentials={hasCredentials}
          isFullscreen={isFullscreen}
          isStandaloneWindow={isStandaloneWindow}
          terminalDimensions={dimensions}
          lastPongTime={lastPongTime}
          onConnect={handleConnect}
          onDisconnect={handleDisconnect}
          onClear={handleClear}
          onPaste={handlePaste}
          onOpenNewWindow={handleOpenNewWindow}
          onToggleFullscreen={handleToggleFullscreen}
        />

        {showPasteBox && (
          <div className="bg-slate-800 border-b border-slate-700 px-3 py-2 flex items-center gap-2 text-xs text-slate-200">
            <span className="text-slate-300 shrink-0">
              HTTP paste helper:
            </span>
            <input
              ref={pasteBoxRef}
              type="text"
              readOnly
              value=""
              placeholder="Press Ctrl+V (or Right-click -> Paste) here to paste into terminal..."
              onPaste={(e) => {
                e.preventDefault();
                const text = e.clipboardData.getData("text/plain");
                if (text) {
                  void xtermRef.current?.paste(text);
                }
                setShowPasteBox(false);
                xtermRef.current?.focus();
              }}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  setShowPasteBox(false);
                  xtermRef.current?.focus();
                }
              }}
              className="flex-1 bg-slate-950 border border-slate-600 rounded px-2.5 py-1 text-xs text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-sky-400"
            />
            <button
              type="button"
              onClick={() => {
                setShowPasteBox(false);
                xtermRef.current?.focus();
              }}
              className="px-2 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-200 text-xs"
            >
              Cancel
            </button>
          </div>
        )}

        {/* xterm.js Canvas Area */}
        <div className="relative flex-1 min-h-[380px] bg-slate-950 p-3">
          <XTermInstance
            ref={xtermRef}
            onInput={handleData}
            onResize={handleResize}
            onPasteUnavailable={() => setShowPasteBox(true)}
            className="w-full h-full min-h-[360px]"
          />
        </div>
      </div>
    </div>
  );
};
