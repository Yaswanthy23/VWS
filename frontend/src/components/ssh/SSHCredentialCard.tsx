"use client";

import React, { useState, useEffect, useCallback } from "react";
import {
  Key,
  Lock,
  PlusCircle,
  RefreshCw,
  Trash2,
  Calendar,
  Clock,
  Zap,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { Alert } from "@/components/ui/Alert";
import { SSHCredentialModal } from "./SSHCredentialModal";
import { SSHDeleteConfirmModal } from "./SSHDeleteConfirmModal";
import { SSHTestResultBanner } from "./SSHTestResultBanner";
import { apiClient, ApiError } from "@/lib/api/client";
import { useAuth } from "@/lib/AuthContext";
import type { VMCredentialResponse, SSHTestConnectionResponse } from "@/types/api";

export interface SSHCredentialCardProps {
  vmId: number;
  vmName: string;
}

export function SSHCredentialCard({ vmId, vmName }: SSHCredentialCardProps) {
  const { hasPermission } = useAuth();
  const canWriteCredentials = hasPermission("ssh:credentials:write");

  const [credential, setCredential] = useState<VMCredentialResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [testing, setTesting] = useState<boolean>(false);
  const [trustingKey, setTrustingKey] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<SSHTestConnectionResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [isDeleteModalOpen, setIsDeleteModalOpen] = useState<boolean>(false);

  const fetchCredentials = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.ssh.getCredentials(vmId);
      setCredential(data);
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 404) {
        // No credentials configured yet
        setCredential(null);
      } else {
        const msg = err instanceof ApiError ? err.message : "Failed to load credentials.";
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  }, [vmId]);

  useEffect(() => {
    fetchCredentials();
    setTestResult(null);
  }, [fetchCredentials]);

  const handleTestConnection = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await apiClient.ssh.testConnection(vmId);
      setTestResult(res);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setTestResult({
          success: false,
          message: err.message,
          host: credential?.host_override || "dynamic",
          port: credential?.port || 22,
        });
      } else {
        setTestResult({
          success: false,
          message: "Failed to reach backend test endpoint.",
          host: "unknown",
          port: 22,
        });
      }
    } finally {
      setTesting(false);
    }
  };

  const handleTrustHostKey = async () => {
    setTrustingKey(true);
    setError(null);
    try {
      await apiClient.ssh.trustHostKey(vmId);
      // Automatically re-test connection after trusting key
      await handleTestConnection();
    } catch (err: unknown) {
      const msg = err instanceof ApiError ? err.message : "Failed to trust and register host key.";
      setError(msg);
    } finally {
      setTrustingKey(false);
    }
  };

  const formatDate = (isoStr: string) => {
    try {
      return new Date(isoStr).toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return isoStr;
    }
  };

  return (
    <div className="bg-white border border-slate-200 rounded-lg shadow-xs overflow-hidden">
      {/* Header */}
      <div className="px-6 py-4 border-b border-slate-200 bg-slate-50/50 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Lock className="w-4 h-4 text-blue-600" />
            <span>SSH Credentials & Authentication</span>
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Encrypted credential management for remote shell access and terminal sessions.
          </p>
        </div>

        {credential && canWriteCredentials && (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={handleTestConnection}
              loading={testing}
              icon={<Zap className="w-3.5 h-3.5 text-blue-600" />}
              title="Test connection and verify SSH host key"
            >
              Test Connection
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setIsModalOpen(true)}
              icon={<RefreshCw className="w-3.5 h-3.5 text-slate-600" />}
            >
              Replace Credentials
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setIsDeleteModalOpen(true)}
              className="text-rose-600 hover:text-rose-700 hover:bg-rose-50"
              icon={<Trash2 className="w-3.5 h-3.5" />}
            >
              Delete
            </Button>
          </div>
        )}
        {credential && !canWriteCredentials && (
          <span className="text-xs text-slate-500 italic">Read-only credentials view</span>
        )}
      </div>

      {/* Body Content */}
      <div className="p-6 space-y-5">
        {error && (
          <Alert type="error" title="Credentials Error">
            {error}
          </Alert>
        )}

        {/* Connectivity Test Result Feedback */}
        <SSHTestResultBanner
          result={testResult}
          onDismiss={() => setTestResult(null)}
          onTrustHostKey={handleTrustHostKey}
          trustingKey={trustingKey}
        />

        {loading ? (
          <div className="py-8 text-center text-slate-400">
            <div className="flex flex-col items-center justify-center space-y-2">
              <RefreshCw className="w-5 h-5 text-blue-600 animate-spin" />
              <span className="text-xs font-medium text-slate-600">Loading credentials metadata...</span>
            </div>
          </div>
        ) : credential ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              {/* Username & Auth Type */}
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                <span className="text-slate-400 block mb-1">Username / Auth Method</span>
                <div className="flex items-center space-x-2">
                  <span className="font-semibold text-slate-800 text-sm font-mono">
                    {credential.username}
                  </span>
                  <Badge variant="info">
                    {credential.auth_type === "password" ? "Password" : "Private Key"}
                  </Badge>
                </div>
              </div>

              {/* Port & Host Override */}
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                <span className="text-slate-400 block mb-1">Port & Target Host</span>
                <div className="text-slate-800 font-mono">
                  Port: <strong>{credential.port}</strong>
                  <div className="text-[11px] text-slate-500 truncate" title={credential.host_override || "Dynamic"}>
                    {credential.host_override ? `Host: ${credential.host_override}` : "Host: Dynamic (VMware Tools)"}
                  </div>
                </div>
              </div>

              {/* Passphrase & Encryption Key Version */}
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                <span className="text-slate-400 block mb-1">Encryption & Passphrase</span>
                <div className="space-y-0.5">
                  <div className="font-mono text-slate-700">
                    Key Version: <strong className="text-slate-900">{credential.key_version}</strong>
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Passphrase: {credential.has_passphrase ? "Protected" : "None"}
                  </div>
                </div>
              </div>

              {/* Timestamps */}
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                <span className="text-slate-400 block mb-1">Configured At</span>
                <div className="space-y-0.5 font-mono text-[11px] text-slate-600">
                  <div className="flex items-center space-x-1">
                    <Calendar className="w-3 h-3 text-slate-400" />
                    <span>{formatDate(credential.created_at)}</span>
                  </div>
                  <div className="flex items-center space-x-1">
                    <Clock className="w-3 h-3 text-slate-400" />
                    <span>Updated: {formatDate(credential.updated_at)}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Zero Plaintext Secret Reminder */}
            <div className="p-3 bg-slate-50/70 border border-slate-200 rounded-md text-[11px] text-slate-500 flex items-center justify-between">
              <span>
                Plaintext password or private key is encrypted at rest and is never transmitted to the browser.
              </span>
              <span className="font-semibold text-slate-600 font-mono">
                Credential ID: #{credential.id}
              </span>
            </div>
          </div>
        ) : (
          /* Empty State: No Credentials */
          <div className="py-8 text-center space-y-3">
            <div className="w-10 h-10 rounded-full bg-slate-100 flex items-center justify-center text-slate-400 mx-auto">
              <Key className="w-5 h-5" />
            </div>
            <div>
              <h4 className="text-sm font-semibold text-slate-800">No SSH Credentials Configured</h4>
              <p className="text-xs text-slate-500 max-w-sm mx-auto mt-1">
                Configure SSH credentials (username and password or private key) to enable remote terminal access and guest administration for this VM.
              </p>
            </div>
            {canWriteCredentials ? (
              <Button
                variant="primary"
                size="sm"
                onClick={() => setIsModalOpen(true)}
                icon={<PlusCircle className="w-4 h-4" />}
              >
                Add SSH Credentials
              </Button>
            ) : (
              <p className="text-xs text-amber-700 font-medium">
                Configuring credentials requires operator or administrator permissions.
              </p>
            )}
          </div>
        )}
      </div>

      {/* Add / Replace Modal */}
      <SSHCredentialModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        vmId={vmId}
        vmName={vmName}
        isReplace={credential !== null}
        onSuccess={(updatedCred) => {
          setCredential(updatedCred);
          setTestResult(null);
        }}
      />

      {/* Delete Confirmation Modal */}
      <SSHDeleteConfirmModal
        isOpen={isDeleteModalOpen}
        onClose={() => setIsDeleteModalOpen(false)}
        vmId={vmId}
        vmName={vmName}
        onSuccess={() => {
          setCredential(null);
          setTestResult(null);
        }}
      />
    </div>
  );
}
