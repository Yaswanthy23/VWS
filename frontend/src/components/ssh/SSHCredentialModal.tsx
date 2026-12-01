"use client";

import React, { useState, useEffect } from "react";
import { Key, Lock, Eye, EyeOff, AlertTriangle, ShieldCheck } from "lucide-react";
import { Modal } from "@/components/ui/Modal";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Alert } from "@/components/ui/Alert";
import { apiClient, ApiError } from "@/lib/api/client";
import type { SSHAuthType, VMCredentialCreateRequest, VMCredentialResponse } from "@/types/api";

export interface SSHCredentialModalProps {
  isOpen: boolean;
  onClose: () => void;
  vmId: number;
  vmName: string;
  isReplace: boolean;
  onSuccess: (credential: VMCredentialResponse) => void;
}

export function SSHCredentialModal({
  isOpen,
  onClose,
  vmId,
  vmName,
  isReplace,
  onSuccess,
}: SSHCredentialModalProps) {
  const [authType, setAuthType] = useState<SSHAuthType>("password");
  const [username, setUsername] = useState<string>("");
  const [port, setPort] = useState<number>(22);
  const [hostOverride, setHostOverride] = useState<string>("");
  const [secret, setSecret] = useState<string>("");
  const [passphrase, setPassphrase] = useState<string>("");
  const [showSecret, setShowSecret] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Deterministic secret cleanup function (best-effort memory cleansing)
  const clearSensitiveFields = () => {
    setSecret("");
    setPassphrase("");
    setShowSecret(false);
    setError(null);
  };

  const handleClose = () => {
    clearSensitiveFields();
    onClose();
  };

  // Clean sensitive fields on modal open, close, vmId change, or unmount
  useEffect(() => {
    if (!isOpen) {
      clearSensitiveFields();
    } else {
      setUsername((prev) => prev || "root");
      setPort(22);
      setHostOverride("");
      clearSensitiveFields();
    }
    return () => {
      clearSensitiveFields();
    };
  }, [isOpen, vmId]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    // Client-side validation
    const trimmedUser = username.trim();
    if (!trimmedUser) {
      setError("SSH username is required.");
      return;
    }

    if (!port || port < 1 || port > 65535) {
      setError("Port must be a valid TCP port number between 1 and 65535.");
      return;
    }

    const trimmedHost = hostOverride.trim();
    if (trimmedHost) {
      const lower = trimmedHost.toLowerCase();
      if (
        lower === "localhost" ||
        lower.startsWith("127.") ||
        lower === "::1" ||
        lower.startsWith("169.254.")
      ) {
        setError(
          "Loopback (127.*, localhost) and link-local (169.254.*) addresses are strictly forbidden."
        );
        return;
      }
    }

    if (!secret.trim()) {
      setError(
        authType === "password"
          ? "SSH password is required."
          : "SSH private key is required."
      );
      return;
    }

    if (authType === "private_key" && !secret.includes("PRIVATE KEY")) {
      setError(
        "Private key must be in OpenSSH or PEM format (e.g., '-----BEGIN OPENSSH PRIVATE KEY-----')."
      );
      return;
    }

    setLoading(true);

    const payload: VMCredentialCreateRequest = {
      auth_type: authType,
      username: trimmedUser,
      port: Number(port),
      host_override: trimmedHost || null,
      secret: secret.trim(),
      passphrase: passphrase.trim() || null,
    };

    try {
      const saved = await apiClient.ssh.saveCredentials(vmId, payload);
      clearSensitiveFields();
      onSuccess(saved);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Failed to save credentials. Please check backend connectivity.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      title={isReplace ? "Replace SSH Credentials" : "Add SSH Credentials"}
      description={`Configure encrypted credentials for "${vmName}".`}
      maxWidth="lg"
      footer={
        <>
          <Button variant="outline" onClick={handleClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={handleSubmit}
            loading={loading}
            icon={<Lock className="w-4 h-4" />}
          >
            {isReplace ? "Save & Replace Credentials" : "Save Encrypted Credentials"}
          </Button>
        </>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-4" autoComplete="off">
        {/* Replace Notice */}
        {isReplace && (
          <div className="flex items-start gap-2.5 p-3 bg-amber-50 border border-amber-200 rounded-lg text-xs text-amber-900">
            <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              Replacing credentials performs an upsert: all existing credentials for this VM will be
              overwritten. You must provide the complete new password or private key.
            </p>
          </div>
        )}

        {/* Zero Plaintext Leakage Notice */}
        <div className="flex items-center gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-md text-xs text-slate-600">
          <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>
            Credentials are encrypted with key-versioned Fernet encryption on the backend. Secrets are never stored in browser storage.
          </span>
        </div>

        {error && (
          <Alert type="error" title="Configuration Error">
            {error}
          </Alert>
        )}

        {/* Authentication Type Selector */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-slate-700">
            Authentication Type
          </label>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => {
                setAuthType("password");
                clearSensitiveFields();
              }}
              className={`flex items-center justify-center space-x-2 p-2.5 rounded-lg border text-xs font-medium transition-colors ${
                authType === "password"
                  ? "bg-blue-50 border-blue-500 text-blue-700 font-semibold"
                  : "bg-white border-slate-200 text-slate-600 hover:bg-slate-50"
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Password Authentication</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setAuthType("private_key");
                clearSensitiveFields();
              }}
              className={`flex items-center justify-center space-x-2 p-2.5 rounded-lg border text-xs font-medium transition-colors ${
                authType === "private_key"
                  ? "bg-blue-50 border-blue-500 text-blue-700 font-semibold"
                  : "bg-white border-slate-200 text-slate-600 hover:bg-slate-50"
              }`}
            >
              <Key className="w-3.5 h-3.5" />
              <span>SSH Private Key</span>
            </button>
          </div>
        </div>

        {/* Username & Port */}
        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2">
            <Input
              label="SSH Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. ubuntu, root, admin"
              autoComplete="new-password"
              required
            />
          </div>
          <div>
            <Input
              label="SSH Port"
              type="number"
              value={port}
              onChange={(e) => setPort(Number(e.target.value))}
              placeholder="22"
              min={1}
              max={65535}
              required
            />
          </div>
        </div>

        {/* Host Override (Optional) */}
        <Input
          label="Host Override (Optional)"
          value={hostOverride}
          onChange={(e) => setHostOverride(e.target.value)}
          placeholder="e.g. 192.168.122.50 (Leave blank for VMware Tools)"
          helperText="Leave empty to discover the guest IP automatically via VMware Tools. Loopback (127.*) addresses are prohibited."
          autoComplete="new-password"
        />

        {/* Secret: Password or Private Key */}
        {authType === "password" ? (
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-slate-700">
              SSH Password
            </label>
            <div className="relative">
              <input
                type={showSecret ? "text" : "password"}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Enter password..."
                autoComplete="new-password"
                spellCheck="false"
                required
                className="w-full px-3 py-2 pr-10 text-sm bg-white border border-slate-300 rounded-md shadow-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
              <button
                type="button"
                onClick={() => setShowSecret(!showSecret)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 focus:outline-none"
                title={showSecret ? "Hide password" : "Show password"}
              >
                {showSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="space-y-1.5">
              <label className="block text-xs font-semibold text-slate-700">
                SSH Private Key (PEM or OpenSSH format)
              </label>
              <textarea
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                rows={5}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
                autoComplete="new-password"
                spellCheck="false"
                required
                className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md shadow-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 leading-relaxed"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-semibold text-slate-700">
                Key Passphrase <span className="text-slate-400 font-normal">(If key is encrypted)</span>
              </label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Optional passphrase..."
                autoComplete="new-password"
                spellCheck="false"
                className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md shadow-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
            </div>
          </div>
        )}
      </form>
    </Modal>
  );
}
