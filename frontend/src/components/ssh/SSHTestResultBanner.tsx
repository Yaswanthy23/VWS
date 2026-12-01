"use client";

import React from "react";
import { CheckCircle2, AlertTriangle, XCircle, ShieldAlert, ShieldCheck, X } from "lucide-react";
import type { SSHTestConnectionResponse } from "@/types/api";
import { Button } from "@/components/ui/Button";

export interface SSHTestResultBannerProps {
  result: SSHTestConnectionResponse | null;
  onDismiss: () => void;
  onTrustHostKey?: () => void;
  trustingKey?: boolean;
}

export function SSHTestResultBanner({
  result,
  onDismiss,
  onTrustHostKey,
  trustingKey = false,
}: SSHTestResultBannerProps) {
  if (!result) return null;

  const isSuccess = result.success;
  const isHostKeyError =
    !isSuccess &&
    (result.message.toLowerCase().includes("host key") ||
      result.message.toLowerCase().includes("untrusted"));

  const isAuthError =
    !isSuccess &&
    (result.message.toLowerCase().includes("permission denied") ||
      result.message.toLowerCase().includes("authentication failed"));

  return (
    <div
      className={`p-4 rounded-lg border text-xs relative ${
        isSuccess
          ? "bg-emerald-50 border-emerald-200 text-emerald-900"
          : isHostKeyError
          ? "bg-amber-50 border-amber-200 text-amber-900"
          : "bg-rose-50 border-rose-200 text-rose-900"
      }`}
    >
      <button
        onClick={onDismiss}
        className="absolute top-3 right-3 text-slate-400 hover:text-slate-600 transition-colors"
        title="Dismiss result banner"
      >
        <X className="w-4 h-4" />
      </button>

      <div className="flex items-start gap-3 pr-6">
        {isSuccess ? (
          <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
        ) : isHostKeyError ? (
          <ShieldAlert className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
        ) : (
          <XCircle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
        )}

        <div className="space-y-1.5 flex-1">
          <div className="font-semibold text-sm">
            {isSuccess
              ? "SSH Connectivity Test Successful"
              : isHostKeyError
              ? "SSH Host Key Verification Failed (Untrusted Host)"
              : isAuthError
              ? "SSH Authentication Failed"
              : "SSH Connection Error"}
          </div>

          <p className="leading-relaxed">{result.message}</p>

          {/* Connection Details Metadata */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-1 font-mono text-[11px] opacity-90">
            <div>
              <span className="opacity-70">Target:</span> {result.host}:{result.port}
            </div>
            {result.latency_ms !== null && result.latency_ms !== undefined && (
              <div>
                <span className="opacity-70">Latency:</span> {result.latency_ms} ms
              </div>
            )}
            {result.server_banner && (
              <div>
                <span className="opacity-70">Banner:</span> {result.server_banner}
              </div>
            )}
          </div>

          {/* Special Guidance for Host Key Provisioning */}
          {isHostKeyError && (
            <div className="mt-2.5 p-3 bg-white/70 rounded border border-amber-300/60 text-amber-950 space-y-1.5 font-sans">
              <div className="font-semibold flex items-center gap-1.5 text-xs">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                <span>Operational Prerequisite: Strict Host-Key Verification</span>
              </div>
              <p className="text-[11px] leading-relaxed">
                The VWS backend rejects unknown host keys by default and does not use automatic trust-on-first-use.
                An administrator must independently verify the VM host key fingerprint and provision it into the backend <code>data/ssh/known_hosts</code> file:
              </p>
              <div className="font-mono text-[11px] bg-slate-900 text-slate-100 p-2 rounded select-all space-y-1">
                <div># Default port 22:</div>
                <div className="text-emerald-400">{result.host} ssh-ed25519 AAAAC3Nza...</div>
                <div className="pt-1"># Non-default port (e.g. {result.port !== 22 ? result.port : "2222"}):</div>
                <div className="text-emerald-400">[{result.host}]:{result.port !== 22 ? result.port : "2222"} ssh-ed25519 AAAAC3Nza...</div>
              </div>
              {onTrustHostKey && (
                <div className="pt-2">
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={onTrustHostKey}
                    loading={trustingKey}
                    className="bg-amber-600 hover:bg-amber-700 text-white text-xs py-1"
                    icon={<ShieldCheck className="w-3.5 h-3.5" />}
                  >
                    Trust & Register Host Key
                  </Button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
