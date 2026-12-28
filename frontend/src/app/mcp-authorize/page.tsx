"use client";

import React, { Suspense, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import { ShieldCheck, ShieldAlert, CheckCircle2, XCircle, RefreshCw } from "lucide-react";
import { apiClient, ApiError } from "@/lib/api/client";
import {
  isSafeCallbackRedirect,
  validateMCPAuthorizeSearchParams,
} from "@/lib/mcpOAuth";
import type { OAuthClientInfoResponse, UserInfoResponse } from "@/types/api";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";

function MCPAuthorizeContent() {
  const searchParams = useSearchParams();

  const validation = useMemo(
    () => validateMCPAuthorizeSearchParams(searchParams),
    [searchParams]
  );

  const [trustedUser, setTrustedUser] = useState<UserInfoResponse | null>(null);
  const [clientInfo, setClientInfo] = useState<OAuthClientInfoResponse | null>(null);
  const [loadingUser, setLoadingUser] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [cancelled, setCancelled] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoadingUser(true);
    const clientPromise = validation.ok
      ? apiClient.auth.getMcpClientInfo(validation.params.client_id)
      : Promise.resolve(null);

    Promise.all([apiClient.auth.getMe(), clientPromise])
      .then(([me, info]) => {
        if (!active) return;
        setTrustedUser(me);
        setClientInfo(info);
        if (!me.is_active) {
          setErrorMsg("Your account is inactive and cannot authorize MCP access.");
        }
      })
      .catch((err: unknown) => {
        if (!active) return;
        if (err instanceof ApiError) {
          setErrorMsg(err.message);
        } else {
          setErrorMsg("Unable to verify authenticated user or OAuth client.");
        }
      })
      .finally(() => {
        if (active) setLoadingUser(false);
      });

    return () => {
      active = false;
    };
  }, [validation]);

  const handleApprove = async () => {
    if (!validation.ok || !trustedUser || !trustedUser.is_active) return;
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const resp = await apiClient.auth.mcpAuthorize({
        client_id: validation.params.client_id,
        redirect_uri: validation.params.redirect_uri,
        code_challenge: validation.params.code_challenge,
        code_challenge_method: validation.params.code_challenge_method,
        state: validation.params.state,
        scope: validation.params.scope,
        ...(validation.params.resource ? { resource: validation.params.resource } : {}),
        consent: true,
      });

      if (!isSafeCallbackRedirect(resp.redirect_to, validation.params.redirect_uri)) {
        setErrorMsg("Blocked unsafe authorization callback destination.");
        return;
      }

      window.location.assign(resp.redirect_to);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          setErrorMsg("Your session has expired. Please sign in again.");
        } else if (err.status === 403) {
          setErrorMsg("Authorization rejected by CSRF or security policy.");
        } else {
          setErrorMsg(err.message || "Failed to authorize MCP client.");
        }
      } else {
        setErrorMsg("Unexpected error while authorizing MCP access.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancel = () => {
    setCancelled(true);
    if (validation.ok) {
      const target = `${validation.params.redirect_uri}?error=access_denied&state=${encodeURIComponent(
        validation.params.state
      )}`;
      if (isSafeCallbackRedirect(target, validation.params.redirect_uri)) {
        window.location.assign(target);
      }
    }
  };

  return (
    <div className="max-w-lg mx-auto py-8">
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 sm:p-8 space-y-6">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-lg bg-blue-50 text-blue-600 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-slate-900">
              Authorize VWS MCP Access
            </h1>
            <p className="text-xs text-slate-500 mt-0.5">
              OAuth 2.1 Authorization Code + PKCE (S256)
            </p>
          </div>
        </div>

        {!validation.ok ? (
          <Alert type="error" title="Invalid Authorization Request">
            <div className="flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{validation.error}</span>
            </div>
          </Alert>
        ) : cancelled ? (
          <Alert type="warning" title="Authorization Cancelled">
            <span>No authorization code was issued. You may close this tab.</span>
          </Alert>
        ) : (
          <>
            {errorMsg && (
              <Alert type="error" title="Authorization Error">
                <span>{errorMsg}</span>
              </Alert>
            )}

            <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 space-y-3 text-sm">
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">Application</span>
                <span className="font-mono text-slate-900 font-medium text-right">
                  {clientInfo ? `${clientInfo.client_name} (${clientInfo.client_id})` : validation.params.client_id}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">Callback URI</span>
                <span className="font-mono text-xs text-slate-700 break-all">
                  {validation.params.redirect_uri}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">Requested Scope</span>
                <span className="font-mono text-slate-900">
                  {validation.params.scope}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-slate-500">PKCE Method</span>
                <span className="font-mono text-emerald-700">
                  {validation.params.code_challenge_method}
                </span>
              </div>
            </div>

            {loadingUser ? (
              <div className="flex items-center gap-2 text-xs text-slate-500 py-2">
                <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
                <span>Loading verified account permissions...</span>
              </div>
            ) : trustedUser ? (
              <div className="rounded-lg border border-slate-200 p-4 space-y-3">
                <div className="flex items-center justify-between text-sm">
                  <span className="text-slate-500">Signed in as</span>
                  <span className="font-semibold text-slate-900">
                    {trustedUser.username}{" "}
                    <span className="text-xs font-mono bg-slate-100 px-1.5 py-0.5 rounded border border-slate-200">
                      {trustedUser.role}
                    </span>
                  </span>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-600 mb-2">
                    Effective Permissions (from VWS backend):
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {trustedUser.permissions.length > 0 ? (
                      trustedUser.permissions.map((perm) => (
                        <span
                          key={perm}
                          className="text-xs font-mono bg-blue-50 text-blue-700 px-2 py-0.5 rounded border border-blue-200"
                        >
                          {perm}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-500">No permissions</span>
                    )}
                  </div>
                </div>
              </div>
            ) : null}

            <div className="flex items-center justify-end gap-3 pt-2">
              <Button
                type="button"
                variant="secondary"
                disabled={submitting}
                onClick={handleCancel}
              >
                <XCircle className="w-4 h-4 mr-1.5" />
                Cancel
              </Button>
              <Button
                type="button"
                variant="primary"
                loading={submitting}
                disabled={loadingUser || !trustedUser || !trustedUser.is_active}
                onClick={handleApprove}
              >
                <CheckCircle2 className="w-4 h-4 mr-1.5" />
                Approve Access
              </Button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

export default function MCPAuthorizePage() {
  return (
    <Suspense
      fallback={
        <div className="flex items-center justify-center py-12 text-sm text-slate-500">
          Loading authorization request...
        </div>
      }
    >
      <MCPAuthorizeContent />
    </Suspense>
  );
}
