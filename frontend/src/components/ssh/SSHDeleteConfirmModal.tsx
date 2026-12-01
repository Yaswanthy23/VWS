"use client";

import React, { useState } from "react";
import { Trash2, AlertTriangle } from "lucide-react";
import { Modal } from "@/components/ui/Modal";
import { Button } from "@/components/ui/Button";
import { Alert } from "@/components/ui/Alert";
import { apiClient, ApiError } from "@/lib/api/client";

export interface SSHDeleteConfirmModalProps {
  isOpen: boolean;
  onClose: () => void;
  vmId: number;
  vmName: string;
  onSuccess: () => void;
}

export function SSHDeleteConfirmModal({
  isOpen,
  onClose,
  vmId,
  vmName,
  onSuccess,
}: SSHDeleteConfirmModalProps) {
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const handleDelete = async () => {
    setLoading(true);
    setError(null);
    try {
      await apiClient.ssh.deleteCredentials(vmId);
      onSuccess();
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Failed to delete SSH credentials.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Delete SSH Credentials"
      maxWidth="md"
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            variant="danger"
            onClick={handleDelete}
            loading={loading}
            icon={<Trash2 className="w-4 h-4" />}
          >
            Delete Stored Credentials
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error && (
          <Alert type="error" title="Deletion Failed">
            {error}
          </Alert>
        )}

        <div className="flex items-start gap-3 p-3.5 bg-amber-50 border border-amber-200 rounded-lg text-xs text-amber-900">
          <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-semibold text-amber-950">Remove Stored SSH Access?</p>
            <p className="leading-relaxed">
              Deleting credentials removes the encrypted secrets and authentication keys stored for{" "}
              <strong>&quot;{vmName}&quot;</strong>. Browser terminal sessions and SSH connectivity tests will be
              disabled for this VM until new credentials are provided.
            </p>
          </div>
        </div>

        <p className="text-xs text-slate-500">
          This operation deletes the database credential record. The guest VM itself and its filesystem are not modified.
        </p>
      </div>
    </Modal>
  );
}
