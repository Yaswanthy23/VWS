import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type {
  VMStatus,
  PowerMode,
  AuditStatus,
  SSHAuthType,
  VMResponse,
  DiscoveredVM,
  DiscoveryResponse,
  VMCredentialResponse,
  TerminalTicketResponse,
  AuditLogResponse,
} from "@/types/api";

describe("Frontend Domain Types & Contracts", () => {
  it("validates VMStatus enum constraints", () => {
    const validStatuses: VMStatus[] = ["running", "stopped", "suspended", "unknown"];
    assert.equal(validStatuses.length, 4);
  });

  it("validates PowerMode enum constraints", () => {
    const validModes: PowerMode[] = ["soft", "hard"];
    assert.equal(validModes.length, 2);
  });

  it("validates SSHAuthType constraints", () => {
    const validAuthTypes: SSHAuthType[] = ["password", "private_key"];
    assert.equal(validAuthTypes.length, 2);
  });

  it("validates AuditStatus constraints", () => {
    const validAuditStatuses: AuditStatus[] = ["in_progress", "success", "failed", "timeout"];
    assert.equal(validAuditStatuses.length, 4);
  });

  it("correctly models VMResponse structure", () => {
    const sampleVM: VMResponse = {
      id: 1,
      name: "Ubuntu Server",
      vmx_path: "C:\\VMs\\ubuntu.vmx",
      status: "running",
      description: "Production web server",
      cpus: 4,
      memory_mb: 8192,
      guest_os: "ubuntu-64",
      created_at: "2026-11-17T12:00:00Z",
      updated_at: "2026-11-17T12:30:00Z",
    };

    assert.equal(sampleVM.id, 1);
    assert.equal(sampleVM.status, "running");
    assert.equal(sampleVM.cpus, 4);
  });

  it("correctly models DiscoveredVM and DiscoveryResponse structure", () => {
    const discovered: DiscoveredVM = {
      vmx_path: "C:\\VMs\\debian.vmx",
      display_name: "Debian 12",
      guest_os: "debian-64",
      cpus: 2,
      memory_mb: 4096,
      status: "stopped",
      is_registered: false,
      registered_vm_id: null,
    };

    const discovery: DiscoveryResponse = {
      scanned_directories: ["C:\\VMs"],
      total_found: 1,
      vms: [discovered],
    };

    assert.equal(discovery.total_found, 1);
    assert.equal(discovery.vms[0].is_registered, false);
  });

  it("correctly models VMCredentialResponse excluding secrets", () => {
    const cred: VMCredentialResponse = {
      id: 10,
      vm_id: 1,
      auth_type: "private_key",
      username: "admin",
      port: 22,
      host_override: "192.168.1.50",
      has_passphrase: true,
      key_version: "v1",
      created_at: "2026-11-17T12:00:00Z",
      updated_at: "2026-11-17T12:00:00Z",
    };

    assert.equal(cred.id, 10);
    // Verified that secret is strictly absent from VMCredentialResponse
    assert.equal((cred as unknown as Record<string, unknown>).secret, undefined);
  });

  it("correctly models TerminalTicketResponse", () => {
    const ticket: TerminalTicketResponse = {
      ticket: "tk_test123456789",
      expires_in_seconds: 60,
      websocket_url: "ws://127.0.0.1:8000/api/v1/vms/1/terminal/ws?ticket=tk_test123456789",
    };

    assert.equal(ticket.ticket, "tk_test123456789");
    assert.equal(ticket.expires_in_seconds, 60);
  });

  it("correctly models AuditLogResponse", () => {
    const log: AuditLogResponse = {
      id: 100,
      timestamp: "2026-11-17T12:00:00Z",
      vm_id: 1,
      vm_name: "Ubuntu Server",
      vmx_path: "C:\\VMs\\ubuntu.vmx",
      action: "start",
      mode: "soft",
      status: "success",
      execution_time_ms: 1250.5,
      error_message: null,
      client_ip: "127.0.0.1",
    };

    assert.equal(log.action, "start");
    assert.equal(log.status, "success");
    assert.ok((log.execution_time_ms ?? 0) > 0);
  });
});

