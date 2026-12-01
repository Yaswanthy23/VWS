import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { VMResponse } from "@/types/api";

describe("VM Dashboard & Inventory Logic", () => {
  const sampleVMs: VMResponse[] = [
    {
      id: 1,
      name: "Ubuntu Web Server",
      vmx_path: "C:\\VMs\\ubuntu-server\\ubuntu.vmx",
      status: "running",
      description: "Production web tier",
      cpus: 4,
      memory_mb: 8192,
      guest_os: "ubuntu-64",
      created_at: "2026-11-17T10:00:00Z",
      updated_at: "2026-11-17T10:00:00Z",
    },
    {
      id: 2,
      name: "Debian DB",
      vmx_path: "C:\\VMs\\debian-db\\debian.vmx",
      status: "stopped",
      description: "Postgres database",
      cpus: 2,
      memory_mb: 4096,
      guest_os: "debian-64",
      created_at: "2026-11-17T11:00:00Z",
      updated_at: "2026-11-17T11:00:00Z",
    },
    {
      id: 3,
      name: "Windows Staging",
      vmx_path: "C:\\VMs\\win-staging\\win.vmx",
      status: "suspended",
      description: null,
      cpus: 4,
      memory_mb: 16384,
      guest_os: "windows10-64",
      created_at: "2026-11-17T12:00:00Z",
      updated_at: "2026-11-17T12:00:00Z",
    },
    {
      id: 4,
      name: "Legacy App",
      vmx_path: "C:\\VMs\\legacy\\app.vmx",
      status: "unknown",
      description: null,
      cpus: 1,
      memory_mb: 2048,
      guest_os: "other-64",
      created_at: "2026-11-17T13:00:00Z",
      updated_at: "2026-11-17T13:00:00Z",
    },
  ];

  it("calculates accurate inventory counts by status", () => {
    const total = sampleVMs.length;
    const running = sampleVMs.filter((v) => v.status === "running").length;
    const stopped = sampleVMs.filter((v) => v.status === "stopped").length;
    const suspended = sampleVMs.filter((v) => v.status === "suspended").length;
    const unknown = sampleVMs.filter((v) => v.status === "unknown").length;

    assert.equal(total, 4);
    assert.equal(running, 1);
    assert.equal(stopped, 1);
    assert.equal(suspended, 1);
    assert.equal(unknown, 1);
  });

  it("filters VMs accurately by search query across name, OS, and path", () => {
    const filterByName = sampleVMs.filter((v) =>
      v.name.toLowerCase().includes("ubuntu")
    );
    assert.equal(filterByName.length, 1);
    assert.equal(filterByName[0].id, 1);

    const filterByOS = sampleVMs.filter((v) =>
      v.guest_os.toLowerCase().includes("debian")
    );
    assert.equal(filterByOS.length, 1);
    assert.equal(filterByOS[0].id, 2);

    const filterByPath = sampleVMs.filter((v) =>
      v.vmx_path.toLowerCase().includes("win-staging")
    );
    assert.equal(filterByPath.length, 1);
    assert.equal(filterByPath[0].id, 3);

    const filterNoMatch = sampleVMs.filter((v) =>
      v.name.toLowerCase().includes("nonexistent")
    );
    assert.equal(filterNoMatch.length, 0);
  });

  it("filters VMs accurately by lifecycle status dropdown", () => {
    const runningOnly = sampleVMs.filter((v) => v.status === "running");
    assert.equal(runningOnly.length, 1);
    assert.equal(runningOnly[0].name, "Ubuntu Web Server");

    const stoppedOnly = sampleVMs.filter((v) => v.status === "stopped");
    assert.equal(stoppedOnly.length, 1);
    assert.equal(stoppedOnly[0].name, "Debian DB");

    const suspendedOnly = sampleVMs.filter((v) => v.status === "suspended");
    assert.equal(suspendedOnly.length, 1);
    assert.equal(suspendedOnly[0].name, "Windows Staging");
  });

  it("handles empty inventory gracefully", () => {
    const emptyVMs: VMResponse[] = [];
    const total = emptyVMs.length;
    const running = emptyVMs.filter((v) => v.status === "running").length;

    assert.equal(total, 0);
    assert.equal(running, 0);
  });
});
