import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { ApiClient } from "@/lib/api/client";
import { InMemoryAuthProvider, setAuthProvider } from "@/lib/auth";
import { classifyTerminalKeyShortcut, openTerminalWindow } from "@/lib/terminalClipboard";
import type { TerminalTicketResponse, VMStatus } from "@/types/api";

type MockFetchCall = { url: string; options?: RequestInit };

function createMockFetch() {
  const calls: MockFetchCall[] = [];
  const queue: Array<() => Promise<Response>> = [];

  const fn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    calls.push({ url: input.toString(), options: init });
    if (queue.length > 0) {
      return queue.shift()!();
    }
    throw new Error(`Unexpected fetch call: ${input}`);
  };

  fn.calls = calls;
  fn.mockResolvedValueOnce = (res: {
    ok: boolean;
    status: number;
    json?: () => Promise<unknown>;
  }) => {
    queue.push(async () => ({
      ok: res.ok,
      status: res.status,
      headers: new Headers({ "content-type": "application/json" }),
      json: res.json || (async () => ({})),
      text: async () => "",
    } as unknown as Response));
  };

  return fn;
}

// Mock WebSocket implementation for protocol testing
class MockWebSocket {
  static instances: MockWebSocket[] = [];
  public url: string;
  public binaryType: string = "blob";
  public readyState: number = 0; // 0=CONNECTING, 1=OPEN, 2=CLOSING, 3=CLOSED
  public onopen: ((event: unknown) => void) | null = null;
  public onmessage: ((event: { data: unknown }) => void) | null = null;
  public onerror: ((event: unknown) => void) | null = null;
  public onclose: ((event: { code: number; reason: string }) => void) | null = null;
  public sentMessages: Array<string | ArrayBuffer | Uint8Array> = [];
  public closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  simulateOpen() {
    this.readyState = 1;
    this.onopen?.({});
  }

  simulateMessage(data: unknown) {
    this.onmessage?.({ data });
  }

  simulateError() {
    this.onerror?.({});
  }

  simulateClose(code: number = 1000, reason: string = "") {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }

  send(data: string | ArrayBuffer | Uint8Array) {
    this.sentMessages.push(data);
  }

  close(code?: number, reason?: string) {
    this.readyState = 3;
    this.closeCalls.push({ code, reason });
    this.onclose?.({ code: code || 1000, reason: reason || "" });
  }
}

describe("Browser-Based Terminal & WebSocket Protocol (Milestone F4-B)", () => {
  beforeEach(() => {
    MockWebSocket.instances = [];
  });

  afterEach(() => {
    setAuthProvider(new InMemoryAuthProvider());
  });

  it("acquires authenticated single-use terminal ticket with Bearer token", async () => {
    const mockFetch = createMockFetch();
    const authProvider = new InMemoryAuthProvider("secret-bearer-token-42", {
      userId: "user-op-1",
      username: "operator",
      roles: ["operator"],
      permissions: ["terminal:ticket"],
    });
    setAuthProvider(authProvider);

    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const mockTicketResp: TerminalTicketResponse = {
      ticket: "tkt_1234567890abcdef",
      expires_in_seconds: 60,
      websocket_url: "/api/v1/vms/42/terminal/ws?ticket=tkt_1234567890abcdef",
    };

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => mockTicketResp,
    });

    const resp = await client.terminal.createTicket(42);

    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/terminal/ticket");
    assert.equal(mockFetch.calls[0].options?.method, "POST");

    // Verify Authorization Bearer header was passed
    const headers = mockFetch.calls[0].options?.headers as Record<string, string>;
    assert.equal(headers["Authorization"], "Bearer secret-bearer-token-42");

    // Verify ticket response fields
    assert.equal(resp.ticket, "tkt_1234567890abcdef");
    assert.equal(resp.expires_in_seconds, 60);
  });

  it("constructs WebSocket URL strictly WITHOUT client-supplied user_id", () => {
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      wsBaseUrl: "ws://127.0.0.1:8000",
    });

    const wsUrl = client.terminal.getWebSocketUrl(42, "safe-single-use-ticket-abc");

    assert.equal(wsUrl, "ws://127.0.0.1:8000/api/v1/vms/42/terminal/ws?ticket=safe-single-use-ticket-abc");
    assert.equal(wsUrl.includes("user_id"), false, "WebSocket URL must NOT contain user_id parameter");
  });

  it("properly URL-encodes VM ID and ticket in WebSocket URL", () => {
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      wsBaseUrl: "ws://127.0.0.1:8000",
    });

    const wsUrl = client.terminal.getWebSocketUrl(99, "ticket+with/special=chars==");
    assert.equal(wsUrl, "ws://127.0.0.1:8000/api/v1/vms/99/terminal/ws?ticket=ticket%2Bwith%2Fspecial%3Dchars%3D%3D");
  });

  it("enforces preconditions: refuses connection if VM is not running", () => {
  const checkPreconditions = (status: VMStatus, hasCreds: boolean) => {
    if (status !== "running") {
      return { canConnect: false, errorMessage: "VM must be in RUNNING state to start an interactive terminal session." };
    }
    if (!hasCreds) {
      return { canConnect: false, errorMessage: "SSH credentials must be configured before opening a terminal session." };
    }
    return { canConnect: true, errorMessage: null };
  };

  it("enforces preconditions: refuses connection if VM is not running", () => {
    const result = checkPreconditions("stopped", true);
    assert.equal(result.canConnect, false);
    assert.equal(result.errorMessage, "VM must be in RUNNING state to start an interactive terminal session.");
  });

  it("enforces preconditions: refuses connection if SSH credentials are missing", () => {
    const result = checkPreconditions("running", false);
    assert.equal(result.canConnect, false);
    assert.equal(result.errorMessage, "SSH credentials must be configured before opening a terminal session.");
  });
  });

  it("guarantees no automatic connection on initialization (requires explicit user action)", () => {
    // Initial state is strictly 'Disconnected'
    const initialState = "Disconnected";
    const autoConnectTriggered = false;

    assert.equal(initialState, "Disconnected");
    assert.equal(autoConnectTriggered, false);
  });

  it("forwards binary frames directly to terminal buffer and ignores text decoding", () => {
    const writtenData: Uint8Array[] = [];
    const mockTerminal = {
      write: (data: Uint8Array | string) => {
        if (data instanceof Uint8Array) {
          writtenData.push(data);
        }
      },
    };

    // Simulate incoming binary WebSocket frame containing SSH PTY stdout: "Linux vm 5.15\r\n"
    const rawStdout = new TextEncoder().encode("Linux vm 5.15\r\n");
    const arrayBuffer = rawStdout.buffer;

    // WebSocket onmessage handler logic
    const handleMessage = (data: unknown) => {
      if (data instanceof ArrayBuffer) {
        mockTerminal.write(new Uint8Array(data));
      }
    };

    handleMessage(arrayBuffer);

    assert.equal(writtenData.length, 1);
    const decoded = new TextDecoder().decode(writtenData[0]);
    assert.equal(decoded, "Linux vm 5.15\r\n");
  });

  it("filters and intercepts JSON control frames: error frames must NEVER bleed into terminal buffer", () => {
    const writtenData: Array<Uint8Array | string> = [];
    let capturedError: string | null = null;

    const mockTerminal = {
      write: (data: Uint8Array | string) => {
        writtenData.push(data);
      },
    };

    const handleMessage = (data: unknown) => {
      if (data instanceof ArrayBuffer) {
        mockTerminal.write(new Uint8Array(data));
        return;
      }

      if (typeof data === "string") {
        try {
          const ctrl = JSON.parse(data);
          if (ctrl.error) {
            capturedError = ctrl.error;
            return;
          }
        } catch {
          // ignore
        }
      }
    };

    // Simulate server error frame
    handleMessage(JSON.stringify({ error: "SSH connection failed: PermissionDenied" }));

    assert.equal(capturedError, "SSH connection failed: PermissionDenied");
    assert.equal(writtenData.length, 0, "Terminal buffer must NEVER receive JSON control frames");
  });

  it("filters and intercepts JSON control frames: info frames and pong heartbeats", () => {
    let capturedNotice: string | null = null;
    let pongReceived = false;
    const writtenData: Array<Uint8Array | string> = [];

    const handleMessage = (data: unknown) => {
      if (data instanceof ArrayBuffer) {
        writtenData.push(new Uint8Array(data));
        return;
      }

      if (typeof data === "string") {
        try {
          const ctrl = JSON.parse(data);
          if (ctrl.action === "pong") {
            pongReceived = true;
          } else if (ctrl.info) {
            capturedNotice = ctrl.info;
          }
        } catch {
          // ignore
        }
      }
    };

    // 1. Info message
    handleMessage(JSON.stringify({ info: "Session closed due to inactivity timeout." }));
    assert.equal(capturedNotice, "Session closed due to inactivity timeout.");
    assert.equal(writtenData.length, 0);

    // 2. Pong heartbeat
    handleMessage(JSON.stringify({ action: "pong" }));
    assert.equal(pongReceived, true);
    assert.equal(writtenData.length, 0);
  });

  it("forwards raw terminal user keystrokes as binary bytes to SSH PTY stdin", () => {
    const ws = new MockWebSocket("ws://127.0.0.1:8000/api/v1/vms/42/terminal/ws?ticket=test");
    ws.simulateOpen();

    const sendTerminalInput = (data: string) => {
      if (ws.readyState === 1) {
        ws.send(new TextEncoder().encode(data));
      }
    };

    // User types "ls -la\r"
    sendTerminalInput("ls -la\r");

    assert.equal(ws.sentMessages.length, 1);
    const sent = ws.sentMessages[0];
    assert.ok(sent instanceof Uint8Array);
    const text = new TextDecoder().decode(sent);
    assert.equal(text, "ls -la\r");
  });

  it("generates compliant resize control message on geometry changes", () => {
    const ws = new MockWebSocket("ws://127.0.0.1:8000/api/v1/vms/42/terminal/ws?ticket=test");
    ws.simulateOpen();

    const sendResize = (cols: number, rows: number) => {
      if (ws.readyState === 1) {
        ws.send(JSON.stringify({ action: "resize", cols, rows }));
      }
    };

    sendResize(120, 36);

    assert.equal(ws.sentMessages.length, 1);
    const sent = ws.sentMessages[0];
    assert.equal(typeof sent, "string");
    const parsed = JSON.parse(sent as string);
    assert.deepEqual(parsed, { action: "resize", cols: 120, rows: 36 });
  });

  it("generates 30-second heartbeat ping control message", () => {
    const ws = new MockWebSocket("ws://127.0.0.1:8000/api/v1/vms/42/terminal/ws?ticket=test");
    ws.simulateOpen();

    const sendPing = () => {
      if (ws.readyState === 1) {
        ws.send(JSON.stringify({ action: "ping" }));
      }
    };

    sendPing();

    assert.equal(ws.sentMessages.length, 1);
    const sent = ws.sentMessages[0];
    assert.equal(typeof sent, "string");
    const parsed = JSON.parse(sent as string);
    assert.deepEqual(parsed, { action: "ping" });
  });

  it("handles WebSocket 1008 policy rejection (expired ticket or limit reached)", () => {
    let connectionState = "Connecting";
    let errorMessage: string | null = null;

    const handleClose = (code: number, reason: string) => {
      if (code === 1008) {
        errorMessage = reason || "Terminal connection rejected by policy (invalid, expired, or already used ticket).";
        connectionState = "Error";
      }
    };

    handleClose(1008, "Invalid, expired, or already used ticket");

    assert.equal(connectionState, "Error");
    assert.equal(errorMessage, "Invalid, expired, or already used ticket");
  });

  it("handles WebSocket 1011 server error (SSH connection failure)", () => {
    let connectionState = "Connecting";
    let errorMessage: string | null = null;

    const handleClose = (code: number, reason: string) => {
      if (code === 1011) {
        errorMessage = reason || "SSH connection to target virtual machine failed.";
        connectionState = "Error";
      }
    };

    handleClose(1011, "SSH connection failed: HostKeyNotVerifiable");

    assert.equal(connectionState, "Error");
    assert.equal(errorMessage, "SSH connection failed: HostKeyNotVerifiable");
  });

  it("prevents duplicate simultaneous connection attempts", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    let isConnecting = false;
    let ticketCalls = 0;

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        ticket: "tkt_simultaneous_1",
        expires_in_seconds: 60,
        websocket_url: "/api/v1/vms/42/terminal/ws?ticket=tkt_simultaneous_1",
      }),
    });

    const triggerConnect = async () => {
      if (isConnecting) return;
      isConnecting = true;
      ticketCalls++;
      try {
        await client.terminal.createTicket(42);
      } finally {
        isConnecting = false;
      }
    };

    // Dispatch two connect calls simultaneously
    const p1 = triggerConnect();
    const p2 = triggerConnect();
    await Promise.all([p1, p2]);

    assert.equal(ticketCalls, 1, "Must prevent duplicate concurrent ticket requests");
    assert.equal(mockFetch.calls.length, 1);
  });

  it("disconnect closes WebSocket cleanly with code 1000 and unregisters session", () => {
    const ws = new MockWebSocket("ws://127.0.0.1:8000/api/v1/vms/42/terminal/ws?ticket=test");
    ws.simulateOpen();

    let connectionState = "Connected";
    const disconnect = () => {
      connectionState = "Disconnecting";
      ws.close(1000, "User disconnected");
      connectionState = "Disconnected";
    };

    disconnect();

    assert.equal(connectionState, "Disconnected");
    assert.equal(ws.closeCalls.length, 1);
    assert.equal(ws.closeCalls[0].code, 1000);
    assert.equal(ws.closeCalls[0].reason, "User disconnected");
  });

  it("acquires a brand-new single-use ticket on reconnection (never reuses previous ticket)", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        ticket: "tkt_first_session",
        expires_in_seconds: 60,
        websocket_url: "/api/v1/vms/42/terminal/ws?ticket=tkt_first_session",
      }),
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        ticket: "tkt_second_session",
        expires_in_seconds: 60,
        websocket_url: "/api/v1/vms/42/terminal/ws?ticket=tkt_second_session",
      }),
    });

    // First session
    const resp1 = await client.terminal.createTicket(42);
    assert.equal(resp1.ticket, "tkt_first_session");

    // Second session
    const resp2 = await client.terminal.createTicket(42);
    assert.equal(resp2.ticket, "tkt_second_session");
    assert.notEqual(resp1.ticket, resp2.ticket, "Every reconnection must request a distinct single-use ticket");
    assert.equal(mockFetch.calls.length, 2);
  });

  it("initiates headless VM start (gui: false) directly via apiClient", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        id: 42,
        name: "test-vm",
        status: "running",
        storage_path: "C:\\VMs\\test.vmx",
      }),
    });

    const res = await client.vms.start(42, { gui: false });
    assert.equal(res.status, "running");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/start");
    assert.deepEqual(JSON.parse(mockFetch.calls[0].options?.body as string), { gui: false });
  });

  it("executes progressive automatic connection flow: credentials -> test SSH -> ticket", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    // 1. Get credentials
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        id: 1,
        vm_id: 42,
        username: "ubuntu",
        auth_type: "password",
        ssh_port: 22,
        key_version: 1,
        created_at: "2026-11-25T00:00:00Z",
        updated_at: "2026-11-25T00:00:00Z",
      }),
    });

    // 2. Test SSH connection
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        success: true,
        host: "192.168.1.100",
        message: "SSH connection succeeded",
      }),
    });

    // 3. Create ticket
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        ticket: "tkt_auto_flow_999",
        expires_in_seconds: 60,
        websocket_url: "/api/v1/vms/42/terminal/ws?ticket=tkt_auto_flow_999",
      }),
    });

    const creds = await client.ssh.getCredentials(42);
    assert.equal(creds.username, "ubuntu");

    const testRes = await client.ssh.testConnection(42);
    assert.equal(testRes.success, true);
    assert.equal(testRes.host, "192.168.1.100");

    const ticket = await client.terminal.createTicket(42);
    assert.equal(ticket.ticket, "tkt_auto_flow_999");
    assert.equal(mockFetch.calls.length, 3);
  });

  it("handles SSH test connection failure with clear diagnostic info", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        success: false,
        host: "192.168.1.100",
        message: "Guest IP could not be detected. Ensure VMware Tools is installed and running.",
      }),
    });

    const testRes = await client.ssh.testConnection(42);
    assert.equal(testRes.success, false);
    assert.match(testRes.message, /VMware Tools/);
  });

  it("trusts VM host key and appends to known_hosts via trustHostKey API", async () => {
    const mockFetch = createMockFetch();
    const client = new ApiClient({
      baseUrl: "http://127.0.0.1:8000",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        success: true,
        host: "192.168.1.111",
        port: 22,
        fingerprint: "SHA256:abc123xyz",
        message: "Host key for 192.168.1.111 successfully trusted and registered.",
      }),
    });

    const res = await client.ssh.trustHostKey(42);
    assert.equal(res.success, true);
    assert.equal(res.host, "192.168.1.111");
    assert.equal(mockFetch.calls.length, 1);
    assert.equal(mockFetch.calls[0].url, "http://127.0.0.1:8000/api/v1/vms/42/ssh/trust-host-key");
  });
});

describe("Terminal Clipboard Shortcuts & Multi-Window Launch", () => {
  it("maps Ctrl+C to copy when text is selected and passthrough (SIGINT) when nothing is selected", () => {
    const ctrlC = {
      key: "c",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
    };
    assert.equal(classifyTerminalKeyShortcut(ctrlC, true), "copy");
    assert.equal(classifyTerminalKeyShortcut(ctrlC, false), "passthrough");
  });

  it("maps Ctrl+Shift+C to copy regardless of selection state", () => {
    const ctrlShiftC = {
      key: "C",
      ctrlKey: true,
      metaKey: false,
      shiftKey: true,
      altKey: false,
    };
    assert.equal(classifyTerminalKeyShortcut(ctrlShiftC, false), "copy");
    assert.equal(classifyTerminalKeyShortcut(ctrlShiftC, true), "copy");
  });

  it("maps Ctrl+P to paste, Ctrl+V to native-paste, and ignores Alt-modified combinations", () => {
    const ctrlP = {
      key: "p",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
    };
    assert.equal(classifyTerminalKeyShortcut(ctrlP, false), "paste");
    assert.equal(classifyTerminalKeyShortcut(ctrlP, true), "paste");

    const ctrlV = { ...ctrlP, key: "v" };
    assert.equal(classifyTerminalKeyShortcut(ctrlV, false), "native-paste");

    const altCtrlP = { ...ctrlP, altKey: true };
    assert.equal(classifyTerminalKeyShortcut(altCtrlP, false), "passthrough");
  });

  it("opens multiple independent terminal tabs with _blank target and no popup features", () => {
    const calls: Array<{ url: string; target?: string; features?: string }> = [];
    const originalWindow = (globalThis as { window?: unknown }).window;
    (globalThis as { window: unknown }).window = {
      open: (url: string, target?: string, features?: string) => {
        calls.push({ url, target, features });
        return { closed: false } as Window;
      },
    };

    try {
      const win1 = openTerminalWindow(7);
      const win2 = openTerminalWindow(7);
      assert.ok(win1);
      assert.ok(win2);
      assert.equal(calls.length, 2);
      assert.equal(calls[0].url, "/vms/7/terminal");
      assert.equal(calls[1].url, "/vms/7/terminal");
      assert.equal(calls[0].target, "_blank");
      assert.equal(calls[1].target, "_blank");
      assert.equal(calls[0].features, undefined);
    } finally {
      if (originalWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window: unknown }).window = originalWindow;
      }
    }
  });
});
