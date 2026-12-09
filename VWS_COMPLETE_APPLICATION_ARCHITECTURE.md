# VWS — Complete Application Architecture and Codebase Investigation

**System:** VWS — VMware Workstation Virtualization System (`mini-cloud`)  
**Investigation Mode:** Strictly Read-Only  
**Date:** 2026-12-08  

---

## 1. Executive Summary

**VWS (VMware Workstation Virtualization System)** is a full-stack remote management and provisioning control plane for **VMware Workstation** running on a Windows host. Think of it as a single-host, self-hosted mini-AWS (EC2 + AMI Builder + Session Manager/EC2 Instance Connect) backed by `vmrun.exe`, `vmware-vdiskmanager.exe`, SQLite, FastAPI, and Next.js 15.

### Architectural Maturity Assessment
VWS is **architecturally solid for VM lifecycle, terminal access, ISO Autoinstall provisioning, and Golden Image creation**, and **partially complete for Golden Image consumption**:

| Domain | Status | Evidence Summary |
| :--- | :--- | :--- |
| **Auth, RBAC & Session Security** | **Complete** | Argon2id password hashing, HS256 JWT + SQLite `user_sessions` revocation, HttpOnly cookie bootstrap, persistent `login_attempts` rate limiting (`core/auth.py`, `core/token_service.py`, `services/rate_limit_service.py`). |
| **VM Discovery, Registration & Lifecycle** | **Complete** | Directory scanning (`DiscoveryService`), explicit registration (`VMService.register_vm`), per-VM asyncio locking (`VMOperationLockManager`), start/stop/restart/suspend/reset/hardware resize/unregister+delete (`services/vm_service.py`). |
| **Browser SSH Terminal (WebSocket)** | **Complete** | Fernet-encrypted credentials (`CredentialService`), single-use WS tickets (`TerminalRegistry`), origin check, strict `known_hosts` verification (`register_known_host`), bidirectional PTY streaming (`TerminalService`, `TerminalContainer.tsx`). |
| **ISO-Based Ubuntu Autoinstall** | **Complete & Live-Verified** | Automated GRUB patching (`AutoinstallBootISOPreparer`), NoCloud `seed.iso` (`SeedISOBuilder`), 7-state `InstallationOrchestrator` with NAT DHCP / `vmrun` / ARP IP discovery and strict SSH verification. |
| **Golden Image Creation (AMI Builder)** | **Complete & Live-Verified (Build 13)** | End-to-end automated builder VM -> sysprep -> `vmware-vdiskmanager -r ... -t 0` independent sparse VMDK -> SHA-256 -> ACL read-only protection -> disposable validation VM -> `AVAILABLE`/`PASSED` (`ImageBuilderService`, `ImageService`, `ImageStorageManager`). |
| **Golden Image Provisioning (Launch VM from Image)** | **Missing (Foundation Only)** | DB FK (`VMRecord.source_image_id`), deletion guard (`count_dependent_vms`), and `ImageService.create_independent_disk_from_image()` exist, but **no API parameter, no provisioning service branch, no cloud-init customization flow for cloned user VMs, and no frontend wizard/management UI exist yet**. |

---

## 2. Application Architecture

VWS follows a layered control-plane architecture on the Windows host:

```mermaid
flowchart TB
    subgraph Client["Browser (Operator / Admin / Viewer)"]
        UI["Next.js 15 App Router UI<br/>(In-memory JWT + HttpOnly Cookie)"]
        XTerm["xterm.js Terminal<br/>(Binary PTY + JSON Control)"]
    end

    subgraph Frontend["Next.js Frontend (:3000)"]
        NextApp["src/app/* & src/components/*"]
        ApiClient["ApiClient (src/lib/api/client.ts)"]
    end

    subgraph Backend["FastAPI Backend (:8000, Single-Worker Asyncio)"]
        App["app/main.py (CORS, Exception Handlers, Lifespan)"]
        Auth["Auth & RBAC Deps (deps.py, core/auth.py)"]
        Routers["API v1 Routers (/api/v1/*)"]
        Services["Business Services (VM, Provisioning, Image, Builder, Terminal, Creds)"]
        Workers["Background Workers (installation_worker, image_builder_worker)"]
        Repos["Repositories (VM, Image, Credential, Audit)"]
        Security["Security & Crypto (crypto.py, ssh_security.py, security.py)"]
    end

    subgraph Data["Persistence & Host Filesystem"]
        DB["SQLite (backend/data/mini_cloud.db)<br/>PRAGMA foreign_keys=ON"]
        KnownHosts["data/ssh/known_hosts"]
        VMStore["VM Storage<br/>(Documents/Virtual Machines, vms_storage/)"]
        ImgStore["Golden Image Store<br/>(images_storage/<name>/v<ver>/)"]
        ISOStore["ISO & Cache Store<br/>(Downloads/, isos/.autoinstall_cache/)"]
    end

    subgraph Hypervisor["VMware Workstation Host Runtime"]
        Driver["VMwareWorkstationDriver"]
        Vmrun["vmrun.exe"]
        Vdisk["vmware-vdiskmanager.exe"]
        VMX["VMware Workstation (.vmx / .vmdk)"]
        Guest["Ubuntu Guest OS (SSH :22, cloud-init, open-vm-tools)"]
    end

    UI --> NextApp --> ApiClient
    XTerm <-->|"WS /api/v1/vms/{id}/terminal/ws"| Routers
    ApiClient -->|"HTTPS/HTTP REST + Cookie/Bearer"| App
    App --> Auth --> Routers --> Services
    Services --> Workers
    Services --> Repos --> DB
    Services --> Security --> KnownHosts
    Services --> Driver
    Workers --> Driver
    Driver --> Vmrun --> VMX
    Driver --> Vdisk --> VMX
    Services -.->|"asyncssh (strict known_hosts)"| Guest
    VMX --> VMStore
    VMX --> ImgStore
    VMX --> ISOStore
```

### Communication & Responsibility Boundaries
- **Frontend -> Backend:** REST JSON over HTTP/HTTPS (`ApiClient` in `frontend/src/lib/api/client.ts`) with `credentials: "include"` (for `vws_session` HttpOnly cookie) and `Authorization: Bearer <token>` (stored in JS memory via `InMemoryAuthProvider`). Terminal traffic uses WebSocket (`WS /api/v1/vms/{id}/terminal/ws?ticket=...`) with single-use tickets.
- **Backend Layers:** Thin FastAPI routers (`app/api/v1/*.py`) enforce auth/RBAC dependencies (`require_permission`) and delegate to Services (`app/services/*.py`), which coordinate Repositories (`app/repositories/*.py`), Concurrency Locks (`VMOperationLockManager`), Security validators (`core/security.py`, `core/ssh_security.py`), and `VMwareWorkstationDriver` (`app/drivers/vmware_workstation.py`).
- **Host Integration:** `VMwareWorkstationDriver` spawns `vmrun.exe` and `vmware-vdiskmanager.exe` asynchronously (`asyncio.create_subprocess_exec`) with strict per-operation timeouts. Guest configuration and validation communicate directly with the guest OS over TCP port 22 via `asyncssh` (`AsyncSSHProvider` / `ImageBuilderService._ssh_exec` / `InstallationOrchestrator`).

---

## 3. Repository Structure

```text
c:\mini-cloud/
├── README.md                          # Project overview and usage notes
├── backend/
│   ├── .env / .env.example            # Runtime secrets & host directory configuration
│   ├── pytest.ini                     # Pytest configuration
│   ├── requirements.txt               # Pinned Python dependencies (FastAPI, SQLAlchemy, asyncssh, pycdlib, etc.)
│   ├── data/
│   │   ├── mini_cloud.db              # Active production SQLite database (9 tables, 471 KB)
│   │   └── ssh/known_hosts            # Strict SSH host-key trust store
│   ├── app/
│   │   ├── main.py                    # FastAPI app, CORS, exception handlers, lifespan startup/shutdown
│   │   ├── api/
│   │   │   ├── deps.py                # DB session, driver, services, auth & RBAC dependencies
│   │   │   └── v1/                    # Versioned REST & WebSocket routers
│   │   ├── core/                      # Config, DB engine/migrations, auth, JWT, Fernet crypto, locks, security
│   │   ├── drivers/                   # Hypervisor abstraction, binary locator, VMX generator/parser, vmrun driver
│   │   ├── models/                    # SQLAlchemy ORM (orm.py) & Pydantic schemas/enums (domain.py)
│   │   ├── providers/                 # SSH transport abstraction (base_ssh.py, asyncssh_provider.py)
│   │   ├── repositories/              # SQLite data-access layer (VM, Image, Credential, Audit)
│   │   └── services/                  # Business logic, Autoinstall, Image Builder, Workers, Terminal
│   └── tests/                         # 28 test modules (~276 test functions / 353 collected cases)
├── frontend/
│   ├── package.json                   # Next.js 15.5.29, React 19, xterm.js 6, tsx test runner
│   ├── tsconfig.json                  # Strict TypeScript config
│   ├── src/
│   │   ├── app/                       # Next.js App Router pages (/, /login, /discovery, /audit, /settings, /vms/[id], /vms/[id]/terminal)
│   │   ├── components/                # UI primitives, Layout, AuthGuard, VMs, Discovery, SSH, Terminal
│   │   ├── lib/                       # AuthContext, InMemoryAuthProvider, ApiClient, terminalClipboard
│   │   └── types/api.ts               # TypeScript contracts mirroring backend schemas
│   └── tests/                         # 10 unit/contract test files (95 test cases)
├── images_storage/                    # Golden Image VMDK repository (ubuntu-24.04-minimal/v1.0.0/)
├── isos/.autoinstall_cache/           # Cached patched Ubuntu Autoinstall boot ISOs
├── vms_storage/                       # Default VWS-managed VM storage directory
└── data/mini_cloud.db                 # Stale CWD-artifact SQLite DB (6-table legacy schema, 0 VMs)
```

> [!NOTE]
> **Relative `DATABASE_URL` Artifact:** `Settings.DATABASE_URL` defaults to `sqlite:///./data/mini_cloud.db`. Running from `backend/` uses `backend/data/mini_cloud.db` (the active 9-table DB), whereas running from repo root created `c:\mini-cloud\data\mini_cloud.db` (stale 6-table schema). `backend/vws.db` (`0` bytes) is also an empty leftover file.

---

## 4. Frontend Architecture

### Pages & Routing (`frontend/src/app/`)
| Route | File | Purpose & Backend Calls |
| :--- | :--- | :--- |
| `/login` | `src/app/login/page.tsx` | Credentials form -> `POST /api/v1/auth/login`. Surfaces `401` and `429` errors. |
| `/` | `src/app/page.tsx` | VM inventory dashboard -> `GET /api/v1/vms?sync=true`. Renders `VMStats`, `VMTable`, `CreateVMWizardModal` (`vm:create`). |
| `/discovery` | `src/app/discovery/page.tsx` | Host directory scan (`max_depth` 1–10) -> `GET /api/v1/discovery/scan`. Renders `DiscoveryResults` + `RegisterModal` (`vm:register`). |
| `/vms/[id]` | `src/app/vms/[id]/page.tsx` | VM details (`GET /api/v1/vms/{id}?sync=true`), tabs: `overview` (`VMDetailsCard`, `InstallationProgressPanel`, `LifecycleControls`), `ssh` (`SSHCredentialCard`), `terminal` (opens `/vms/[id]/terminal` in new tab or inline fallback). |
| `/vms/[id]/terminal` | `src/app/vms/[id]/terminal/page.tsx` | Full-viewport standalone terminal (`TerminalContainer` with `isStandaloneWindow={true}`). |
| `/audit` | `src/app/audit/page.tsx` | Recent audit log viewer -> `GET /api/v1/audit/logs?limit=100` (`audit:read`). |
| `/settings` | `src/app/settings/page.tsx` | Read-only host compute, storage directories, and ISO catalog -> `GET /api/v1/vms/provision/host-info` (`*`). |
| *(None)* | *(Missing)* | No `/images` page or Golden Image UI exists in `src/app/`. |

### Auth, Layout & RBAC
- **`AuthProvider` (`src/lib/AuthContext.tsx`) & `InMemoryAuthProvider` (`src/lib/auth.ts`):**
  - Stores JWT `access_token` and `UserMetadata` strictly in JavaScript memory (no `localStorage`/`sessionStorage`).
  - On mount, bootstraps session via `GET /api/v1/auth/session` using the `vws_session` HttpOnly cookie (`credentials: "include"`).
  - Global `401` handler on `ApiClient` clears in-memory session (`notifyUnauthorized()`), while `403` preserves session and surfaces permission errors.
- **`AuthGuard` (`src/components/auth/AuthGuard.tsx`):** Redirects unauthenticated users to `/login` and renders `Header` + `Sidebar` on standard routes, or full-viewport on `/login` and `/vms/[id]/terminal`.
- **`Sidebar` (`src/components/layout/Sidebar.tsx`):** Filters nav items with `hasPermission(user, perm)`.

### 7-Step Create VM Wizard (`src/components/vms/CreateVMWizardModal.tsx`)
Fetches `GET /api/v1/vms/provision/host-info` on open:
1. **Identity:** VM `name` (`^[a-zA-Z0-9_-][a-zA-Z0-9 _-]{0,63}$`), optional `description`, `storageDirectory` radio.
2. **Guest OS:** `guestOs` selector from `supported_guest_os` (default `ubuntu-64`).
3. **Media (Important Finding):**
   - Renders `"Install Operating System Later"` (`isoPath === ""`) or a radio list of `hostInfo.available_isos`.
   - **Golden Image selection is NOT implemented in the frontend** — there are no image types in `src/types/api.ts`, no `images` methods in `src/lib/api/client.ts`, and no Golden Image radio/dropdown in Step 3.
   - When `guestOs === "ubuntu-64"` and the selected ISO filename contains `"ubuntu"`, reveals an **Enable Ubuntu Autoinstall** toggle collecting `real_name`, `hostname`, `username`, `password`, `confirmPassword`.
4. **CPU & RAM:** `cpus` slider (`1..max_safe_cpus`) and `memoryMb` presets + numeric input (multiple of 4 MB).
5. **Disk:** `diskGb` presets (`10..100`) and input (`1..maxDiskGb`, growable sparse VMDK).
6. **Network:** Independent `networkMode` radio (`nat`, `bridged`, `hostonly`).
7. **Review:** Displays all selections separately (Media and Network on distinct rows) + `startAfterCreation` checkbox. Calls `apiClient.vms.provision(...)`; on success closes modal and refreshes list; on failure displays `ApiError` inline.

---

## 5. Backend Architecture

### FastAPI Lifecycle (`backend/app/main.py`)
- **Startup (`lifespan`):** `setup_logging()` -> `init_db()` (DDL + idempotent `migrate_db()`) -> `bootstrap_initial_admin()` (if env vars set) -> `initialize_worker_runtime()` (`worker_runtime.py`, wiring shared `VMwareWorkstationDriver` into `installation_worker` and `image_builder_worker`) -> `await recover_worker_runtime()`.
- **Shutdown (`lifespan`):** `await shutdown_worker_runtime()` (cancels active image builds and installations) -> `await terminal_registry.close_all()`.
- **Middleware:** `CORSMiddleware` (`allow_origin_regex=r"^https?://.*"`, `allow_credentials=True`).
- **Global Exception Handlers:** Maps domain exceptions (`VMNotFoundError`->404, `ConflictError`->409, `ValidationError`->400, `PathNotAllowedError`->403, `VMOperationTimeoutError`->504, `HypervisorExecutionError`->502, `HypervisorNotFoundError`->503, `InvalidVMXError`->422) into consistent `{"error", "message", "details"}` JSON.

### Dependency Injection (`app/api/deps.py`) & RBAC (`app/core/auth_context.py`)
- `get_current_session_user` validates Bearer JWT (`verify_access_token`) + active SQLite `SessionRecord` (`validate_session`) + `UserRecord.is_active`.
- `require_permission(perm)` checks `ROLE_PERMISSIONS`:
  - `admin`: `{"*"}`
  - `operator`: `vm:read`, `vm:control`, `image:read`, `audit:read`, `ssh:credentials:read`, `ssh:credentials:write`, `ssh:test`, `terminal:ticket`
  - `viewer`: `vm:read`, `image:read`, `audit:read`

---

## 6. Database ER Diagram & Storage Architecture

### Entity-Relationship Diagram (`backend/data/mini_cloud.db`)

```mermaid
erDiagram
    users ||--o{ user_sessions : "has (CASCADE)"
    machine_images ||--o{ vms : "source_image_id (RESTRICT)"
    machine_images ||--o{ machine_image_builds : "image_id (SET NULL)"
    vms ||--o| vm_credentials : "has (CASCADE)"
    vms ||--o| vm_installations : "has (CASCADE)"

    users {
        int id PK
        string username UK "NOCASE"
        string password_hash "Argon2id"
        string role "admin|operator|viewer"
        bool is_active
    }
    user_sessions {
        int id PK
        int user_id FK
        string token_id UK "JWT jti"
        datetime expires_at
        datetime revoked_at
    }
    login_attempts {
        int id PK
        string key UK "ip:... or ip_user:..."
        int attempt_count
        datetime blocked_until
    }
    vms {
        int id PK
        string name
        string vmx_path UK "NOCASE"
        string status "stopped|running|suspended|unknown"
        int cpus
        int memory_mb
        string guest_os
        int source_image_id FK "nullable, RESTRICT"
    }
    vm_credentials {
        int id PK
        int vm_id FK "unique, CASCADE"
        string auth_type "password|private_key"
        string username
        int port
        string host_override
        string key_version
        text encrypted_secret "Fernet"
        text encrypted_passphrase "Fernet"
    }
    vm_installations {
        int id PK
        int vm_id FK "unique, CASCADE"
        string status
        string hostname
        string username
        string instance_id
        string seed_iso_path
        string boot_iso_path
        text phase_detail
        text error_message
    }
    machine_images {
        int id PK
        string name
        string image_version "UQ(name, image_version) NOCASE"
        string disk_path UK "NOCASE"
        string disk_format "monolithicSparse"
        int virtual_disk_size
        int physical_disk_size
        string checksum_sha256
        string status "CREATING|VALIDATING|AVAILABLE|FAILED|DELETING"
        string validation_status "PENDING|PASSED|FAILED"
    }
    machine_image_builds {
        int id PK
        int image_id FK "nullable, SET NULL"
        string image_name
        string image_version
        string source_iso_path
        string status
        int builder_vm_id
        string builder_vmx_path
        string validation_vmx_path
        float capture_duration_seconds
        string checksum_sha256
        text installed_packages
    }
    audit_logs {
        int id PK
        datetime timestamp
        int vm_id
        string vm_name
        string action
        string mode
        string status
        float execution_time_ms
        text error_message
        string client_ip
        text details
    }
```

### Database & Migration Mechanics (`app/core/database.py`)
- SQLite `PRAGMA foreign_keys=ON` is enforced on **every** connection via `@event.listens_for(Engine, "connect")`.
- **No Alembic:** `init_db()` runs `Base.metadata.create_all()` followed by custom idempotent `migrate_db()` (adds `NOCASE` unique indexes, `vm_installations.phase_detail`/`completed_at`, and `vms.source_image_id`).

### Storage Architecture
| Storage Type | Default Path (`config.py`) | Lifecycle | Protection |
| :--- | :--- | :--- | :--- |
| **User & Builder VM Storage** | `~/Documents/Virtual Machines`, `c:\mini-cloud\vms_storage` | Permanent for user VMs; temporary (`vws-img-builder-*`, `vws-img-val-*`) deleted after build | `ALLOWED_VM_DIRECTORIES`, `is_path_within_allowed`, `validate_vm_path` |
| **ISO & Autoinstall Cache** | `~/Downloads`, `c:\mini-cloud\isos`, `isos/.autoinstall_cache` | Permanent source ISOs; cached patched boot ISOs reused across builds | `ALLOWED_ISO_DIRECTORIES` |
| **Seed ISO** | `<vm_dir>/seed.iso` | Generated per Autoinstall/validation VM; cleaned up on `READY` or build cleanup | `_restrict_windows_file_permissions` (`icacls`), `pycdlib` Joliet+RockRidge `CIDATA` |
| **Golden Image Storage** | `images_storage/<name>/v<ver>/<name>-v<ver>.vmdk` | Permanent when `AVAILABLE`; deleted via `ImageService.delete_image()` | `ALLOWED_IMAGE_DIRECTORIES`, `chmod 0444`, Windows `icacls /inheritance:r /grant:r *S-1-1-0:R` |
| **SSH `known_hosts`** | `backend/data/ssh/known_hosts` | Permanent host-key trust store | `register_known_host()` validates RFC1918/CIDR + OpenSSH key format |
| **SQLite DB** | `backend/data/mini_cloud.db` | Permanent state, Fernet-encrypted secrets, audit logs | `PRAGMA foreign_keys=ON`, `ON DELETE RESTRICT` on `source_image_id` |

---

## 7. Complete API Inventory

| Method | Endpoint | Auth / Permission | Request Schema | Service | DB Tables | VMware Commands | Response | Failure Handling |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | None | — | — | — | — | JSON status | Always 200 |
| `POST` | `/api/v1/auth/login` | Public (rate-limited) | `LoginRequest` | `rate_limit_service`, `password`, `session_service`, `token_service` | `login_attempts`, `users`, `user_sessions` | — | `LoginResponse` + `vws_session` cookie | 401 bad creds, 429 lockout, 500 DB error |
| `GET` | `/api/v1/auth/session` | `vws_session` cookie | — | `token_service`, `session_service` | `user_sessions`, `users` | — | `LoginResponse` | 401 missing/invalid session |
| `GET` | `/api/v1/auth/me` | Bearer JWT | — | `get_current_session_user` | `user_sessions`, `users` | — | `UserInfoResponse` | 401 |
| `POST` | `/api/v1/auth/logout` | Bearer JWT | — | `session_service.revoke_session` | `user_sessions` | — | `LogoutResponse` | Clears cookie; 401 |
| `GET` | `/api/v1/discovery/scan` | `vm:read` | `max_depth` query | `DiscoveryService.scan_directories` | `vms` (R) | `vmrun list` | `DiscoveryResponse` | 400 invalid depth |
| `GET` | `/api/v1/vms` | `vm:read` | `sync` query | `VMService.list_vms` | `vms`, `audit_logs` | `vmrun list` (if `sync`) | `List[VMResponse]` | Auto-prunes missing `.vmx` |
| `POST` | `/api/v1/vms/register` | `vm:register` | `RegisterVMRequest` | `VMService.register_vm` | `vms`, `audit_logs` | `vmrun list` | `201 VMResponse` | 400/403/409/422 + rollback |
| `GET` | `/api/v1/vms/provision/host-info` | `vm:create` | — | `VMProvisioningService.get_host_info` | — | — | `HostResourceInfoResponse` | — |
| `POST` | `/api/v1/vms/provision` | `vm:create` | `ProvisionVMRequest` | `VMProvisioningService.provision_vm` | `vms`, `audit_logs`, `vm_installations`, `vm_credentials` | `vmware-vdiskmanager -c`, `vmrun start` / worker | `201 ProvisionVMResponse` | Rollback DB & delete new dir |
| `GET` | `/api/v1/vms/{id}` | `vm:read` | `sync` query | `VMService.get_vm` | `vms`, `audit_logs` | `vmrun list` (if `sync`) | `VMResponse` | 404 `VMNotFoundError` |
| `POST` | `/api/v1/vms/{id}/start` | `vm:control` | `StartVMRequest` | `VMService.start_vm` | `vms`, `audit_logs`, `vm_installations` | `vmrun list`, `vmrun start` | `VMResponse` | 409 lock/running, 504, 502 |
| `POST` | `/api/v1/vms/{id}/stop` | `vm:control` | `StopVMRequest` | `VMService.stop_vm` | `vms`, `audit_logs` | `vmrun list`, `vmrun stop` | `VMResponse` | 400 confirm, 409, 504, 502 |
| `POST` | `/api/v1/vms/{id}/restart` | `vm:control` | `GracefulRestartRequest` | `VMService.graceful_restart_vm` | `vms`, `audit_logs` | `vmrun list/stop/start` | `VMResponse` | 409, 504, 502 |
| `POST` | `/api/v1/vms/{id}/reset` | `vm:control` | `HardResetRequest` | `VMService.hard_reset_vm` | `vms`, `audit_logs` | `vmrun list`, `vmrun reset` | `VMResponse` | 400 confirm, 409, 504, 502 |
| `POST` | `/api/v1/vms/{id}/suspend` | `vm:control` | `SuspendVMRequest` | `VMService.suspend_vm` | `vms`, `audit_logs` | `vmrun list`, `vmrun suspend` | `VMResponse` | 409, 504, 502 |
| `GET` | `/api/v1/vms/{id}/status` | `vm:read` | — | `VMService.get_vm` | `vms`, `audit_logs` | `vmrun list` | `VMResponse` | 404 |
| `POST` | `/api/v1/vms/{id}/power` | `vm:control` | `PowerActionRequest` | `VMService.execute_power_action` | `vms`, `audit_logs` | Dispatches power op | `VMResponse` | 400/409/502/504 |
| `PATCH` | `/api/v1/vms/{id}/hardware` | `vm:create` | `UpdateVMHardwareRequest` | `VMService.update_vm_hardware` | `vms`, `audit_logs` | `vmrun list`, `vmware-vdiskmanager -x` | `VMResponse` | 400 if running/shrink/over-limit |
| `DELETE` | `/api/v1/vms/{id}` | `vm:unregister` | `delete_files` query | `VMService.unregister_vm` | `vms` (cascade), `audit_logs` | `vmrun list` (if `delete_files`) | `204 No Content` | 400 if running, 404 |
| `GET` | `/api/v1/audit/logs` | `audit:read` | `limit` (1..500) | `AuditRepository.list_recent` | `audit_logs` (R) | — | `List[AuditLogResponse]` | — |
| `POST` | `/api/v1/vms/{id}/ssh/credentials` | `ssh:credentials:write` | `VMCredentialCreateRequest` | `CredentialService.save_credentials` | `vms`, `vm_credentials`, `audit_logs` | — | `VMCredentialResponse` | 400/404 |
| `GET` | `/api/v1/vms/{id}/ssh/credentials` | `ssh:credentials:read` | — | `CredentialService.get_credentials` | `vms`, `vm_credentials` | — | `VMCredentialResponse` | 404 |
| `DELETE` | `/api/v1/vms/{id}/ssh/credentials` | `ssh:credentials:write` | — | `CredentialService.delete_credentials` | `vms`, `vm_credentials`, `audit_logs` | — | `{"deleted", "vm_id"}` | 404 |
| `POST` | `/api/v1/vms/{id}/ssh/test` | `ssh:test` | `SSHTestConnectionRequest` | `TerminalService.test_ssh_connection` | `vms`, `vm_credentials`, `audit_logs` | `vmrun getGuestIPAddress` | `SSHTestConnectionResponse` | Structured error details |
| `POST` | `/api/v1/vms/{id}/ssh/trust-host-key` | `ssh:credentials:write` | — | `TerminalService.trust_host_key` | `vms`, `vm_credentials`, `audit_logs` | `vmrun getGuestIPAddress` | `{"success", "host", ...}` | 400/404 |
| `POST` | `/api/v1/vms/{id}/terminal/ticket` | `terminal:ticket` | — | `TerminalService.create_terminal_ticket` | `vms`, `vm_credentials`, `audit_logs` | — | `201 TerminalTicketResponse` | 400/404 |
| `WS` | `/api/v1/vms/{id}/terminal/ws` | Origin + Ticket + Session | `ticket` query | `TerminalService.handle_websocket_session` | `user_sessions`, `users`, `vms`, `vm_credentials`, `audit_logs` | `vmrun getGuestIPAddress` | Binary/JSON WS frames | Close `1008` / `1011` |
| `GET` | `/api/v1/vms/{id}/installation` | `vm:read` | — | `installation.py` route | `vms`, `vm_installations` | — | `VMInstallationDetailResponse` | 404 |
| `POST` | `/api/v1/vms/{id}/installation/retry` | `vm:start` | — | `installation_worker.retry_installation` | `vms`, `vm_installations` | Background orchestrator | `VMInstallationDetailResponse` | 404/409 |
| `GET` | `/api/v1/images/builds` | `image:write` | — | `images.py` route | `machine_image_builds` | — | `MachineImageBuildListResponse` | — |
| `GET` | `/api/v1/images/builds/{id}` | `image:write` | — | `images.py` route | `machine_image_builds` | — | `MachineImageBuildResponse` | 404 |
| `POST` | `/api/v1/images/builds` | `image:write` | `MachineImageBuildRequest` | `image_builder_worker.submit_build` | `machine_images`, `machine_image_builds` | Async `ImageBuilderService` | `202 MachineImageBuildResponse` | 400/403/404/409 |
| `POST` | `/api/v1/images/builds/{id}/cancel` | `image:write` | — | `image_builder_worker.cancel_build` | `machine_image_builds`, `audit_logs` | Stops build task | `MachineImageBuildResponse` | 404/409 |
| `GET` | `/api/v1/images` | `image:read` | — | `ImageService.list_images` | `machine_images`, `vms` | — | `MachineImageListResponse` | Redacts `disk_path` for viewer |
| `GET` | `/api/v1/images/{id}` | `image:read` | — | `ImageService.get_image` | `machine_images`, `vms` | — | `MachineImageResponse` | 404 |
| `POST` | `/api/v1/images` | `image:write` | `MachineImageCreateRequest` | `ImageService.register_image_metadata` | `machine_images`, `audit_logs` | — | `201 MachineImageResponse` | 400/409 |
| `PATCH` | `/api/v1/images/{id}/state` | `image:write` | `MachineImageStateUpdateRequest` | `ImageService.transition_state` | `machine_images`, `audit_logs` | — | `MachineImageResponse` | 400/404/409 |
| `DELETE` | `/api/v1/images/{id}` | `image:delete` | — | `ImageService.delete_image` | `machine_images`, `vms`, `audit_logs` | — | `204 No Content` | 404/409 (`dependent_vms > 0`) |

---

## 8. Complete VM Lifecycle

Every power operation follows the same guarded pipeline in `VMService._execute_lifecycle_op` (`app/services/vm_service.py`):

1. **Frontend:** `LifecycleControls.tsx` triggers `ConfirmationModal` -> calls `apiClient.vms.{start,stop,restart,suspend,reset}`.
2. **Auth & Validation:** FastAPI validates JWT, SQLite session, `vm:control`, and request schema (`confirm=True` required for hard stop and hard reset).
3. **Concurrency Lock:** `vm_lock_manager.acquire(vm_id)` (`app/core/lock_manager.py`) acquires a non-blocking per-VM `asyncio.Lock` — concurrent mutations on the same VM fail immediately with `409 VMOperationInProgressError`.
4. **Path & Runtime Pre-check:** `validate_vm_path(vm.vmx_path)` + `driver.get_vm_status()` (`vmrun -T ws list`). Invalid state transitions raise `409 VMAlreadyRunningError` or `409 VMNotRunningError`.
5. **Execution & Reconciliation:** Executes `driver.{start,stop,graceful_restart,hard_reset,suspend}` (`vmrun.exe`) with operation-specific timeout (`config.py`). On `VMOperationTimeoutError`, reconciles DB status against `vmrun list` (or marks `UNKNOWN` if query fails) and logs `AuditStatus.TIMEOUT`.
6. **Audit & Response:** Updates `VMRecord.status`, updates `AuditLogRecord` (`SUCCESS`/`FAILED`/`TIMEOUT`), returns `VMResponse`.
7. **VM Deletion (`VMService.unregister_vm`):** Requires `vm:unregister`. If `delete_files=True`, requires `status == STOPPED` and verifies the `.vmx` parent directory is not a root/allowed-root directory before `shutil.rmtree`; cascades delete `vm_credentials` and `vm_installations`.

---

## 9. ISO-Based Ubuntu Provisioning

```mermaid
stateDiagram-v2
    [*] --> INSTALLATION_PENDING: provision_vm() creates VM + seed.iso + boot.iso
    INSTALLATION_PENDING --> INSTALLER_BOOTING: InstallationOrchestrator starts VM (cdrom,hdd)
    INSTALLER_BOOTING --> INSTALLING: vmrun list confirms VM running
    INSTALLING --> REBOOTING: vmware.log matches CDROM eject OR install timeout/poweroff
    REBOOTING --> VERIFYING_GUEST: Wait poweroff, detach ISOs, set boot=hdd,cdrom, start VM
    VERIFYING_GUEST --> READY: Resolve IP -> TCP:22 -> trust host key -> strict SSH + /var/lib/vws-autoinstall-complete
    INSTALLATION_PENDING --> FAILED: Startup/VMware error
    INSTALLER_BOOTING --> FAILED: Boot timeout
    INSTALLING --> FAILED: Install timeout
    REBOOTING --> FAILED: Poweroff/start error
    VERIFYING_GUEST --> FAILED: IP/SSH/marker failure
    FAILED --> INSTALLATION_PENDING: POST /installation/retry or start_vm() auto-resume
```

### Step-by-Step Execution (`provisioning_service.py`, `installation_orchestrator.py`)
1. **Boot ISO Caching (`AutoinstallBootISOPreparer`):** Reads `boot/grub/grub.cfg` from the Ubuntu Server ISO, patches the kernel cmdline (`patch_ubuntu_grub_cfg`) to add `autoinstall ds=nocloud` and set `timeout=1`, and caches the patched ISO in `isos/.autoinstall_cache/` keyed by SHA-256 fingerprint.
2. **Disk & Seed ISO:** `driver.create_disk` runs `vmware-vdiskmanager.exe -c -s <N>GB -a lsilogic -t 0 <vm>.vmdk`. `AutoinstallConfigService` generates SHA-512 password hash + `user-data` (configuring `openssh-server`, `open-vm-tools`, `/var/lib/vws-autoinstall-complete` marker, and `cdrom` eject) + `meta-data`. `SeedISOBuilder` builds `seed.iso` (`CIDATA`, Joliet + RockRidge) and restricts Windows ACLs.
3. **Dual-ISO VMX:** `generate_vmx_content()` attaches patched Ubuntu ISO on `ide1:0` and `seed.iso` on `ide1:1` with `bios.bootOrder = "cdrom,hdd"` and the chosen `ethernet0.connectionType` (`nat`, `bridged`, or `hostonly`).
4. **Orchestration (`InstallationOrchestrator`):**
   - Boots VM headlessly (`vmrun start <vmx> nogui`).
   - Polls `vmware.log` for `CDROM.*[Ee]ject` (or VM poweroff).
   - Once powered off, calls `update_vmx_boot_and_media()` to detach both ISOs (`ide1:0.present = "FALSE"`, `ide1:1.present = "FALSE"`) and switch `bios.bootOrder = "hdd,cdrom"`, then boots from HDD.
   - **IP Discovery (`_resolve_guest_host`):**
     - `host_override` (if set) ->
     - VMware DHCP lease (`vmnetdhcp.leases`, **skipped** when `ethernet0.connectionType == "bridged"`) ->
     - `vmrun getGuestIPAddress` (when `open-vm-tools` is running) ->
     - OS ARP/neighbor table (`arp -a`) MAC match.
     - Every candidate IP is validated by `resolve_and_validate_host()` (RFC1918/CIDR).
   - **Verification:** Waits for TCP:22 -> registers host key via `TerminalService.trust_host_key` -> runs strict `asyncssh` check for `/var/lib/vws-autoinstall-complete` -> deletes `seed.iso` -> marks `READY`.

---

## 10. Golden Image Architecture

### A. Golden Image Creation (`ImageBuilderService` + `ImageService`)

```mermaid
sequenceDiagram
    participant API as POST /api/v1/images/builds
    participant W as image_builder_worker
    participant IBS as ImageBuilderService
    participant Prov as VMProvisioningService
    participant Orch as InstallationOrchestrator
    participant VMware as VMware Workstation
    participant ImgSvc as ImageService

    API->>W: submit_build(build_id, req)
    W->>IBS: run_build() [assert_image_builder_runtime_ready]
    IBS->>Prov: provision_vm(autoinstall=True, vwsbuilder)
    Prov->>Orch: submit_installation(builder_vm_id)
    Orch->>VMware: Autoinstall Ubuntu 24.04 -> READY
    IBS->>VMware: SSH (sudo -S): verify/install openssh-server, open-vm-tools, cloud-init
    IBS->>VMware: SSH sysprep (cloud-init clean, truncate machine-id, rm ssh_host_*, userdel, poweroff)
    IBS->>ImgSvc: register_image_metadata (CREATING)
    IBS->>VMware: vmware-vdiskmanager -r builder.vmdk -t 0 candidate.vmdk
    IBS->>IBS: SHA-256 + protect_published_image()
    IBS->>ImgSvc: transition_state(VALIDATING, physical_disk_size, checksum_sha256)
    IBS->>VMware: Clone candidate -> validate.vmdk + CloudInitConfigService seed.iso (ide1:0) + uuid.action=create
    IBS->>VMware: vmrun start validate.vmx nogui
    IBS->>VMware: DHCP/ARP -> register_known_host -> strict SSH cloud-init/machine-id/host-key checks
    IBS->>VMware: Cleanup validation VM & builder VM
    IBS->>ImgSvc: transition_state(AVAILABLE, validation_status=PASSED)
```

### B. Golden Image Storage & Protection (`ImageStorageManager`)
- **Path Layout:** `images_storage/<sanitized_name>/v<version>/<sanitized_name>-v<version>.vmdk`.
- **Disk Format:** Independent `monolithicSparse` (`-t 0`), `parentCID=ffffffff` (full standalone disk, **no linked clones**).
- **Immutability & Protection:**
  - `protect_published_image()` sets `chmod 0444` and Windows ACL `icacls <file> /inheritance:r /grant:r *S-1-1-0:R` (Everyone Read-only).
  - `ImageService.transition_state()` blocks all transitions out of `AVAILABLE` except `DELETING`.
  - `ImageService.delete_image()` checks `ImageRepository.count_dependent_vms()`; SQLite `ON DELETE RESTRICT` on `vms.source_image_id` enforces this at the DB level even for direct SQL.

### C. Golden Image Provisioning (Current Gap)
- **What Exists:** `ImageService.create_independent_disk_from_image(image_id, dest_vmdk)` validates `status == AVAILABLE`, clones via `driver.clone_disk_independent`, and audits `image_clone_disk`.
- **What Is Missing:**
  1. `create_independent_disk_from_image` has **zero callers** in any API route or service.
  2. `ProvisionVMRequest` (`app/models/domain.py`) has no `source_image_id` field; `VMProvisioningService.provision_vm()` has no Golden Image branch (cloning VMDK, resizing if `disk_gb > virtual_disk_size`, generating `CloudInitConfigService` `seed.iso` for unique hostname/instance-id/SSH user, writing `ide1:0` `seed.iso` VMX with `uuid.action = "create"`, setting `VMRecord.source_image_id`, and running cloud-init/SSH readiness verification).
  3. `CreateVMWizardModal.tsx` Step 3 (Media) and `src/lib/api/client.ts` have **no Golden Image selection or management UI**.

---

## 11. Security Architecture

| Control | Implementation | File & Symbol |
| :--- | :--- | :--- |
| **Password Hashing** | Argon2id (`argon2-cffi`) with constant-time dummy verification on unknown usernames | `app/core/password.py`, `app/api/v1/auth.py` |
| **JWT & Session Revocation** | HS256 JWT (`PyJWT`) with `sub`, `jti`, `iat`, `exp`, `iss`, `aud` validated against SQLite `user_sessions` | `app/core/token_service.py`, `app/services/session_service.py` |
| **Login Rate Limiting** | Persistent SQLite `login_attempts` keyed by `ip` and `ip_user`; fails closed (500) on DB error | `app/services/rate_limit_service.py` |
| **RBAC** | `require_permission(...)` over `ROLE_PERMISSIONS` (`admin`, `operator`, `viewer`) | `app/api/deps.py`, `app/core/auth_context.py` |
| **Credential Encryption** | Fernet (AES-128-CBC + HMAC-SHA256) with `key_version` & `rotate()` | `app/core/crypto.py`, `app/services/credential_service.py` |
| **SSH Host-Key Verification** | Single shared `register_known_host()` + strict `known_hosts` enforcement (never `None` / `AutoAddPolicy`) | `app/core/ssh_security.py`, `app/providers/asyncssh_provider.py`, `app/services/image_builder_service.py` |
| **IP / DNS Rebinding Guard** | `resolve_and_validate_host()` blocks loopback, link-local, public IPs, and pins resolved IP inside `ALLOWED_VM_CIDRS` | `app/core/ssh_security.py` |
| **WebSocket Security** | Single-use 60s `TerminalTicket`, CSWSH `validate_origin`, session re-check, 10s send backpressure, 64KB cap | `app/core/terminal_registry.py`, `app/services/terminal_service.py` |
| **Path & Command Safety** | Canonical path checks against `ALLOWED_*_DIRECTORIES`, `.vmx`/`.vmdk` extension enforcement, `asyncio.create_subprocess_exec` (no `shell=True`) | `app/core/security.py`, `app/drivers/vmware_workstation.py` |

---

## 12. Background Workers, Error Handling & Recovery

- **Singletons & Shared Runtime:** `installation_worker` (`InstallationWorkerRegistry`) and `image_builder_worker` (`ImageBuilderWorkerRegistry`) are initialized idempotently via `initialize_worker_runtime()` (`app/services/worker_runtime.py`) during `main.py` `lifespan` startup using one shared `VMwareWorkstationDriver`.
- **Startup Recovery (`recover_worker_runtime()`):**
  - `installation_worker.recover_pending_installations()` re-submits resumable `vm_installations` (`INSTALLATION_PENDING`, `INSTALLER_BOOTING`, `INSTALLING`, `REBOOTING`, `VERIFYING_GUEST`) without touching `READY` or `FAILED`.
  - `image_builder_worker.recover_pending_builds()` marks interrupted non-terminal `machine_image_builds` as `FAILED` and cleans up only VWS-owned `validation_vmx_path` / `builder_vm_id` resources.
- **Fail-Fast & Cleanup Ordering:** `ImageBuilderService.run_build()` asserts `assert_image_builder_runtime_ready()` before provisioning a builder VM and runs `_mark_image_failed_safe` + `_cleanup_owned_vm_resources` **before** transitioning `MachineImageBuildRecord.status` to `FAILED`/`CANCELLED`.

---

## 13. Testing & Verification Status

| Category | Scope & Files | Verification Level |
| :--- | :--- | :--- |
| **Backend Unit & API Tests** | 27 non-live files (`test_api.py`, `test_auth_stage1..4.py`, `test_lifecycle.py`, `test_provisioning.py`, `test_image_foundation.py`, `test_image_builder.py`, `test_network_architecture.py`, `test_installation_orchestrator.py`, `test_terminal_websocket.py`, `test_ssh_*`, etc.) | **Covered by automated tests** (353 passed in latest P6.3.14 run; mocks `VMwareWorkstationDriver` and `asyncssh` where appropriate). |
| **Frontend Unit & Contract Tests** | 10 files (`api-client.test.ts`, `auth-stage5.test.ts`, `provisioning.test.ts`, `terminal.test.ts`, etc.) + `tsc --noEmit` | **Covered by automated tests** (95 passed, 0 TS errors; mocks `fetch` and `WebSocket`). |
| **Live Non-Destructive VMware Test** | `tests/test_vmrun_live.py` | **Verified against actual VMware Workstation** (`locate_vmrun` + `vmrun -T ws list`). |
| **Live End-to-End Golden Image Build** | Build 13 (`ubuntu-24.04-minimal:1.0.0`, NAT) via FastAPI `lifespan` + `POST /api/v1/images/builds` | **Verified live on Windows host** (Autoinstall, sysprep, VMDK capture `7,351,762,944` bytes, SHA-256, `validate.vmx` boot, strict SSH, cloud-init, `AVAILABLE`/`PASSED`, cleanup). |
| **Live Bridged / Golden Image Clone Provisioning** | Bridged Wi-Fi IP discovery without VMware Tools; creating a user VM from an `AVAILABLE` Golden Image | **Not verified live** (Bridged Wi-Fi previously lacked host ARP entries before VMware Tools; Golden Image VM provisioning is not yet implemented). |

---

## 14. Known Issues, Engineering Gaps & Recommended Roadmap

| Severity | Finding | Location |
| :--- | :--- | :--- |
| **Critical (Missing Feature)** | **Golden Image VM provisioning is not wired end-to-end:** `create_independent_disk_from_image` has no callers; `ProvisionVMRequest` & `VMProvisioningService` lack image-clone + `cloud-init` customization; frontend has no `/images` page or Step 3 Golden Image selector. | `provisioning_service.py`, `domain.py`, `CreateVMWizardModal.tsx` |
| **High** | **Duplicate `protect_published_image()` warning on Windows:** Calling `protect_published_image()` during `CAPTURING_DISK` and again during `VALIDATING -> AVAILABLE` logs `[WinError 5] Access is denied` because read-only/ACL is already locked. | `image_builder_service.py`, `image_storage.py` |
| **High** | **Relative SQLite `DATABASE_URL`:** `sqlite:///./data/mini_cloud.db` resolves relative to CWD, which previously created a stale 6-table DB at `c:\mini-cloud\data\mini_cloud.db`. Should resolve relative to `_PROJECT_ROOT` or `backend/`. | `app/core/config.py:17` |
| **Medium** | **CORS regex with `allow_credentials=True`:** `allow_origin_regex=r"^https?://.*"` in `main.py:86` reflects arbitrary HTTP/HTTPS origins with credentials instead of using `settings.ALLOWED_ORIGINS`. | `app/main.py:84-90` |
| **Medium** | **`installation/retry` permission mismatch:** `POST /api/v1/vms/{id}/installation/retry` requires `"vm:start"`, whereas `operator` has `"vm:control"` in `ROLE_PERMISSIONS`. | `app/api/v1/installation.py:64`, `app/core/auth_context.py` |
| **Medium** | **Frontend tab query & spinner bugs:** `VMDetailPage` ignores `?tab=ssh` from `StandaloneTerminalPage`; `LifecycleControls.tsx` passes `"Start VM (Headless)"` while spinner checks `"Start VM"`. | `src/app/vms/[id]/page.tsx:36`, `LifecycleControls.tsx:99,197` |
| **Low** | **No Alembic migrations & in-memory WS tickets:** Schema changes rely on custom `migrate_db()`; `TerminalRegistry` tickets are lost on backend restart (expected for single-process 60s TTL). | `app/core/database.py`, `app/core/terminal_registry.py` |

### Recommended Roadmap
1. **P6.4 (Next):** Implement end-to-end **Golden Image Provisioning** (`ProvisionVMRequest.source_image_id`, `VMProvisioningService` clone + `CloudInitConfigService` customization + `source_image_id` tracking, and Frontend `/images` + Wizard Step 3 Golden Image selection).
2. **Hardening:** Make `DATABASE_URL` absolute in `config.py`, tighten `CORSMiddleware` to `settings.ALLOWED_ORIGINS`, align `installation/retry` to `vm:control`, make `protect_published_image` idempotent when ACL/read-only is already applied, and fix the two minor frontend UI bugs (`?tab=` and spinner string).

---

## 15. Glossary of Technical Terms
- **VMX (`.vmx`):** VMware virtual machine configuration text file defining vCPU, RAM, disk controllers, NICs (`ethernet0.connectionType`), and boot order.
- **VMDK (`.vmdk`) / `monolithicSparse` (`-t 0`):** VMware virtual disk stored as a single growable file with an embedded descriptor (`parentCID=ffffffff` means independent, no parent snapshot/linked-clone dependency).
- **NoCloud (`CIDATA`):** `cloud-init` local datasource using an ISO9660 volume labeled `CIDATA` containing `user-data` and `meta-data`.
- **Autoinstall:** Ubuntu Server automated installer driven by `autoinstall ds=nocloud` kernel parameters and `user-data`.
- **Sysprep:** Preparing a guest OS before image capture by removing machine-specific identity (`/etc/machine-id`, SSH host keys, `cloud-init` state, and temporary builder accounts).
- **Fernet:** Symmetric authenticated encryption (AES-128-CBC + HMAC-SHA256) used to encrypt stored VM SSH secrets at rest.
