# VWS — VMware Workstation Virtualization System

**VWS (Mini Cloud Console)** is a full-stack virtualization management platform for **VMware Workstation Pro** on Windows. It provides an AWS EC2/AMI-like experience for provisioning, managing, and connecting to local virtual machines through a modern web interface.

---

## Key Features

- **Dual VM Provisioning Workflows (7-Step Wizard)**:
  - **Golden Image Provisioning (AMI-Style)**: Clone a validated, immutable Ubuntu 24.04 LTS base image into an independent sparse VMDK (`parentCID=ffffffff`), inject per-VM `cloud-init` NoCloud metadata (`hostname`, `username`, SSH keys, password), and verify guest readiness over SSH.
  - **ISO Installation + Unattended Ubuntu Autoinstall**: Create VMs from `.iso` images with optional automated Subiquity Autoinstall (`seed.iso` + cached autoinstall boot ISO), post-install media detachment, and SSH verification.
- **Automated Golden Image Builder**: Build, sysprep, capture independent VMDKs (`vmware-vdiskmanager`), compute SHA-256 checksums, validate on a disposable VM, and publish read-only ACL-protected images.
- **VM Lifecycle & Hardware Management**: Headless/GUI Start, Graceful Stop, Hard Stop, Restart, Reset, Suspend, and post-creation CPU/RAM/disk expansion.
- **VM Discovery & Registration**: Scan approved host directories for existing `.vmx` files and explicitly register them into inventory.
- **Browser-Based SSH Terminal**: Interactive `xterm.js` terminal over authenticated single-use WebSocket tickets (`AsyncSSH`), encrypted per-VM credential storage (Fernet), and strict `known_hosts` host-key verification.
- **Security, RBAC & Audit Logging**: Session/JWT authentication, role-based permissions (`admin`, `operator`, `viewer`), path-traversal and RFC1918/CIDR IP validation, Windows ACL protection, and immutable SQLite audit logs.

---

## System Architecture

```text
Browser (Next.js 15 / React 19 / TypeScript / xterm.js)
   │  REST (HTTPS/HTTP) + WebSocket (/ws/terminal)
   ▼
FastAPI Backend (Python 3.12 / Single-Worker Architecture)
   ├── Auth & RBAC (Session tokens, admin / operator / viewer)
   ├── API Routers (/api/v1/auth, /vms, /images, /discovery, /audit, /terminal)
   ├── Services & Background Workers
   │     ├── VMProvisioningService & VMService
   │     ├── InstallationOrchestrator & InstallationWorker
   │     ├── ImageService, ImageBuilderService & ImageBuilderWorker
   │     ├── CloudInitConfigService, AutoinstallConfigService, SeedISOBuilder
   │     ├── CredentialService (Fernet encryption) & TerminalService (AsyncSSH)
   │     └── Strict SSH host-key trust (known_hosts) & RFC1918/CIDR validation
   ├── Persistence: SQLite (SQLAlchemy ORM + FK enforcement + AuditLog)
   └── Hypervisor Driver (VMwareWorkstationDriver)
         ├── vmrun.exe (power, snapshots, guest IP, device disconnect)
         ├── vmware-vdiskmanager.exe (sparse VMDK create, clone, expand)
         └── VMX / VMDK / NoCloud seed.iso management
```

For deeper technical documentation, see:
- [VWS_COMPLETE_APPLICATION_ARCHITECTURE.md](VWS_COMPLETE_APPLICATION_ARCHITECTURE.md)
- [VWS_GOLDEN_IMAGE_ARCHITECTURE_REVIEW.md](VWS_GOLDEN_IMAGE_ARCHITECTURE_REVIEW.md)

---

## Setup & Installation

### Prerequisites
- **Windows Host** with **VMware Workstation Pro** installed (`vmrun.exe` and `vmware-vdiskmanager.exe` in standard install paths, or configured via `VMRUN_PATH` / `VDISKMANAGER_PATH` in `backend/.env`).
- **Python 3.11+** (tested with Python 3.12)
- **Node.js 18+** (tested with Node.js 24)

### 1. Clone the Repository
```powershell
git clone https://github.com/Yaswanthy23/VWS.git mini-cloud
cd mini-cloud
```

### 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate required security keys and add them to `backend/.env` (`ENCRYPTION_KEY` and `AUTH_SECRET_KEY`):
```powershell
.\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())"
.\.venv\Scripts\python.exe -c "import secrets; print('AUTH_SECRET_KEY=' + secrets.token_hex(32))"
```

Start the backend (must use `--workers 1` so in-memory locks, terminal sessions, and background workers share state):
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

### 3. Frontend Setup
```powershell
cd ..\frontend
npm install
npm run build
npm run start
```
For local development, run `npm run dev` instead of `npm run build` + `npm run start`.

### 4. Running Tests & Quality Gates
- **Backend** (from `backend/`):
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -m "not live_vmware"
  ```
- **Frontend** (from `frontend/`):
  ```powershell
  npm run lint
  npm run typecheck
  npm test
  npm run build
  ```

---

## User Manual

### 1. Signing In & User Roles
Open `http://localhost:3000` in your browser and sign in with your credentials (default bootstrap admin in `backend/.env`: `admin` / `AdminPassword2026!` — change this before production use).

| Role | Capabilities |
|---|---|
| **Admin** | Full access: create/provision VMs, edit hardware, register/delete VMs, manage Golden Images, power controls, SSH credentials, terminal, audit logs. |
| **Operator** | View VMs and images, execute power controls (start/stop/restart/reset/suspend), configure/test SSH credentials, open browser terminal, view audit logs. |
| **Viewer** | Read-only access to VM inventory, Golden Images, and audit logs. |

---

### 2. Creating a Virtual Machine (7-Step Wizard)
Click **Create VM** on the dashboard (`Admin` only) to launch the wizard:

1. **Step 1 — Identity**: Enter a unique VM name, optional description, and choose an approved host storage directory.
2. **Step 2 — Guest OS**: Select the guest operating system (use `ubuntu-64` for Ubuntu Server ISOs and Golden Images).
3. **Step 3 — Creation Method & Media**:
   - **Golden Image (Recommended for Ubuntu)**:
     - Select a validated Golden Image (`AVAILABLE` + `PASSED`, e.g., `ubuntu-24.04-minimal v1.0.0`).
     - Configure **Guest Hostname**, **Guest Username**, and **Full Name**.
     - **SSH Access**:
       - *Auto Ephemeral Key (Recommended)*: Leave **SSH Public Key** blank to have the backend generate an ephemeral Ed25519 keypair, inject the public key via `cloud-init`, and store the private key encrypted for VWS SSH verification and browser terminal access.
       - *Custom SSH Key*: Paste your OpenSSH public key (`ssh-ed25519 ...` or `ssh-rsa ...`) along with either the matching private key (in-memory only, encrypted on backend) or an explicit SSH password.
       - *Guest Password*: Optional for local console / `sudo` access. SSH password authentication remains disabled unless **Allow SSH password authentication** is explicitly checked.
   - **ISO Installation**:
     - Choose **Install Operating System Later** (empty optical drive) or select an `.iso` file from approved ISO directories (`~/Downloads` or `isos/`).
     - For Ubuntu Server ISOs, optionally enable **Automated Ubuntu Installation (Autoinstall)** and fill in your user identity and password.
4. **Step 4 — CPU & RAM**: Choose vCPUs and memory (in 4 MB increments) within safe host bounds.
5. **Step 5 — Virtual Disk**: Specify virtual disk size in GiB (growable sparse VMDK). For Golden Images, the disk size must be at least the image's virtual disk size (e.g. `20 GiB`).
6. **Step 6 — Network**:
   - **NAT (Recommended)**: Uses VMware's private NAT network (`VMnet8`) with deterministic MAC-to-IP DHCP lease discovery and outbound internet access.
   - **Bridged**: Connects the VM directly to your physical LAN. *(Note: on Wi-Fi adapters, router/AP MAC filtering may prevent ARP/DHCP discovery before VMware Tools starts.)*
7. **Step 7 — Review & Provision**: Verify all settings, optionally check **Start virtual machine immediately after creation**, and click **Create Virtual Machine**.

---

### 3. Managing VMs & Hardware
- Click any VM row on the dashboard to open `/vms/[id]`.
- **Power Controls**: Start (headless or GUI), Graceful Stop, Hard Stop (with confirmation), Graceful Restart, Hard Reset, and Suspend.
- **Hardware Editing**: When the VM is powered off, Admins can update vCPUs, RAM, and expand virtual disk capacity.
- **Discovery (`/discovery`)**: Scan approved VM directories for pre-existing `.vmx` files and register them into VWS.

---

### 4. Browser SSH Terminal
1. Ensure the VM is **running** and has SSH credentials configured (automated for Autoinstall/Golden Image VMs, or configure manually on the VM detail page).
2. Click **Open Terminal** to launch `/vms/[id]/terminal`.
3. VWS validates credentials, tests TCP/SSH reachability (offering one-click host-key trust on first connection), and opens an interactive PTY session using a single-use WebSocket ticket.
4. **Terminal Shortcuts**:
   - `Ctrl+C`: Copies selected text if highlighted; sends `SIGINT` otherwise.
   - `Ctrl+Shift+C`: Always copies selected text.
   - `Ctrl+P` / `Ctrl+V`: Paste from clipboard.

---

### 5. Audit Logs & Settings
- **Audit Logs (`/audit`)**: Inspect an immutable record of logins, provisioning runs, power actions, SSH tests, terminal sessions, and Golden Image operations.
- **Settings (`/settings`)**: View configured storage directories, host resource limits, and system diagnostics.

---

## Troubleshooting

- **SSH Verification Times Out on Bridged Wi-Fi**:
  - Bridged VMs on Wi-Fi adapters may not appear in Windows ARP tables before `open-vm-tools` reports an IP. Use **NAT** for automated provisioning, or set `host_override` in the VM's SSH credentials once you know its LAN IP.
- **`seed.iso` Cleanup Pending (`WinError 32`)**:
  - On Windows, `vmware-vmx.exe` holds the `seed.iso` file handle until the VM powers off even after `ide1:0` is disconnected. VWS marks `seed_cleanup_pending=True` while preserving `READY` status and automatically deletes the file when the VM is stopped or during startup recovery.
- **Backend Startup / Worker Errors**:
  - Always run `uvicorn` with `--workers 1` so the `InstallationWorker`, `ImageBuilderWorker`, and `TerminalService` share the same process state.
