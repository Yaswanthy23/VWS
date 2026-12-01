# VWS – VMware Workstation Virtualization System

Web console for managing VMware Workstation Pro virtual machines: discovery, 7-step provisioning, unattended Ubuntu Server 24.04.4 Autoinstall, post-creation hardware editing (CPU/RAM/disk), lifecycle controls, encrypted SSH credentials, browser terminal, and audit logging.

---

## Quick Setup on Any New Device

### Prerequisites
- **VMware Workstation Pro** installed (`vmrun` and `vmware-vdiskmanager` in standard install paths, or set `VMRUN_PATH` / `VDISKMANAGER_PATH` in `backend/.env`)
- **Python 3.11+**
- **Node.js 18+**

### 1. Clone the Repository
```powershell
git clone <your-repo-url> mini-cloud
cd mini-cloud
```

### 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate required security keys and put them in `backend/.env` (`ENCRYPTION_KEY` and `AUTH_SECRET_KEY`):
```powershell
.\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())"
.\.venv\Scripts\python.exe -c "import secrets; print('AUTH_SECRET_KEY=' + secrets.token_hex(32))"
```

Start the backend (single-worker architecture):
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

Open `http://localhost:3000` (or `http://<server-ip>:3000`) and sign in with the bootstrap admin credentials from `backend/.env` (`admin` / `AdminPassword2026!` by default — change on production servers).

### Notes
- Default VM & ISO directories resolve automatically to `~/Documents/Virtual Machines`, `~/Downloads`, `<repo>/vms_storage`, and `<repo>/isos` (override in `backend/.env` if needed).
- For unattended Ubuntu 24.04.4 Autoinstall, place the Ubuntu Server ISO in `~/Downloads` or `<repo>/isos` and allocate at least **2048 MB RAM** and **10 GB disk**.
