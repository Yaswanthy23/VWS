# VWS — Clean Ubuntu AMI-Style Golden Image Architecture Review

**System:** VWS — VMware Workstation Virtualization System (`mini-cloud`)  
**Investigation Mode:** Strictly Read-Only  
**Date:** 2026-12-09  

---

## 1. Current Golden Image Contents & Verification

### Registered Image & Build Record (`backend/data/mini_cloud.db`)
- **`machine_images` (ID `1`):**
  - `name`: `ubuntu-24.04-minimal`, `image_version`: `1.0.0`, `os_type`: `ubuntu-64`, `os_version`: `24.04`
  - `status`: `AVAILABLE`, `validation_status`: `PASSED`
  - `disk_path`: `C:\mini-cloud\images_storage\ubuntu-24.04-minimal\v1.0.0\ubuntu-24.04-minimal-v1.0.0.vmdk`
  - `disk_format`: `monolithicSparse`, `disk_controller`: `lsilogic`, `firmware_type`: `bios`
  - `virtual_disk_size`: `20` GiB (`RW 41943040 SPARSE`), `physical_disk_size`: `7,351,762,944` bytes (~`6.85` GiB)
  - `checksum_sha256`: `fe11cf323d78a9de299455d23c139a8e65ae13da25ef3da464373807918809c0`
- **VMDK Descriptor (verified on disk):**
  - `CID=0e0bac0e`, `parentCID=ffffffff`, `createType="monolithicSparse"`, `ddb.adapterType = "lsilogic"`, `ddb.virtualHWVersion = "13"`.
  - Confirms a completely standalone sparse VMDK with zero parent disk dependency.

### Installed Base OS & Packages (`machine_image_builds` ID `13`)
- **Base OS:** Ubuntu Server 24.04.4 LTS installed from `ubuntu-24.04.4-live-server-amd64.iso` via `AutoinstallConfigService` (`app/services/autoinstall_config.py`).
  - Note: `AutoinstallConfigService.generate_user_data()` uses Subiquity's default `ubuntu-server` package set (not `source: {id: ubuntu-server-minimal}`) with LVM (`sizing-policy: all`). No application stacks (Docker, Java, Maven, Jenkins, Nginx, Node.js) are installed.
- **Verified Packages (`installed_packages`):**
  - `cloud-init=25.2-0ubuntu1~24.04.1`
  - `open-vm-tools=2:12.5.0-1~ubuntu0.24.04.2`
  - `openssh-server=1:9.6p1-3ubuntu13.20`
- **Network Config Retained:** `/etc/netplan/99-vws-dhcp.yaml` (`dhcp4: true`, `dhcp-identifier: mac` on `en*`) ensures DHCP works on first boot under both NAT and Bridged modes.

### Sysprep & Identity Cleanliness (Verified Live in Build 13)
`ImageBuilderService.run_build()` (`app/services/image_builder_service.py`) executed and verified via disposable validation VM (`vws-img-val-13-19e38f`):
- Removed `/var/lib/vws-autoinstall-complete`, `/var/lib/vws-cloud-init-complete`, `/etc/ssh/sshd_config.d/60-vws-pwauth.conf`, `/etc/systemd/system/vws-open-vm-tools.service`.
- Ran `cloud-init clean --logs --seed` and removed `/var/lib/cloud/instances/*`, `/var/lib/cloud/instance`, `/var/lib/cloud/data/*`.
- Truncated `/etc/machine-id` and linked `/var/lib/dbus/machine-id -> /etc/machine-id`.
- Removed `/etc/ssh/ssh_host_*` (confirmed regenerated on validation boot).
- Cleaned `/tmp/*`, `/var/tmp/*`, `/root/.bash_history`, `wtmp`/`btmp`/`lastlog`, and `apt-get clean`.
- Deleted temporary builder user `vwsbuilder` (`userdel -rf vwsbuilder`) and powered off cleanly.

**Conclusion:** Image ID `1` is genuinely a clean, single-purpose Ubuntu 24.04 base image with zero leftover builder credentials, SSH private keys, machine-id, or application software.

---

## 2. AWS AMI vs. VWS Golden Image VMDK Storage Comparison

| Concept | AWS EC2 / EBS-Backed AMI | VWS Golden Image (`ubuntu-24.04-minimal:1.0.0`) |
| :--- | :--- | :--- |
| **Immutable Base Artifact** | EBS Snapshot(s) stored in S3 | Read-only / ACL-protected `monolithicSparse` VMDK (`images_storage/<name>/v<ver>/`) |
| **Instance Root Volume** | New independent EBS volume hydrated from snapshot | Independent writable `monolithicSparse` VMDK created via `vmware-vdiskmanager.exe -r <src> -t 0 <dst>` (`parentCID=ffffffff`) |
| **Instance Metadata / User-Data** | EC2 IMDS (`169.254.169.254`) + `user-data` | NoCloud `CIDATA` `seed.iso` on `ide1:0` (`CloudInitConfigService` + `SeedISOBuilder`) |
| **Network Selection** | VPC / Subnet / Security Group chosen per `RunInstances` | `ethernet0.connectionType` (`nat` / `bridged` / `hostonly`) chosen per VM in `.vmx`, independent of image |
| **Root Volume Resize** | EBS `VolumeSize` parameter at launch | `vmware-vdiskmanager.exe -x <N>GB <dst.vmdk>` after cloning (when `disk_gb > virtual_disk_size`) |

---

## 3. Image Creation Architecture (Implemented & Live-Verified)

1. `POST /api/v1/images/builds` (`app/api/v1/images.py`) validates uniqueness & ISO path, creates `MachineImageBuildRecord`, and submits to `image_builder_worker` (`app/services/image_builder_worker.py`).
2. `ImageBuilderService.run_build()` asserts `assert_image_builder_runtime_ready()` (`app/services/worker_runtime.py`), provisions a temporary builder VM via `VMProvisioningService` + `InstallationOrchestrator` (Ubuntu Autoinstall).
3. Over strict `asyncssh` (`register_known_host()`), verifies `openssh-server`, `open-vm-tools`, `cloud-init`, runs sysprep, and powers off.
4. Registers `MachineImageRecord` (`CREATING`), captures independent `monolithicSparse` VMDK (`clone_disk_independent`), computes SHA-256, applies Windows ACL protection (`ImageStorageManager.protect_published_image`), and transitions `CREATING -> VALIDATING` with `physical_disk_size` & `checksum_sha256`.
5. Clones candidate into a disposable validation VM (`validate.vmx` with `seed.iso` on `ide1:0`, `uuid.action = "create"`), boots via `vmrun start ... nogui`, verifies DHCP IP, `register_known_host()`, strict SSH, `cloud-init status --wait`, completion marker, hostname, regenerated `machine-id`, regenerated SSH host keys, and absence of `vwsbuilder`.
6. Cleans up validation & builder VMs, then marks image `AVAILABLE` / `PASSED`.

---

## 4. Image Provisioning Architecture (Target Launch Flow)

```mermaid
sequenceDiagram
    participant UI as Create VM Wizard (Step 3: Golden Image)
    participant API as POST /api/v1/vms/provision
    participant Prov as VMProvisioningService
    participant ImgSvc as ImageService
    participant Driver as VMwareWorkstationDriver
    participant CI as CloudInitConfigService + SeedISOBuilder
    participant Orch as InstallationOrchestrator (or CloudInit Orchestrator)
    participant Guest as New Ubuntu VM

    UI->>API: ProvisionVMRequest (source_image_id=1, network_mode, cpus, ram, disk_gb, ssh/user config)
    API->>Prov: provision_vm()
    Prov->>ImgSvc: create_independent_disk_from_image(1, vm_dir/vm.vmdk)
    ImgSvc->>Driver: vmware-vdiskmanager -r <image.vmdk> -t 0 <vm.vmdk>
    opt disk_gb > image.virtual_disk_size
        Prov->>Driver: vmware-vdiskmanager -x <disk_gb>GB <vm.vmdk>
    end
    Prov->>CI: generate_bundle(CloudInitInput) + build_seed_iso(vm_dir)
    Prov->>Prov: generate_vmx_content(iso_path=None, seed_iso_path=seed.iso, boot_order="hdd,cdrom") + uuid.action="create"
    Prov->>Prov: Save VMRecord(source_image_id=1) + CredentialService.save_credentials()
    Prov->>Orch: Start VM -> wait cloud-init -> IP discovery -> strict SSH -> READY -> cleanup seed.iso
```

---

## 5. Cloud-Init Per-Instance Identity Initialization

`CloudInitConfigService` (`app/services/cloud_init_config.py`) **already supports** every required per-instance customization:
- **Unique `instance-id`:** `vws-ci-{vm_id}-{uuid.uuid4().hex[:12]}` in `meta-data`.
- **Unique `hostname` / `fqdn`:** Applied via `hostname`, `fqdn`, `manage_etc_hosts: true`, and `local-hostname`.
- **User Credentials / SSH Keys:** Creates per-VM user with `sudo: ALL=(ALL) NOPASSWD:ALL`, SHA-512 `passwd` (if password) and/or `ssh_authorized_keys` (if key auth), `disable_root: true`.
- **Unique `machine-id` & SSH Host Keys:** `runcmd` runs `systemd-machine-id-setup` if `/etc/machine-id` is empty, regenerates SSH host keys (`dpkg-reconfigure openssh-server || ssh-keygen -A`, plus `ssh_deletekeys: true`), optionally enables `60-vws-pwauth.conf`, and writes `/var/lib/vws-cloud-init-complete`.
- **Independent VMware Identity:** Setting `uuid.action = "create"` in `.vmx` forces VMware Workstation to generate a fresh `uuid.bios`, `uuid.location`, and `ethernet0.generatedAddress` (unique MAC) on first boot.

---

## 6. Storage Accounting, Free-Block Zeroing & Compaction Design

### `clone_disk_independent()` Behavior (`app/drivers/vmware_workstation.py:377-445`)
- Executes `vmware-vdiskmanager.exe -r <source.vmdk> -t 0 <dest.vmdk>`.
- `-t 0` (`monolithicSparse`) copies allocated non-zero grains into a standalone sparse VMDK with `parentCID=ffffffff` while omitting unallocated sparse regions. It does **not** preallocate the full 20 GiB (`-t 2`).
- **Source Image Size:** `7,351,762,944` bytes (`~6.85` GiB) for Image ID `1`.
- **What Must Be Measured Live (Not Invented):**
  1. Initial post-clone `dest.vmdk` size immediately after `-r ... -t 0`.
  2. Post-first-boot `vm.vmdk` size after `cloud-init` finishes.
  3. Subsequent growth after installing workloads (e.g., Docker, Java, Nginx).
  - **Recommended Measurement:** Record `dest_vmdk.stat().st_size` at clone time, and expose live `vm_vmdk.stat().st_size` (actual physical bytes on NTFS) alongside `virtual_disk_size` in `VMResponse` / `GET /api/v1/vms/{id}`.

### Free-Block Zeroing & Compaction (Future Image Captures)
- During Autoinstall + `apt-get`, deleted blocks on the builder's ext4/LVM filesystem remain non-zero until trimmed/zeroed, inflating the captured sparse VMDK.
- **Safe Future Enhancement (for future builds only, never modifying Image ID `1`):**
  1. Inside guest sysprep (before poweroff): run `fstrim -av || true` and/or zero-fill free space (`dd if=/dev/zero of=/zero.fill bs=1M || true; rm -f /zero.fill; sync`).
  2. On the powered-off builder VMDK before `-r ... -t 0`: optionally run `vmware-vdiskmanager.exe -k <builder.vmdk>` (shrink/compact).
  3. Switching Autoinstall to `ubuntu-server-minimal` (if desired in a future v1.1.0 build) would further reduce base footprint; exact savings must be measured live.

---

## 7. Full Clone vs. Linked Clone Decision

| Criterion | A. Independent Full Clone (`-r ... -t 0`) | B. Linked Clone (Snapshot + Delta VMDK) |
| :--- | :--- | :--- |
| **Initial Disk Usage** | ~Source sparse size (e.g., ~6.85 GiB for v1.0.0; measure live) | Very small initially (MBs of delta) |
| **Growth on Writes** | Grows linearly with new writes up to virtual capacity | Delta grows with writes; original base blocks remain shared |
| **Source-Image Dependency** | **None (`parentCID=ffffffff`)** — completely standalone | **Hard runtime dependency** on parent VMDK & snapshot |
| **Deletion Safety** | Source image can be deleted once `source_image_id` is `SET NULL` or unlinked, without breaking running VMs | Deleting/moving/corrupting source image breaks **every** child VM |
| **Disk Expansion (`-x`)** | **Supported directly** per VM via `vmware-vdiskmanager -x` | Restricted / unsafe on parent-child snapshot chains |
| **Performance** | Direct single-file sparse I/O; no chain traversal | Read/CoW amplification across parent + delta chain |
| **Operational Complexity** | **Low** — matches existing `clone_disk_independent()` and `VMService` | **High** — requires snapshot management, locking base images against all child states, complex backup/move |

**Decision:** **Use Independent Full Clone (`monolithicSparse`, `-t 0`)** for VWS's first production implementation. It aligns with AWS EBS-backed AMI semantics, already has `ImageService.create_independent_disk_from_image()` implemented, supports per-VM disk expansion, and eliminates snapshot-chain fragility. *(Note: Because `vms.source_image_id` currently uses `ON DELETE RESTRICT`, an `AVAILABLE` image cannot be deleted while VMs reference it for audit lineage — which is safe and expected, and does not create runtime disk coupling.)*

---

## 8. Missing Implementation Inventory

1. **Backend (`domain.py`, `provisioning_service.py`, `vm_service.py`):**
   - `ProvisionVMRequest`: needs optional `source_image_id: Optional[int]` and `cloud_init` user/SSH-key config (mutually exclusive with `iso_path`/`autoinstall`).
   - `VMProvisioningService.provision_vm()`: needs Golden Image branch calling `ImageService.create_independent_disk_from_image()`, `driver.expand_disk()` if `disk_gb > image.virtual_disk_size`, `CloudInitConfigService` + `SeedISOBuilder`, `generate_vmx_content(..., iso_path=None, seed_iso_path=..., boot_order="hdd,cdrom")` + `uuid.action = "create"`, `VMRecord.source_image_id`, `CredentialService.save_credentials()`, and `cloud-init` readiness verification (`InstallationOrchestrator` or `CloudInit` mode).
   - `VMResponse`: expose `source_image_id` and optionally `disk_physical_bytes`.
2. **Frontend (`src/types/api.ts`, `src/lib/api/client.ts`, `CreateVMWizardModal.tsx`, `src/app/images/`):**
   - Add `MachineImageResponse` / `MachineImageBuildResponse` types and `apiClient.images.*` methods.
   - Update `CreateVMWizardModal.tsx` Step 3 (Media) to allow choosing an `AVAILABLE` Golden Image alongside ISO / empty drive (keeping Step 6 Network independent).
   - Add `/images` page for viewing published Golden Images, triggering builds, and deleting unused images.

---

## 9. Safe Implementation Roadmap (Next Milestones)

1. **P6.4-A (Backend Golden Image Provisioning):** Add `source_image_id` + `CloudInit` customization to `ProvisionVMRequest`, implement the independent-clone branch in `VMProvisioningService.provision_vm()`, add cloud-init completion + SSH readiness verification, and measure real clone VMDK sizes on a single controlled NAT VM and Bridged VM.
2. **P6.4-B (Frontend Golden Image Integration):** Add `apiClient.images`, Step 3 Golden Image selector in `CreateVMWizardModal.tsx` (preserving independent Step 6 Network), and `/images` management page.
3. **P6.5 (Optional Image Size Optimization):** In a future `1.1.0` image build, test `fstrim`/zero-fill + `vmware-vdiskmanager -k` compaction and measure actual VMDK size reduction live.
