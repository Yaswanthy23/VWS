"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Cpu,
  Disc,
  HardDrive,
  Monitor,
  Network,
  Server,
  ChevronLeft,
  ChevronRight,
  Loader2,
  AlertTriangle,
  Sparkles,
} from "lucide-react";
import { Modal } from "@/components/ui/Modal";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Alert } from "@/components/ui/Alert";
import { apiClient, ApiError } from "@/lib/api/client";
import {
  buildProvisionVMRequest,
  filterAvailableGoldenImages,
  selectDefaultGoldenImage,
  validateCloudInitForm,
  validateGoldenImageDiskGb,
  type CreationMethod,
} from "@/lib/provisioning/goldenImage";
import type {
  HostResourceInfoResponse,
  MachineImageResponse,
  NetworkMode,
  ProvisionVMResponse,
} from "@/types/api";

export interface CreateVMWizardModalProps {
  isOpen: boolean;
  onClose: () => void;
  onCreated: (result: ProvisionVMResponse) => void;
}

const STEPS = [
  { id: 1, label: "Identity", icon: Server },
  { id: 2, label: "Guest OS", icon: Monitor },
  { id: 3, label: "Media", icon: Disc },
  { id: 4, label: "CPU & RAM", icon: Cpu },
  { id: 5, label: "Disk", icon: HardDrive },
  { id: 6, label: "Network", icon: Network },
  { id: 7, label: "Review", icon: CheckCircle2 },
] as const;

const SAFE_NAME_RE = /^[a-zA-Z0-9_-][a-zA-Z0-9 _-]{0,63}$/;
const SAFE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SAFE_USERNAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
const RESERVED_USERNAMES = new Set(["root", "daemon", "bin", "sys", "nobody", "sshd"]);

export function CreateVMWizardModal({
  isOpen,
  onClose,
  onCreated,
}: CreateVMWizardModalProps) {
  const [step, setStep] = useState<number>(1);
  const [hostInfo, setHostInfo] = useState<HostResourceInfoResponse | null>(null);
  const [loadingHostInfo, setLoadingHostInfo] = useState<boolean>(false);
  const [hostInfoError, setHostInfoError] = useState<string | null>(null);

  // Wizard form fields
  const [name, setName] = useState<string>("");
  const [description, setDescription] = useState<string>("");
  const [storageDirectory, setStorageDirectory] = useState<string>("");
  const [guestOs, setGuestOs] = useState<string>("ubuntu-64");
  const [isoPath, setIsoPath] = useState<string>("");
  const [cpus, setCpus] = useState<number>(2);
  const [memoryMb, setMemoryMb] = useState<number>(2048);
  const [diskGb, setDiskGb] = useState<number>(20);
  const [networkMode, setNetworkMode] = useState<NetworkMode>("nat");
  const [startAfterCreation, setStartAfterCreation] = useState<boolean>(false);

  // Creation method & Golden Image state (P6.4-C)
  const [creationMethod, setCreationMethod] = useState<CreationMethod>("golden_image");
  const [goldenImages, setGoldenImages] = useState<MachineImageResponse[]>([]);
  const [loadingImages, setLoadingImages] = useState<boolean>(false);
  const [imagesError, setImagesError] = useState<string | null>(null);
  const [selectedImageId, setSelectedImageId] = useState<number | null>(null);

  // Cloud-Init guest identity fields for Golden Image provisioning (in-memory only)
  const [ciRealName, setCiRealName] = useState<string>("Ubuntu User");
  const [ciHostname, setCiHostname] = useState<string>("");
  const [ciUsername, setCiUsername] = useState<string>("ubuntu");
  const [ciSshPublicKey, setCiSshPublicKey] = useState<string>("");
  const [ciPrivateKey, setCiPrivateKey] = useState<string>("");
  const [ciPassword, setCiPassword] = useState<string>("");
  const [ciConfirmPassword, setCiConfirmPassword] = useState<string>("");
  const [ciAllowSshPassword, setCiAllowSshPassword] = useState<boolean>(false);

  // Optional Ubuntu Autoinstall guest OS identity fields (in-memory only)
  const [autoinstallEnabled, setAutoinstallEnabled] = useState<boolean>(false);
  const [aiRealName, setAiRealName] = useState<string>("");
  const [aiHostname, setAiHostname] = useState<string>("");
  const [aiUsername, setAiUsername] = useState<string>("ubuntu");
  const [aiPassword, setAiPassword] = useState<string>("");
  const [aiConfirmPassword, setAiConfirmPassword] = useState<string>("");

  const [stepError, setStepError] = useState<string | null>(null);
  const [isProvisioning, setIsProvisioning] = useState<boolean>(false);
  const [provisionError, setProvisionError] = useState<string | null>(null);

  // Load host resource information whenever the modal opens
  useEffect(() => {
    if (!isOpen) return;

    // Reset state on open
    setStep(1);
    setName("");
    setDescription("");
    setIsoPath("");
    setNetworkMode("nat");
    setStartAfterCreation(false);
    setCreationMethod("golden_image");
    setSelectedImageId(null);
    setImagesError(null);
    setCiRealName("Ubuntu User");
    setCiHostname("");
    setCiUsername("ubuntu");
    setCiSshPublicKey("");
    setCiPrivateKey("");
    setCiPassword("");
    setCiConfirmPassword("");
    setCiAllowSshPassword(false);
    setAutoinstallEnabled(false);
    setAiRealName("");
    setAiHostname("");
    setAiUsername("ubuntu");
    setAiPassword("");
    setAiConfirmPassword("");
    setStepError(null);
    setProvisionError(null);
    setIsProvisioning(false);

    let cancelled = false;
    setLoadingHostInfo(true);
    setHostInfoError(null);

    apiClient.vms
      .getProvisionHostInfo()
      .then((info) => {
        if (cancelled) return;
        setHostInfo(info);

        if (info.storage_directories.length > 0) {
          setStorageDirectory(info.storage_directories[0].path);
        }
        if (info.supported_guest_os.length > 0) {
          const preferred =
            info.supported_guest_os.find((os) => os.id === "ubuntu-64") ||
            info.supported_guest_os[0];
          setGuestOs(preferred.id);
        }
        setCpus(Math.min(2, info.max_safe_cpus));
        setMemoryMb(Math.min(2048, info.max_safe_memory_mb));
        const defaultFree = info.storage_directories[0]?.free_gb ?? info.free_storage_gb;
        setDiskGb(Math.max(1, Math.min(20, Math.floor(defaultFree))));
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof ApiError) {
          setHostInfoError(err.message);
        } else {
          setHostInfoError("Failed to load host resource diagnostics.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingHostInfo(false);
      });

    setLoadingImages(true);
    apiClient.images
      .list()
      .then((res) => {
        if (cancelled) return;
        const available = filterAvailableGoldenImages(res.images);
        setGoldenImages(available);
        const defaultImg = selectDefaultGoldenImage(available);
        if (defaultImg) {
          setSelectedImageId(defaultImg.id);
          setCreationMethod("golden_image");
          setDiskGb((prev) => Math.max(prev, defaultImg.virtual_disk_size));
        } else {
          setSelectedImageId(null);
          setCreationMethod("iso");
        }
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof ApiError) {
          setImagesError(err.message);
        } else {
          setImagesError("Failed to load available Golden Images.");
        }
        setGoldenImages([]);
        setSelectedImageId(null);
        setCreationMethod("iso");
      })
      .finally(() => {
        if (!cancelled) setLoadingImages(false);
      });

    return () => {
      cancelled = true;
    };
  }, [isOpen]);

  const selectedStorageInfo = useMemo(() => {
    if (!hostInfo) return null;
    return (
      hostInfo.storage_directories.find((d) => d.path === storageDirectory) ||
      hostInfo.storage_directories[0] ||
      null
    );
  }, [hostInfo, storageDirectory]);

  const maxDiskGb = useMemo(() => {
    const free = selectedStorageInfo?.free_gb ?? hostInfo?.free_storage_gb ?? 100;
    return Math.max(1, Math.min(2048, Math.floor(free)));
  }, [selectedStorageInfo, hostInfo]);

  const selectedOsInfo = useMemo(() => {
    return hostInfo?.supported_guest_os.find((o) => o.id === guestOs) || null;
  }, [hostInfo, guestOs]);

  const selectedIsoInfo = useMemo(() => {
    if (!isoPath || !hostInfo) return null;
    return hostInfo.available_isos.find((i) => i.path === isoPath) || null;
  }, [hostInfo, isoPath]);

  const selectedGoldenImage = useMemo(() => {
    if (selectedImageId === null) return null;
    return goldenImages.find((img) => img.id === selectedImageId) || null;
  }, [goldenImages, selectedImageId]);

  const canEnableAutoinstall = useMemo(() => {
    return (
      creationMethod === "iso" &&
      guestOs === "ubuntu-64" &&
      Boolean(selectedIsoInfo) &&
      selectedIsoInfo!.filename.toLowerCase().includes("ubuntu")
    );
  }, [creationMethod, guestOs, selectedIsoInfo]);

  const isAutoinstallActive = canEnableAutoinstall && autoinstallEnabled;

  const minDiskGb = useMemo(() => {
    if (creationMethod === "golden_image" && selectedGoldenImage) {
      return Math.max(1, selectedGoldenImage.virtual_disk_size);
    }
    return 1;
  }, [creationMethod, selectedGoldenImage]);

  const validateCurrentStep = (): boolean => {
    setStepError(null);
    if (step === 1) {
      const trimmed = name.trim();
      if (!trimmed) {
        setStepError("VM name is required.");
        return false;
      }
      if (!SAFE_NAME_RE.test(trimmed) || trimmed.includes("..")) {
        setStepError(
          "VM name must be 1–64 characters using letters, numbers, spaces, hyphens, or underscores."
        );
        return false;
      }
      if (!storageDirectory) {
        setStepError("Please select an approved storage directory.");
        return false;
      }
    } else if (step === 2) {
      if (!guestOs) {
        setStepError("Please select a guest operating system.");
        return false;
      }
    } else if (step === 3) {
      if (creationMethod === "golden_image") {
        if (!selectedGoldenImage) {
          setStepError("Please select an available Golden Image or switch to ISO Installation.");
          return false;
        }
        const ciError = validateCloudInitForm({
          realName: ciRealName,
          hostname: ciHostname,
          username: ciUsername,
          sshPublicKey: ciSshPublicKey,
          privateKey: ciPrivateKey,
          password: ciPassword,
          confirmPassword: ciConfirmPassword,
          allowSshPassword: ciAllowSshPassword,
        });
        if (ciError) {
          setStepError(ciError);
          return false;
        }
      } else if (isAutoinstallActive) {
        const cleanRealName = aiRealName.trim();
        const cleanHost = aiHostname.trim().toLowerCase();
        const cleanUser = aiUsername.trim();
        if (!cleanRealName || cleanRealName.length > 64 || cleanRealName.includes(":")) {
          setStepError("Your name is required (1–64 characters, no colons).");
          return false;
        }
        if (!cleanHost || !SAFE_HOSTNAME_RE.test(cleanHost)) {
          setStepError("Guest hostname must be 1–63 lowercase letters, digits, or internal hyphens.");
          return false;
        }
        if (!cleanUser || !SAFE_USERNAME_RE.test(cleanUser) || RESERVED_USERNAMES.has(cleanUser)) {
          setStepError(
            "Guest username must start with a lowercase letter or underscore and not be a reserved system account."
          );
          return false;
        }
        if (!aiPassword || aiPassword.length > 128) {
          setStepError("Guest password is required (1–128 characters).");
          return false;
        }
        if (aiPassword !== aiConfirmPassword) {
          setStepError("Guest password and confirmation do not match.");
          return false;
        }
      }
    } else if (step === 4 && hostInfo) {
      if (!Number.isInteger(cpus) || cpus < 1 || cpus > hostInfo.max_safe_cpus) {
        setStepError(`CPUs must be between 1 and ${hostInfo.max_safe_cpus}.`);
        return false;
      }
      if (
        !Number.isInteger(memoryMb) ||
        memoryMb < 128 ||
        memoryMb > hostInfo.max_safe_memory_mb ||
        memoryMb % 4 !== 0
      ) {
        setStepError(
          `Memory must be a multiple of 4 MB between 128 MB and ${hostInfo.max_safe_memory_mb} MB.`
        );
        return false;
      }
    } else if (step === 5) {
      const diskErr = validateGoldenImageDiskGb(
        diskGb,
        creationMethod === "golden_image" ? selectedGoldenImage : null,
        maxDiskGb
      );
      if (diskErr) {
        setStepError(diskErr);
        return false;
      }
    }
    return true;
  };

  const handleNext = () => {
    if (validateCurrentStep()) {
      setStep((prev) => Math.min(7, prev + 1));
    }
  };

  const handleBack = () => {
    setStepError(null);
    setProvisionError(null);
    setStep((prev) => Math.max(1, prev - 1));
  };

  const handleProvision = async () => {
    if (isProvisioning) return;
    setProvisionError(null);
    setIsProvisioning(true);
    try {
      const payload = buildProvisionVMRequest({
        creationMethod,
        name,
        description,
        guestOs,
        storageDirectory,
        cpus,
        memoryMb,
        diskGb,
        networkMode,
        startAfterCreation,
        selectedImage: selectedGoldenImage,
        cloudInit: {
          realName: ciRealName,
          hostname: ciHostname,
          username: ciUsername,
          sshPublicKey: ciSshPublicKey,
          privateKey: ciPrivateKey,
          password: ciPassword,
          confirmPassword: ciConfirmPassword,
          allowSshPassword: ciAllowSshPassword,
        },
        isoPath,
        autoinstallEnabled: isAutoinstallActive,
        autoinstallRealName: aiRealName,
        autoinstallHostname: aiHostname,
        autoinstallUsername: aiUsername,
        autoinstallPassword: aiPassword,
      });
      const result = await apiClient.vms.provision(payload);
      onCreated(result);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setProvisionError(err.message);
      } else {
        setProvisionError("VM provisioning failed due to an unexpected error.");
      }
    } finally {
      setIsProvisioning(false);
    }
  };

  const handleSafeClose = () => {
    if (isProvisioning) return;
    onClose();
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleSafeClose}
      title="Create Virtual Machine"
      description="Provision a new VMware Workstation virtual machine on the host."
      maxWidth="xl"
      footer={
        <div className="flex items-center justify-between w-full">
          <div className="text-xs text-slate-500">
            Step {step} of {STEPS.length}
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              onClick={handleSafeClose}
              disabled={isProvisioning}
            >
              Cancel
            </Button>
            {step > 1 && (
              <Button
                variant="outline"
                onClick={handleBack}
                disabled={isProvisioning}
                icon={<ChevronLeft className="w-4 h-4" />}
              >
                Back
              </Button>
            )}
            {step < 7 ? (
              <Button
                variant="primary"
                onClick={handleNext}
                disabled={loadingHostInfo || !!hostInfoError || !hostInfo}
              >
                <span className="flex items-center gap-1">
                  Next
                  <ChevronRight className="w-4 h-4" />
                </span>
              </Button>
            ) : (
              <Button
                variant="primary"
                onClick={handleProvision}
                loading={isProvisioning}
                disabled={isProvisioning || !hostInfo}
              >
                {isProvisioning ? "Provisioning VM..." : "Create Virtual Machine"}
              </Button>
            )}
          </div>
        </div>
      }
    >
      {/* Stepper Header */}
      <div className="grid grid-cols-7 gap-1 mb-6">
        {STEPS.map((s) => {
          const Icon = s.icon;
          const active = s.id === step;
          const completed = s.id < step;
          return (
            <div
              key={s.id}
              className={`flex flex-col items-center p-2 rounded-lg border text-center transition-colors ${
                active
                  ? "bg-blue-50 border-blue-300 text-blue-700"
                  : completed
                  ? "bg-emerald-50/60 border-emerald-200 text-emerald-700"
                  : "bg-slate-50 border-slate-200 text-slate-400"
              }`}
            >
              <Icon className="w-4 h-4 mb-1" />
              <span className="text-[11px] font-medium leading-tight">
                {s.id}. {s.label}
              </span>
            </div>
          );
        })}
      </div>

      {loadingHostInfo && (
        <div className="flex flex-col items-center justify-center py-12 text-slate-500">
          <Loader2 className="w-6 h-6 animate-spin text-blue-600 mb-2" />
          <p className="text-sm">Inspecting host CPU, memory, storage, and ISO media...</p>
        </div>
      )}

      {hostInfoError && (
        <Alert type="error" title="Host Diagnostics Unavailable">
          {hostInfoError}
        </Alert>
      )}

      {stepError && (
        <div className="mb-4">
          <Alert type="warning" title="Validation Error">
            {stepError}
          </Alert>
        </div>
      )}

      {provisionError && (
        <div className="mb-4">
          <Alert type="error" title="Provisioning Failed">
            {provisionError}
          </Alert>
        </div>
      )}

      {!loadingHostInfo && !hostInfoError && hostInfo && (
        <div className="space-y-4">
          {/* STEP 1: VM Identity */}
          {step === 1 && (
            <div className="space-y-4">
              <Input
                label="Virtual Machine Name"
                placeholder="e.g. Ubuntu-Web-01"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                helperText="1–64 characters: letters, numbers, spaces, hyphens, or underscores."
              />

              <div>
                <label className="block text-sm font-medium text-slate-700 mb-1.5">
                  Description (Optional)
                </label>
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Purpose, installed services, or notes..."
                  maxLength={500}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>

              <div>
                <label className="block text-sm font-medium text-slate-700 mb-1.5">
                  Approved Storage Directory
                </label>
                <div className="space-y-2">
                  {hostInfo.storage_directories.map((dir) => (
                    <label
                      key={dir.path}
                      className={`flex items-center justify-between p-3 rounded-lg border cursor-pointer transition-colors ${
                        storageDirectory === dir.path
                          ? "border-blue-500 bg-blue-50/50"
                          : "border-slate-200 hover:bg-slate-50"
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <input
                          type="radio"
                          name="storage_dir"
                          checked={storageDirectory === dir.path}
                          onChange={() => setStorageDirectory(dir.path)}
                          className="text-blue-600 focus:ring-blue-500"
                        />
                        <span className="text-sm font-mono text-slate-800 truncate">
                          {dir.path}
                        </span>
                      </div>
                      <span className="text-xs font-medium text-slate-600 shrink-0 ml-3">
                        {dir.free_gb.toFixed(1)} GB free / {dir.total_gb.toFixed(1)} GB
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* STEP 2: Guest Operating System */}
          {step === 2 && (
            <div className="space-y-3">
              <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-lg p-3">
                Select a verified VMware Workstation guest OS identifier. Linux
                distributions (Ubuntu, Debian) are prioritized. Windows 11 is
                excluded until UEFI Secure Boot and virtual TPM 2.0 are enabled.
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-72 overflow-y-auto pr-1">
                {hostInfo.supported_guest_os.map((os) => (
                  <label
                    key={os.id}
                    className={`flex items-center justify-between p-3 rounded-lg border cursor-pointer transition-colors ${
                      guestOs === os.id
                        ? "border-blue-500 bg-blue-50/60"
                        : "border-slate-200 hover:bg-slate-50"
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <input
                        type="radio"
                        name="guest_os"
                        checked={guestOs === os.id}
                        onChange={() => setGuestOs(os.id)}
                        className="text-blue-600 focus:ring-blue-500"
                      />
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-900 truncate">
                          {os.label}
                        </div>
                        <div className="text-xs font-mono text-slate-500">
                          {os.id}
                        </div>
                      </div>
                    </div>
                    <span className="text-[11px] px-2 py-0.5 rounded bg-slate-100 text-slate-600 shrink-0 ml-2">
                      {os.family}
                    </span>
                  </label>
                ))}
              </div>
            </div>
          )}

          {/* STEP 3: Creation Method & Installation Media */}
          {step === 3 && (
            <div className="space-y-4">
              {/* Creation Method Selector */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setCreationMethod("golden_image");
                    setStepError(null);
                    setGuestOs("ubuntu-64");
                    if (!ciHostname && name.trim()) {
                      const suggested = name
                        .trim()
                        .toLowerCase()
                        .replace(/[^a-z0-9-]+/g, "-")
                        .replace(/^-+|-+$/g, "")
                        .slice(0, 63);
                      if (suggested) setCiHostname(suggested);
                    }
                    if (selectedGoldenImage && diskGb < selectedGoldenImage.virtual_disk_size) {
                      setDiskGb(Math.min(maxDiskGb, selectedGoldenImage.virtual_disk_size));
                    }
                  }}
                  className={`flex items-start gap-3 p-3.5 rounded-lg border text-left transition-colors ${
                    creationMethod === "golden_image"
                      ? "border-blue-600 bg-blue-50/70 ring-1 ring-blue-600"
                      : "border-slate-200 hover:bg-slate-50"
                  }`}
                >
                  <Sparkles
                    className={`w-4 h-4 mt-0.5 shrink-0 ${
                      creationMethod === "golden_image" ? "text-blue-600" : "text-slate-400"
                    }`}
                  />
                  <div>
                    <div className="text-sm font-semibold text-slate-900">
                      Golden Image
                    </div>
                    <div className="text-xs text-slate-600 mt-0.5">
                      Fast AMI-style clone from a validated Ubuntu base image with cloud-init.
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setCreationMethod("iso");
                    setStepError(null);
                  }}
                  className={`flex items-start gap-3 p-3.5 rounded-lg border text-left transition-colors ${
                    creationMethod === "iso"
                      ? "border-blue-600 bg-blue-50/70 ring-1 ring-blue-600"
                      : "border-slate-200 hover:bg-slate-50"
                  }`}
                >
                  <Disc
                    className={`w-4 h-4 mt-0.5 shrink-0 ${
                      creationMethod === "iso" ? "text-blue-600" : "text-slate-400"
                    }`}
                  />
                  <div>
                    <div className="text-sm font-semibold text-slate-900">
                      ISO Installation
                    </div>
                    <div className="text-xs text-slate-600 mt-0.5">
                      Boot from an installation ISO or create an empty virtual optical drive.
                    </div>
                  </div>
                </button>
              </div>

              {creationMethod === "golden_image" ? (
                <div className="space-y-4">
                  <div>
                    <div className="text-xs font-medium text-slate-700 mb-2">
                      Available Validated Golden Images ({goldenImages.length})
                    </div>

                    {loadingImages ? (
                      <div className="flex items-center gap-2 p-4 rounded-lg border border-slate-200 bg-slate-50 text-xs text-slate-600">
                        <Loader2 className="w-4 h-4 animate-spin text-blue-600" />
                        <span>Loading validated Golden Images...</span>
                      </div>
                    ) : imagesError ? (
                      <Alert type="error" title="Failed to load Golden Images">
                        {imagesError}
                      </Alert>
                    ) : goldenImages.length === 0 ? (
                      <div className="p-4 rounded-lg border border-dashed border-slate-300 bg-slate-50 text-xs text-slate-600 space-y-2">
                        <div className="font-medium text-slate-800">
                          No validated Golden Images are currently available.
                        </div>
                        <div>
                          Only images with status <span className="font-mono">AVAILABLE</span> and
                          validation <span className="font-mono">PASSED</span> can be used to
                          provision new VMs. Switch to &ldquo;ISO Installation&rdquo; to install from
                          an ISO.
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {goldenImages.map((img) => (
                          <label
                            key={img.id}
                            className={`flex items-center justify-between p-3 rounded-lg border cursor-pointer ${
                              selectedImageId === img.id
                                ? "border-blue-500 bg-blue-50/60"
                                : "border-slate-200 hover:bg-slate-50"
                            }`}
                          >
                            <div className="flex items-center gap-2.5 min-w-0">
                              <input
                                type="radio"
                                name="golden_image"
                                checked={selectedImageId === img.id}
                                onChange={() => {
                                  setSelectedImageId(img.id);
                                  setGuestOs("ubuntu-64");
                                  if (diskGb < img.virtual_disk_size) {
                                    setDiskGb(Math.min(maxDiskGb, img.virtual_disk_size));
                                  }
                                }}
                                className="text-blue-600 focus:ring-blue-500"
                              />
                              <div className="min-w-0">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="text-sm font-semibold text-slate-900">
                                    {img.name}
                                  </span>
                                  <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-100 text-slate-700">
                                    v{img.image_version}
                                  </span>
                                  <span className="text-[11px] px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-800 font-medium">
                                    {img.status}
                                  </span>
                                </div>
                                <div className="text-xs text-slate-600 mt-0.5">
                                  {img.os_type} {img.os_version} &middot; Base Disk{" "}
                                  {img.virtual_disk_size} GiB
                                </div>
                              </div>
                            </div>
                            <span className="text-xs text-slate-500 shrink-0 ml-3">
                              {(img.physical_disk_size / (1024 * 1024 * 1024)).toFixed(2)} GiB
                            </span>
                          </label>
                        ))}
                      </div>
                    )}
                  </div>

                  {selectedGoldenImage && (
                    <div className="p-4 rounded-lg border border-blue-200 bg-blue-50/40 space-y-3">
                      <div>
                        <div className="text-sm font-semibold text-slate-900">
                          Cloud-Init Guest Identity &amp; SSH Access
                        </div>
                        <div className="text-xs text-slate-600">
                          Injected into a per-VM NoCloud seed ISO on first boot. Credentials are
                          encrypted by the backend and never stored in browser storage.
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-blue-200/70">
                        <Input
                          label="Guest Hostname"
                          placeholder="e.g. ubuntu-app-01"
                          value={ciHostname}
                          onChange={(e) => setCiHostname(e.target.value)}
                          maxLength={63}
                          required
                        />
                        <Input
                          label="Guest Username"
                          placeholder="e.g. ubuntu"
                          value={ciUsername}
                          onChange={(e) => setCiUsername(e.target.value)}
                          maxLength={32}
                          required
                        />
                        <Input
                          label="Full Name"
                          placeholder="e.g. Ubuntu User"
                          value={ciRealName}
                          onChange={(e) => setCiRealName(e.target.value)}
                          maxLength={64}
                        />
                        <div className="hidden sm:block" />
                        <div className="sm:col-span-2">
                          <label className="block text-xs font-medium text-slate-700 mb-1">
                            SSH Public Key (optional — leave blank to auto-generate an ephemeral Ed25519 keypair)
                          </label>
                          <textarea
                            rows={2}
                            placeholder="ssh-ed25519 AAAA... user@host"
                            value={ciSshPublicKey}
                            onChange={(e) => setCiSshPublicKey(e.target.value)}
                            className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                          />
                        </div>
                        {ciSshPublicKey.trim().length > 0 && (
                          <div className="sm:col-span-2">
                            <label className="block text-xs font-medium text-slate-700 mb-1">
                              Matching SSH Private Key for VWS Readiness Check (in-memory only, encrypted on backend)
                            </label>
                            <textarea
                              rows={2}
                              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                              value={ciPrivateKey}
                              onChange={(e) => setCiPrivateKey(e.target.value)}
                              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                            />
                          </div>
                        )}
                        <Input
                          label="Guest Password (optional)"
                          type="password"
                          autoComplete="new-password"
                          placeholder="Min 4 characters (for console/sudo)"
                          value={ciPassword}
                          onChange={(e) => setCiPassword(e.target.value)}
                          maxLength={128}
                        />
                        <Input
                          label="Confirm Password"
                          type="password"
                          autoComplete="new-password"
                          placeholder="Re-enter password"
                          value={ciConfirmPassword}
                          onChange={(e) => setCiConfirmPassword(e.target.value)}
                          maxLength={128}
                        />
                        <label className="sm:col-span-2 flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-1">
                          <input
                            type="checkbox"
                            checked={ciAllowSshPassword}
                            onChange={(e) => setCiAllowSshPassword(e.target.checked)}
                            className="rounded text-blue-600 focus:ring-blue-500"
                          />
                          <span>
                            Allow SSH password authentication (disabled by default; ephemeral keypair is used otherwise)
                          </span>
                        </label>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <label
                    className={`flex items-center gap-3 p-3 rounded-lg border cursor-pointer ${
                      isoPath === ""
                        ? "border-blue-500 bg-blue-50/60"
                        : "border-slate-200 hover:bg-slate-50"
                    }`}
                  >
                    <input
                      type="radio"
                      name="iso_media"
                      checked={isoPath === ""}
                      onChange={() => setIsoPath("")}
                      className="text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <div className="text-sm font-medium text-slate-900">
                        Install Operating System Later
                  </div>
                  <div className="text-xs text-slate-500">
                    Create VM with an empty optical drive; attach an ISO later.
                  </div>
                </div>
              </label>

              <div className="pt-1">
                <div className="text-xs font-medium text-slate-700 mb-2">
                  Available ISO Images in Approved Host Directories (
                  {hostInfo.available_isos.length})
                </div>

                {hostInfo.available_isos.length === 0 ? (
                  <div className="p-4 rounded-lg border border-dashed border-slate-300 bg-slate-50 text-xs text-slate-600 space-y-1">
                    <div className="font-medium text-slate-800">
                      No .iso files found in approved directories.
                    </div>
                    <div>
                      Place installation ISOs inside one of these host folders and
                      re-open the wizard, or select &ldquo;Install Operating System
                      Later&rdquo;:
                    </div>
                    <ul className="list-disc list-inside font-mono text-[11px] text-slate-500 pt-1">
                      {hostInfo.iso_directories.map((d) => (
                        <li key={d}>{d}</li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                    {hostInfo.available_isos.map((iso) => (
                      <label
                        key={iso.path}
                        className={`flex items-center justify-between p-3 rounded-lg border cursor-pointer ${
                          isoPath === iso.path
                            ? "border-blue-500 bg-blue-50/60"
                            : "border-slate-200 hover:bg-slate-50"
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <input
                            type="radio"
                            name="iso_media"
                            checked={isoPath === iso.path}
                            onChange={() => setIsoPath(iso.path)}
                            className="text-blue-600 focus:ring-blue-500"
                          />
                          <div className="min-w-0">
                            <div className="text-sm font-medium text-slate-900 truncate">
                              {iso.filename}
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 truncate">
                              {iso.directory}
                            </div>
                          </div>
                        </div>
                        <span className="text-xs text-slate-600 shrink-0 ml-3">
                          {(iso.size_mb / 1024).toFixed(2)} GB
                        </span>
                      </label>
                    ))}
                  </div>
                )}
              </div>

              {canEnableAutoinstall && (
                <div className="mt-4 p-4 rounded-lg border border-blue-200 bg-blue-50/40 space-y-3">
                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={autoinstallEnabled}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        setAutoinstallEnabled(checked);
                        if (checked && !aiHostname && name.trim()) {
                          const suggested = name
                            .trim()
                            .toLowerCase()
                            .replace(/[^a-z0-9-]+/g, "-")
                            .replace(/^-+|-+$/g, "")
                            .slice(0, 63);
                          if (suggested) setAiHostname(suggested);
                        }
                      }}
                      className="mt-0.5 rounded text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <div className="text-sm font-semibold text-slate-900">
                        Automated Ubuntu Installation (Autoinstall)
                      </div>
                      <div className="text-xs text-slate-600">
                        Pre-configure guest OS identity and OpenSSH using a per-VM NoCloud seed ISO.
                      </div>
                    </div>
                  </label>

                  {autoinstallEnabled && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-blue-200/70">
                      <Input
                        label="Your Name"
                        placeholder="e.g. Ubuntu Admin"
                        value={aiRealName}
                        onChange={(e) => setAiRealName(e.target.value)}
                        maxLength={64}
                        required
                      />
                      <Input
                        label="Guest Hostname"
                        placeholder="e.g. ubuntu-node-01"
                        value={aiHostname}
                        onChange={(e) => setAiHostname(e.target.value)}
                        maxLength={63}
                        required
                      />
                      <Input
                        label="Guest Username"
                        placeholder="e.g. ubuntu"
                        value={aiUsername}
                        onChange={(e) => setAiUsername(e.target.value)}
                        maxLength={32}
                        required
                      />
                      <div className="hidden sm:block" />
                      <Input
                        label="Guest Password"
                        type="password"
                        autoComplete="new-password"
                        placeholder="Enter guest password"
                        value={aiPassword}
                        onChange={(e) => setAiPassword(e.target.value)}
                        maxLength={128}
                        required
                      />
                      <Input
                        label="Confirm Password"
                        type="password"
                        autoComplete="new-password"
                        placeholder="Re-enter guest password"
                        value={aiConfirmPassword}
                        onChange={(e) => setAiConfirmPassword(e.target.value)}
                        maxLength={128}
                        required
                      />
                    </div>
                  )}
                </div>
              )}
                </div>
              )}
            </div>
          )}

          {/* STEP 4: CPU and Memory */}
          {step === 4 && (
            <div className="space-y-5">
              <div className="grid grid-cols-3 gap-3 p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs">
                <div>
                  <span className="text-slate-500 block">Host Logical CPUs</span>
                  <span className="font-semibold text-slate-900">
                    {hostInfo.cpu_count} cores (max {hostInfo.max_safe_cpus} safe)
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Available Host RAM</span>
                  <span className="font-semibold text-slate-900">
                    {hostInfo.available_memory_mb} MB / {hostInfo.total_memory_mb} MB
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Max Safe VM RAM</span>
                  <span className="font-semibold text-slate-900">
                    {hostInfo.max_safe_memory_mb} MB
                  </span>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-sm font-medium text-slate-700">
                    Virtual CPUs (vCPU)
                  </label>
                  <span className="text-sm font-semibold text-blue-600">
                    {cpus} vCPU{cpus > 1 ? "s" : ""}
                  </span>
                </div>
                <input
                  type="range"
                  min={1}
                  max={hostInfo.max_safe_cpus}
                  value={cpus}
                  onChange={(e) => setCpus(Number(e.target.value))}
                  className="w-full accent-blue-600"
                />
                <div className="flex justify-between text-[11px] text-slate-500 mt-1">
                  <span>1</span>
                  <span>Max Safe: {hostInfo.max_safe_cpus}</span>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-sm font-medium text-slate-700">
                    Memory Allocation (MB)
                  </label>
                  <span className="text-sm font-semibold text-blue-600">
                    {memoryMb} MB ({(memoryMb / 1024).toFixed(2)} GB)
                  </span>
                </div>
                <div className="flex flex-wrap gap-2 mb-2">
                  {[512, 1024, 2048, 4096, 8192]
                    .filter((preset) => preset <= hostInfo.max_safe_memory_mb)
                    .map((preset) => (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => setMemoryMb(preset)}
                        className={`px-2.5 py-1 rounded text-xs font-medium border ${
                          memoryMb === preset
                            ? "bg-blue-600 text-white border-blue-600"
                            : "bg-white text-slate-700 border-slate-300 hover:bg-slate-50"
                        }`}
                      >
                        {preset >= 1024 ? `${preset / 1024} GB` : `${preset} MB`}
                      </button>
                    ))}
                </div>
                <Input
                  type="number"
                  min={128}
                  max={hostInfo.max_safe_memory_mb}
                  step={4}
                  value={memoryMb}
                  onChange={(e) => setMemoryMb(Number(e.target.value))}
                  helperText={`Must be a multiple of 4 MB (128 – ${hostInfo.max_safe_memory_mb} MB).`}
                />
              </div>
            </div>
          )}

          {/* STEP 5: Virtual Disk */}
          {step === 5 && (
            <div className="space-y-4">
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700 space-y-1">
                <div className="font-medium text-slate-900">
                  Growable Sparse VMDK Format (-t 0)
                </div>
                <div>
                  Disk space is allocated dynamically as data is written inside the
                  guest OS, rather than pre-allocating the full capacity immediately.
                </div>
                <div className="pt-1 font-medium text-slate-800">
                  Available space on selected drive:{" "}
                  {(selectedStorageInfo?.free_gb ?? hostInfo.free_storage_gb).toFixed(1)} GB
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                {[10, 20, 40, 60, 100]
                  .filter((preset) => preset <= maxDiskGb)
                  .map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setDiskGb(preset)}
                      className={`px-3 py-1.5 rounded text-xs font-medium border ${
                        diskGb === preset
                          ? "bg-blue-600 text-white border-blue-600"
                          : "bg-white text-slate-700 border-slate-300 hover:bg-slate-50"
                      }`}
                    >
                      {preset} GB
                    </button>
                  ))}
              </div>

              <Input
                label="Virtual Disk Capacity (GB)"
                type="number"
                min={minDiskGb}
                max={maxDiskGb}
                value={diskGb}
                onChange={(e) => setDiskGb(Number(e.target.value))}
                helperText={
                  creationMethod === "golden_image" && selectedGoldenImage
                    ? `Minimum ${minDiskGb} GB (Golden Image virtual disk size) up to ${maxDiskGb} GB.`
                    : `Allowed range: 1 GB – ${maxDiskGb} GB (SCSI LSI Logic controller).`
                }
              />
            </div>
          )}

          {/* STEP 6: Network */}
          {step === 6 && (
            <div className="space-y-3">
              {[
                {
                  id: "nat" as NetworkMode,
                  title: "NAT (Network Address Translation)",
                  desc: "Shares the host machine's IP address. Recommended for general internet access and isolated local labs.",
                },
                {
                  id: "bridged" as NetworkMode,
                  title: "Bridged Networking",
                  desc: "Connects directly to your physical LAN/Wi-Fi network and obtains its own IP address from your router.",
                },
                {
                  id: "hostonly" as NetworkMode,
                  title: "Host-Only Networking",
                  desc: "Creates an isolated private network accessible only between the host PC and other host-only VMs.",
                },
              ].map((opt) => (
                <label
                  key={opt.id}
                  className={`flex items-start gap-3 p-3.5 rounded-lg border cursor-pointer transition-colors ${
                    networkMode === opt.id
                      ? "border-blue-500 bg-blue-50/60"
                      : "border-slate-200 hover:bg-slate-50"
                  }`}
                >
                  <input
                    type="radio"
                    name="network_mode"
                    checked={networkMode === opt.id}
                    onChange={() => setNetworkMode(opt.id)}
                    className="mt-0.5 text-blue-600 focus:ring-blue-500"
                  />
                  <div>
                    <div className="text-sm font-medium text-slate-900">
                      {opt.title}
                    </div>
                    <div className="text-xs text-slate-600 mt-0.5">
                      {opt.desc}
                    </div>
                  </div>
                </label>
              ))}
            </div>
          )}

          {/* STEP 7: Review and Provision */}
          {step === 7 && (
            <div className="space-y-4">
              <div className="rounded-lg border border-slate-200 divide-y divide-slate-200 text-sm">
                <div className="flex justify-between px-4 py-2.5">
                  <span className="text-slate-500">VM Name</span>
                  <span className="font-medium text-slate-900">{name.trim()}</span>
                </div>
                {description.trim() && (
                  <div className="flex justify-between px-4 py-2.5 gap-4">
                    <span className="text-slate-500 shrink-0">Description</span>
                    <span className="text-slate-800 text-right truncate">
                      {description.trim()}
                    </span>
                  </div>
                )}
                <div className="flex justify-between px-4 py-2.5 gap-4">
                  <span className="text-slate-500 shrink-0">Storage Directory</span>
                  <span className="font-mono text-xs text-slate-800 text-right truncate">
                    {storageDirectory}
                  </span>
                </div>
                <div className="flex justify-between px-4 py-2.5">
                  <span className="text-slate-500">Guest OS</span>
                  <span className="font-medium text-slate-900">
                    {selectedOsInfo?.label || guestOs}{" "}
                    <span className="font-mono text-xs text-slate-500">
                      ({guestOs})
                    </span>
                  </span>
                </div>
                <div className="flex justify-between px-4 py-2.5 gap-4">
                  <span className="text-slate-500 shrink-0">Creation Method</span>
                  <span className="font-medium text-slate-900 text-right">
                    {creationMethod === "golden_image"
                      ? "Golden Image (AMI-style Clone)"
                      : "ISO Installation"}
                  </span>
                </div>
                <div className="flex justify-between px-4 py-2.5 gap-4">
                  <span className="text-slate-500 shrink-0">
                    {creationMethod === "golden_image" ? "Golden Image" : "Installation Media"}
                  </span>
                  <span className="text-slate-900 text-right truncate">
                    {creationMethod === "golden_image" && selectedGoldenImage
                      ? `${selectedGoldenImage.name} v${selectedGoldenImage.image_version} (${selectedGoldenImage.os_type} ${selectedGoldenImage.os_version})`
                      : selectedIsoInfo
                      ? selectedIsoInfo.filename
                      : "Install OS Later (Empty Drive)"}
                  </span>
                </div>
                <div className="flex justify-between px-4 py-2.5">
                  <span className="text-slate-500">Compute</span>
                  <span className="font-medium text-slate-900">
                    {cpus} vCPU, {memoryMb} MB RAM
                  </span>
                </div>
                <div className="flex justify-between px-4 py-2.5">
                  <span className="text-slate-500">Virtual Disk</span>
                  <span className="font-medium text-slate-900">
                    {diskGb} GB (Growable Sparse VMDK)
                  </span>
                </div>
                <div className="flex justify-between px-4 py-2.5">
                  <span className="text-slate-500">Network</span>
                  <span className="font-medium uppercase text-slate-900">
                    {networkMode}
                  </span>
                </div>
                {creationMethod === "golden_image" && (
                  <div className="flex justify-between px-4 py-2.5 gap-4">
                    <span className="text-slate-500 shrink-0">Cloud-Init Identity</span>
                    <span className="font-medium text-blue-700 text-right">
                      {ciUsername.trim()}@{ciHostname.trim().toLowerCase()} (
                      {ciSshPublicKey.trim()
                        ? "Custom SSH Key"
                        : ciAllowSshPassword
                        ? "Password SSH"
                        : "Auto Ephemeral Ed25519 Key"}
                      )
                    </span>
                  </div>
                )}
                {isAutoinstallActive && (
                  <div className="flex justify-between px-4 py-2.5 gap-4">
                    <span className="text-slate-500 shrink-0">Ubuntu Autoinstall</span>
                    <span className="font-medium text-blue-700 text-right">
                      Enabled ({aiUsername.trim()}@{aiHostname.trim().toLowerCase()})
                    </span>
                  </div>
                )}
              </div>

              <label className="flex items-center gap-2.5 p-3 rounded-lg border border-slate-200 bg-slate-50 cursor-pointer">
                <input
                  type="checkbox"
                  checked={startAfterCreation}
                  onChange={(e) => setStartAfterCreation(e.target.checked)}
                  disabled={isProvisioning}
                  className="rounded text-blue-600 focus:ring-blue-500"
                />
                <span className="text-sm font-medium text-slate-800">
                  Start virtual machine immediately after creation
                </span>
              </label>

              {isProvisioning && (
                <div className="flex items-center gap-2.5 p-3 rounded-lg bg-blue-50 border border-blue-200 text-xs text-blue-800">
                  <Loader2 className="w-4 h-4 animate-spin shrink-0" />
                  <span>
                    {creationMethod === "golden_image"
                      ? "Cloning Golden Image VMDK, generating NoCloud seed ISO, and registering VM..."
                      : "Creating sparse virtual disk, generating VMX configuration, and registering VM..."}
                  </span>
                </div>
              )}

              {!isProvisioning &&
                creationMethod === "iso" &&
                !selectedIsoInfo &&
                startAfterCreation && (
                <div className="flex items-start gap-2 p-2.5 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-800">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>
                    No ISO is attached. The VM will power on without bootable
                    installation media.
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
