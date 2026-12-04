export type TerminalKeyAction = "copy" | "paste" | "native-paste" | "passthrough";

/**
 * Classifies keyboard shortcuts for the xterm.js terminal viewport.
 * - Ctrl+C (with active selection) or Ctrl+Shift+C -> "copy"
 * - Ctrl+C (without selection) -> "passthrough" (sends SIGINT \x03)
 * - Ctrl+P -> "paste" (programmatic clipboard read + fallback prompt on HTTP)
 * - Ctrl+V / Ctrl+Shift+V -> "native-paste" (lets browser fire native paste event)
 */
export function classifyTerminalKeyShortcut(
  event: Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "shiftKey" | "altKey">,
  hasSelection: boolean
): TerminalKeyAction {
  const hasModifier = event.ctrlKey || event.metaKey;
  if (!hasModifier || event.altKey) {
    return "passthrough";
  }

  const key = event.key.toLowerCase();

  if (key === "c") {
    if (event.shiftKey || hasSelection) {
      return "copy";
    }
    return "passthrough";
  }

  if (key === "p" && !event.shiftKey) {
    return "paste";
  }

  if (key === "v") {
    return "native-paste";
  }

  return "passthrough";
}

/**
 * Copies text to the system clipboard using the async Clipboard API
 * with an execCommand fallback for non-HTTPS LAN origins.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;

  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback
    }
  }

  if (typeof document !== "undefined") {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.left = "-9999px";
    textarea.style.top = "-9999px";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    try {
      const ok = document.execCommand("copy");
      return ok;
    } catch {
      return false;
    } finally {
      document.body.removeChild(textarea);
    }
  }

  return false;
}

/**
 * Reads plain text from the system clipboard.
 * Returns null if the Clipboard API is unavailable (e.g. non-HTTPS HTTP origin) or blocked.
 */
export async function readTextFromClipboard(): Promise<string | null> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.readText) {
    try {
      return await navigator.clipboard.readText();
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Opens a VM terminal in a new browser tab.
 * Using "_blank" without window features opens a standard browser tab every time.
 */
export function openTerminalWindow(vmId: number): Window | null {
  if (typeof window === "undefined") return null;
  return window.open(`/vms/${vmId}/terminal`, "_blank");
}
