"use client";

import React, {
  useEffect,
  useRef,
  useImperativeHandle,
  forwardRef,
} from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import {
  classifyTerminalKeyShortcut,
  copyTextToClipboard,
  readTextFromClipboard,
} from "@/lib/terminalClipboard";

export interface XTermHandle {
  write: (data: Uint8Array | string) => void;
  paste: (text?: string) => Promise<boolean>;
  clear: () => void;
  focus: () => void;
  fit: () => void;
  getDimensions: () => { cols: number; rows: number };
}

export interface XTermInstanceProps {
  onInput: (data: string) => void;
  onResize: (cols: number, rows: number) => void;
  onPasteUnavailable?: () => void;
  className?: string;
}

export const XTermInstance = forwardRef<XTermHandle, XTermInstanceProps>(
  ({ onInput, onResize, onPasteUnavailable, className }, ref) => {
    const containerRef = useRef<HTMLDivElement>(null);
    const termRef = useRef<Terminal | null>(null);
    const fitAddonRef = useRef<FitAddon | null>(null);
    const onPasteUnavailableRef = useRef(onPasteUnavailable);
    onPasteUnavailableRef.current = onPasteUnavailable;

    useImperativeHandle(
      ref,
      () => ({
        write: (data: Uint8Array | string) => {
          if (termRef.current) {
            termRef.current.write(data);
          }
        },
        paste: async (text?: string) => {
          const payload = text ?? (await readTextFromClipboard());
          if (!payload || !termRef.current) {
            return false;
          }
          termRef.current.paste(payload);
          termRef.current.focus();
          return true;
        },
        clear: () => {
          if (termRef.current) {
            termRef.current.clear();
          }
        },
        focus: () => {
          if (termRef.current) {
            termRef.current.focus();
          }
        },
        fit: () => {
          if (fitAddonRef.current && containerRef.current) {
            try {
              fitAddonRef.current.fit();
            } catch {
              // Terminal might be hidden or detached
            }
          }
        },
        getDimensions: () => {
          if (termRef.current) {
            return { cols: termRef.current.cols, rows: termRef.current.rows };
          }
          return { cols: 80, rows: 24 };
        },
      }),
      []
    );

    useEffect(() => {
      if (!containerRef.current) return;

      const term = new Terminal({
        cursorBlink: true,
        fontSize: 13,
        lineHeight: 1.2,
        fontFamily:
          'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace',
        theme: {
          background: "#020617", // dark slate-950
          foreground: "#f8fafc", // slate-50
          cursor: "#38bdf8",     // sky-400
          selectionBackground: "rgba(56, 189, 248, 0.3)",
          black: "#0f172a",
          red: "#f43f5e",
          green: "#10b981",
          yellow: "#f59e0b",
          blue: "#3b82f6",
          magenta: "#d946ef",
          cyan: "#06b6d4",
          white: "#f8fafc",
          brightBlack: "#475569",
          brightRed: "#fb7185",
          brightGreen: "#34d399",
          brightYellow: "#fbbf24",
          brightBlue: "#60a5fa",
          brightMagenta: "#e879f9",
          brightCyan: "#22d3ee",
          brightWhite: "#ffffff",
        },
        convertEol: true,
        scrollback: 5000,
      });

      const fitAddon = new FitAddon();
      term.loadAddon(fitAddon);

      term.open(containerRef.current);
      termRef.current = term;
      fitAddonRef.current = fitAddon;

      term.attachCustomKeyEventHandler((event: KeyboardEvent) => {
        const action = classifyTerminalKeyShortcut(event, term.hasSelection());
        if (action === "copy") {
          if (event.type === "keydown") {
            const selected = term.getSelection();
            if (selected) {
              void copyTextToClipboard(selected);
            }
            event.preventDefault();
            event.stopPropagation();
          }
          return false;
        }
        if (action === "paste") {
          if (event.type === "keydown") {
            event.preventDefault();
            event.stopPropagation();
            void readTextFromClipboard().then((text) => {
              if (text === null) {
                onPasteUnavailableRef.current?.();
              } else if (text && termRef.current) {
                termRef.current.paste(text);
              }
            });
          }
          return false;
        }
        if (action === "native-paste") {
          // Return false without preventDefault so the browser fires a native paste event
          return false;
        }
        return true;
      });

      // Initial fit after DOM attachment
      requestAnimationFrame(() => {
        try {
          fitAddon.fit();
          onResize(term.cols, term.rows);
        } catch {
          // ignore transient layout calculation errors
        }
      });

      // Stream keyboard input to parent
      const dataSub = term.onData((data) => {
        onInput(data);
      });

      // Stream terminal dimension changes to parent
      const resizeSub = term.onResize(({ cols, rows }) => {
        onResize(cols, rows);
      });

      // Responsive viewport resizing via ResizeObserver
      let resizeObserver: ResizeObserver | null = null;
      if (typeof ResizeObserver !== "undefined" && containerRef.current) {
        resizeObserver = new ResizeObserver(() => {
          try {
            fitAddon.fit();
          } catch {
            // ignore layout errors
          }
        });
        resizeObserver.observe(containerRef.current);
      }

      const handleWindowResize = () => {
        try {
          fitAddon.fit();
        } catch {
          // ignore layout errors
        }
      };
      window.addEventListener("resize", handleWindowResize);

      return () => {
        window.removeEventListener("resize", handleWindowResize);
        if (resizeObserver) {
          resizeObserver.disconnect();
        }
        dataSub.dispose();
        resizeSub.dispose();
        term.dispose();
        termRef.current = null;
        fitAddonRef.current = null;
      };
    }, [onInput, onResize]);

    return (
      <div
        data-testid="xterm-viewport"
        ref={containerRef}
        className={`w-full h-full min-h-[380px] bg-slate-950 p-2 overflow-hidden ${className || ""}`}
      />
    );
  }
);

XTermInstance.displayName = "XTermInstance";

export default XTermInstance;
