import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        canvas: {
          DEFAULT: "#f8fafc", // slate-50: premium light grey main page canvas
          subtle: "#f1f5f9",  // slate-100: sidebar / header subtle grey background
          border: "#e2e8f0",  // slate-200: subtle borders
        },
        panel: {
          DEFAULT: "#ffffff", // clean white cards and surfaces
          muted: "#f8fafc",   // table headers, inner wells
          border: "#e2e8f0",  // border-slate-200
        },
        charcoal: {
          DEFAULT: "#0f172a", // slate-900: primary heading typography
          secondary: "#334155", // slate-700: secondary typography
          muted: "#64748b",   // slate-500: helper & metadata text
        },
        brand: {
          50: "#eff6ff",
          100: "#dbeafe",
          500: "#3b82f6",
          600: "#2563eb",     // restrained blue accent
          700: "#1d4ed8",
        },
      },
      fontFamily: {
        sans: [
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        mono: [
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Monaco",
          "Consolas",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};

export default config;
