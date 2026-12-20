import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PromptShield — LLM Security Firewall & OWASP Red-Team Gateway",
  description:
    "Multi-stage AI security firewall with ML prompt-injection detection, Base64/zero-width de-obfuscation, canary tokens, and DLP.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
