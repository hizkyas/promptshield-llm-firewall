import Link from "next/link";
import { ArrowRight, BrainCircuit, EyeOff, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";

const CAPS = [
  {
    icon: ShieldAlert,
    title: "OWASP LLM01–LLM07 Firewall",
    desc: "Stops direct prompt overrides, delimiter spoofing, indirect RAG poisoning, SQL/tool abuse, and system prompt leaks.",
  },
  {
    icon: EyeOff,
    title: "De-Obfuscation & DLP Scrubber",
    desc: "Strips zero-width evasion characters, decodes Base64 attack payloads, and redacts API keys, SSNs, and emails.",
  },
  {
    icon: BrainCircuit,
    title: "ML Injection Classifier",
    desc: "Cross-validated TF-IDF + Logistic Regression / LinearSVC ensemble with real-time probability and trigger n-grams.",
  },
  {
    icon: Terminal,
    title: "Automated Red-Team Suite",
    desc: "Launch 10 OWASP LLM Top 10 probes in one click to benchmark detection rate, false positives, and security score.",
  },
];

export default function HomePage() {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-950/80 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-2 font-semibold">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500 text-slate-950">
              <ShieldCheck className="h-5 w-5" />
            </span>
            <span>PromptShield</span>
          </div>
          <Link
            href="/auth"
            className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Launch SOC Console
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-3xl text-center">
          <span className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-1 text-xs font-medium text-cyan-300">
            AI Security · Reverse-Proxy LLM Firewall
          </span>
          <h1 className="mt-5 text-4xl font-bold tracking-tight text-white sm:text-5xl">
            Defend LLM & RAG apps against prompt injection and data leaks
          </h1>
          <p className="mt-5 text-lg text-slate-400">
            PromptShield sits in front of your LLM endpoints—combining Base64/zero-width de-obfuscation,
            OWASP rules, a supervised ML classifier, canary-token leak detection, and inbound/outbound DLP.
          </p>
          <div className="mt-8 flex justify-center gap-3">
            <Link
              href="/auth"
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Open Live SOC Demo
              <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        </div>

        <div className="mt-16 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
          {CAPS.map(({ icon: Icon, title, desc }) => (
            <div key={title} className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
              <div className="mb-4 flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                <Icon className="h-5 w-5" />
              </div>
              <h2 className="text-base font-semibold text-white">{title}</h2>
              <p className="mt-2 text-sm text-slate-400">{desc}</p>
            </div>
          ))}
        </div>
      </main>
    </div>
  );
}
