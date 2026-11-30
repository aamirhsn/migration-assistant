import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";
import { createContext, ReactNode, useCallback, useContext, useState } from "react";
import { label } from "../lib/hooks";
import type { Finding, Severity } from "../lib/types";

export function Loading({ text = "Loading…" }: { text?: string }) {
  return (
    <div className="loading">
      <div className="spinner" /> {text}
    </div>
  );
}

export function ErrorBox({ error }: { error: Error | null }) {
  if (!error) return null;
  return <div className="error-box">{error.message}</div>;
}

const TONE: Record<string, string> = {
  healthy: "ok",
  ready: "ok",
  validated: "ok",
  succeeded: "ok",
  pass: "ok",
  ready_with_remediation: "accent",
  degraded: "warn",
  at_risk: "warn",
  pending_approval: "warn",
  approved: "accent",
  executing: "accent",
  remediation: "warn",
  warn: "warn",
  failed: "bad",
  blocked: "bad",
  rejected: "bad",
  fail: "bad",
};

export function StatusBadge({ value }: { value?: string | null }) {
  if (!value) return <span className="faint">—</span>;
  return <span className={`badge ${TONE[value] ?? ""}`}>{label(value)}</span>;
}

export function SevBadge({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{severity}</span>;
}

export function scoreColor(score: number) {
  if (score >= 85) return "var(--ok)";
  if (score >= 60) return "var(--accent)";
  if (score >= 40) return "var(--warn)";
  return "var(--bad)";
}

export function ScoreBar({ score }: { score?: number | null }) {
  if (score === null || score === undefined) return <span className="faint">—</span>;
  return (
    <div className="score">
      <b style={{ width: 28, fontVariantNumeric: "tabular-nums" }}>{score}</b>
      <div className="bar">
        <span style={{ width: `${score}%`, background: scoreColor(score) }} />
      </div>
    </div>
  );
}

export function ScoreRing({ score, caption }: { score: number; caption: string }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <div className="ring">
      <svg width="120" height="120">
        <circle cx="60" cy="60" r={r} stroke="var(--surface-2)" strokeWidth="10" fill="none" />
        <circle cx="60" cy="60" r={r} stroke={scoreColor(score)} strokeWidth="10" fill="none" strokeDasharray={`${(score / 100) * c} ${c}`} strokeLinecap="round" />
      </svg>
      <div className="center">
        <div>
          <b>{score}</b>
          <div className="faint">{caption}</div>
        </div>
      </div>
    </div>
  );
}

export function ConfidenceBar({ value }: { value: number }) {
  const pct = Math.round(value * 100);
  const color = value >= 0.7 ? "var(--ok)" : value >= 0.45 ? "var(--accent)" : "var(--text-3)";
  return (
    <div className="score" title="Confidence after evidence validation">
      <b style={{ width: 38, fontVariantNumeric: "tabular-nums" }}>{pct}%</b>
      <div className="bar">
        <span style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}

export function CheckIcon({ state }: { state: string }) {
  if (state === "pass") return <CheckCircle2 size={16} />;
  if (state === "warn") return <AlertTriangle size={16} />;
  return <XCircle size={16} />;
}

export function Callout({ tone = "", children }: { tone?: "" | "warn" | "bad"; children: ReactNode }) {
  return (
    <div className={`callout ${tone}`}>
      {tone ? <AlertTriangle size={16} /> : <Info size={16} />}
      <div>{children}</div>
    </div>
  );
}

export function FindingList({ findings, empty = "No findings." }: { findings: Finding[]; empty?: string }) {
  if (!findings.length) return <div className="empty">{empty}</div>;
  return (
    <div>
      {findings.map((f, i) => (
        <div className="finding" key={`${f.rule_id}-${i}`}>
          <div className="row">
            <SevBadge severity={f.severity} />
            <span className="title">{f.title}</span>
            <span className="faint mono">{f.rule_id}</span>
            {f.score_impact > 0 && <span className="faint" style={{ marginLeft: "auto" }}>−{f.score_impact} pts</span>}
          </div>
          {f.detail && <p>{f.detail}</p>}
          <p className="rec">
            <b>Recommendation:</b> {f.recommendation}
          </p>
          {(f.evidence.length > 0 || f.runbook_ids.length > 0) && (
            <div className="chips">
              {f.evidence.slice(0, 8).map((e) => (
                <span key={e.ref} className="chip" title={`${e.path}\nobserved: ${JSON.stringify(e.observed)}\nexpected: ${JSON.stringify(e.expected)}`}>
                  {e.ref}
                </span>
              ))}
              {f.runbook_ids.map((r) => (
                <span key={r} className="chip kb">
                  {r}
                </span>
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

// --- Toasts ----------------------------------------------------------------------------

type Toast = { text: string; tone?: "bad" };
const ToastCtx = createContext<(t: Toast) => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toast, setToast] = useState<Toast | null>(null);
  const show = useCallback((t: Toast) => {
    setToast(t);
    window.setTimeout(() => setToast(null), 4000);
  }, []);
  return (
    <ToastCtx.Provider value={show}>
      {children}
      {toast && <div className={`toast ${toast.tone ?? ""}`}>{toast.text}</div>}
    </ToastCtx.Provider>
  );
}

export const useToast = () => useContext(ToastCtx);
