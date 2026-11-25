import { BookOpen, LayoutDashboard, RotateCcw, Server, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import { useToast } from "./components/ui";
import { api, getPersona, PERSONAS, setPersona } from "./lib/api";
import type { Overview } from "./lib/types";
import KnowledgePage from "./pages/Knowledge";
import OverviewPage from "./pages/Overview";
import RemediationPage from "./pages/Remediation";
import ServerDetail from "./pages/ServerDetail";
import ServersPage from "./pages/Servers";

export default function App() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [persona, setP] = useState(getPersona());
  const [epoch, setEpoch] = useState(0);
  const toast = useToast();

  useEffect(() => {
    api.overview().then(setOverview).catch(() => setOverview(null));
  }, [epoch]);

  // Keep nav counts current: refresh on in-app changes and periodically for other users' actions.
  useEffect(() => {
    const refresh = () => api.overview().then(setOverview).catch(() => {});
    const t = window.setInterval(refresh, 15000);
    window.addEventListener("ma:changed", refresh);
    return () => {
      window.clearInterval(t);
      window.removeEventListener("ma:changed", refresh);
    };
  }, []);

  const switchPersona = (user: string) => {
    const p = PERSONAS.find((x) => x.user === user)!;
    setPersona(p);
    setP(p);
    setEpoch((e) => e + 1);
  };

  const reset = async () => {
    if (!window.confirm("Reset the demo data to the initial simulated estate?")) return;
    await api.resetDemo();
    toast({ text: "Demo data reset" });
    setEpoch((e) => e + 1);
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={16} />
          </div>
          <div>
            Migration Assurance
            <small>Windows Server → AWS</small>
          </div>
        </div>
        <nav className="nav">
          <NavLink to="/" end>
            <LayoutDashboard size={16} /> Overview
          </NavLink>
          <NavLink to="/servers">
            <Server size={16} /> Servers
          </NavLink>
          <NavLink to="/remediation">
            <ShieldCheck size={16} /> Remediation
            {overview && overview.pending_approvals > 0 && <span className="count">{overview.pending_approvals}</span>}
          </NavLink>
          <NavLink to="/knowledge">
            <BookOpen size={16} /> Knowledge base
          </NavLink>
        </nav>
        {overview && (
          <div className="sidebar-foot">
            <span>Mode: {overview.mode}</span>
            <span>AI: {overview.ai_provider}</span>
            <span>Agent: {overview.agent_provider}</span>
            <span>Knowledge: {overview.knowledge_backend}</span>
            <span>Executor: {overview.executor}</span>
          </div>
        )}
      </aside>
      <div className="main">
        <header className="topbar">
          <span className="faint">{overview?.mode === "local" ? "Local demo mode — simulated estate, no AWS calls" : "Connected to AWS"}</span>
          <div className="spacer" />
          {overview?.mode === "local" && (
            <>
              <select value={persona.user} onChange={(e) => switchPersona(e.target.value)} title="Demo persona">
                {PERSONAS.map((p) => (
                  <option key={p.user} value={p.user}>
                    {p.label}
                  </option>
                ))}
              </select>
              <button className="btn sm" onClick={reset} title="Reset demo data">
                <RotateCcw size={14} /> Reset
              </button>
            </>
          )}
        </header>
        <main className="content" key={epoch}>
          <Routes>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/servers" element={<ServersPage />} />
            <Route path="/servers/:id" element={<ServerDetail onChanged={() => window.dispatchEvent(new Event("ma:changed"))} />} />
            <Route path="/remediation" element={<RemediationPage />} />
            <Route path="/knowledge" element={<KnowledgePage />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
