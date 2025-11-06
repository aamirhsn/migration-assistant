import { BadgeCheck, Search } from "lucide-react";
import { useState } from "react";
import { ErrorBox, Loading } from "../components/ui";
import { api } from "../lib/api";
import { fmtDate, useAsync } from "../lib/hooks";
import type { KnowledgeHit } from "../lib/types";

export default function KnowledgePage() {
  const { data, error, loading } = useAsync(() => api.incidents());
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<KnowledgeHit[] | null>(null);
  const [searching, setSearching] = useState(false);

  const search = async (e: React.FormEvent) => {
    e.preventDefault();
    if (q.trim().length < 2) return;
    setSearching(true);
    try {
      setHits(await api.searchKnowledge(q));
    } finally {
      setSearching(false);
    }
  };

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  const incidents = data ?? [];

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Historical incidents &amp; resolutions</h1>
          <p>Confirmed root causes and the fixes that worked. Verified resolutions rank higher in AI troubleshooting.</p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <form className="card-body filters" onSubmit={search}>
          <div style={{ position: "relative", flex: 1, minWidth: 240 }}>
            <Search size={14} style={{ position: "absolute", left: 10, top: 10, color: "var(--text-3)" }} />
            <input style={{ paddingLeft: 30, width: "100%" }} placeholder="Describe a symptom, e.g. 'service logon failure after cutover' or 'KRB_AP_ERR_SKEW'" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <button className="btn primary" disabled={searching}>Search knowledge base</button>
          {hits && <button type="button" className="btn" onClick={() => setHits(null)}>Clear</button>}
        </form>
        {hits && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Score</th><th>Incident</th><th>Matched on</th><th>Resolution</th></tr></thead>
              <tbody>
                {hits.map((h) => (
                  <tr key={h.incident_id}>
                    <td className="num">{h.score.toFixed(2)}</td>
                    <td><b>{h.incident_id}</b> {h.title}</td>
                    <td><div className="chips">{h.matched_on.map((m) => <span className="chip" key={m}>{m}</span>)}</div></td>
                    <td className="muted">{h.resolution}</td>
                  </tr>
                ))}
                {!hits.length && <tr><td colSpan={4} className="empty">No similar incidents.</td></tr>}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="grid cols-2">
        {incidents.map((i) => (
          <div className="card" key={i.id}>
            <div className="card-head">
              <div>
                <h3>{i.title}</h3>
                <div className="sub">
                  {i.id} · {i.os_family ?? "Windows Server"} · {i.occurrences} occurrence{i.occurrences === 1 ? "" : "s"} · {fmtDate(i.created_at)}
                </div>
              </div>
              <div className="right">
                {i.verified ? (
                  <span className="badge ok plain"><BadgeCheck size={13} /> Verified</span>
                ) : (
                  <span className="badge plain">Unverified</span>
                )}
              </div>
            </div>
            <div className="card-body grid" style={{ gap: 10 }}>
              <div><b>Root cause.</b> <span className="muted">{i.root_cause}</span></div>
              <div><b>Resolution.</b> <span className="muted">{i.resolution}</span></div>
              <div className="chips">
                {i.event_ids.map((e) => <span className="chip" key={e}>event {e}</span>)}
                {i.finding_rules.map((r) => <span className="chip" key={r}>{r}</span>)}
                {i.runbook_ids.map((r) => <span className="chip kb" key={r}>{r}</span>)}
              </div>
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
