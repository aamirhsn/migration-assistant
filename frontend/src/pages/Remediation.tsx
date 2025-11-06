import { useState } from "react";
import { RemediationCard } from "../components/remediation";
import { Callout, ErrorBox, Loading } from "../components/ui";
import { api, getPersona } from "../lib/api";
import { useAsync } from "../lib/hooks";
import type { RemediationRequest } from "../lib/types";

const FILTERS = [
  { id: "open", label: "Needs action", match: (r: RemediationRequest) => r.status === "pending_approval" || r.status === "approved" || r.status === "executing" },
  { id: "done", label: "History", match: (r: RemediationRequest) => ["succeeded", "failed", "rejected"].includes(r.status) },
  { id: "all", label: "All", match: () => true },
];

export default function RemediationPage() {
  const { data, error, loading, setData } = useAsync(() => api.remediations());
  const [filter, setFilter] = useState("open");
  // Requests acted on in this view stay visible so their output and validation can be read.
  const [touched, setTouched] = useState<Set<string>>(new Set());
  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  const items = data ?? [];
  const f = FILTERS.find((x) => x.id === filter)!;
  const shown = items.filter((r) => f.match(r) || (filter === "open" && touched.has(r.id)));
  const update = (r: RemediationRequest) => {
    setTouched(new Set(touched).add(r.id));
    setData(items.map((x) => (x.id === r.id ? r : x)));
    window.dispatchEvent(new Event("ma:changed"));
  };
  const persona = getPersona();

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Remediation approvals &amp; execution</h1>
          <p>Approved runbooks only. Every request is policy-validated, approved by a second person, executed through AWS Systems Manager and re-validated.</p>
        </div>
      </div>
      {!persona.roles.includes("assurance-approvers") && (
        <div style={{ marginBottom: 16 }}>
          <Callout>You are signed in as {persona.user}, who can request but not approve or execute. Switch persona in the top bar to act as the approver.</Callout>
        </div>
      )}
      <div className="tabs">
        {FILTERS.map((x) => (
          <button key={x.id} className={filter === x.id ? "active" : ""} onClick={() => setFilter(x.id)}>
            {x.label}
            <span className="n">{items.filter(x.match).length}</span>
          </button>
        ))}
      </div>
      <div className="grid">
        {shown.map((r) => (
          <RemediationCard key={r.id} req={r} onChange={update} showServer />
        ))}
        {!shown.length && <div className="card empty">Nothing here. Remediation requests are created from AI troubleshooting recommendations on a server.</div>}
      </div>
    </>
  );
}
