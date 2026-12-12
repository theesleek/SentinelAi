import React, { useEffect, useState } from 'react';
import { Activity, BriefcaseBusiness, Clock3, FilePlus2, Save, ShieldAlert } from 'lucide-react';
import { incidentsAPI } from '../services/api';

const statuses = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'CLOSED'];

export const IncidentsView = () => {
  const [incidents, setIncidents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [status, setStatus] = useState('');
  const [saving, setSaving] = useState(false);

  const loadIncidents = async () => {
    setLoading(true);
    setError('');
    try {
      const response = await incidentsAPI.list();
      const items = response.data?.incidents || [];
      setIncidents(items);
      setSelected((current) => items.find((item) => item.incident_id === current?.incident_id) || items[0] || null);
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not load incidents.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadIncidents(); }, []);

  const selectIncident = async (incidentId) => {
    try {
      const response = await incidentsAPI.get(incidentId);
      setSelected(response.data?.incident || null);
      setStatus(response.data?.incident?.status || '');
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not load the incident.');
    }
  };

  const saveChanges = async () => {
    if (!selected || (!status && !note.trim())) return;
    setSaving(true);
    setError('');
    try {
      let current = selected;
      if (status && status !== selected.status) {
        const response = await incidentsAPI.update(selected.incident_id, { status, reason: 'Updated in incident workspace' });
        current = response.data.incident;
      }
      if (note.trim()) {
        const response = await incidentsAPI.addTimeline(selected.incident_id, {
          event_type: 'ANALYST_NOTE',
          description: note.trim(),
        });
        current = response.data.incident;
      }
      setSelected(current);
      setNote('');
      await loadIncidents();
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not update the incident.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="max-w-[1400px] mx-auto space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-3"><BriefcaseBusiness className="text-primary" /> Incident Workspace</h1>
          <p className="mt-2 text-sm text-foreground/60">Persisted cases with linked alerts, events, evidence, timeline, and audit history.</p>
        </div>
        <button type="button" onClick={loadIncidents} className="rounded border border-border px-3 py-2 text-xs font-mono uppercase tracking-widest hover:border-primary/50">Refresh</button>
      </header>

      {error && <div className="rounded border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">{error}</div>}

      <div className="grid min-h-[600px] grid-cols-1 gap-6 lg:grid-cols-[360px_1fr]">
        <section className="rounded-2xl border border-border/50 bg-surface/70 p-4">
          <div className="mb-4 flex items-center justify-between"><span className="text-xs font-mono uppercase tracking-widest text-foreground/60">Cases</span><span className="text-xs text-foreground/50">{incidents.length}</span></div>
          {loading ? <Activity className="mx-auto mt-16 animate-pulse text-primary" /> : incidents.length === 0 ? (
            <div className="mt-16 text-center text-xs font-mono uppercase tracking-widest text-foreground/50"><FilePlus2 className="mx-auto mb-3" />No incidents yet</div>
          ) : incidents.map((incident) => (
            <button type="button" key={incident.incident_id} onClick={() => selectIncident(incident.incident_id)} className={`mb-2 w-full rounded-xl border p-4 text-left ${selected?.incident_id === incident.incident_id ? 'border-primary/50 bg-primary/10' : 'border-border/40 hover:bg-white/5'}`}>
              <div className="flex items-start justify-between gap-3"><span className="font-semibold text-foreground line-clamp-2">{incident.title}</span><span className="text-[10px] font-mono text-warning">{incident.severity}</span></div>
              <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-foreground/50"><span>{incident.incident_id}</span><span>{incident.status}</span></div>
            </button>
          ))}
        </section>

        <section className="rounded-2xl border border-border/50 bg-surface/70 p-6">
          {!selected ? <div className="flex h-full min-h-[520px] flex-col items-center justify-center text-center text-foreground/50"><ShieldAlert className="mb-4 h-12 w-12" /><p className="font-mono text-xs uppercase tracking-widest">Select an incident to investigate</p><p className="mt-2 max-w-md text-sm">Create a case from the alert workspace after correlation produces evidence.</p></div> : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border/40 pb-5"><div><div className="text-[10px] font-mono uppercase tracking-widest text-foreground/50">{selected.incident_id}</div><h2 className="mt-2 text-2xl font-bold">{selected.title}</h2><p className="mt-2 text-sm text-foreground/70">{selected.description || 'No description provided.'}</p></div><div className="text-right"><div className="text-3xl font-bold text-warning">{selected.risk_score.toFixed(0)}</div><div className="text-[10px] font-mono uppercase tracking-widest text-foreground/50">Risk score</div></div></div>
              <div className="grid grid-cols-2 gap-3 py-5 md:grid-cols-4"><div className="rounded border border-border/40 p-3"><div className="text-[10px] text-foreground/50">Status</div><div className="mt-1 font-mono text-sm">{selected.status}</div></div><div className="rounded border border-border/40 p-3"><div className="text-[10px] text-foreground/50">Severity</div><div className="mt-1 font-mono text-sm">{selected.severity}</div></div><div className="rounded border border-border/40 p-3"><div className="text-[10px] text-foreground/50">Alerts</div><div className="mt-1 font-mono text-sm">{selected.alert_ids.length}</div></div><div className="rounded border border-border/40 p-3"><div className="text-[10px] text-foreground/50">Events</div><div className="mt-1 font-mono text-sm">{selected.event_ids.length}</div></div></div>
              <div className="grid gap-6 xl:grid-cols-2">
                <div><h3 className="mb-3 text-xs font-mono uppercase tracking-widest text-foreground/60">Evidence</h3><div className="space-y-2">{selected.evidence.map((item) => <div key={item.evidence_id} className="rounded border border-border/30 bg-black/10 p-3 text-xs"><div className="font-mono text-primary">{item.evidence_type} · {item.record_id}</div><div className="mt-1 text-foreground/70">{item.summary || 'No summary'}</div></div>)}</div></div>
                <div><h3 className="mb-3 flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-foreground/60"><Clock3 className="h-3.5 w-3.5" /> Timeline</h3><div className="space-y-2">{selected.timeline.map((item) => <div key={item.timeline_id} className="rounded border border-border/30 p-3 text-xs"><div className="font-mono text-foreground/50">{item.event_type} · {new Date(item.timestamp).toLocaleString()}</div><div className="mt-1 text-foreground/80">{item.description}</div></div>)}</div></div>
              </div>
              <div className="mt-6 rounded-xl border border-primary/20 bg-primary/5 p-4"><div className="mb-3 text-xs font-mono uppercase tracking-widest text-primary">Analyst update</div><div className="flex flex-col gap-3 md:flex-row"><select value={status || selected.status} onChange={(event) => setStatus(event.target.value)} className="rounded border border-border/50 bg-surface px-3 py-2 text-sm"><option value="">Keep status</option>{statuses.map((item) => <option key={item} value={item}>{item}</option>)}</select><input value={note} onChange={(event) => setNote(event.target.value)} placeholder="Add a timeline note" className="flex-1 rounded border border-border/50 bg-surface px-3 py-2 text-sm" /><button type="button" onClick={saveChanges} disabled={saving} className="inline-flex items-center justify-center gap-2 rounded bg-primary/20 px-4 py-2 text-xs font-mono uppercase tracking-widest text-primary disabled:opacity-50"><Save className="h-3.5 w-3.5" />{saving ? 'Saving' : 'Save'}</button></div></div>
              <div className="mt-6 text-[10px] font-mono uppercase tracking-widest text-foreground/45">Audit entries: {selected.audit_history.length} · Owner: {selected.owner || 'Unassigned'}</div>
            </>
          )}
        </section>
      </div>
    </div>
  );
};
