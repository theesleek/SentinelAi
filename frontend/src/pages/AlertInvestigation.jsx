import React, { useEffect, useState } from 'react';
import { alertsAPI, incidentsAPI, responseAPI } from '../services/api';
import { AlertOctagon, Activity, Hash, Clock, ShieldAlert, ChevronRight, User, Terminal, Server, Zap, Play, CheckCircle2, Shield, XCircle } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

const SOARPanel = ({ alertId }) => {
  const [actions, setActions] = useState([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (alertId) loadActions();
  }, [alertId]);

  const loadActions = async () => {
    try {
      const res = await responseAPI.getActions(alertId);
      setActions(Array.isArray(res.data) ? res.data : (res.data?.actions || []));
    } catch (err) {
      console.error(err);
    }
  };

  const handleRecommend = async () => {
    setLoading(true);
    try {
      await responseAPI.recommend(alertId);
      await loadActions();
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateStatus = async (actionId, status) => {
    try {
      await responseAPI.updateStatus(actionId, status, `Manually marked as ${status}`);
      await loadActions();
    } catch (err) {
      console.error(err);
    }
  };

  const handleSimulate = async (actionId) => {
    try {
      await responseAPI.simulate(actionId);
      await loadActions();
    } catch (err) {
      console.error(err);
    }
  };

  const getStatusStyle = (status) => {
    switch (status) {
      case 'RECOMMENDED': return 'text-primary bg-primary/10 border-primary/30';
      case 'APPROVED': return 'text-green-500 bg-green-500/10 border-green-500/30';
      case 'SIMULATED': return 'text-purple-400 bg-purple-400/10 border-purple-400/30';
      case 'REJECTED': return 'text-foreground/70 bg-gray-500/10 border-gray-500/30';
      default: return 'text-foreground/70 bg-gray-500/10 border-gray-500/30';
    }
  };

  return (
    <div className="mt-8 border-t border-white/5 pt-8">
      <div className="flex items-center justify-between mb-6">
        <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest flex items-center gap-2">
          <Terminal className="w-4 h-4" /> SOAR Simulation
        </h3>
        <button 
          onClick={handleRecommend}
          disabled={loading}
          className="px-4 py-1.5 bg-primary/10 text-primary border border-primary/30 rounded-md hover:bg-primary/20 text-xs font-mono tracking-widest uppercase disabled:opacity-50 transition-colors"
        >
          {loading ? 'Generating...' : 'Generate Plan'}
        </button>
      </div>

      <div className="space-y-4">
        {actions.length === 0 ? (
          <div className="text-center p-6 border border-white/5 rounded-xl bg-black/20 text-foreground/60 font-mono text-xs uppercase tracking-widest">
            No response actions available
          </div>
        ) : (
          actions.map((act) => (
            <div key={act.action_id} className="p-5 border border-border/50 rounded-xl bg-surface/50">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <Shield className="w-5 h-5 text-foreground/70" />
                  <div>
                    <h4 className="font-bold text-foreground tracking-wide">{act.action_type}</h4>
                    <p className="text-xs text-foreground/70 font-mono mt-1">Target: {act.target_entity}</p>
                  </div>
                </div>
                <div className={`px-3 py-1 rounded text-[10px] font-mono tracking-widest uppercase border ${getStatusStyle(act.status)}`}>
                  {act.status}
                </div>
              </div>

              <div className="text-sm text-foreground/80 font-light mb-6 p-3 bg-black/30 rounded-lg border border-white/5">
                {act.reason}
              </div>

              {/* Status Timeline */}
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-4 text-xs font-mono">
                  <div className={`flex items-center gap-1 ${act.status === 'RECOMMENDED' ? 'text-primary' : act.status === 'APPROVED' || act.status === 'SIMULATED' ? 'text-green-500' : 'text-foreground/60'}`}>
                    <div className="w-2 h-2 rounded-full bg-current"></div>
                    RECOMMENDED
                  </div>
                  <div className="w-4 h-[1px] bg-white/10"></div>
                  <div className={`flex items-center gap-1 ${act.status === 'APPROVED' ? 'text-green-500' : act.status === 'SIMULATED' ? 'text-purple-400' : 'text-foreground/50'}`}>
                    <div className="w-2 h-2 rounded-full bg-current"></div>
                    APPROVED
                  </div>
                  <div className="w-4 h-[1px] bg-white/10"></div>
                  <div className={`flex items-center gap-1 ${act.status === 'SIMULATED' ? 'text-purple-400' : 'text-foreground/50'}`}>
                    <div className="w-2 h-2 rounded-full bg-current"></div>
                    SIMULATED
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  {act.status === 'RECOMMENDED' && (
                    <>
                      <button onClick={() => handleUpdateStatus(act.action_id, 'REJECTED')} className="p-2 text-foreground/70 hover:text-destructive hover:bg-destructive/10 rounded transition-colors"><XCircle className="w-4 h-4" /></button>
                      <button onClick={() => handleUpdateStatus(act.action_id, 'APPROVED')} className="p-2 text-foreground/70 hover:text-green-500 hover:bg-green-500/10 rounded transition-colors"><CheckCircle2 className="w-4 h-4" /></button>
                    </>
                  )}
                  {act.status === 'APPROVED' && (
                    <button onClick={() => handleSimulate(act.action_id)} className="flex items-center gap-2 px-4 py-1.5 bg-purple-500/10 text-purple-400 border border-purple-500/30 rounded text-xs font-mono tracking-widest hover:bg-purple-500/20 transition-colors uppercase">
                      <Play className="w-3 h-3" /> Execute (Sim)
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

export const AlertInvestigation = () => {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [creatingIncident, setCreatingIncident] = useState(false);
  const [incidentMessage, setIncidentMessage] = useState('');

  useEffect(() => {
    fetchAlerts();
  }, []);

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const res = await alertsAPI.getAlerts();
      setAlerts(res.data?.alerts || (Array.isArray(res.data) ? res.data : []));
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const createIncident = async () => {
    if (!selectedAlert || creatingIncident) return;
    setCreatingIncident(true);
    setIncidentMessage('');
    try {
      const response = await incidentsAPI.create({
        title: `Investigation: ${selectedAlert.title}`,
        description: selectedAlert.description,
        severity: selectedAlert.severity,
        alert_ids: [selectedAlert.alert_id],
      });
      setIncidentMessage(`Created ${response.data.incident.incident_id}. Open Incidents to continue the investigation.`);
    } catch (err) {
      setIncidentMessage(err.response?.data?.detail || 'Could not create an incident.');
    } finally {
      setCreatingIncident(false);
    }
  };

  const getSeverityStyle = (sev) => {
    switch(sev) {
      case 'CRITICAL': return { color: 'text-destructive', border: 'border-destructive/40', bg: 'bg-destructive/5', glow: 'shadow-[0_0_15px_rgba(239,68,68,0.2)]' };
      case 'HIGH': return { color: 'text-warning', border: 'border-warning/40', bg: 'bg-warning/5', glow: 'shadow-[0_0_15px_rgba(245,158,11,0.15)]' };
      case 'MEDIUM': return { color: 'text-primary', border: 'border-primary/40', bg: 'bg-primary/5', glow: 'shadow-[0_0_15px_rgba(59,130,246,0.15)]' };
      default: return { color: 'text-green-500', border: 'border-green-500/40', bg: 'bg-green-500/5', glow: '' };
    }
  };

  return (
    <div className="h-[80vh] min-h-[600px] flex flex-col md:flex-row gap-6 relative max-w-[1400px] mx-auto">
      {/* Alert Inbox Panel */}
      <motion.div 
        initial={{ opacity: 0, x: -20 }}
        animate={{ opacity: 1, x: 0 }}
        className={`flex-1 flex flex-col bg-surface backdrop-blur-md rounded-2xl border border-border/50 overflow-hidden transition-all ${selectedAlert ? 'hidden md:flex md:w-1/3 md:flex-none' : 'flex'}`}
      >
        <div className="p-6 border-b border-border/50 bg-surface/50">
          <h2 className="text-sm font-mono tracking-widest text-foreground/70 uppercase flex items-center gap-2">
            <Zap className="w-4 h-4 text-primary" />
            Alert Inbox
          </h2>
        </div>
        <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar">
          {loading ? (
            <div className="flex justify-center items-center h-32">
              <Activity className="w-6 h-6 text-primary animate-pulse" />
            </div>
          ) : alerts.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-foreground/60 font-mono text-sm">
              <span>NO ACTIVE ALERTS</span>
            </div>
          ) : (
            alerts.map((alert, i) => {
              const styles = getSeverityStyle(alert.severity);
              const isSelected = selectedAlert?.alert_id === alert.alert_id;
              return (
                <motion.button 
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: i * 0.05 }}
                  key={alert.alert_id}
                  onClick={() => setSelectedAlert(alert)}
                  className={`w-full text-left p-4 rounded-xl border transition-all duration-300 relative overflow-hidden group
                    ${isSelected ? `bg-surface/80 ${styles.border} ${styles.glow}` : `border-border/40 hover:bg-white/5`}
                  `}
                >
                  <div className={`absolute left-0 top-0 bottom-0 w-1 ${isSelected ? styles.bg.replace('/5', '') : 'bg-transparent'}`}></div>
                  
                  <div className="flex justify-between items-start mb-2 pl-2">
                    <span className={`text-[10px] font-mono tracking-widest px-2 py-0.5 rounded-sm border ${styles.border} ${styles.color} ${styles.bg}`}>
                      {alert.severity}
                    </span>
                    <span className={`text-sm font-bold font-mono ${styles.color}`}>
                      {alert.risk_score.toFixed(0)}
                    </span>
                  </div>
                  <h3 className="text-foreground font-medium pl-2 mb-1 group-hover:text-primary transition-colors line-clamp-1">{alert.title}</h3>
                  <div className="flex items-center gap-2 text-xs text-foreground/60 pl-2 font-mono">
                    <User className="w-3 h-3" />
                    <span className="truncate">{alert.primary_entity_id}</span>
                  </div>
                </motion.button>
              );
            })
          )}
        </div>
      </motion.div>

      {/* Detail Panel */}
      <AnimatePresence mode="wait">
        {selectedAlert ? (
          <motion.div 
            key="detail"
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 20 }}
            className="flex-[2] flex flex-col bg-surface backdrop-blur-md rounded-2xl border border-border/50 overflow-hidden"
          >
            <div className="p-6 border-b border-border/50 bg-surface/50 flex items-center justify-between sticky top-0 z-10">
              <div className="flex items-center gap-4">
                <button onClick={() => setSelectedAlert(null)} className="md:hidden text-foreground/70 hover:text-foreground mr-2">
                  <ChevronRight className="w-6 h-6 rotate-180" />
                </button>
                <div className={`w-3 h-3 rounded-full ${getSeverityStyle(selectedAlert.severity).bg.replace('/5', '')} animate-pulse`}></div>
                <div>
                  <h2 className="text-xl font-bold text-foreground tracking-wide">{selectedAlert.title}</h2>
                  <div className="flex items-center gap-4 text-xs text-foreground/60 font-mono mt-1">
                    <span>{selectedAlert.alert_id}</span>
                    <span>{new Date(selectedAlert.created_at).toLocaleString()}</span>
                  </div>
                </div>
              </div>
              <div className="text-right hidden sm:block">
                <span className={`text-4xl font-bold tracking-tighter ${getSeverityStyle(selectedAlert.severity).color}`}>
                  {selectedAlert.risk_score.toFixed(0)}
                </span>
                <p className="text-[10px] text-foreground/60 uppercase tracking-widest font-mono">Risk Score</p>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-8 custom-scrollbar">
              <section>
                <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest mb-4">Description</h3>
                <p className="text-foreground/80 text-sm leading-relaxed bg-black/20 p-4 rounded-xl border border-white/5">{selectedAlert.description}</p>
              </section>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
                <section>
                  <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest mb-4 flex items-center gap-2"><User className="w-4 h-4"/> Entity Context</h3>
                  <div className="bg-black/20 p-4 rounded-xl border border-white/5 flex flex-col gap-2">
                    <div className="flex justify-between">
                      <span className="text-foreground/60 text-xs font-mono">Primary ID</span>
                      <span className="text-foreground text-sm font-mono">{selectedAlert.primary_entity_id}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-foreground/60 text-xs font-mono">Entity Type</span>
                      <span className="text-foreground text-sm font-mono capitalize">{selectedAlert.primary_entity_type}</span>
                    </div>
                  </div>
                </section>

                <section>
                  <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest mb-4 flex items-center gap-2"><Activity className="w-4 h-4"/> Status</h3>
                  <div className="bg-black/20 p-4 rounded-xl border border-white/5 flex flex-col gap-2">
                    <div className="flex justify-between items-center">
                      <span className="text-foreground/60 text-xs font-mono">State</span>
                      <span className="text-primary text-xs font-bold tracking-widest px-2 py-1 bg-primary/10 rounded">{selectedAlert.status}</span>
                    </div>
                    <div className="flex justify-between items-center">
                      <span className="text-foreground/60 text-xs font-mono">Related Events</span>
                      <span className="text-foreground text-sm font-mono">{selectedAlert.related_event_ids?.length || 0} items</span>
                    </div>
                  </div>
                </section>
              </div>

              <section className="rounded-xl border border-primary/20 bg-primary/5 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="text-xs font-mono text-primary uppercase tracking-widest">Case management</h3>
                    <p className="mt-1 text-xs text-foreground/60">Persist this alert and its related events as an auditable incident.</p>
                  </div>
                  <button type="button" onClick={createIncident} disabled={creatingIncident} className="rounded border border-primary/30 bg-primary/10 px-3 py-2 text-xs font-mono uppercase tracking-widest text-primary disabled:opacity-50">
                    {creatingIncident ? 'Creating...' : 'Create incident'}
                  </button>
                </div>
                {incidentMessage && <p className="mt-3 text-xs text-foreground/70">{incidentMessage}</p>}
              </section>

              {selectedAlert.risk_factors && selectedAlert.risk_factors.length > 0 && (
                <section>
                  <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest mb-4">Risk Factors</h3>
                  <div className="grid gap-3">
                    {selectedAlert.risk_factors.map((factor, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-surface/50 border border-border/50 flex items-start gap-3">
                        <AlertOctagon className="w-4 h-4 text-warning shrink-0 mt-0.5" />
                        <span className="text-sm text-foreground/80 font-light">{factor}</span>
                      </div>
                    ))}
                  </div>
                </section>
              )}
              
              <SOARPanel alertId={selectedAlert.alert_id} />
              
            </div>
          </motion.div>
        ) : (
          <motion.div 
            key="empty"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="hidden md:flex flex-[2] flex-col items-center justify-center bg-surface/20 rounded-2xl border border-border/30 backdrop-blur-sm"
          >
            <ShieldAlert className="w-16 h-16 text-gray-700 mb-4" />
            <p className="text-foreground/60 font-mono text-sm tracking-widest uppercase">Select an alert to analyze</p>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};
