import React, { useEffect, useState, useRef } from 'react';
import { motion, useInView, useMotionValue, useSpring } from 'framer-motion';
import { alertsAPI, dashboardAPI, graphAPI } from '../services/api';
import { ShieldAlert, Activity, Users, AlertOctagon, RefreshCw, Zap, Server, Network, Search, Filter } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';

const AnimatedNumber = ({ value }) => {
  const ref = useRef(null);
  const motionValue = useMotionValue(0);
  const springValue = useSpring(motionValue, { duration: 1500, bounce: 0 });
  
  useEffect(() => {
    motionValue.set(value);
  }, [motionValue, value]);

  useEffect(() => {
    return springValue.on("change", (latest) => {
      if (ref.current) {
        ref.current.textContent = Intl.NumberFormat('en-US').format(Math.floor(latest));
      }
    });
  }, [springValue]);

  return <span ref={ref}>{value}</span>;
};

export const CommandCenter = () => {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchDashboardData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [alertsRes, eventsRes, graphRes] = await Promise.all([
        alertsAPI.getAlerts(),
        dashboardAPI.getEvents(100),
        graphAPI.getSummary()
      ]);

      const alerts = alertsRes.data?.alerts || (Array.isArray(alertsRes.data) ? alertsRes.data : []);
      const events = Array.isArray(eventsRes.data) ? eventsRes.data : (eventsRes.data?.events || []);
      const graphSummary = graphRes.data || {};

      const criticalAlerts = alerts.filter(a => a.severity === 'CRITICAL');
      const highAlerts = alerts.filter(a => a.severity === 'HIGH');
      
      const severityDist = [
        { name: 'CRITICAL', count: criticalAlerts.length, color: '#ef4444' },
        { name: 'HIGH', count: highAlerts.length, color: '#f59e0b' },
        { name: 'MEDIUM', count: alerts.filter(a => a.severity === 'MEDIUM').length, color: '#3b82f6' },
        { name: 'LOW', count: alerts.filter(a => a.severity === 'LOW').length, color: '#10b981' }
      ];

      setStats({
        totalAlerts: alerts.length,
        criticalCount: criticalAlerts.length,
        totalEvents: events.length,
        entitiesTracked: graphSummary.node_count || 0,
        edgeCount: graphSummary.edge_count || 0,
        severityDist,
        recentAlerts: alerts.slice(0, 6)
      });
    } catch (err) {
      console.error(err);
      setError('Failed to load telemetry. Please verify backend connection.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
  }, []);

  if (loading) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center min-h-[60vh] gap-4">
        <motion.div 
          animate={{ rotate: 360 }}
          transition={{ repeat: Infinity, duration: 2, ease: "linear" }}
        >
          <RefreshCw className="w-8 h-8 text-primary opacity-50" />
        </motion.div>
        <p className="text-foreground/60 font-mono tracking-widest text-sm uppercase">Synchronizing Telemetry...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center min-h-[60vh] gap-4">
        <div className="p-8 border border-destructive/20 bg-destructive/5 rounded-2xl max-w-lg text-center backdrop-blur-sm">
          <AlertOctagon className="w-12 h-12 text-destructive mx-auto mb-4 opacity-80" />
          <h2 className="text-xl font-bold text-foreground mb-2 tracking-wide">TELEMETRY DISCONNECTED</h2>
          <p className="text-foreground/70 mb-6 font-light">{error}</p>
          <button 
            onClick={fetchDashboardData}
            className="px-6 py-2 bg-destructive/10 text-destructive border border-destructive/30 rounded-md hover:bg-destructive/20 transition-colors font-mono text-sm tracking-widest"
          >
            RETRY CONNECTION
          </button>
        </div>
      </div>
    );
  }

  if (!stats) return null;

  return (
    <div className="w-full h-full flex flex-col space-y-8">
      {/* Header aligned with the reference design */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-2">
        <div>
          <h1 className="text-[28px] font-bold text-foreground tracking-tight mb-2">Command Center</h1>
          <p className="text-foreground/60 text-sm">
            Structured detection evidence from behavioral analysis with classification and confidence scoring.
          </p>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatWidget label="TOTAL EVENTS" value={stats?.totalEvents} />
        <StatWidget label="ACTIVE ALERTS" value={stats?.totalAlerts} />
        <StatWidget label="CRITICAL THREATS" value={stats?.criticalCount} />
        <StatWidget label="GRAPH ENTITIES" value={stats?.entitiesTracked} />
      </div>

      {/* Filters (Mock UI to match reference) */}
      <div className="flex items-center gap-3 py-2 border-b border-border/50 pb-6">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-foreground/40" />
          <input 
            type="text" 
            placeholder="Search telemetry..." 
            className="w-full pl-9 pr-4 py-2 rounded-lg border border-border bg-surface text-sm focus:outline-none focus:border-primary/50 text-foreground"
          />
        </div>
        <button className="p-2 border border-border rounded-lg text-foreground/50 hover:bg-surfaceHighlight">
          <Filter className="w-4 h-4" />
        </button>
        <div className="flex bg-surface border border-border rounded-lg p-1">
          <button className="px-4 py-1.5 bg-primary text-white text-sm font-medium rounded-md shadow-sm">All</button>
          <button className="px-4 py-1.5 text-foreground/70 text-sm font-medium hover:bg-surfaceHighlight rounded-md">High Risk</button>
          <button className="px-4 py-1.5 text-foreground/70 text-sm font-medium hover:bg-surfaceHighlight rounded-md">Critical</button>
          <button className="px-4 py-1.5 text-foreground/70 text-sm font-medium hover:bg-surfaceHighlight rounded-md">Resolved</button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Recent Alerts Feed - Now styled like the evidence cards */}
        <div className="lg:col-span-2 flex flex-col gap-4">
          {stats?.recentAlerts?.length === 0 ? (
             <div className="p-8 text-center text-foreground/50 border border-border bg-surface rounded-xl">
               No active alert escalations
             </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {stats?.recentAlerts?.map((alert, i) => (
                <motion.div 
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: i * 0.1 }}
                  key={alert.alert_id} 
                  className="p-5 rounded-xl border border-border bg-surface hover:shadow-md transition-shadow flex flex-col"
                >
                  <div className="flex items-start justify-between mb-4">
                    <div>
                      <span className="text-xs font-mono text-primary font-semibold block mb-1">{alert.alert_id}</span>
                      <h4 className="font-semibold text-foreground text-sm line-clamp-1">{alert.title}</h4>
                    </div>
                    <span className={`px-2.5 py-1 rounded-md text-[10px] font-bold uppercase tracking-wider ${
                      alert.severity === 'CRITICAL' ? 'bg-destructive/10 text-destructive' :
                      alert.severity === 'HIGH' ? 'bg-warning/10 text-warning' :
                      'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400'
                    }`}>
                      {alert.severity}
                    </span>
                  </div>
                  
                  <div className="flex flex-col gap-2 mb-4 text-xs text-foreground/60">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="w-3.5 h-3.5" /> Entity: {alert.primary_entity_id}
                    </div>
                    <div className="flex items-center gap-2">
                      <Zap className="w-3.5 h-3.5" /> Risk Score: {alert.risk_score.toFixed(0)}
                    </div>
                  </div>

                  <div className="mt-auto pt-4 border-t border-border">
                    <div className="flex items-center justify-between text-[11px] font-semibold text-foreground/50 mb-1.5">
                      <span>CONFIDENCE</span>
                      <span>{alert.risk_score.toFixed(0)}%</span>
                    </div>
                    <div className="h-1.5 w-full bg-surfaceHighlight rounded-full overflow-hidden">
                      <div 
                        className={`h-full rounded-full ${
                          alert.severity === 'CRITICAL' ? 'bg-destructive' :
                          alert.severity === 'HIGH' ? 'bg-warning' : 'bg-primary'
                        }`}
                        style={{ width: `${alert.risk_score}%` }}
                      ></div>
                    </div>
                  </div>
                </motion.div>
              ))}
            </div>
          )}
        </div>

        {/* Severity Distribution */}
        <div className="lg:col-span-1 p-5 rounded-xl border border-border bg-surface flex flex-col">
          <div className="flex items-center justify-between mb-6">
            <h3 className="text-sm font-semibold text-foreground/80">Severity Matrix</h3>
          </div>
          
          <div className="flex-1 min-h-[250px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.severityDist} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <XAxis dataKey="name" stroke="var(--foreground)" opacity={0.5} fontSize={10} tickLine={false} axisLine={false} />
                <YAxis stroke="var(--foreground)" opacity={0.5} fontSize={10} tickLine={false} axisLine={false} />
                <Tooltip 
                  cursor={{fill: 'var(--surface-highlight)'}}
                  contentStyle={{ backgroundColor: 'var(--surface)', border: '1px solid var(--border)', borderRadius: '8px', color: 'var(--foreground)' }}
                  itemStyle={{ color: 'var(--foreground)' }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {stats?.severityDist.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

      </div>
    </div>
  );
};

const StatWidget = ({ label, value }) => {
  return (
    <div className="p-5 rounded-xl bg-surface border border-border shadow-sm flex flex-col">
      <span className="text-[11px] font-bold text-foreground/50 tracking-wider uppercase mb-3">{label}</span>
      <span className="text-[32px] font-bold tracking-tight text-foreground leading-none">
        <AnimatedNumber value={value || 0} />
      </span>
    </div>
  );
};
