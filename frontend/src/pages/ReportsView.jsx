import React, { useState } from 'react';
import { reportsAPI } from '../services/api';
import { FileText, Download, Shield, FileSearch, ShieldCheck, CheckCircle2, AlertOctagon, Activity, FileKey } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

export const ReportsView = () => {
  const [targetType, setTargetType] = useState('alert');
  const [targetId, setTargetId] = useState('');
  const [status, setStatus] = useState(null); // { type: 'loading'|'success'|'error', msg: '' }
  const [reportData, setReportData] = useState(null);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!targetId.trim()) return;
    
    setStatus({ type: 'loading', msg: 'Aggregating intelligence and compiling dossier...' });
    setReportData(null);
    try {
      const res = targetType === 'incident'
        ? await reportsAPI.generateForIncident(targetId.trim())
        : await reportsAPI.generate(targetId.trim());
      setReportData(res.data);
      setStatus({ type: 'success', msg: `Dossier compiled successfully.` });
    } catch (err) {
      console.error(err);
      setStatus({ type: 'error', msg: 'Compilation failed. Verify alert ID exists.' });
    }
  };

  const handleDownload = async () => {
    if (!reportData) return;
    try {
      setStatus({ type: 'loading', msg: 'Preparing PDF download...' });
      const response = await reportsAPI.download(reportData.report_id);
      const url = window.URL.createObjectURL(response.data);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${reportData.report_id}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      setStatus({ type: 'success', msg: 'Dossier compiled successfully.' });
    } catch (err) {
      console.error(err);
      setStatus({ type: 'error', msg: 'PDF download failed. Verify demo access and report availability.' });
    }
  };

  return (
    <div className="max-w-4xl mx-auto flex flex-col gap-8 py-8">
      
      <div className="flex flex-col items-center text-center mb-6">
        <div className="w-16 h-16 rounded-full bg-primary/10 border border-primary/20 flex items-center justify-center mb-6 cyber-glow">
          <FileKey className="w-8 h-8 text-primary" />
        </div>
        <h1 className="text-3xl font-extrabold text-foreground tracking-tight uppercase font-mono mb-3">Incident Intelligence Reports</h1>
        <p className="text-foreground/70 font-light max-w-lg">
          Generate comprehensive PDF dossiers for compliance, post-mortem analysis, and executive security briefings.
        </p>
      </div>

      <motion.div 
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className="bg-surface backdrop-blur-md rounded-2xl border border-border/50 p-8 shadow-2xl relative overflow-hidden"
      >
        <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-primary/50 to-transparent"></div>
        
        <form onSubmit={handleGenerate} className="flex flex-col md:flex-row gap-4 mb-10">
          <div className="flex-1 relative">
              <FileSearch className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-foreground/60" />
            <input 
              type="text" 
              placeholder={targetType === 'incident' ? 'Enter Incident ID (e.g. INC-12345)' : 'Enter Target Alert ID (e.g. ALT-12345)'}
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full bg-surface border border-border/60 rounded-xl py-4 pl-12 pr-4 text-sm text-foreground placeholder-gray-500 focus:outline-none focus:border-primary/50 font-mono transition-all"
              disabled={status?.type === 'loading'}
            />
          </div>
          <select value={targetType} onChange={(e) => setTargetType(e.target.value)} disabled={status?.type === 'loading'} className="rounded-xl border border-border/60 bg-surface px-3 py-2 text-xs font-mono uppercase tracking-widest text-foreground">
            <option value="alert">Alert</option>
            <option value="incident">Incident</option>
          </select>
          <button 
            type="submit"
            disabled={status?.type === 'loading' || !targetId.trim()}
            className="px-8 py-4 bg-primary text-white rounded-xl font-bold tracking-widest text-xs uppercase hover:bg-primary/90 transition-all shadow-[0_0_20px_rgba(59,130,246,0.3)] hover:shadow-[0_0_30px_rgba(59,130,246,0.5)] disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2 font-mono"
          >
            {status?.type === 'loading' ? (
              <>
                <Activity className="w-4 h-4 animate-spin" />
                Compiling...
              </>
            ) : (
              <>
                <FileText className="w-4 h-4" />
                Generate Dossier
              </>
            )}
          </button>
        </form>

        <AnimatePresence mode="wait">
          {status && (
            <motion.div 
              key={status.type}
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              className="overflow-hidden"
            >
              {status.type === 'error' && (
                <div className="p-4 rounded-xl border border-destructive/30 bg-destructive/10 text-destructive flex items-center gap-3 font-mono text-sm">
                  <AlertOctagon className="w-5 h-5" />
                  {status.msg}
                </div>
              )}
              {status.type === 'loading' && (
                <div className="p-8 rounded-xl border border-primary/20 bg-primary/5 flex flex-col items-center justify-center gap-4">
                  <div className="w-12 h-12 relative flex items-center justify-center">
                    <div className="absolute inset-0 border-2 border-t-primary border-primary/20 rounded-full animate-spin"></div>
                    <Shield className="w-5 h-5 text-primary opacity-80" />
                  </div>
                  <span className="text-primary font-mono tracking-widest uppercase text-xs animate-pulse">
                    {status.msg}
                  </span>
                </div>
              )}
              {status.type === 'success' && reportData && (
                <div className="p-6 rounded-xl border border-green-500/30 bg-green-500/5 flex flex-col items-center text-center gap-6">
                  <div className="w-16 h-16 rounded-full bg-green-500/10 flex items-center justify-center shadow-[0_0_20px_rgba(34,197,94,0.2)]">
                    <CheckCircle2 className="w-8 h-8 text-green-500" />
                  </div>
                  <div>
                    <h3 className="text-xl font-bold text-foreground mb-2 font-mono uppercase tracking-wide">Dossier Compiled</h3>
                    <p className="text-foreground/70 font-light text-sm max-w-md mx-auto">
                      Report <span className="font-mono text-foreground">{reportData.report_id}</span> has been securely generated and is ready for download.
                    </p>
                  </div>
                  <button 
                    onClick={handleDownload}
                    className="px-8 py-4 bg-green-500/20 text-green-500 border border-green-500/50 rounded-xl hover:bg-green-500/30 transition-all font-mono tracking-widest text-xs uppercase flex items-center gap-2"
                  >
                    <Download className="w-4 h-4" />
                    Download PDF
                  </button>
                </div>
              )}
            </motion.div>
          )}
        </AnimatePresence>
      </motion.div>
    </div>
  );
};
