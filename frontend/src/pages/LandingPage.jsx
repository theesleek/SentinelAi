import React from 'react';
import { motion } from 'framer-motion';
import { useNavigate } from 'react-router-dom';
import { Shield, ChevronRight, Activity, Network, Brain } from 'lucide-react';
import { AttributionFooter } from '../components/AttributionFooter';

const containerVariants = {
  hidden: { opacity: 0 },
  visible: {
    opacity: 1,
    transition: {
      staggerChildren: 0.2,
      delayChildren: 0.3
    }
  }
};

const itemVariants = {
  hidden: { opacity: 0, y: 30 },
  visible: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.8, ease: [0.16, 1, 0.3, 1] }
  }
};

export const LandingPage = () => {
  const navigate = useNavigate();

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground relative overflow-hidden font-sans">
      {/* Ambient background motion */}
      <motion.div 
        initial={{ opacity: 0 }}
        animate={{ opacity: 0.15 }}
        transition={{ duration: 2 }}
        className="absolute inset-0 bg-grid-pattern pointer-events-none"
      />
      <motion.div 
        initial={{ opacity: 0, scale: 0.8 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 3, ease: 'easeOut' }}
        className="absolute top-0 left-1/2 -translate-x-1/2 w-[800px] h-[500px] bg-primary/20 blur-[150px] rounded-full pointer-events-none"
      />

      {/* Header */}
      <header className="relative z-10 w-full max-w-7xl mx-auto px-6 py-10 flex items-center justify-between">
        <motion.div 
          initial={{ opacity: 0, x: -20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.8, delay: 0.2 }}
          className="flex items-center gap-3"
        >
          <Shield className="text-primary w-8 h-8" />
          <span className="text-2xl font-bold tracking-widest text-foreground font-mono">SENTINEL<span className="text-primary">X</span></span>
        </motion.div>
      </header>

      {/* Hero Section */}
      <main className="flex-1 relative z-10 flex flex-col items-center justify-center text-center px-4">
        <motion.div
          variants={containerVariants}
          initial="hidden"
          animate="visible"
          className="max-w-5xl w-full flex flex-col items-center"
        >
          <motion.div variants={itemVariants} className="inline-block px-5 py-1.5 rounded-full border border-primary/20 bg-primary/5 text-primary text-xs font-mono font-semibold tracking-widest mb-10 cyber-glow">
            SENTINELAI X // INTELLIGENCE
          </motion.div>
          
          <motion.h1 variants={itemVariants} className="text-6xl md:text-8xl font-extrabold tracking-tighter text-foreground mb-8 leading-[1.1]">
            Unified Threat, Fraud <br className="hidden md:block"/> <span className="text-transparent bg-clip-text bg-gradient-to-r from-white to-gray-500">& Intelligence Platform</span>
          </motion.h1>
          
          <motion.p variants={itemVariants} className="text-lg md:text-2xl text-foreground/70 max-w-3xl mx-auto mb-14 font-light tracking-wide leading-relaxed">
            Analyst-guided security analysis, behavioral risk indicators, investigation graphs, and contextual AI in one workspace.
          </motion.p>
          <p className="mb-8 max-w-3xl rounded-lg border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-foreground/80">
            Demonstration platform. The optional CIC-IDS2017 BENIGN-vs-DDoS model is experimental,
            has unverified source provenance, and has not been validated on an independent capture.
            Do not use it for production detection or automated response.
          </p>
          
          <motion.div variants={itemVariants} className="flex flex-col sm:flex-row gap-6 items-center justify-center">
            <motion.button
              whileHover={{ scale: 1.02 }}
              whileTap={{ scale: 0.98 }}
              onClick={() => navigate('/dashboard')}
              className="group relative px-10 py-5 bg-primary text-white rounded-md font-mono text-sm tracking-widest flex items-center gap-4 mx-auto overflow-hidden shadow-[0_0_40px_rgba(59,130,246,0.3)] transition-all hover:shadow-[0_0_60px_rgba(59,130,246,0.5)]"
            >
              <span className="relative z-10 font-bold">ENTER COMMAND CENTER</span>
              <ChevronRight className="w-5 h-5 relative z-10 group-hover:translate-x-1 transition-transform" />
              <div className="absolute inset-0 bg-white/20 translate-y-full group-hover:translate-y-0 transition-transform duration-500 ease-out"></div>
            </motion.button>
          </motion.div>
        </motion.div>

        {/* Feature Highlights */}
        <motion.div 
          initial={{ opacity: 0, y: 40 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 1, delay: 1.2, ease: [0.16, 1, 0.3, 1] }}
          className="grid grid-cols-1 md:grid-cols-3 gap-8 max-w-6xl w-full mt-32"
        >
          <FeatureCard icon={Activity} title="Behavioral Profiling" desc="UEBA-driven anomaly detection and risk scoring." />
          <FeatureCard icon={Network} title="Attack Graph" desc="Relational entity risk pathing and discovery." />
          <FeatureCard icon={Brain} title="AI Copilot" desc="LLM-assisted context-grounded security reasoning." />
        </motion.div>
      </main>

      <motion.div 
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 1, delay: 1.5 }}
        className="relative z-10 mt-24"
      >
        <AttributionFooter />
      </motion.div>
    </div>
  );
};

const FeatureCard = ({ icon: Icon, title, desc }) => (
  <div className="group p-8 rounded-2xl border border-border/30 bg-surface backdrop-blur-md text-left hover:border-primary/50 transition-all duration-500 hover:bg-surface/50 overflow-hidden relative">
    <div className="absolute inset-0 bg-gradient-to-br from-primary/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
    <Icon className="w-8 h-8 text-primary mb-6 relative z-10" />
    <h3 className="text-xl font-semibold text-foreground mb-3 tracking-wide relative z-10">{title}</h3>
    <p className="text-sm text-foreground/70 leading-relaxed font-light relative z-10">{desc}</p>
  </div>
);
