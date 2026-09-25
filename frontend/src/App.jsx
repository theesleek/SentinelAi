import React from 'react';
import { Routes, Route } from 'react-router-dom';
import { AnimatePresence } from 'framer-motion';

import { MainLayout } from './layouts/MainLayout';
import { LandingPage } from './pages/LandingPage';
import { CommandCenter } from './pages/CommandCenter';
import { AlertInvestigation } from './pages/AlertInvestigation';
import { AttackGraphView } from './pages/AttackGraphView';
import { CopilotView } from './pages/CopilotView';
import { ReportsView } from './pages/ReportsView';
import { IngestionView } from './pages/IngestionView';

function App() {
  return (
    <AnimatePresence mode="wait">
      <Routes>
        <Route path="/" element={<LandingPage />} />
        
        <Route element={<MainLayout />}>
          <Route path="/dashboard" element={<CommandCenter />} />
          <Route path="/ingest" element={<IngestionView />} />
          <Route path="/alerts" element={<AlertInvestigation />} />
          <Route path="/graph" element={<AttackGraphView />} />
          <Route path="/copilot" element={<CopilotView />} />
          <Route path="/reports" element={<ReportsView />} />
        </Route>
      </Routes>
    </AnimatePresence>
  );
}

export default App;
