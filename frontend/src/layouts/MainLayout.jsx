import React, { useState, useEffect } from 'react';
import { Outlet, NavLink, useLocation } from 'react-router-dom';
import { Shield, LayoutDashboard, Bell, Network, MessageSquare, FileText, Menu, X, Home, Sun, Moon, Info, Target, HelpCircle, Eye } from 'lucide-react';
import { AttributionFooter } from '../components/AttributionFooter';
import { motion, AnimatePresence } from 'framer-motion';
import { useTheme } from 'next-themes';

const navItems = [
  { path: '/', label: 'Home', icon: Home, exact: true },
  { path: '/dashboard', label: 'Command Center', icon: LayoutDashboard },
  { path: '/ingest', label: 'Data Ingestion', icon: FileText },
  { path: '/alerts', label: 'Alerts', icon: Bell },
  { path: '/graph', label: 'Attack Graph', icon: Network },
  { path: '/copilot', label: 'Copilot', icon: MessageSquare },
  { path: '/reports', label: 'Reports', icon: FileText },
];

export const MainLayout = () => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const location = useLocation();
  const { theme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground font-sans selection:bg-primary/30 selection:text-primary transition-colors duration-300">
      
      {/* Top Navigation Bar - Reference match */}
      <header className="h-16 bg-surface border-b border-border flex items-center justify-between px-6 sticky top-0 z-50">
        <div className="flex items-center gap-3">
          <Shield className="w-8 h-8 text-primary" />
          <div className="flex flex-col">
            <span className="text-lg font-bold tracking-wide text-foreground leading-tight">SENTINEL<span className="text-primary">X</span></span>
            <span className="text-[10px] text-foreground/50 tracking-widest font-semibold uppercase">Security Intelligence</span>
          </div>
        </div>

        {/* Top links (desktop) */}
        <div className="hidden md:flex items-center gap-6">
          <div className="flex items-center gap-6 mr-4 text-sm font-medium text-foreground/70">
            <a href="#" className="flex items-center gap-1.5 hover:text-primary transition-colors"><Info className="w-4 h-4" /> About</a>
            <a href="#" className="flex items-center gap-1.5 hover:text-primary transition-colors"><Target className="w-4 h-4" /> Our Mission</a>
            <a href="#" className="flex items-center gap-1.5 hover:text-primary transition-colors"><HelpCircle className="w-4 h-4" /> Help</a>
          </div>
          <button className="flex items-center gap-2 px-3 py-1.5 bg-primary/10 text-primary hover:bg-primary/20 rounded-md font-semibold text-sm transition-colors border border-primary/20">
            <Eye className="w-4 h-4" /> Demo Mode
          </button>
          
          {mounted && (
            <button
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              className="p-2 rounded-full border border-border text-foreground/70 hover:text-primary hover:bg-surfaceHighlight transition-colors flex items-center justify-center ml-2"
              title="Toggle Theme"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          )}
        </div>

        <button onClick={() => setMobileMenuOpen(!mobileMenuOpen)} className="md:hidden text-foreground/70 p-2">
          {mobileMenuOpen ? <X /> : <Menu />}
        </button>
      </header>

      <div className="flex flex-1 overflow-hidden">
        {/* Desktop Sidebar & Mobile Menu Overlay */}
        <AnimatePresence>
          {(mobileMenuOpen || window.innerWidth >= 768) && (
            <motion.aside 
              initial={{ x: -300 }}
              animate={{ x: 0 }}
              exit={{ x: -300 }}
              transition={{ type: 'spring', bounce: 0, duration: 0.4 }}
              className={`
                fixed md:static inset-y-0 left-0 z-40
                w-64 border-r border-border bg-surface
                flex flex-col shadow-2xl md:shadow-none
                ${mobileMenuOpen ? 'flex top-16' : 'hidden md:flex'}
              `}
            >
              <div className="px-6 py-6">
                <span className="text-[10px] uppercase font-bold tracking-widest text-foreground/40 block mb-2">Analysis Pipeline</span>
                <span className="text-sm font-semibold text-foreground">Workflow Stages</span>
              </div>
              
              <nav className="flex-1 px-4 space-y-1">
                {navItems.map((item, index) => {
                  const isActive = item.exact 
                    ? location.pathname === item.path 
                    : location.pathname.startsWith(item.path);
                  
                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      onClick={() => setMobileMenuOpen(false)}
                      className={`group relative flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all duration-200 overflow-hidden ${
                        isActive 
                          ? 'text-primary bg-primary/10 font-medium' 
                          : 'text-foreground/60 hover:text-foreground hover:bg-surfaceHighlight'
                      }`}
                    >
                      <span className={`text-[10px] font-mono w-4 opacity-50 ${isActive ? 'text-primary' : 'text-foreground/50'}`}>
                        {String(index + 1).padStart(2, '0')}
                      </span>
                      <item.icon className={`w-4 h-4 relative z-10 transition-colors duration-300 ${isActive ? 'text-primary' : 'group-hover:text-foreground/80'}`} />
                      <span className="text-sm tracking-wide relative z-10">{item.label}</span>
                    </NavLink>
                  );
                })}
              </nav>
            </motion.aside>
          )}
        </AnimatePresence>

        {/* Main Content Area */}
        <main className="flex-1 flex flex-col relative overflow-hidden bg-background">
          {/* Subtle background pattern */}
          {theme === 'dark' && (
             <div className="absolute inset-0 bg-grid-pattern opacity-10 pointer-events-none z-0"></div>
          )}
          {theme === 'dark' && (
            <div className="absolute top-[-20%] right-[-10%] w-[600px] h-[600px] bg-primary/5 blur-[120px] rounded-full pointer-events-none z-0"></div>
          )}
          
          <div className="flex-1 overflow-y-auto z-10 p-6 md:p-8 scroll-smooth">
            <AnimatePresence mode="wait">
              <motion.div
                key={location.pathname}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                transition={{ duration: 0.3 }}
                className="max-w-6xl mx-auto w-full min-h-full flex flex-col"
              >
                <Outlet />
              </motion.div>
            </AnimatePresence>
          </div>
          
          <div className="z-10 relative">
            <AttributionFooter />
          </div>
        </main>
      </div>

      {/* Overlay for mobile menu */}
      <AnimatePresence>
        {mobileMenuOpen && (
          <motion.div 
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setMobileMenuOpen(false)}
            className="fixed inset-0 bg-black/40 backdrop-blur-sm z-30 md:hidden top-16"
          />
        )}
      </AnimatePresence>
    </div>
  );
};
