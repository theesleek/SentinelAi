import React, { useState, useRef, useEffect } from 'react';
import { copilotAPI } from '../services/api';
import { MessageSquare, Send, User, Cpu, Database, Copy, Trash2, ExternalLink } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import ReactMarkdown from 'react-markdown';

export const CopilotView = () => {
  const [messages, setMessages] = useState([
    { 
      role: 'assistant', 
      content: 'I can help investigate data available to SentinelAI X. Ask about an event, alert, entity, or graph relationship; responses depend on retrieved context and configured Groq access.',
      contextStatus: 'INITIALIZED'
    }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [copiedIndex, setCopiedIndex] = useState(null);
  const scrollRef = useRef(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, loading]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!input.trim() || loading) return;

    const userMsg = input.trim();
    const history = messages
      .filter((message) => message.role === 'user' || message.role === 'assistant')
      .slice(-8)
      .map(({ role, content }) => ({ role, content }));
    setMessages(prev => [...prev, { role: 'user', content: userMsg }]);
    setInput('');
    setLoading(true);

    try {
      const res = await copilotAPI.query(userMsg, history);
      const answer = res.data.status === 'error'
        ? `${res.data.answer || ''}\n\n> **PROVIDER:** ${res.data.error_message || 'Copilot provider unavailable.'}`.trim()
        : (res.data.answer || "No response received.");
      
      const newAssistantMsg = {
        role: 'assistant',
        content: answer,
        contextStatus: res.data.context_status,
        sources: res.data.sources || [],
        evidence: res.data.evidence || [],
        providerStatus: res.data.provider_status,
      };
      
      setMessages(prev => [...prev, newAssistantMsg]);
    } catch (err) {
      console.error(err);
      setMessages(prev => [...prev, { role: 'assistant', content: '> **SYSTEM ERROR:** Connection to Copilot API failed.' }]);
    } finally {
      setLoading(false);
    }
  };

  const clearConversation = () => {
    setMessages([{
      role: 'assistant',
      content: 'Conversation cleared. Ask about an event, alert, entity, or graph relationship.',
      contextStatus: 'INITIALIZED'
    }]);
    setCopiedIndex(null);
  };

  const copyMessage = async (content, index) => {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedIndex(index);
      window.setTimeout(() => setCopiedIndex(null), 1500);
    } catch (err) {
      console.error('Could not copy Copilot response', err);
    }
  };

  const getStatusColor = (status) => {
    if (status === 'CONTEXT_AVAILABLE') return 'text-primary bg-primary/10 border-primary/20';
    if (status === 'NO_SECURITY_QUERY') return 'text-foreground/70 bg-gray-800/50 border-gray-700/50';
    if (status === 'INSUFFICIENT_CONTEXT') return 'text-warning bg-warning/10 border-warning/20';
    return 'text-primary bg-primary/10 border-primary/20';
  };

  return (
    <div className="h-[80vh] min-h-[600px] flex flex-col bg-surface backdrop-blur-md rounded-2xl border border-border/50 max-w-5xl mx-auto relative overflow-hidden shadow-2xl">
      {/* Decorative header */}
      <div className="p-4 border-b border-border/50 bg-black/40 flex items-center justify-between z-10 backdrop-blur-md">
        <div className="flex items-center gap-3">
          <div className="relative">
            <Cpu className="w-5 h-5 text-primary relative z-10" />
            <div className="absolute inset-0 bg-primary/50 blur-md rounded-full animate-pulse"></div>
          </div>
          <span className="font-mono text-sm tracking-widest text-foreground uppercase">AI Security Copilot</span>
        </div>
        <div className="flex items-center gap-2 font-mono text-[10px] text-foreground/60 uppercase tracking-widest">
          <span className="w-2 h-2 rounded-full bg-amber-400"></span>
          Analyst-assisted · availability depends on backend configuration
          <button type="button" onClick={clearConversation} className="ml-3 inline-flex items-center gap-1 rounded border border-border/50 px-2 py-1 hover:text-foreground" title="Clear conversation">
            <Trash2 className="w-3 h-3" /> Clear
          </button>
        </div>
      </div>

      <div 
        ref={scrollRef}
        className="flex-1 overflow-y-auto p-6 space-y-8 custom-scrollbar relative z-10"
      >
        <AnimatePresence initial={false}>
          {messages.map((msg, idx) => (
            <motion.div
              key={idx}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className={`flex flex-col max-w-[85%] ${msg.role === 'user' ? 'ml-auto items-end' : 'mr-auto items-start'}`}
            >
              <div className="flex items-center gap-2 mb-2 px-1">
                {msg.role === 'assistant' ? (
                  <>
                    <Cpu className="w-4 h-4 text-primary" />
                    <span className="text-xs font-mono text-foreground/70 tracking-widest uppercase">Sentinel AI</span>
                  </>
                ) : (
                  <>
                    <span className="text-xs font-mono text-foreground/70 tracking-widest uppercase">Analyst</span>
                    <User className="w-4 h-4 text-foreground/70" />
                  </>
                )}
              </div>
              
              <div 
                className={`p-5 rounded-2xl ${
                  msg.role === 'user' 
                    ? 'bg-primary/20 border border-primary/30 text-foreground rounded-tr-sm backdrop-blur-sm' 
                    : 'bg-black/40 border border-border/50 text-foreground/80 rounded-tl-sm backdrop-blur-sm'
                } leading-relaxed font-light text-sm shadow-xl`}
              >
                <div className="prose prose-invert max-w-none prose-p:leading-relaxed prose-pre:bg-surface prose-pre:border prose-pre:border-white/10 prose-strong:text-foreground prose-strong:font-semibold">
                  <ReactMarkdown>
                    {msg.content}
                  </ReactMarkdown>
                </div>
                
                {msg.role === 'assistant' && msg.sources && msg.sources.length > 0 && (
                  <div className="mt-6 pt-4 border-t border-white/5 flex flex-wrap gap-2">
                    {msg.sources.map((src, i) => (
                      <span key={i} className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-white/5 border border-white/10 text-[10px] font-mono text-foreground/70 tracking-widest">
                        <Database className="w-3 h-3" />
                        {src}
                      </span>
                    ))}
                  </div>
                )}

                {msg.role === 'assistant' && msg.evidence && msg.evidence.length > 0 && (
                  <div className="mt-4 space-y-2">
                    <div className="text-[10px] font-mono text-foreground/60 uppercase tracking-widest">Retrieved evidence</div>
                    {msg.evidence.slice(0, 8).map((item, i) => (
                      <div key={`${item.record_id || 'evidence'}-${i}`} className="flex items-start gap-2 rounded border border-white/5 bg-black/20 p-2 text-xs">
                        <ExternalLink className="mt-0.5 h-3 w-3 shrink-0 text-primary" />
                        <div><div className="font-mono text-foreground/80">{item.record_id}</div><div className="text-foreground/60">{item.summary}</div></div>
                      </div>
                    ))}
                  </div>
                )}
                
                {msg.role === 'assistant' && msg.contextStatus && msg.contextStatus !== 'INITIALIZED' && (
                  <div className="mt-3 flex items-center justify-between gap-3">
                    <span className={`text-[10px] font-mono uppercase tracking-widest px-2 py-0.5 rounded border ${getStatusColor(msg.contextStatus)}`}>
                      {msg.contextStatus.replace(/_/g, ' ')}
                    </span>
                    <div className="flex items-center gap-2">
                      {msg.providerStatus && <span className="text-[10px] font-mono text-foreground/50">Provider: {msg.providerStatus}</span>}
                      <button type="button" onClick={() => copyMessage(msg.content, idx)} className="inline-flex items-center gap-1 text-[10px] text-foreground/60 hover:text-foreground" title="Copy response">
                        <Copy className="w-3 h-3" /> {copiedIndex === idx ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </motion.div>
          ))}
          
          {loading && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="flex flex-col max-w-[80%] mr-auto items-start"
            >
              <div className="flex items-center gap-2 mb-2 px-1">
                <Cpu className="w-4 h-4 text-primary animate-pulse" />
                <span className="text-xs font-mono text-primary tracking-widest uppercase">Synthesizing...</span>
              </div>
              <div className="p-5 rounded-2xl rounded-tl-sm bg-black/40 border border-primary/20 shadow-[0_0_15px_rgba(59,130,246,0.1)] flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-primary/60 animate-bounce" style={{ animationDelay: '0ms' }}></span>
                <span className="w-2 h-2 rounded-full bg-primary/60 animate-bounce" style={{ animationDelay: '150ms' }}></span>
                <span className="w-2 h-2 rounded-full bg-primary/60 animate-bounce" style={{ animationDelay: '300ms' }}></span>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      <div className="p-4 bg-surface/50 border-t border-border/50 relative z-10 backdrop-blur-xl">
        <form onSubmit={handleSubmit} className="relative flex items-center">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Query intelligence database..."
            className="w-full bg-surface border border-border/60 rounded-xl py-4 pl-4 pr-16 text-sm text-foreground placeholder-gray-600 focus:outline-none focus:border-primary/50 focus:ring-1 focus:ring-primary/50 transition-all font-mono"
            disabled={loading}
          />
          <button
            type="submit"
            disabled={!input.trim() || loading}
            className="absolute right-2 p-2.5 bg-primary/20 text-primary hover:bg-primary/30 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Send className="w-4 h-4" />
          </button>
        </form>
      </div>
    </div>
  );
};
