import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { ReactFlow, MiniMap, Controls, Background, useNodesState, useEdgesState, MarkerType, Handle, Position } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { graphAPI, alertsAPI } from '../services/api';
import { Network, Search, AlertCircle, User, Server, Globe, Box, Hash, Filter, Link2 } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

// --- Custom Cinematic Node ---
const CinematicNode = ({ data, selected }) => {
  const getIcon = (type) => {
    switch(type) {
      case 'user': return <User className="w-4 h-4 text-primary" />;
      case 'ip':
      case 'ip_address': return <Globe className="w-4 h-4 text-emerald-400" />;
      case 'device': return <Server className="w-4 h-4 text-purple-400" />;
      default: return <Box className="w-4 h-4 text-foreground/70" />;
    }
  };

  const isRisk = data.risk_score > 70;

  return (
    <div className={`px-4 py-2 rounded-lg border backdrop-blur-md flex items-center gap-3 min-w-[150px] transition-all duration-300
      ${selected ? 'bg-primary/20 border-primary shadow-[0_0_20px_rgba(59,130,246,0.3)] scale-105' : 'bg-surface/80 border-border/50'}
      ${isRisk && !selected ? 'border-destructive/50 bg-destructive/10' : ''}
    `}>
      <Handle type="target" position={Position.Top} className="!w-2 !h-2 !bg-gray-500 !border-0" />
      <div className={`p-2 rounded-md ${isRisk ? 'bg-destructive/20' : 'bg-black/30'}`}>
        {getIcon(data.type)}
      </div>
      <div className="flex flex-col">
        <span className={`text-xs font-bold tracking-wide ${isRisk ? 'text-destructive' : 'text-foreground'}`}>{data.id}</span>
        <span className="text-[10px] font-mono text-foreground/70 uppercase tracking-widest">{data.type}</span>
      </div>
      <Handle type="source" position={Position.Bottom} className="!w-2 !h-2 !bg-gray-500 !border-0" />
    </div>
  );
};

export const AttackGraphView = () => {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [searchEntity, setSearchEntity] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selectedNodeData, setSelectedNodeData] = useState(null);
  const [selectedNodeDetail, setSelectedNodeDetail] = useState(null);
  const [selectedEdgeData, setSelectedEdgeData] = useState(null);
  const [typeFilter, setTypeFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');

  const nodeTypes = useMemo(() => ({ cinematic: CinematicNode }), []);

  const fetchNeighborhood = async (entityId) => {
    if (!entityId) return;
    setLoading(true);
    setError(null);
    setSelectedNodeData(null);
    setSelectedNodeDetail(null);
    setSelectedEdgeData(null);
    try {
      const res = await graphAPI.getNeighborhood(entityId, 2);
      const data = res.data;
      
      const newNodes = [];
      const newEdges = [];
      const centerX = 400;
      const centerY = 300;
      const radius = 250;

      if (data.found) {
        // Push the focal entity
        newNodes.push({
          id: data.entity_id,
          type: 'cinematic',
          position: { x: centerX, y: centerY },
          data: { 
            id: data.entity_id, 
            type: data.entity_type || 'unknown', 
            risk_score: data.risk_score || 0 
          }
        });

        // Push neighbors in a circle
        const matchesFilters = (item) => {
          const type = item.type || item.entity_type || 'unknown';
          const severity = item.severity || 'INFO';
          return (typeFilter === 'all' || type === typeFilter)
            && (severityFilter === 'all' || severity === severityFilter);
        };

        const visibleNeighbors = (data.neighbors || []).filter(matchesFilters);
        if (visibleNeighbors.length > 0) {
          visibleNeighbors.forEach((n, i) => {
            const angle = (i / (visibleNeighbors.length || 1)) * 2 * Math.PI;
            const x = centerX + radius * Math.cos(angle);
            const y = centerY + radius * Math.sin(angle);
            const nodeId = n.id || n.entity_id;
            
            newNodes.push({
              id: nodeId,
              type: 'cinematic',
              position: { x, y },
              data: { 
                id: nodeId,
                type: n.type || n.entity_type || 'unknown', 
                risk_score: n.risk_score || 0,
                severity: n.severity || 'INFO',
                event_ids: n.event_ids || [],
              },
            });
          });
        }
      }

      const visibleNodeIds = new Set(newNodes.map((node) => node.id));
      (data.edges || []).forEach((e) => {
        const source = e.source_id || e.source;
        const target = e.target_id || e.target;
        const relationship = e.relationship || e.relation || 'associated_with';
        const edgeSeverity = e.max_severity || e.severity || 'INFO';
        if (!visibleNodeIds.has(source) || !visibleNodeIds.has(target)) return;
        if (severityFilter !== 'all' && edgeSeverity !== severityFilter) return;
        newEdges.push({
          id: `${source}::${target}::${relationship}`,
          source,
          target,
          label: relationship,
          data: { ...e, source, target, relationship },
          animated: true,
          style: { stroke: edgeSeverity === 'CRITICAL' ? '#ef4444' : '#3b82f6', strokeWidth: 1.5, opacity: 0.6 },
          labelStyle: { fill: '#9ca3af', fontWeight: 500, fontSize: 10, fontFamily: 'JetBrains Mono' },
          labelBgStyle: { fill: '#0a0a0a', fillOpacity: 0.8 },
          markerEnd: { type: MarkerType.ArrowClosed, color: '#3b82f6' },
        });
      });

      setNodes(newNodes);
      setEdges(newEdges);
    } catch (err) {
      console.error(err);
      setError(`Failed to retrieve neighborhood for ${entityId}`);
      setNodes([]);
      setEdges([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const loadDefaultGraph = async () => {
      try {
        const res = await alertsAPI.getAlerts();
        const alerts = Array.isArray(res.data) ? res.data : (res.data?.alerts || []);
        if (alerts.length > 0) {
          const topAlert = alerts[0];
          setSearchEntity(topAlert.primary_entity_id);
          fetchNeighborhood(topAlert.primary_entity_id);
        }
      } catch (err) {
        console.error("Failed to load initial graph entity", err);
      }
    };
    loadDefaultGraph();
  }, []);

  useEffect(() => {
    if (searchEntity) {
      fetchNeighborhood(searchEntity);
    }
  }, [typeFilter, severityFilter]);

  const handleSearch = (e) => {
    e.preventDefault();
    fetchNeighborhood(searchEntity);
  };

  const onNodeClick = async (_, node) => {
    setSelectedNodeData(node.data);
    setSelectedEdgeData(null);
    try {
      const response = await graphAPI.getEntity(node.data.id);
      setSelectedNodeDetail(response.data);
    } catch (err) {
      setSelectedNodeDetail(null);
    }
  };

  const onEdgeClick = (_, edge) => {
    setSelectedEdgeData(edge.data || edge);
    setSelectedNodeData(null);
    setSelectedNodeDetail(null);
  };

  const onPaneClick = () => {
    setSelectedNodeData(null);
    setSelectedNodeDetail(null);
    setSelectedEdgeData(null);
  };

  return (
    <div className="h-[80vh] min-h-[600px] flex flex-col bg-surface backdrop-blur-md rounded-2xl border border-border/50 relative overflow-hidden">
      
      {/* Top Search Bar */}
      <div className="p-4 border-b border-border/50 bg-black/40 flex items-center justify-between z-10">
        <div className="flex items-center gap-3">
          <Network className="w-5 h-5 text-primary" />
          <h2 className="text-sm font-mono tracking-widest text-foreground uppercase">Attack Graph Intelligence</h2>
        </div>
        <form onSubmit={handleSearch} className="flex gap-2 relative">
          <Search className="w-4 h-4 text-foreground/60 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchEntity}
            onChange={(e) => setSearchEntity(e.target.value)}
            placeholder="Search entity ID..."
            className="bg-surface border border-border/50 rounded-md py-1.5 pl-9 pr-4 text-sm text-foreground placeholder-gray-600 focus:outline-none focus:border-primary/50 font-mono w-64"
          />
          <button 
            type="submit" 
            className="px-4 py-1.5 bg-primary/20 text-primary text-xs font-bold tracking-widest uppercase rounded-md hover:bg-primary/30 transition-colors"
            disabled={loading}
          >
            {loading ? 'Scanning...' : 'Explore'}
          </button>
        </form>
      </div>

      <div className="px-4 py-2 border-b border-border/30 bg-black/20 flex flex-wrap items-center gap-3 text-xs font-mono">
        <Filter className="w-3.5 h-3.5 text-foreground/60" />
        <label className="text-foreground/60 uppercase tracking-widest">
          Type
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="ml-2 rounded bg-surface border border-border/50 px-2 py-1 text-foreground">
            <option value="all">All</option>
            <option value="user">User</option>
            <option value="account">Account</option>
            <option value="device">Device</option>
            <option value="ip_address">IP</option>
            <option value="server">Server</option>
            <option value="transaction">Transaction</option>
          </select>
        </label>
        <label className="text-foreground/60 uppercase tracking-widest">
          Severity
          <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="ml-2 rounded bg-surface border border-border/50 px-2 py-1 text-foreground">
            <option value="all">All</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </label>
      </div>

      <div className="flex-1 relative bg-black/20">
        {error && (
          <div className="absolute top-4 left-1/2 -translate-x-1/2 bg-destructive/20 border border-destructive/30 text-destructive px-4 py-2 rounded-md flex items-center gap-2 z-20 backdrop-blur-md text-sm">
            <AlertCircle className="w-4 h-4" />
            {error}
          </div>
        )}

        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={onNodeClick}
          onEdgeClick={onEdgeClick}
          onPaneClick={onPaneClick}
          nodeTypes={nodeTypes}
          fitView
          minZoom={0.2}
          maxZoom={1.5}
        >
          <Background color="#1f1f1f" gap={20} size={1} />
          <Controls className="!bg-surface !border-border !fill-white" />
          <MiniMap 
            nodeColor={(n) => {
              if (n.data?.risk_score > 70) return '#ef4444';
              return '#3b82f6';
            }}
            maskColor="rgba(5, 5, 5, 0.7)"
            className="!bg-surface !border-border"
          />
        </ReactFlow>

        {/* Selected Node Panel Overlay */}
        <AnimatePresence>
          {selectedNodeData && (
            <motion.div 
              initial={{ opacity: 0, x: 20 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 20 }}
              className="absolute top-4 right-4 w-72 bg-surface/90 backdrop-blur-xl border border-border/50 rounded-xl p-5 shadow-2xl z-20"
            >
              <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest mb-4">Entity Inspector</h3>
              <div className="flex items-center gap-3 mb-6">
                <div className="p-3 bg-black/40 rounded-lg border border-white/5">
                  <Hash className="w-6 h-6 text-primary" />
                </div>
                <div>
                  <div className="text-foreground font-bold tracking-wide truncate w-40">{selectedNodeData.id}</div>
                  <div className="text-[10px] font-mono text-foreground/70 uppercase tracking-widest">{selectedNodeData.type}</div>
                </div>
              </div>
              
              <div className="space-y-4">
                <div className="flex justify-between items-center p-3 rounded-lg bg-black/30 border border-white/5">
                  <span className="text-xs font-mono text-foreground/60 uppercase tracking-widest">Risk Score</span>
                  <span className={`text-lg font-bold font-mono ${selectedNodeData.risk_score > 70 ? 'text-destructive' : 'text-green-400'}`}>
                    {selectedNodeData.risk_score?.toFixed(0) || 0}
                  </span>
                </div>
                {selectedNodeDetail && (
                  <div className="p-3 rounded-lg bg-black/30 border border-white/5 text-xs font-mono space-y-2">
                    <div className="flex justify-between"><span className="text-foreground/60">Severity</span><span>{selectedNodeDetail.severity || 'INFO'}</span></div>
                    <div className="flex justify-between"><span className="text-foreground/60">Events</span><span>{selectedNodeDetail.event_count || 0}</span></div>
                    <div className="text-foreground/60 break-words">Evidence: {(selectedNodeDetail.event_ids || []).slice(0, 5).join(', ') || 'none'}</div>
                  </div>
                )}
                <button 
                  onClick={() => {
                    setSearchEntity(selectedNodeData.id);
                    fetchNeighborhood(selectedNodeData.id);
                  }}
                  className="w-full py-2.5 bg-primary/10 border border-primary/20 text-primary text-xs font-bold tracking-widest uppercase rounded-lg hover:bg-primary/20 transition-colors"
                >
                  Expand Neighborhood
                </button>
              </div>
            </motion.div>
          )}
          {selectedEdgeData && (
            <motion.div
              initial={{ opacity: 0, x: 20 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 20 }}
              className="absolute top-4 right-4 w-72 bg-surface/90 backdrop-blur-xl border border-border/50 rounded-xl p-5 shadow-2xl z-20"
            >
              <h3 className="text-xs font-mono text-foreground/60 uppercase tracking-widest mb-4 flex items-center gap-2"><Link2 className="w-4 h-4" /> Relationship Evidence</h3>
              <div className="space-y-3 text-xs font-mono">
                <div><span className="text-foreground/60">Relationship</span><div className="text-foreground mt-1">{selectedEdgeData.relationship || selectedEdgeData.relation || 'associated_with'}</div></div>
                <div><span className="text-foreground/60">From</span><div className="text-foreground mt-1 break-all">{selectedEdgeData.source || selectedEdgeData.source_id}</div></div>
                <div><span className="text-foreground/60">To</span><div className="text-foreground mt-1 break-all">{selectedEdgeData.target || selectedEdgeData.target_id}</div></div>
                <div><span className="text-foreground/60">Evidence events</span><div className="text-foreground mt-1 break-all">{(selectedEdgeData.event_ids || []).join(', ') || 'none recorded'}</div></div>
                <div><span className="text-foreground/60">Origin</span><div className="text-foreground mt-1">{selectedEdgeData.properties?.relationship_origin || 'derived'}</div></div>
                <div className="text-foreground/60">Relationship origin is heuristic unless the underlying event explicitly supports it.</div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
};
