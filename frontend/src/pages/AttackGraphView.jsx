import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { ReactFlow, MiniMap, Controls, Background, useNodesState, useEdgesState, MarkerType, Handle, Position } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { graphAPI, alertsAPI } from '../services/api';
import { Network, Search, AlertCircle, User, Server, Globe, Box, Hash } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';

// --- Custom Cinematic Node ---
const CinematicNode = ({ data, selected }) => {
  const getIcon = (type) => {
    switch(type) {
      case 'user': return <User className="w-4 h-4 text-primary" />;
      case 'ip': return <Globe className="w-4 h-4 text-emerald-400" />;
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

  const nodeTypes = useMemo(() => ({ cinematic: CinematicNode }), []);

  const fetchNeighborhood = async (entityId) => {
    if (!entityId) return;
    setLoading(true);
    setError(null);
    setSelectedNodeData(null);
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
        if (data.neighbors) {
          data.neighbors.forEach((n, i) => {
            const angle = (i / (data.neighbors.length || 1)) * 2 * Math.PI;
            const x = centerX + radius * Math.cos(angle);
            const y = centerY + radius * Math.sin(angle);
            
            newNodes.push({
              id: n.id || n.entity_id, // accommodate both id and entity_id just in case
              type: 'cinematic',
              position: { x, y },
              data: { 
                id: n.id || n.entity_id, 
                type: n.type || n.entity_type || 'unknown', 
                risk_score: n.risk_score || 0 
              },
            });
          });
        }
      }

      data.edges.forEach((e) => {
        newEdges.push({
          id: `${e.source}-${e.target}`,
          source: e.source,
          target: e.target,
          label: e.relation,
          animated: true,
          style: { stroke: '#3b82f6', strokeWidth: 1.5, opacity: 0.6 },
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
        if (res.data && res.data.length > 0) {
          const topAlert = res.data[0];
          setSearchEntity(topAlert.primary_entity_id);
          fetchNeighborhood(topAlert.primary_entity_id);
        }
      } catch (err) {
        console.error("Failed to load initial graph entity", err);
      }
    };
    loadDefaultGraph();
  }, []);

  const handleSearch = (e) => {
    e.preventDefault();
    fetchNeighborhood(searchEntity);
  };

  const onNodeClick = (_, node) => {
    setSelectedNodeData(node.data);
  };

  const onPaneClick = () => {
    setSelectedNodeData(null);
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
        </AnimatePresence>
      </div>
    </div>
  );
};
