'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import dynamic from 'next/dynamic';
import {
  MagnifyingGlassIcon,
  FunnelIcon,
  ArrowsPointingOutIcon,
} from '@heroicons/react/24/outline';
import { api } from '@/lib/api';

// Dynamic import for ForceGraph to avoid SSR issues
const ForceGraph2D = dynamic(() => import('react-force-graph-2d'), { ssr: false });

interface GraphNode {
  id: string;
  label: string;
  type: string;
  val?: number;
  color?: string;
}

interface GraphEdge {
  source: string;
  target: string;
  type: string;
}

interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export default function GraphPage() {
  const [selectedSBOM, setSelectedSBOM] = useState<string>('');
  const [highlightVulnerabilities, setHighlightVulnerabilities] = useState(true);

  const { data: sboms } = useQuery({
    queryKey: ['sboms-list'],
    queryFn: async () => {
      const response = await api.get('/sboms/?page_size=100');
      return response.data;
    },
  });

  const { data: graphData, isLoading } = useQuery({
    queryKey: ['graph', selectedSBOM],
    queryFn: async () => {
      if (!selectedSBOM) return null;
      const response = await api.get(`/graph/sbom/${selectedSBOM}`);
      return response.data as GraphData;
    },
    enabled: !!selectedSBOM,
  });

  const { data: chokePoints } = useQuery({
    queryKey: ['choke-points', selectedSBOM],
    queryFn: async () => {
      if (!selectedSBOM) return null;
      const response = await api.get(`/graph/sbom/${selectedSBOM}/choke-points`);
      return response.data;
    },
    enabled: !!selectedSBOM,
  });

  const nodeColor = (node: GraphNode) => {
    if (node.type === 'vulnerability') {
      const severity = node.color || 'gray';
      if (severity === 'critical') return '#dc2626';
      if (severity === 'high') return '#ea580c';
      if (severity === 'medium') return '#ca8a04';
      return '#16a34a';
    }
    if (node.type === 'component') {
      return '#3b82f6';
    }
    return '#6b7280';
  };

  const nodeVal = (node: GraphNode) => {
    if (node.type === 'vulnerability') return 5;
    if (node.type === 'component') return 8;
    return 5;
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Dependency Graph</h1>
        <p className="text-gray-500 dark:text-gray-400">
          Visualize SBOM dependencies and vulnerability relationships
        </p>
      </div>

      {/* Controls */}
      <div className="flex flex-wrap items-center gap-4 bg-white dark:bg-gray-800 p-4 rounded-lg border border-gray-200 dark:border-gray-700">
        <div className="flex items-center gap-2">
          <label className="text-sm font-medium text-gray-700 dark:text-gray-300">
            Select SBOM:
          </label>
          <select
            value={selectedSBOM}
            onChange={(e) => setSelectedSBOM(e.target.value)}
            className="border border-gray-300 dark:border-gray-700 rounded-lg px-3 py-2 bg-white dark:bg-gray-800 min-w-[200px]"
          >
            <option value="">Choose an SBOM...</option>
            {sboms?.items?.map((sbom: any) => (
              <option key={sbom.id} value={sbom.id}>
                {sbom.name}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-2">
          <input
            type="checkbox"
            id="highlight-vulns"
            checked={highlightVulnerabilities}
            onChange={(e) => setHighlightVulnerabilities(e.target.checked)}
            className="h-4 w-4 text-blue-600 rounded"
          />
          <label htmlFor="highlight-vulns" className="text-sm text-gray-700 dark:text-gray-300">
            Highlight Vulnerabilities
          </label>
        </div>
      </div>

      {selectedSBOM ? (
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
          {/* Graph Visualization */}
          <div className="lg:col-span-3">
            <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 overflow-hidden">
              <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white">
                  Dependency Visualization
                </h3>
                <div className="flex items-center gap-2 text-sm text-gray-500">
                  <span className="flex items-center gap-1">
                    <span className="w-3 h-3 rounded-full bg-blue-500"></span>
                    Components
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="w-3 h-3 rounded-full bg-red-500"></span>
                    Vulnerabilities
                  </span>
                </div>
              </div>
              <div className="h-[500px]">
                {isLoading ? (
                  <div className="h-full flex items-center justify-center">
                    <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
                  </div>
                ) : graphData ? (
                  <ForceGraph2D
                    graphData={{
                      nodes: graphData.nodes.map((n) => ({
                        ...n,
                        color: nodeColor(n),
                        val: nodeVal(n),
                      })),
                      links: graphData.edges.map((e) => ({
                        source: e.source,
                        target: e.target,
                      })),
                    }}
                    nodeLabel={(node: any) => node.label}
                    linkDirectionalArrowLength={6}
                    linkDirectionalArrowRelPos={1}
                    linkCurvature={0.25}
                    warmupTicks={100}
                    cooldownTicks={50}
                    onNodeClick={(node: any) => {
                      console.log('Clicked node:', node);
                    }}
                  />
                ) : (
                  <div className="h-full flex items-center justify-center text-gray-500">
                    No graph data available
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Sidebar Info */}
          <div className="space-y-6">
            {/* Choke Points */}
            <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-4">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                Choke Points
              </h3>
              {chokePoints && chokePoints.length > 0 ? (
                <div className="space-y-3">
                  {chokePoints.slice(0, 5).map((point: any, index: number) => (
                    <div
                      key={index}
                      className="p-3 bg-gray-50 dark:bg-gray-700/50 rounded-lg"
                    >
                      <p className="text-sm font-medium text-gray-900 dark:text-white truncate">
                        {point.component}
                      </p>
                      <p className="text-xs text-gray-500 mt-1">
                        {point.dependent_count} dependents
                      </p>
                      {point.max_cvss && (
                        <span className="text-xs text-red-600 font-medium">
                          Max CVSS: {point.max_cvss.toFixed(1)}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-sm text-gray-500">No choke points identified</p>
              )}
            </div>

            {/* Graph Stats */}
            <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-4">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                Graph Statistics
              </h3>
              <div className="space-y-2">
                <div className="flex justify-between text-sm">
                  <span className="text-gray-500">Total Nodes</span>
                  <span className="font-medium">{graphData?.nodes?.length || 0}</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-gray-500">Total Edges</span>
                  <span className="font-medium">{graphData?.edges?.length || 0}</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-gray-500">Components</span>
                  <span className="font-medium">
                    {graphData?.nodes?.filter((n) => n.type === 'component').length || 0}
                  </span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-gray-500">Vulnerabilities</span>
                  <span className="font-medium">
                    {graphData?.nodes?.filter((n) => n.type === 'vulnerability').length || 0}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-12 text-center">
          <ArrowsPointingOutIcon className="h-16 w-16 text-gray-300 mx-auto mb-4" />
          <h3 className="text-lg font-medium text-gray-900 dark:text-white mb-2">
            Select an SBOM to visualize
          </h3>
          <p className="text-gray-500 max-w-md mx-auto">
            Choose an SBOM from the dropdown above to view its dependency graph and
            vulnerability relationships.
          </p>
        </div>
      )}
    </div>
  );
}
