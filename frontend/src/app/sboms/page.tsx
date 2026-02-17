'use client';

import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useDropzone } from 'react-dropzone';
import toast from 'react-hot-toast';
import {
  DocumentTextIcon,
  ArrowUpTrayIcon,
  MagnifyingGlassIcon,
  FunnelIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
} from '@heroicons/react/24/outline';
import { api } from '@/lib/api';
import Link from 'next/link';

interface SBOM {
  id: string;
  project_id: string;
  name: string;
  version: string;
  format: string;
  status: string;
  component_count: number;
  risk_score: number;
  critical_vulns: number;
  high_vulns: number;
  created_at: string;
}

export default function SBOMsPage() {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ['sboms', page],
    queryFn: async () => {
      const response = await api.get(`/sboms/?page=${page}&page_size=20`);
      return response.data;
    },
  });

  const uploadMutation = useMutation({
    mutationFn: async (file: File) => {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('project_id', '00000000-0000-0000-0000-000000000000'); // TODO: Get from user
      const response = await api.post('/sboms/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      return response.data;
    },
    onSuccess: () => {
      toast.success('SBOM uploaded successfully');
      queryClient.invalidateQueries({ queryKey: ['sboms'] });
    },
    onError: (error: any) => {
      toast.error(error.response?.data?.detail || 'Upload failed');
    },
  });

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    accept: {
      'application/json': ['.json'],
      'application/xml': ['.xml'],
    },
    onDrop: (files) => {
      if (files.length > 0) {
        uploadMutation.mutate(files[0]);
      }
    },
  });

  const sboms: SBOM[] = data?.items || [];
  const total = data?.total || 0;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white">SBOMs</h1>
          <p className="text-gray-500 dark:text-gray-400">
            Manage and analyze Software Bill of Materials
          </p>
        </div>
      </div>

      {/* Upload Area */}
      <div
        {...getRootProps()}
        className={`border-2 border-dashed rounded-lg p-8 text-center cursor-pointer transition-colors ${
          isDragActive
            ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20'
            : 'border-gray-300 dark:border-gray-700 hover:border-gray-400'
        }`}
      >
        <input {...getInputProps()} />
        <ArrowUpTrayIcon className="h-12 w-12 text-gray-400 mx-auto mb-4" />
        <p className="text-lg font-medium text-gray-700 dark:text-gray-300">
          {isDragActive ? 'Drop SBOM here' : 'Drag & drop SBOM file'}
        </p>
        <p className="text-sm text-gray-500 mt-1">
          Supports CycloneDX (JSON/XML) and SPDX formats
        </p>
      </div>

      {/* Search and Filters */}
      <div className="flex items-center gap-4">
        <div className="relative flex-1 max-w-md">
          <MagnifyingGlassIcon className="absolute left-3 top-1/2 -translate-y-1/2 h-5 w-5 text-gray-400" />
          <input
            type="text"
            placeholder="Search SBOMs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-10 pr-4 py-2 border border-gray-300 dark:border-gray-700 rounded-lg bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
          />
        </div>
        <button className="flex items-center gap-2 px-4 py-2 border border-gray-300 dark:border-gray-700 rounded-lg hover:bg-gray-50 dark:hover:bg-gray-800">
          <FunnelIcon className="h-5 w-5" />
          Filters
        </button>
      </div>

      {/* SBOMs Table */}
      <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 overflow-hidden">
        <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
          <thead className="bg-gray-50 dark:bg-gray-900">
            <tr>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Name
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Format
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Components
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Risk Score
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Vulnerabilities
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Status
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
            {isLoading ? (
              [...Array(5)].map((_, i) => (
                <tr key={i} className="animate-pulse">
                  <td colSpan={6} className="px-6 py-4">
                    <div className="h-4 bg-gray-200 dark:bg-gray-700 rounded"></div>
                  </td>
                </tr>
              ))
            ) : sboms.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-6 py-12 text-center">
                  <DocumentTextIcon className="h-12 w-12 text-gray-300 mx-auto mb-3" />
                  <p className="text-gray-500 dark:text-gray-400">No SBOMs found</p>
                </td>
              </tr>
            ) : (
              sboms.map((sbom) => (
                <tr
                  key={sbom.id}
                  className="hover:bg-gray-50 dark:hover:bg-gray-700/50"
                >
                  <td className="px-6 py-4">
                    <Link
                      href={`/sboms/${sbom.id}`}
                      className="text-sm font-medium text-blue-600 hover:text-blue-700"
                    >
                      {sbom.name}
                    </Link>
                    <p className="text-xs text-gray-500">v{sbom.version}</p>
                  </td>
                  <td className="px-6 py-4">
                    <span className="text-xs uppercase bg-gray-100 dark:bg-gray-700 px-2 py-1 rounded">
                      {sbom.format}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-900 dark:text-white">
                    {sbom.component_count.toLocaleString()}
                  </td>
                  <td className="px-6 py-4">
                    <span
                      className={`text-sm font-medium px-2 py-1 rounded ${
                        sbom.risk_score >= 80
                          ? 'bg-red-100 text-red-800'
                          : sbom.risk_score >= 60
                          ? 'bg-orange-100 text-orange-800'
                          : sbom.risk_score >= 40
                          ? 'bg-yellow-100 text-yellow-800'
                          : 'bg-green-100 text-green-800'
                      }`}
                    >
                      {sbom.risk_score}
                    </span>
                  </td>
                  <td className="px-6 py-4">
                    <div className="flex gap-2 text-xs">
                      {sbom.critical_vulns > 0 && (
                        <span className="text-red-600 font-medium">
                          {sbom.critical_vulns}C
                        </span>
                      )}
                      {sbom.high_vulns > 0 && (
                        <span className="text-orange-600 font-medium">
                          {sbom.high_vulns}H
                        </span>
                      )}
                      {sbom.critical_vulns === 0 && sbom.high_vulns === 0 && (
                        <span className="text-green-600">None</span>
                      )}
                    </div>
                  </td>
                  <td className="px-6 py-4">
                    <span
                      className={`text-xs px-2 py-1 rounded-full ${
                        sbom.status === 'completed'
                          ? 'bg-green-100 text-green-800'
                          : sbom.status === 'processing'
                          ? 'bg-yellow-100 text-yellow-800'
                          : sbom.status === 'failed'
                          ? 'bg-red-100 text-red-800'
                          : 'bg-gray-100 text-gray-800'
                      }`}
                    >
                      {sbom.status}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between">
        <p className="text-sm text-gray-500">
          Showing {sboms.length} of {total} SBOMs
        </p>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            disabled={page === 1}
            className="p-2 border border-gray-300 dark:border-gray-700 rounded-lg disabled:opacity-50"
          >
            <ChevronLeftIcon className="h-5 w-5" />
          </button>
          <span className="text-sm text-gray-700 dark:text-gray-300">Page {page}</span>
          <button
            onClick={() => setPage((p) => p + 1)}
            disabled={sboms.length < 20}
            className="p-2 border border-gray-300 dark:border-gray-700 rounded-lg disabled:opacity-50"
          >
            <ChevronRightIcon className="h-5 w-5" />
          </button>
        </div>
      </div>
    </div>
  );
}
