'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  MagnifyingGlassIcon,
  ShieldExclamationIcon,
  FunnelIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  BugAntIcon,
} from '@heroicons/react/24/outline';
import { api } from '@/lib/api';
import Link from 'next/link';

interface Vulnerability {
  id: string;
  cve_id: string;
  summary?: string;
  cvss_score?: number;
  cvss_severity?: string;
  epss_score?: number;
  exploit_available: boolean;
  exploit_in_kev: boolean;
  published_date?: string;
}

const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export default function VulnerabilitiesPage() {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('');

  const { data, isLoading } = useQuery({
    queryKey: ['vulnerabilities', page, severityFilter],
    queryFn: async () => {
      let url = `/vulnerabilities/?page=${page}&page_size=20`;
      if (severityFilter) {
        url += `&severity=${severityFilter}`;
      }
      const response = await api.get(url);
      return response.data;
    },
  });

  const { data: searchResults, isLoading: isSearching } = useQuery({
    queryKey: ['vulnerability-search', search],
    queryFn: async () => {
      if (!search || search.length < 2) return null;
      const response = await api.get(`/vulnerabilities/search?q=${search}`);
      return response.data;
    },
    enabled: search.length >= 2,
  });

  const vulnerabilities: Vulnerability[] = searchResults?.items || data?.items || [];
  const total = searchResults?.total || data?.total || 0;

  const getSeverityClass = (severity?: string) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400';
      case 'HIGH':
        return 'bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400';
      case 'MEDIUM':
        return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400';
      case 'LOW':
        return 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400';
      default:
        return 'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-400';
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Vulnerabilities</h1>
        <p className="text-gray-500 dark:text-gray-400">
          Browse and search known vulnerabilities
        </p>
      </div>

      {/* Search and Filters */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center gap-4">
        <div className="relative flex-1 max-w-md w-full">
          <MagnifyingGlassIcon className="absolute left-3 top-1/2 -translate-y-1/2 h-5 w-5 text-gray-400" />
          <input
            type="text"
            placeholder="Search CVEs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-10 pr-4 py-2 border border-gray-300 dark:border-gray-700 rounded-lg bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
          />
        </div>
        <div className="flex items-center gap-2">
          <FunnelIcon className="h-5 w-5 text-gray-500" />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="border border-gray-300 dark:border-gray-700 rounded-lg px-3 py-2 bg-white dark:bg-gray-800"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      {/* Vulnerabilities Table */}
      <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 overflow-hidden">
        <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
          <thead className="bg-gray-50 dark:bg-gray-900">
            <tr>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                CVE ID
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Severity
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                CVSS
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                EPSS
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Exploit Status
              </th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                Published
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
            {isLoading || isSearching ? (
              [...Array(5)].map((_, i) => (
                <tr key={i} className="animate-pulse">
                  <td colSpan={6} className="px-6 py-4">
                    <div className="h-4 bg-gray-200 dark:bg-gray-700 rounded"></div>
                  </td>
                </tr>
              ))
            ) : vulnerabilities.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-6 py-12 text-center">
                  <ShieldExclamationIcon className="h-12 w-12 text-gray-300 mx-auto mb-3" />
                  <p className="text-gray-500 dark:text-gray-400">No vulnerabilities found</p>
                </td>
              </tr>
            ) : (
              vulnerabilities.map((vuln) => (
                <tr
                  key={vuln.id}
                  className="hover:bg-gray-50 dark:hover:bg-gray-700/50"
                >
                  <td className="px-6 py-4">
                    <Link
                      href={`/vulnerabilities/${vuln.id}`}
                      className="text-sm font-medium text-blue-600 hover:text-blue-700"
                    >
                      {vuln.cve_id}
                    </Link>
                    {vuln.summary && (
                      <p className="text-xs text-gray-500 truncate max-w-md mt-1">
                        {vuln.summary}
                      </p>
                    )}
                  </td>
                  <td className="px-6 py-4">
                    <span
                      className={`text-xs font-medium px-2 py-1 rounded ${getSeverityClass(
                        vuln.cvss_severity
                      )}`}
                    >
                      {vuln.cvss_severity || 'Unknown'}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-900 dark:text-white">
                    {vuln.cvss_score?.toFixed(1) || 'N/A'}
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-900 dark:text-white">
                    {vuln.epss_score ? `${(vuln.epss_score * 100).toFixed(1)}%` : 'N/A'}
                  </td>
                  <td className="px-6 py-4">
                    <div className="flex gap-2">
                      {vuln.exploit_in_kev && (
                        <span className="text-xs bg-red-100 text-red-800 px-2 py-1 rounded">
                          KEV
                        </span>
                      )}
                      {vuln.exploit_available && !vuln.exploit_in_kev && (
                        <span className="text-xs bg-orange-100 text-orange-800 px-2 py-1 rounded">
                          PoC
                        </span>
                      )}
                      {!vuln.exploit_available && !vuln.exploit_in_kev && (
                        <span className="text-xs text-gray-500">None</span>
                      )}
                    </div>
                  </td>
                  <td className="px-6 py-4 text-sm text-gray-500">
                    {vuln.published_date
                      ? new Date(vuln.published_date).toLocaleDateString()
                      : 'N/A'}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {!search && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-gray-500">
            Showing {vulnerabilities.length} of {total} vulnerabilities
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
              disabled={vulnerabilities.length < 20}
              className="p-2 border border-gray-300 dark:border-gray-700 rounded-lg disabled:opacity-50"
            >
              <ChevronRightIcon className="h-5 w-5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
