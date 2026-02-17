'use client';

import Link from 'next/link';
import { ArrowTrendingUpIcon, ArrowTrendingDownIcon, MinusIcon } from '@heroicons/react/24/outline';
import clsx from 'clsx';

interface Project {
  project_id: string;
  project_name: string;
  risk_score: number;
  critical_count: number;
  high_count: number;
  last_scan_date?: string;
  trend: string;
}

interface TopRiskProjectsProps {
  projects: Project[];
  isLoading?: boolean;
}

const getRiskLevel = (score: number) => {
  if (score >= 80) return { label: 'Critical', color: 'text-red-600 bg-red-100' };
  if (score >= 60) return { label: 'High', color: 'text-orange-600 bg-orange-100' };
  if (score >= 40) return { label: 'Medium', color: 'text-yellow-600 bg-yellow-100' };
  return { label: 'Low', color: 'text-green-600 bg-green-100' };
};

export function TopRiskProjects({ projects, isLoading }: TopRiskProjectsProps) {
  if (isLoading) {
    return (
      <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-6 animate-pulse">
        <div className="h-6 bg-gray-200 dark:bg-gray-700 rounded w-1/3 mb-4"></div>
        <div className="space-y-3">
          {[...Array(5)].map((_, i) => (
            <div key={i} className="h-12 bg-gray-200 dark:bg-gray-700 rounded"></div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-6">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-lg font-semibold text-gray-900 dark:text-white">
          Top Risk Projects
        </h3>
        <Link
          href="/projects"
          className="text-sm text-blue-600 hover:text-blue-700 dark:text-blue-400"
        >
          View all
        </Link>
      </div>

      {projects.length === 0 ? (
        <div className="text-center py-8">
          <p className="text-gray-500 dark:text-gray-400">No projects found</p>
        </div>
      ) : (
        <div className="space-y-3">
          {projects.slice(0, 5).map((project) => {
            const riskLevel = getRiskLevel(project.risk_score);
            return (
              <Link
                key={project.project_id}
                href={`/projects/${project.project_id}`}
                className="flex items-center justify-between p-3 rounded-lg hover:bg-gray-50 dark:hover:bg-gray-700/50 transition-colors"
              >
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <p className="text-sm font-medium text-gray-900 dark:text-white truncate">
                      {project.project_name}
                    </p>
                    {project.trend === 'increasing' && (
                      <ArrowTrendingUpIcon className="h-4 w-4 text-red-500" />
                    )}
                    {project.trend === 'decreasing' && (
                      <ArrowTrendingDownIcon className="h-4 w-4 text-green-500" />
                    )}
                    {project.trend === 'stable' && (
                      <MinusIcon className="h-4 w-4 text-gray-400" />
                    )}
                  </div>
                  <div className="flex items-center gap-3 mt-1">
                    <span className="text-xs text-gray-500">
                      {project.critical_count > 0 && (
                        <span className="text-red-600 font-medium">
                          {project.critical_count} Critical
                        </span>
                      )}
                      {project.critical_count > 0 && project.high_count > 0 && (
                        <span className="mx-1">•</span>
                      )}
                      {project.high_count > 0 && (
                        <span className="text-orange-600 font-medium">
                          {project.high_count} High
                        </span>
                      )}
                      {project.critical_count === 0 && project.high_count === 0 && (
                        <span className="text-green-600">No critical issues</span>
                      )}
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className={clsx(
                    'text-xs font-medium px-2 py-1 rounded',
                    riskLevel.color
                  )}>
                    {project.risk_score}
                  </span>
                </div>
              </Link>
            );
          })}
        </div>
      )}
    </div>
  );
}
