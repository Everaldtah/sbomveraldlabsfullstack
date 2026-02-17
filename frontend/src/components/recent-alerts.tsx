'use client';

import Link from 'next/link';
import { BellIcon, ExclamationTriangleIcon } from '@heroicons/react/24/outline';
import clsx from 'clsx';

interface Alert {
  alert_id: string;
  alert_type: string;
  severity: string;
  title: string;
  project_name: string;
  cve_id?: string;
  created_at: string;
}

interface RecentAlertsProps {
  alerts: Alert[];
  isLoading?: boolean;
}

const severityStyles = {
  critical: 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400',
  high: 'bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400',
  medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400',
  low: 'bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400',
  info: 'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-400',
};

export function RecentAlerts({ alerts, isLoading }: RecentAlertsProps) {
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
          Recent Alerts
        </h3>
        <Link
          href="/alerts"
          className="text-sm text-blue-600 hover:text-blue-700 dark:text-blue-400"
        >
          View all
        </Link>
      </div>

      {alerts.length === 0 ? (
        <div className="text-center py-8">
          <BellIcon className="h-12 w-12 text-gray-300 mx-auto mb-3" />
          <p className="text-gray-500 dark:text-gray-400">No recent alerts</p>
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.slice(0, 5).map((alert) => (
            <div
              key={alert.alert_id}
              className="flex items-start gap-3 p-3 rounded-lg hover:bg-gray-50 dark:hover:bg-gray-700/50 transition-colors"
            >
              <div className={clsx(
                'flex-shrink-0 w-2 h-2 mt-2 rounded-full',
                alert.severity === 'critical' && 'bg-red-500',
                alert.severity === 'high' && 'bg-orange-500',
                alert.severity === 'medium' && 'bg-yellow-500',
                alert.severity === 'low' && 'bg-blue-500',
              )} />
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <span className={clsx(
                    'text-xs font-medium px-2 py-0.5 rounded-full',
                    severityStyles[alert.severity as keyof typeof severityStyles]
                  )}>
                    {alert.severity.toUpperCase()}
                  </span>
                  {alert.cve_id && (
                    <span className="text-xs text-gray-500">{alert.cve_id}</span>
                  )}
                </div>
                <p className="text-sm font-medium text-gray-900 dark:text-white mt-1 truncate">
                  {alert.title}
                </p>
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  {alert.project_name} • {new Date(alert.created_at).toLocaleDateString()}
                </p>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
