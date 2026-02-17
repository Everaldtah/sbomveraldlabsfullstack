'use client';

import { ArrowUpIcon, ArrowDownIcon } from '@heroicons/react/24/outline';
import clsx from 'clsx';

interface StatsCardProps {
  title: string;
  value: number;
  icon: React.ElementType;
  trend?: {
    value: number;
    label: string;
  };
  trendDirection?: 'up' | 'down';
  variant?: 'default' | 'danger' | 'warning' | 'success';
  isLoading?: boolean;
}

export function StatsCard({
  title,
  value,
  icon: Icon,
  trend,
  trendDirection = 'up',
  variant = 'default',
  isLoading = false,
}: StatsCardProps) {
  if (isLoading) {
    return (
      <div className="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 p-6 animate-pulse">
        <div className="h-8 bg-gray-200 dark:bg-gray-700 rounded w-1/3 mb-4"></div>
        <div className="h-10 bg-gray-200 dark:bg-gray-700 rounded w-1/2"></div>
      </div>
    );
  }

  const variantStyles = {
    default: 'bg-white dark:bg-gray-800 border-gray-200 dark:border-gray-700',
    danger: 'bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-800',
    warning: 'bg-yellow-50 dark:bg-yellow-900/20 border-yellow-200 dark:border-yellow-800',
    success: 'bg-green-50 dark:bg-green-900/20 border-green-200 dark:border-green-800',
  };

  const iconStyles = {
    default: 'bg-blue-100 text-blue-600 dark:bg-blue-900/30 dark:text-blue-400',
    danger: 'bg-red-100 text-red-600 dark:bg-red-900/30 dark:text-red-400',
    warning: 'bg-yellow-100 text-yellow-600 dark:bg-yellow-900/30 dark:text-yellow-400',
    success: 'bg-green-100 text-green-600 dark:bg-green-900/30 dark:text-green-400',
  };

  const isPositiveTrend = trendDirection === 'up' ? trend && trend.value > 0 : trend && trend.value < 0;

  return (
    <div className={clsx('rounded-lg border p-6', variantStyles[variant])}>
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm font-medium text-gray-600 dark:text-gray-400">{title}</p>
          <p className={clsx(
            'text-3xl font-bold mt-2',
            variant === 'default' ? 'text-gray-900 dark:text-white' :
            variant === 'danger' ? 'text-red-700 dark:text-red-400' :
            variant === 'warning' ? 'text-yellow-700 dark:text-yellow-400' :
            'text-green-700 dark:text-green-400'
          )}>
            {value.toLocaleString()}
          </p>
        </div>
        <div className={clsx('p-3 rounded-lg', iconStyles[variant])}>
          <Icon className="h-6 w-6" />
        </div>
      </div>

      {trend && (
        <div className="mt-4 flex items-center text-sm">
          <span className={clsx(
            'flex items-center font-medium',
            isPositiveTrend ? 'text-green-600' : 'text-red-600'
          )}>
            {isPositiveTrend ? (
              <ArrowUpIcon className="h-4 w-4 mr-1" />
            ) : (
              <ArrowDownIcon className="h-4 w-4 mr-1" />
            )}
            {Math.abs(trend.value)}%
          </span>
          <span className="text-gray-500 dark:text-gray-400 ml-2">{trend.label}</span>
        </div>
      )}
    </div>
  );
}
