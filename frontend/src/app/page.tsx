'use client';

import { useQuery } from '@tanstack/react-query';
import {
  FolderIcon,
  DocumentTextIcon,
  ShieldExclamationIcon,
  ExclamationTriangleIcon,
} from '@heroicons/react/24/outline';
import { api } from '@/lib/api';
import { StatsCard } from '@/components/stats-card';
import { RiskTrendChart } from '@/components/risk-trend-chart';
import { VulnerabilityDistribution } from '@/components/vulnerability-distribution';
import { RecentAlerts } from '@/components/recent-alerts';
import { TopRiskProjects } from '@/components/top-risk-projects';

interface DashboardStats {
  total_projects: number;
  total_sboms: number;
  total_components: number;
  total_vulnerabilities: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  medium_vulnerabilities: number;
  low_vulnerabilities: number;
  reachable_vulnerabilities: number;
  vulnerabilities_with_exploits: number;
  vulnerabilities_in_kev: number;
}

export default function DashboardPage() {
  const { data: dashboardData, isLoading } = useQuery({
    queryKey: ['dashboard'],
    queryFn: async () => {
      const response = await api.get('/dashboard/');
      return response.data;
    },
  });

  const stats: DashboardStats = dashboardData?.stats || {
    total_projects: 0,
    total_sboms: 0,
    total_components: 0,
    total_vulnerabilities: 0,
    critical_vulnerabilities: 0,
    high_vulnerabilities: 0,
    medium_vulnerabilities: 0,
    low_vulnerabilities: 0,
    reachable_vulnerabilities: 0,
    vulnerabilities_with_exploits: 0,
    vulnerabilities_in_kev: 0,
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Dashboard</h1>
        <p className="text-gray-500 dark:text-gray-400">
          Overview of your SBOM security posture
        </p>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatsCard
          title="Total Projects"
          value={stats.total_projects}
          icon={FolderIcon}
          trend={{ value: 12, label: 'from last month' }}
          isLoading={isLoading}
        />
        <StatsCard
          title="SBOMs Analyzed"
          value={stats.total_sboms}
          icon={DocumentTextIcon}
          trend={{ value: 8, label: 'from last month' }}
          isLoading={isLoading}
        />
        <StatsCard
          title="Total Vulnerabilities"
          value={stats.total_vulnerabilities}
          icon={ShieldExclamationIcon}
          trend={{ value: -5, label: 'from last month' }}
          isLoading={isLoading}
          trendDirection="down"
        />
        <StatsCard
          title="Critical Issues"
          value={stats.critical_vulnerabilities}
          icon={ExclamationTriangleIcon}
          variant="danger"
          isLoading={isLoading}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <RiskTrendChart data={dashboardData?.risk_trend || []} isLoading={isLoading} />
        <VulnerabilityDistribution
          critical={stats.critical_vulnerabilities}
          high={stats.high_vulnerabilities}
          medium={stats.medium_vulnerabilities}
          low={stats.low_vulnerabilities}
          isLoading={isLoading}
        />
      </div>

      {/* Bottom Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <TopRiskProjects projects={dashboardData?.top_risk_projects || []} isLoading={isLoading} />
        <RecentAlerts alerts={dashboardData?.recent_alerts || []} isLoading={isLoading} />
      </div>
    </div>
  );
}
