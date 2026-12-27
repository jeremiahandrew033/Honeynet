import {
  Activity,
  BarChart3,
  Bell,
  Cpu,
  FileText,
  HeartPulse,
  Radar,
  Server,
  ShieldAlert,
  Users,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

export interface NavItem {
  id: string;
  label: string;
  icon: LucideIcon;
  badge?: string;
  badgeTitle?: string;
  badgeTone?: 'neutral' | 'critical';
}

export interface NavCategory {
  title: string;
  items: NavItem[];
}

export function buildNavCategories(
  role: string,
  totalEventsCount: number,
  unresolvedCriticalAlertCount: number,
): NavCategory[] {
  return [
    {
      title: 'Command',
      items: [
        { id: 'overview', label: 'Technical Workspace', icon: BarChart3 },
        {
          id: 'live-events',
          label: 'Threat Monitoring',
          icon: Activity,
          badge: totalEventsCount > 0 ? totalEventsCount.toLocaleString() : undefined,
          badgeTitle: totalEventsCount > 0 ? `${totalEventsCount.toLocaleString()} total recorded events` : undefined,
          badgeTone: 'neutral',
        },
        { id: 'threat-detection', label: 'Investigations', icon: Radar },
      ],
    },
    {
      title: 'Intelligence',
      items: [
        { id: 'ai-review', label: 'AI Intelligence', icon: Cpu },
        { id: 'attackers', label: 'Threat Origins', icon: Users },
        { id: 'analytics', label: 'Behavior Analytics', icon: ShieldAlert },
        {
          id: 'alerts',
          label: 'Security Alerts',
          icon: Bell,
          badge: unresolvedCriticalAlertCount > 0 ? `${unresolvedCriticalAlertCount} CRIT` : undefined,
          badgeTitle: unresolvedCriticalAlertCount > 0 ? `${unresolvedCriticalAlertCount} retained critical alerts (all time)` : undefined,
          badgeTone: 'critical',
        },
      ],
    },
    {
      title: 'System & Access',
      items: [
        { id: 'ml-perf', label: 'ML Classifier', icon: Cpu },
        { id: 'reports', label: 'Reports', icon: FileText },
        { id: 'control-center', label: 'Control Center', icon: Server },
        { id: 'system-health', label: 'System Health', icon: HeartPulse },
        ...(role === 'admin'
          ? [{ id: 'admin', label: 'Administration', icon: Users }]
          : []),
      ],
    },
  ];
}

export function resolveNavRoute(
  tabId: string,
  categories: NavCategory[],
): { category: string; label: string } {
  for (const cat of categories) {
    const found = cat.items.find((item) => item.id === tabId);
    if (found) return { category: cat.title, label: found.label };
  }
  return { category: 'Workspace', label: 'Overview' };
}
