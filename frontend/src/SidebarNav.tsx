import React, { useEffect, useRef } from 'react';
import {
  LogOut,
  PanelLeft,
  PanelLeftClose,
  Settings,
  X,
} from 'lucide-react';
import { HoneynetLogo } from './MotionPrimitives';
import type { NavCategory } from './navConfig';
import type { OperatorIdentity } from './api';

interface SidebarNavProps {
  categories: NavCategory[];
  activeTab: string;
  collapsed: boolean;
  mobileOpen: boolean;
  operator: OperatorIdentity;
  dbOnline: boolean;
  mlOnline: boolean;
  healthLoaded: boolean;
  onSelectTab: (id: string) => void;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
  onOpenSecurity: () => void;
  onSignOut: () => void;
  mobileTriggerRef: React.RefObject<HTMLButtonElement | null>;
}

export const SidebarNav: React.FC<SidebarNavProps> = React.memo(({
  categories,
  activeTab,
  collapsed,
  mobileOpen,
  operator,
  dbOnline,
  mlOnline,
  healthLoaded,
  onSelectTab,
  onToggleCollapse,
  onCloseMobile,
  onOpenSecurity,
  onSignOut,
  mobileTriggerRef,
}) => {
  const sidebarRef = useRef<HTMLElement>(null);
  const wasMobileOpen = useRef(false);

  // Mobile drawer Escape-to-close, focus management, and background scroll lock
  useEffect(() => {
    if (!mobileOpen) {
      if (wasMobileOpen.current) {
        wasMobileOpen.current = false;
        mobileTriggerRef.current?.focus({ preventScroll: true });
      }
      return;
    }
    wasMobileOpen.current = true;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const firstFocusable = sidebarRef.current?.querySelector<HTMLElement>('button');
    firstFocusable?.focus({ preventScroll: true });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCloseMobile();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [mobileOpen, onCloseMobile, mobileTriggerRef]);

  return (
    <>
      {mobileOpen && (
        <div
          className="soc-mobile-backdrop"
          aria-hidden="true"
          onClick={onCloseMobile}
        />
      )}

      <aside
        id="soc-primary-sidebar"
        ref={sidebarRef}
        className={`soc-sidebar ${collapsed ? 'collapsed' : 'expanded'} ${mobileOpen ? 'mobile-open' : ''}`}
        aria-label="Workspace sidebar"
      >
        {/* Brand Identity Header */}
        <div className="soc-brand">
          <div className="soc-brand-main">
            <HoneynetLogo size={24} animated={false} />
            {!collapsed && (
              <span className="soc-brand-title">Honeynet</span>
            )}
          </div>
          <button
            type="button"
            className="soc-toggle-btn soc-desktop-collapse-btn"
            onClick={onToggleCollapse}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
          >
            {collapsed ? <PanelLeft size={16} /> : <PanelLeftClose size={16} />}
          </button>
          <button
            type="button"
            className="soc-toggle-btn soc-mobile-close-btn"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
          >
            <X size={16} />
          </button>
        </div>

        {/* Grouped Navigation */}
        <nav className="soc-nav-container" aria-label="Primary SOC navigation">
          {categories.map((cat) => (
            <div key={cat.title} className="soc-nav-group">
              {!collapsed && <div className="soc-nav-section-title">{cat.title}</div>}
              {cat.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                const tooltipId = `nav-tip-${item.id}`;
                return (
                  <button
                    type="button"
                    key={item.id}
                    className={`soc-nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => {
                      onSelectTab(item.id);
                      onCloseMobile();
                    }}
                    aria-label={item.label}
                    aria-current={isActive ? 'page' : undefined}
                    aria-describedby={collapsed ? tooltipId : undefined}
                  >
                    {isActive && <span className="soc-nav-indicator" aria-hidden="true" />}
                    <Icon size={18} className="soc-nav-icon" aria-hidden="true" />
                    {!collapsed && (
                      <>
                        <span className="soc-nav-label">{item.label}</span>
                        {item.badge && (
                          <span className={`soc-nav-badge ${item.badgeTone === 'critical' ? 'critical' : ''}`}>
                            {item.badge}
                          </span>
                        )}
                      </>
                    )}
                    {collapsed && (
                      <span id={tooltipId} role="tooltip" className="soc-nav-tooltip">
                        {item.label}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Compact Sidebar Footer */}
        <div className="soc-sidebar-footer">
          {!collapsed && (
            <div className="soc-footer-status">
              <div className="soc-telemetry-item">
                <span>Backend / DB</span>
                <span className={`soc-telemetry-val ${healthLoaded ? (dbOnline ? 'ok' : 'crit') : ''}`}>
                  {healthLoaded ? (dbOnline ? 'Online' : 'Offline') : 'Checking…'}
                </span>
              </div>
              <div className="soc-telemetry-item">
                <span>ML Classifier</span>
                <span className={`soc-telemetry-val ${healthLoaded ? (mlOnline ? 'ok' : 'warn') : ''}`}>
                  {healthLoaded ? (mlOnline ? 'Loaded' : 'Unavailable') : 'Checking…'}
                </span>
              </div>
            </div>
          )}

          <div className="soc-operator-card" title={collapsed ? `${operator.username} (${operator.role})` : undefined}>
            <div className="soc-operator-avatar" aria-hidden="true">
              {operator.username.substring(0, 2).toUpperCase()}
            </div>
            {!collapsed && (
              <div className="soc-operator-info">
                <span className="soc-operator-name">{operator.username}</span>
                <span className="soc-operator-role">{operator.role}</span>
              </div>
            )}
          </div>

          <div className="soc-footer-actions">
            <button
              type="button"
              className="soc-footer-btn"
              onClick={() => {
                onOpenSecurity();
                onCloseMobile();
              }}
              aria-label="Account security settings"
              title={collapsed ? 'Account security' : undefined}
            >
              <Settings size={16} aria-hidden="true" />
              {!collapsed && <span>Settings</span>}
            </button>
            <button
              type="button"
              className="soc-footer-btn danger"
              onClick={onSignOut}
              aria-label="Sign out"
              title={collapsed ? 'Sign out' : undefined}
            >
              <LogOut size={16} aria-hidden="true" />
              {!collapsed && <span>Sign out</span>}
            </button>
          </div>
        </div>
      </aside>
    </>
  );
});
