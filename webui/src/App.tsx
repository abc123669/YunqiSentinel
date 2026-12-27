import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import {
  Activity,
  FileCheck2,
  Globe,
  KeyRound,
  Menu,
  Monitor,
  Moon,
  Scale,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  UserCheck,
  Users,
} from 'lucide-react';
import { sentinelApi, subscribeEventStream, type SseStatus } from './api/client';
import { AuthDialog } from './components/AuthDialog';
import { MobileDrawer } from './components/MobileDrawer';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider, useTheme, type ThemePreference } from './context/ThemeContext';
import { I18nProvider, useI18n } from './i18n/I18nContext';
import type { HubHealthResponse, LiveSecurityEvent } from './types/api';
import { shortHash } from './utils/format';
import { AppealsView } from './views/AppealsView';
import { AuditLogView } from './views/AuditLogView';
import { IpIntelView } from './views/IpIntelView';
import { NodesView } from './views/NodesView';
import { OverviewView, type ViewId } from './views/OverviewView';
import { PlayerRiskView } from './views/PlayerRiskView';
import { ReportsView } from './views/ReportsView';

const VALID_VIEWS: ViewId[] = [
  'overview',
  'reports',
  'players',
  'appeals',
  'ipdb',
  'nodes',
  'audit',
];

function readHashView(): ViewId {
  const cleaned = window.location.hash.replace(/^#\/?/, '').split('?')[0] as ViewId;
  return VALID_VIEWS.includes(cleaned) ? cleaned : 'overview';
}

function ControlPlaneShell() {
  const { t, locale, setLocale } = useI18n();
  const { preference, resolvedTheme, setPreference } = useTheme();
  const { identity, openSignIn, toasts } = useAuth();

  const [activeView, setActiveView] = useState<ViewId>(readHashView);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [health, setHealth] = useState<HubHealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [sseStatus, setSseStatus] = useState<SseStatus>('connecting');
  const [liveEvents, setLiveEvents] = useState<LiveSecurityEvent[]>([]);
  const [refreshSignal, setRefreshSignal] = useState(0);

  // Cross-view handoff tokens
  const [deepReportId, setDeepReportId] = useState<string | null>(null);
  const [autoOpenEnroll, setAutoOpenEnroll] = useState(false);

  const hubUnreachableRef = useRef(t.common.hubUnreachable);
  hubUnreachableRef.current = t.common.hubUnreachable;

  const loadHealth = useCallback(async () => {
    try {
      const h = await sentinelApi.getHealth();
      setHealth(h);
      setHealthError(null);
    } catch (err) {
      setHealthError(err instanceof Error ? err.message : hubUnreachableRef.current);
    }
  }, []);

  const loadHealthRef = useRef(loadHealth);
  loadHealthRef.current = loadHealth;

  // Initial health load + periodic 30s heartbeat (decoupled from locale/theme)
  useEffect(() => {
    void loadHealthRef.current();
    const timer = window.setInterval(() => {
      void loadHealthRef.current();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, []);

  // Subscribe to real-time Hub SSE stream once on mount (stable across locale/theme switches)
  useEffect(() => {
    return subscribeEventStream(
      (evt) => {
        setLiveEvents((prev) => [evt, ...prev].slice(0, 60));
        setRefreshSignal((s) => s + 1);
        void loadHealthRef.current();
      },
      (status) => setSseStatus(status),
    );
  }, []);

  // Sync browser back/forward hash changes
  useEffect(() => {
    const onHashChange = () => setActiveView(readHashView());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigateTo = useCallback(
    (view: ViewId, opts?: { reportId?: string; openEnroll?: boolean }) => {
      setActiveView(view);
      setDrawerOpen(false);
      if (opts?.reportId) setDeepReportId(opts.reportId);
      if (opts?.openEnroll) setAutoOpenEnroll(true);
      const nextHash = `#/${view}`;
      if (window.location.hash !== nextHash) {
        window.history.pushState(null, '', nextHash);
      }
    },
    [],
  );

  const navItems: {
    id: ViewId;
    label: string;
    icon: ReactNode;
    badge?: number;
  }[] = [
    {
      id: 'overview',
      label: t.nav.overview,
      icon: <Activity size={16} aria-hidden="true" />,
    },
    {
      id: 'reports',
      label: t.nav.reports,
      icon: <FileCheck2 size={16} aria-hidden="true" />,
      badge: health?.openReports,
    },
    {
      id: 'players',
      label: t.nav.players,
      icon: <Users size={16} aria-hidden="true" />,
    },
    {
      id: 'appeals',
      label: t.nav.appeals,
      icon: <Scale size={16} aria-hidden="true" />,
      badge: health?.pendingAppeals,
    },
    {
      id: 'ipdb',
      label: t.nav.ipdb,
      icon: <Globe size={16} aria-hidden="true" />,
    },
    {
      id: 'nodes',
      label: t.nav.nodes,
      icon: <Server size={16} aria-hidden="true" />,
      badge: health?.connectedServers,
    },
    {
      id: 'audit',
      label: t.nav.audit,
      icon: <ShieldCheck size={16} aria-hidden="true" />,
    },
  ];

  const brandBlock = (
    <div style={{ display: 'flex', alignItems: 'center', gap: 10, minInlineSize: 0 }}>
      <div className="rail-brand-mark" aria-hidden="true">
        <Shield size={16} strokeWidth={2.3} />
      </div>
      <div className="rail-brand-text">
        <span className="rail-brand-name">{t.appName}</span>
        <span className="rail-brand-sub truncate">{t.appSubtitle}</span>
      </div>
    </div>
  );

  const railNavContent = (
    <>
      <div className="rail-section-label">{t.navSection}</div>
      <nav aria-label={t.navSection} style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        <ul className="rail-nav">
          {navItems.map((item) => (
            <li key={item.id}>
              <button
                type="button"
                className="rail-nav-btn"
                aria-current={activeView === item.id ? 'page' : undefined}
                onClick={() => navigateTo(item.id)}
              >
                {item.icon}
                <span className="rail-nav-label">{item.label}</span>
                {typeof item.badge === 'number' ? (
                  <span className="rail-nav-count">{item.badge}</span>
                ) : null}
              </button>
            </li>
          ))}
        </ul>
      </nav>
      <div className="rail-footer">
        <div className="rail-footer-row">
          <span>{health?.hubName || 'sentinel-hub'}</span>
          <span className="mono">{health ? `v${health.version}` : 'offline'}</span>
        </div>
        <div className="rail-footer-row">
          <span>Hub Key</span>
          <span className="mono">{shortHash(health?.hubKeyId, 10, 4)}</span>
        </div>
      </div>
    </>
  );

  const sseLabel =
    sseStatus === 'live'
      ? t.topbar.sseLive
      : sseStatus === 'connecting'
        ? t.topbar.sseConnecting
        : sseStatus === 'reconnecting'
          ? t.topbar.sseReconnecting
          : t.topbar.sseOffline;

  const themeOptions: { value: ThemePreference; label: string; icon: ReactNode }[] = [
    { value: 'system', label: t.topbar.themeSystem, icon: <Monitor size={13} aria-hidden="true" /> },
    { value: 'light', label: t.topbar.themeLight, icon: <Sun size={13} aria-hidden="true" /> },
    { value: 'dark', label: t.topbar.themeDark, icon: <Moon size={13} aria-hidden="true" /> },
  ];

  return (
    <div className="workbench-shell">
      {/* Desktop Fixed Left Operations Rail */}
      <aside className="ops-rail ops-rail--desktop">
        <div className="rail-brand">{brandBlock}</div>
        {railNavContent}
      </aside>

      {/* Mobile Native <dialog> Navigation Drawer (< 900px) */}
      <MobileDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        brand={brandBlock}
      >
        {railNavContent}
      </MobileDrawer>

      {/* Right Main Column */}
      <div className="workbench-main">
        <header className="status-topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-trigger"
              aria-label={t.topbar.menuOpen}
              aria-expanded={drawerOpen}
              onClick={() => setDrawerOpen(true)}
            >
              <Menu size={17} aria-hidden="true" />
            </button>

            <div className="topbar-title-group">
              <h1 className="topbar-title" title={t.nav[activeView]}>
                {t.nav[activeView]}
              </h1>
              <span className="topbar-subtitle" title={t.navSubtitle[activeView]}>
                {t.navSubtitle[activeView]}
              </span>
            </div>
          </div>

          <div className="topbar-controls">
            {/* Live Hub STH Merkle Root Pill */}
            <button
              type="button"
              className="status-pill-btn mono"
              title={health?.rootHashHex || t.topbar.hubOffline}
              onClick={() => navigateTo('audit')}
            >
              <ShieldCheck
                size={14}
                style={{ color: health ? 'var(--accent)' : 'var(--ink-muted)' }}
                aria-hidden="true"
              />
              <span>
                {t.topbar.sthLabel} #{health?.treeSize ?? 0}
              </span>
              <span style={{ color: 'var(--ink-muted)' }}>
                {health?.rootHashHex ? shortHash(health.rootHashHex, 6, 4) : '—'}
              </span>
            </button>

            {/* Live SSE Stream Indicator */}
            <span className="status-pill-btn" style={{ cursor: 'default' }} title={sseLabel}>
              <span
                className={`live-dot ${
                  sseStatus === 'live'
                    ? 'live-dot--live'
                    : sseStatus === 'connecting' || sseStatus === 'reconnecting'
                      ? 'live-dot--warn'
                      : 'live-dot--err'
                }`}
              />
              <span>{sseLabel}</span>
            </span>

            {/* Bilingual Language Switcher (Default: 中文) */}
            <div className="segmented" role="group" aria-label="Language">
              <button
                type="button"
                className="segmented-btn"
                aria-pressed={locale === 'zh'}
                onClick={() => setLocale('zh')}
              >
                中文
              </button>
              <button
                type="button"
                className="segmented-btn"
                aria-pressed={locale === 'en'}
                onClick={() => setLocale('en')}
              >
                EN
              </button>
            </div>

            {/* 3-State Theme Control (System / Light / Dark) */}
            <div
              className="segmented"
              role="group"
              aria-label={`Theme (${resolvedTheme})`}
            >
              {themeOptions.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  className="segmented-btn"
                  aria-pressed={preference === opt.value}
                  title={
                    opt.value === 'system'
                      ? `${opt.label} (${resolvedTheme})`
                      : opt.label
                  }
                  onClick={() => setPreference(opt.value)}
                >
                  {opt.icon}
                  <span className="sr-only">{opt.label}</span>
                </button>
              ))}
            </div>

            {/* Admin Token Sign-In / Identity Button */}
            <button
              type="button"
              className={`btn btn--sm ${identity ? 'btn--primary' : ''}`}
              onClick={openSignIn}
            >
              {identity ? (
                <>
                  <UserCheck size={14} aria-hidden="true" />
                  <span>{identity.displayName}</span>
                  <span className="mono" style={{ opacity: 0.85, fontSize: 11 }}>
                    {identity.role}
                  </span>
                </>
              ) : (
                <>
                  <KeyRound size={14} aria-hidden="true" />
                  <span>{t.topbar.signIn}</span>
                </>
              )}
            </button>
          </div>
        </header>

        <main className="workbench-content">
          {activeView === 'overview' ? (
            <OverviewView
              health={health}
              healthError={healthError}
              sseStatus={sseStatus}
              liveEvents={liveEvents}
              onRefreshHealth={() => void loadHealth()}
              onNavigate={navigateTo}
            />
          ) : null}

          {activeView === 'reports' ? (
            <ReportsView
              initialReportId={deepReportId}
              onClearInitialReport={() => setDeepReportId(null)}
              refreshSignal={refreshSignal}
            />
          ) : null}

          {activeView === 'players' ? (
            <PlayerRiskView
              refreshSignal={refreshSignal}
              onInspectReport={(id) => navigateTo('reports', { reportId: id })}
            />
          ) : null}

          {activeView === 'appeals' ? (
            <AppealsView
              refreshSignal={refreshSignal}
              onInspectReport={(id) => navigateTo('reports', { reportId: id })}
            />
          ) : null}

          {activeView === 'ipdb' ? <IpIntelView /> : null}

          {activeView === 'nodes' ? (
            <NodesView
              initialOpenEnroll={autoOpenEnroll}
              onClearOpenEnroll={() => setAutoOpenEnroll(false)}
              refreshSignal={refreshSignal}
            />
          ) : null}

          {activeView === 'audit' ? <AuditLogView refreshSignal={refreshSignal} /> : null}
        </main>
      </div>

      {/* Global Native <dialog> Admin Sign-In */}
      <AuthDialog />

      {/* Live Toast Notifications */}
      {toasts.length > 0 ? (
        <div className="toast-stack" aria-live="polite">
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`toast ${toast.kind === 'ok' ? 'toast--ok' : 'toast--err'}`}
            >
              <span
                className={`live-dot ${toast.kind === 'ok' ? 'live-dot--live' : 'live-dot--err'}`}
              />
              <span>{toast.text}</span>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <AuthProvider>
          <ControlPlaneShell />
        </AuthProvider>
      </I18nProvider>
    </ThemeProvider>
  );
}

export default App;
