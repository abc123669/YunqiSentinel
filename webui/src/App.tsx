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
  ShieldCheck,
  Sun,
  Users,
} from 'lucide-react';
import { sentinelApi, subscribeEventStream, type SseStatus } from './api/client';
import { AuthDialog } from './components/AuthDialog';
import {
  AuroraSkyCanvas,
  GlassSurface,
  SpringSegmentedControl,
  type SpringSegmentOption,
} from './components/LiquidGlass';
import { MobileDrawer } from './components/MobileDrawer';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider, useTheme, type ThemePreference } from './context/ThemeContext';
import { I18nProvider, useI18n } from './i18n/I18nContext';
import type { Locale } from './i18n/translations';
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

function YunqiGlassBrandMark() {
  return (
    <div className="brand-mark" aria-hidden="true">
      <svg
        width="24"
        height="24"
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <path d="M16 5.5L21.4 10.9L16 16.3L10.6 10.9L16 5.5Z" fill="#bddcff" />
        <circle cx="16" cy="10.9" r="1.7" fill="#090f26" />
        <path
          d="M7.8 21.6C7.8 18.8 10.1 16.7 13 16.7C14.1 16.7 15.1 17.05 16 17.65C16.9 17.05 17.9 16.7 19 16.7C21.9 16.7 24.2 18.8 24.2 21.6C24.2 23.3 22.8 24.7 21.1 24.7H10.9C9.2 24.7 7.8 23.3 7.8 21.6Z"
          fill="white"
          fillOpacity="0.95"
        />
      </svg>
    </div>
  );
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

  useEffect(() => {
    void loadHealthRef.current();
    const timer = window.setInterval(() => {
      void loadHealthRef.current();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, []);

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
      icon: <Activity size={15} strokeWidth={1.9} aria-hidden="true" />,
    },
    {
      id: 'reports',
      label: t.nav.reports,
      icon: <FileCheck2 size={15} strokeWidth={1.9} aria-hidden="true" />,
      badge: health?.openReports,
    },
    {
      id: 'players',
      label: t.nav.players,
      icon: <Users size={15} strokeWidth={1.9} aria-hidden="true" />,
    },
    {
      id: 'appeals',
      label: t.nav.appeals,
      icon: <Scale size={15} strokeWidth={1.9} aria-hidden="true" />,
      badge: health?.pendingAppeals,
    },
    {
      id: 'ipdb',
      label: t.nav.ipdb,
      icon: <Globe size={15} strokeWidth={1.9} aria-hidden="true" />,
    },
    {
      id: 'nodes',
      label: t.nav.nodes,
      icon: <Server size={15} strokeWidth={1.9} aria-hidden="true" />,
      badge: health?.connectedServers,
    },
    {
      id: 'audit',
      label: t.nav.audit,
      icon: <ShieldCheck size={15} strokeWidth={1.9} aria-hidden="true" />,
    },
  ];

  const navSpringOptions: SpringSegmentOption<ViewId>[] = navItems.map((item) => ({
    value: item.id,
    label: item.label,
    icon: item.icon,
    badge: item.badge,
  }));

  const localeOptions: SpringSegmentOption<Locale>[] = [
    { value: 'zh', label: '中文' },
    { value: 'en', label: 'EN' },
  ];

  const themeOptions: SpringSegmentOption<ThemePreference>[] = [
    {
      value: 'light',
      label: <Sun size={13} aria-hidden="true" />,
      title: t.topbar.themeLight,
      ariaLabel: t.topbar.themeLight,
    },
    {
      value: 'dark',
      label: <Moon size={13} aria-hidden="true" />,
      title: t.topbar.themeDark,
      ariaLabel: t.topbar.themeDark,
    },
    {
      value: 'system',
      label: <Monitor size={13} aria-hidden="true" />,
      title: `${t.topbar.themeSystem} (${resolvedTheme})`,
      ariaLabel: t.topbar.themeSystem,
    },
  ];

  const sseLabel =
    sseStatus === 'live'
      ? t.topbar.sseLive
      : sseStatus === 'connecting'
        ? t.topbar.sseConnecting
        : sseStatus === 'reconnecting'
          ? t.topbar.sseReconnecting
          : t.topbar.sseOffline;

  const brandBlock = (
    <div className="brand-lockup">
      <YunqiGlassBrandMark />
      <div className="brand-text">
        <span className="brand-name">{t.appName}</span>
        <span className="brand-sub truncate">{t.appSubtitle}</span>
      </div>
    </div>
  );

  const mobileNavContent = (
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
          <span className="truncate">{health?.hubName || 'sentinel-hub'}</span>
          <span className="mono">{health ? `v${health.version}` : 'offline'}</span>
        </div>
        <div className="rail-footer-row">
          <span>Hub Key</span>
          <span className="mono">{shortHash(health?.hubKeyId, 10, 4)}</span>
        </div>
      </div>
    </>
  );

  return (
    <>
      <AuroraSkyCanvas theme={resolvedTheme} />

      <div className="glass-shell">
        {/* Floating Liquid Glass Command Bar */}
        <GlassSurface as="header" className="glass-command-bar" radius={28}>
          <div className="command-left">
            <button
              type="button"
              className="mobile-menu-trigger"
              aria-label={t.topbar.menuOpen}
              aria-expanded={drawerOpen}
              onClick={() => setDrawerOpen(true)}
            >
              <Menu size={17} aria-hidden="true" />
            </button>
            {brandBlock}
          </div>

          <div className="command-right">
            <div className="topbar-telemetry">
              <span className="topbar-sync" title={sseLabel}>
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

              <span className="topbar-divider" aria-hidden="true" />

              <button
                type="button"
                className="topbar-sth-link mono"
                title={health?.rootHashHex || t.topbar.hubOffline}
                onClick={() => navigateTo('audit')}
              >
                <ShieldCheck
                  size={13}
                  style={{ color: health ? 'var(--accent)' : 'var(--ink-muted)' }}
                  aria-hidden="true"
                />
                <span>#{health?.treeSize ?? 0}</span>
                <span style={{ color: 'var(--ink-muted)' }}>
                  {health?.rootHashHex ? shortHash(health.rootHashHex, 6, 4) : '—'}
                </span>
              </button>
            </div>

            <SpringSegmentedControl
              options={localeOptions}
              value={locale}
              onChange={setLocale}
              ariaLabel="Language"
              size="sm"
            />

            <SpringSegmentedControl
              options={themeOptions}
              value={preference}
              onChange={setPreference}
              ariaLabel={`Theme (${resolvedTheme})`}
              size="sm"
            />

            <button
              type="button"
              className={`btn btn--sm btn--account ${identity ? 'btn--account-active' : ''}`}
              onClick={openSignIn}
            >
              {identity ? (
                <>
                  <span className="live-dot live-dot--live" aria-hidden="true" />
                  <span>{identity.displayName}</span>
                  <span className="mono" style={{ color: 'var(--ink-muted)', fontSize: 11 }}>
                    {identity.role}
                  </span>
                </>
              ) : (
                <>
                  <KeyRound size={13} style={{ color: 'var(--accent)' }} aria-hidden="true" />
                  <span>{t.topbar.signIn}</span>
                </>
              )}
            </button>
          </div>
        </GlassSurface>

        {/* Floating Spring-Physics Liquid Glass Navigation Dock */}
        <nav className="glass-nav-dock" aria-label={t.navSection}>
          <SpringSegmentedControl
            options={navSpringOptions}
            value={activeView}
            onChange={(v) => navigateTo(v)}
            ariaLabel={t.navSection}
            size="nav"
            refract
          />
        </nav>

        {/* Current View Title & Hub Metadata */}
        <div className="view-heading-bar">
          <div>
            <h1 className="view-title">{t.nav[activeView]}</h1>
            <p className="view-subtitle">{t.navSubtitle[activeView]}</p>
          </div>
          <div className="view-hub-meta mono">
            <span>{health?.hubName || 'sentinel-hub'}</span>
            <span>·</span>
            <span>{health ? `v${health.version}` : 'offline'}</span>
            {health?.hubKeyId ? (
              <>
                <span>·</span>
                <span>{shortHash(health.hubKeyId, 10, 4)}</span>
              </>
            ) : null}
          </div>
        </div>

        {/* Main Workspace */}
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

      {/* Mobile Native <dialog> Navigation Drawer (< 960px) */}
      <MobileDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        brand={brandBlock}
      >
        {mobileNavContent}
      </MobileDrawer>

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
    </>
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
