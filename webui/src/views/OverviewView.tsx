import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Database,
  FileWarning,
  Globe,
  RefreshCw,
  Scale,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { sentinelApi, type SseStatus } from '../api/client';
import {
  EvidenceTierBadge,
  PrivilegedTargetBadge,
  ReportStatusBadge,
  SeverityBadge,
} from '../components/StatusBadges';
import { useI18n } from '../i18n/I18nContext';
import type {
  FederationReport,
  HubHealthResponse,
  LiveSecurityEvent,
  Severity,
} from '../types/api';
import {
  formatEpochSec,
  formatNumber,
  formatPlayerDisplay,
  formatUptime,
  shortHash,
} from '../utils/format';

export type ViewId =
  | 'overview'
  | 'reports'
  | 'players'
  | 'appeals'
  | 'ipdb'
  | 'nodes'
  | 'audit';

interface OverviewViewProps {
  health: HubHealthResponse | null;
  healthError: string | null;
  sseStatus: SseStatus;
  liveEvents: LiveSecurityEvent[];
  onRefreshHealth: () => void;
  onNavigate: (view: ViewId, opts?: { reportId?: string; openEnroll?: boolean }) => void;
}

export function OverviewView({
  health,
  healthError,
  sseStatus,
  liveEvents,
  onRefreshHealth,
  onNavigate,
}: OverviewViewProps) {
  const { t, locale } = useI18n();
  const [reports, setReports] = useState<FederationReport[]>([]);
  const [loading, setLoading] = useState(true);

  const loadReports = useCallback(async () => {
    setLoading(true);
    try {
      const data = await sentinelApi.listReports('ALL', 100);
      setReports(Array.isArray(data) ? data : []);
    } catch {
      setReports([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadReports();
  }, [loadReports]);

  // Refresh summary when live events arrive
  useEffect(() => {
    if (liveEvents.length > 0) {
      void loadReports();
    }
  }, [liveEvents.length, loadReports]);

  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = {
      CRITICAL: 0,
      SEVERE: 0,
      MODERATE: 0,
      MINOR: 0,
    };
    for (const r of reports) {
      if (r.severity in counts) {
        counts[r.severity] += 1;
      }
    }
    return counts;
  }, [reports]);

  const priorityCases = useMemo(() => {
    return reports
      .filter(
        (r) =>
          r.status === 'OPEN' ||
          r.status === 'ESCALATED_STEWARD' ||
          r.status === 'UNDER_REVIEW' ||
          r.targetIsPrivileged,
      )
      .slice(0, 8);
  }, [reports]);

  const totalReports = Math.max(reports.length, 1);

  const formatEventSummary = (evt: LiveSecurityEvent): string => {
    const p = evt.payload;
    const parts: string[] = [];
    if (typeof p.reportId === 'string') parts.push(shortHash(p.reportId, 12, 0));
    if (typeof p.serverName === 'string') parts.push(p.serverName);
    if (typeof p.targetName === 'string') parts.push(p.targetName);
    if (typeof p.category === 'string') parts.push(p.category);
    if (typeof p.decision === 'string') parts.push(p.decision);
    if (typeof p.action === 'string') parts.push(p.action);
    if (typeof p.description === 'string') parts.push(p.description);
    if (typeof p.reason === 'string') parts.push(p.reason);
    return parts.length > 0 ? parts.join(' · ') : JSON.stringify(p).slice(0, 110);
  };

  const eventChipTone = (type: string): string => {
    if (type === 'ANOMALY_ALERT' || type === 'PUNISHMENT_SYNCED') return 'chip--l4';
    if (type === 'REPORT_CREATED') return 'chip--l2';
    if (type === 'APPEAL_UPDATED') return 'chip--l3';
    if (type === 'SERVER_REGISTERED' || type === 'REVIEW_VOTED') return 'chip--accent';
    return 'chip--l1';
  };

  return (
    <>
      {healthError ? (
        <div className="callout callout--danger" role="alert">
          <AlertTriangle size={16} className="callout-icon" aria-hidden="true" />
          <div className="callout-content">
            <span className="callout-title">{t.topbar.hubOffline}</span>
            <span>{healthError}</span>
          </div>
          <button
            type="button"
            className="btn btn--sm"
            style={{ marginInlineStart: 'auto' }}
            onClick={onRefreshHealth}
          >
            <RefreshCw size={13} aria-hidden="true" />
            {t.common.retry}
          </button>
        </div>
      ) : null}

      {/* Quick Onboarding Banner when 0 servers registered */}
      {health && health.connectedServers === 0 ? (
        <section className="onboarding-card" aria-label={t.overview.onboardingTitle}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxInlineSize: '64ch' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Terminal size={17} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              <strong style={{ fontSize: 14.5, color: 'var(--ink-primary)' }}>
                {t.overview.onboardingTitle}
              </strong>
            </div>
            <span style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>
              {t.overview.onboardingDesc}
            </span>
          </div>
          <button
            type="button"
            className="btn btn--primary"
            onClick={() => onNavigate('nodes', { openEnroll: true })}
          >
            {t.overview.onboardingCta}
            <ArrowRight size={14} aria-hidden="true" />
          </button>
        </section>
      ) : null}

      {/* Architectural Hairline KPI Telemetry Strip */}
      <section className="kpi-strip" aria-label="Federation telemetry summary">
        <div className="kpi-cell">
          <span className="kpi-label">
            {t.overview.kpiServers}
            <Server size={13} aria-hidden="true" />
          </span>
          <span className="kpi-value">
            {health ? formatNumber(health.connectedServers) : '—'}
          </span>
          <span
            className="kpi-meta mono"
            title={health ? `${health.hubName || 'Hub'} · v${health.version}` : undefined}
          >
            {health ? `${health.hubName || 'Hub'} · v${health.version}` : '—'}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">
            {t.overview.kpiOpenReports}
            <FileWarning size={13} aria-hidden="true" />
          </span>
          <span
            className="kpi-value"
            style={
              health && health.openReports > 0
                ? { color: 'var(--lvl-3-fg)' }
                : undefined
            }
          >
            {health ? formatNumber(health.openReports) : '—'}
          </span>
          <span className="kpi-meta">
            {reports.filter((r) => r.status === 'ESCALATED_STEWARD').length}{' '}
            {t.reports.filterEscalated}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">
            {t.overview.kpiPendingAppeals}
            <Scale size={13} aria-hidden="true" />
          </span>
          <span className="kpi-value">
            {health ? formatNumber(health.pendingAppeals) : '—'}
          </span>
          <span className="kpi-meta">{t.nav.appeals}</span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">
            {t.overview.kpiMerkleSize}
            <ShieldCheck size={13} aria-hidden="true" />
          </span>
          <span className="kpi-value">
            {health ? formatNumber(health.treeSize) : '—'}
          </span>
          <span className="kpi-meta mono" title={health?.rootHashHex || undefined}>
            {health?.rootHashHex ? shortHash(health.rootHashHex, 12, 6) : '—'}
          </span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">
            {t.overview.kpiIpdbRanges}
            <Globe size={13} aria-hidden="true" />
          </span>
          <span className="kpi-value">
            {health ? formatNumber(health.ipdbLoadedRanges) : '—'}
          </span>
          <span className="kpi-meta">IPv4 + IPv6 + ASN</span>
        </div>

        <div className="kpi-cell">
          <span className="kpi-label">
            {t.overview.kpiUptime}
            <Database size={13} aria-hidden="true" />
          </span>
          <span className="kpi-value" style={{ fontSize: 20 }}>
            {health ? formatUptime(health.uptimeSec, locale) : '—'}
          </span>
          <span className="kpi-meta mono" title={health?.hubKeyId || undefined}>
            {health?.hubKeyId ? shortHash(health.hubKeyId, 12, 4) : '—'}
          </span>
        </div>
      </section>

      {/* Asymmetric 65/35 Split: Live SSE Ticker + Severity Distribution */}
      <div className="split-grid-65-35">
        <section className="panel">
          <div className="panel-header">
            <div className="panel-title-group">
              <h2 className="panel-title">
                <Activity size={15} aria-hidden="true" />
                {t.overview.tickerTitle}
              </h2>
              <p className="panel-subtitle">{t.overview.tickerSub}</p>
            </div>
            <span className="chip chip--mono">
              <span
                className={`live-dot ${
                  sseStatus === 'live'
                    ? 'live-dot--live'
                    : sseStatus === 'reconnecting' || sseStatus === 'connecting'
                      ? 'live-dot--warn'
                      : 'live-dot--err'
                }`}
              />
              {sseStatus.toUpperCase()}
            </span>
          </div>

          {liveEvents.length === 0 ? (
            <div className="empty-state">
              <Activity size={20} aria-hidden="true" />
              <p className="empty-state-desc">{t.overview.tickerEmpty}</p>
            </div>
          ) : (
            <ul className="ticker-list">
              {liveEvents.slice(0, 14).map((evt) => (
                <li key={evt.id} className="ticker-row">
                  <span className={`chip chip--mono ${eventChipTone(evt.type)}`}>
                    {evt.type}
                  </span>
                  <span className="truncate mono" style={{ fontSize: 12 }}>
                    {formatEventSummary(evt)}
                  </span>
                  <span
                    className="mono"
                    style={{ fontSize: 11.5, color: 'var(--ink-muted)', whiteSpace: 'nowrap' }}
                  >
                    {formatEpochSec(Math.floor(evt.receivedAtMs / 1000), locale).slice(11)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <div className="panel-title-group">
              <h2 className="panel-title">{t.overview.distTitle}</h2>
              <p className="panel-subtitle">{t.overview.distSub}</p>
            </div>
            <span className="chip chip--mono">{reports.length}</span>
          </div>

          <div className="panel-body">
            {(
              [
                ['CRITICAL', 'meter-fill--critical'],
                ['SEVERE', 'meter-fill--danger'],
                ['MODERATE', 'meter-fill--warn'],
                ['MINOR', ''],
              ] as const
            ).map(([sev, fillClass]) => {
              const count = severityCounts[sev];
              const pct = Math.round((count / totalReports) * 100);
              return (
                <div key={sev} className="dist-row">
                  <SeverityBadge severity={sev} />
                  <div className="meter-track" aria-hidden="true">
                    <div
                      className={`meter-fill ${fillClass}`}
                      style={{ width: `${count > 0 ? Math.max(pct, 4) : 0}%` }}
                    />
                  </div>
                  <span className="mono" style={{ textAlign: 'end', fontWeight: 600 }}>
                    {count}
                  </span>
                </div>
              );
            })}

            <hr className="divider" />

            <div className="spec-grid" style={{ gridTemplateColumns: 'repeat(2, 1fr)' }}>
              <div className="spec-item">
                <span className="spec-label">{t.reports.filterConfirmed}</span>
                <span className="spec-value mono" style={{ fontWeight: 650 }}>
                  {reports.filter((r) => r.status === 'CONFIRMED').length}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.reports.filterOverturned}</span>
                <span className="spec-value mono" style={{ fontWeight: 650 }}>
                  {reports.filter((r) => r.status === 'OVERTURNED').length}
                </span>
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* High-Priority Open & Privileged Cases */}
      <section className="panel">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">{t.overview.recentAlertsTitle}</h2>
            <p className="panel-subtitle">{t.overview.recentAlertsSub}</p>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn--sm" onClick={() => void loadReports()}>
              <RefreshCw size={13} aria-hidden="true" />
              {t.topbar.refresh}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              onClick={() => onNavigate('reports')}
            >
              {t.overview.viewAllReports}
              <ArrowRight size={13} aria-hidden="true" />
            </button>
          </div>
        </div>

        {loading ? (
          <div className="empty-state">
            <span>{t.common.loading}</span>
          </div>
        ) : priorityCases.length === 0 ? (
          <div className="empty-state">
            <ShieldCheck size={20} style={{ color: 'var(--accent)' }} aria-hidden="true" />
            <p className="empty-state-title">{t.common.noData}</p>
          </div>
        ) : (
          <ul className="ticker-list">
            {priorityCases.map((r) => {
              const target = formatPlayerDisplay(r.target);
              return (
                <li key={r.reportId} className="ticker-row">
                  <div className="chip-row">
                    <ReportStatusBadge status={r.status} />
                    <SeverityBadge severity={r.severity} />
                    {r.targetIsPrivileged ? <PrivilegedTargetBadge /> : null}
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', minInlineSize: 0 }}>
                    <span className="truncate" style={{ fontWeight: 600 }}>
                      {target.name} ·{' '}
                      <span style={{ fontWeight: 400, color: 'var(--ink-secondary)' }}>
                        {t.enums.category[r.category] ?? r.category}
                      </span>
                    </span>
                    <span
                      className="truncate mono"
                      style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}
                      title={`${r.reportId} · ${r.reason || ''}`}
                    >
                      {shortHash(r.reportId, 14, 0)} · {r.reason || '—'}
                    </span>
                  </div>
                  <div className="chip-row" style={{ flexWrap: 'nowrap', flexShrink: 0 }}>
                    <EvidenceTierBadge tier={r.evidenceTier} />
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => onNavigate('reports', { reportId: r.reportId })}
                    >
                      {t.overview.inspectReport}
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </>
  );
}
