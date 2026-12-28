import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { sentinelApi, type SseStatus } from '../api/client';
import {
  GlassExpandable,
  GlassGlowChart,
  GlassSurface,
} from '../components/LiquidGlass';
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

const SEVERITY_DOT_CLASS: Record<Severity, string> = {
  CRITICAL: 'docket-dot--l5',
  SEVERE: 'docket-dot--l4',
  MODERATE: 'docket-dot--l2',
  MINOR: 'docket-dot--l1',
};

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

  // Build 12-bucket activity curve from real report timestamps for the luminous YunqiGlass chart
  const reportCurve = useMemo(() => {
    const buckets = Array.from({ length: 12 }, () => 0);
    if (reports.length === 0) return buckets;
    const times = reports
      .map((r) => r.createdAtEpochSec || 0)
      .filter((ts) => ts > 0);
    if (times.length === 0) {
      buckets[11] = reports.length;
      return buckets;
    }
    const minTs = Math.min(...times);
    const maxTs = Math.max(...times);
    const span = Math.max(1, maxTs - minTs);
    for (const ts of times) {
      const idx = Math.min(11, Math.floor(((ts - minTs) / span) * 11.99));
      buckets[idx] = (buckets[idx] ?? 0) + 1;
    }
    return buckets;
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

  const totalReports = reports.length;
  const escalatedCount = reports.filter((r) => r.status === 'ESCALATED_STEWARD').length;
  const confirmedCount = reports.filter((r) => r.status === 'CONFIRMED').length;
  const overturnedCount = reports.filter((r) => r.status === 'OVERTURNED').length;

  const formatEventSummary = (evt: LiveSecurityEvent): string => {
    const p = evt.payload;
    const parts: string[] = [];
    if (typeof p.targetName === 'string') parts.push(p.targetName);
    if (typeof p.serverName === 'string') parts.push(p.serverName);
    if (typeof p.category === 'string') parts.push(p.category);
    if (typeof p.decision === 'string') parts.push(p.decision);
    if (typeof p.action === 'string') parts.push(p.action);
    if (typeof p.reportId === 'string') parts.push(shortHash(p.reportId, 10, 0));
    if (typeof p.description === 'string') parts.push(p.description);
    if (typeof p.reason === 'string') parts.push(p.reason);
    return parts.length > 0 ? parts.join(' · ') : JSON.stringify(p).slice(0, 96);
  };

  const timelineDotTone = (type: string): string => {
    if (type === 'ANOMALY_ALERT' || type === 'PUNISHMENT_SYNCED') return 'timeline-dot--l4';
    if (type === 'REPORT_CREATED') return 'timeline-dot--l2';
    if (type === 'APPEAL_UPDATED') return 'timeline-dot--l3';
    if (type === 'SERVER_REGISTERED' || type === 'REVIEW_VOTED') return 'timeline-dot--accent';
    return 'timeline-dot--l1';
  };

  const severityRows: {
    key: Severity;
    segClass: string;
    dotClass: string;
    count: number;
  }[] = [
    {
      key: 'CRITICAL',
      segClass: 'segmented-bar-seg--critical',
      dotClass: 'docket-dot--l5',
      count: severityCounts.CRITICAL,
    },
    {
      key: 'SEVERE',
      segClass: 'segmented-bar-seg--severe',
      dotClass: 'docket-dot--l4',
      count: severityCounts.SEVERE,
    },
    {
      key: 'MODERATE',
      segClass: 'segmented-bar-seg--moderate',
      dotClass: 'docket-dot--l2',
      count: severityCounts.MODERATE,
    },
    {
      key: 'MINOR',
      segClass: 'segmented-bar-seg--minor',
      dotClass: 'docket-dot--l1',
      count: severityCounts.MINOR,
    },
  ];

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
        <GlassSurface
          as="section"
          className="onboarding-card"
          radius={28}
          ariaLabel={t.overview.onboardingTitle}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxInlineSize: '64ch' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Terminal size={16} style={{ color: 'var(--accent)' }} aria-hidden="true" />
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
        </GlassSurface>
      ) : null}

      {/* Unified Liquid Glass Telemetry Ribbon with Real SDF Optical Refraction */}
      <GlassSurface
        as="section"
        className="metrics-ribbon"
        radius={30}
        ariaLabel="Federation telemetry summary"
      >
        <div className="metric-slot">
          <span className="metric-label">{t.overview.kpiServers}</span>
          <span className="metric-value">
            {health ? formatNumber(health.connectedServers) : '—'}
          </span>
          <span
            className="metric-caption mono"
            title={health ? `${health.hubName || 'Hub'} · v${health.version}` : undefined}
          >
            {health ? `${health.hubName || 'Hub'} · v${health.version}` : '—'}
          </span>
        </div>

        <div className="metric-slot">
          <span className="metric-label">{t.overview.kpiOpenReports}</span>
          <span
            className={`metric-value ${
              health && health.openReports > 0 ? 'metric-value--alert' : ''
            }`}
          >
            {health ? formatNumber(health.openReports) : '—'}
          </span>
          <span className="metric-caption">
            {escalatedCount} {t.reports.filterEscalated}
          </span>
        </div>

        <div className="metric-slot">
          <span className="metric-label">{t.overview.kpiPendingAppeals}</span>
          <span className="metric-value">
            {health ? formatNumber(health.pendingAppeals) : '—'}
          </span>
          <span className="metric-caption">{t.nav.appeals}</span>
        </div>

        <div className="metric-slot">
          <span className="metric-label">{t.overview.kpiMerkleSize}</span>
          <span className="metric-value">
            {health ? formatNumber(health.treeSize) : '—'}
          </span>
          <span className="metric-caption mono" title={health?.rootHashHex || undefined}>
            {health?.rootHashHex ? shortHash(health.rootHashHex, 10, 4) : '—'}
          </span>
        </div>

        <div className="metric-slot">
          <span className="metric-label">{t.overview.kpiIpdbRanges}</span>
          <span className="metric-value">
            {health ? formatNumber(health.ipdbLoadedRanges) : '—'}
          </span>
          <span className="metric-caption">IPv4 · IPv6 · ASN</span>
        </div>

        <div className="metric-slot">
          <span className="metric-label">{t.overview.kpiUptime}</span>
          <span className="metric-value metric-value--compact">
            {health ? formatUptime(health.uptimeSec, locale) : '—'}
          </span>
          <span className="metric-caption mono" title={health?.hubKeyId || undefined}>
            {health?.hubKeyId ? shortHash(health.hubKeyId, 10, 4) : '—'}
          </span>
        </div>
      </GlassSurface>

      {/* Asymmetric 62% / 38% Liquid Glass Workspace */}
      <div className="overview-workspace">
        {/* Left Primary Column: Priority Governance Docket */}
        <GlassSurface as="section" className="panel" radius={28}>
          <div className="panel-header">
            <div className="panel-title-group">
              <h2 className="panel-title">{t.overview.recentAlertsTitle}</h2>
              <p className="panel-subtitle">{t.overview.recentAlertsSub}</p>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => void loadReports()}
                title={t.topbar.refresh}
              >
                <RefreshCw size={13} aria-hidden="true" />
                <span>{t.topbar.refresh}</span>
              </button>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => onNavigate('reports')}
              >
                <span>{t.overview.viewAllReports}</span>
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
              <ShieldCheck size={22} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              <p className="empty-state-title">{t.common.noData}</p>
            </div>
          ) : (
            <ul className="docket-list">
              {priorityCases.map((r) => {
                const target = formatPlayerDisplay(r.target);
                const statusLabel =
                  (t.enums.reportStatus as Record<string, string>)[r.status] ?? r.status;
                const catLabel = t.enums.category[r.category] ?? r.category;
                const tierLabel = t.enums.evidenceTier[r.evidenceTier] ?? r.evidenceTier;

                return (
                  <li
                    key={r.reportId}
                    className="docket-row"
                    onClick={() => onNavigate('reports', { reportId: r.reportId })}
                  >
                    <span
                      className={`docket-dot ${SEVERITY_DOT_CLASS[r.severity] ?? 'docket-dot--l1'}`}
                      title={t.enums.severity[r.severity] ?? r.severity}
                    />

                    <div className="docket-main">
                      <div className="docket-headline">
                        <span className="docket-player">{target.name}</span>
                        <span style={{ color: 'var(--ink-muted)' }}>·</span>
                        <span className="docket-category">{catLabel}</span>
                        {r.targetIsPrivileged ? (
                          <span className="docket-priv-flag">{t.reports.privilegedTag}</span>
                        ) : null}
                      </div>

                      <div className="docket-summary" title={r.reason || undefined}>
                        {r.reason || statusLabel}
                      </div>

                      <div className="docket-meta mono">
                        <span>{r.operatorClusterId || shortHash(r.serverKeyId, 10, 0)}</span>
                        <span>·</span>
                        <span>{shortHash(r.reportId, 14, 0)}</span>
                        <span>·</span>
                        <span>{tierLabel}</span>
                        <span>·</span>
                        <span>{statusLabel}</span>
                      </div>
                    </div>

                    <button
                      type="button"
                      className="docket-action"
                      onClick={(e) => {
                        e.stopPropagation();
                        onNavigate('reports', { reportId: r.reportId });
                      }}
                    >
                      <span>{t.overview.inspectReport}</span>
                      <ArrowRight size={13} aria-hidden="true" />
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </GlassSurface>

        {/* Right Secondary Column: Luminous Severity Telemetry + Live Activity Stream */}
        <div className="overview-rail-col">
          <GlassSurface as="section" className="panel" radius={28}>
            <div className="panel-header">
              <div className="panel-title-group">
                <h2 className="panel-title">{t.overview.distTitle}</h2>
                <p className="panel-subtitle">{t.overview.distSub}</p>
              </div>
              <span
                className="tabular"
                style={{ fontSize: 15, fontWeight: 600, color: 'var(--accent)' }}
              >
                {formatNumber(totalReports)}
              </span>
            </div>

            <div className="panel-body">
              <GlassGlowChart
                values={reportCurve}
                color="#a8daff"
                height={118}
                ariaLabel={`${t.overview.distTitle}: ${totalReports}`}
                axisLabels={[
                  locale === 'zh' ? '较早' : 'Earlier',
                  locale === 'zh' ? '近期趋势' : 'Activity Trend',
                  locale === 'zh' ? '最新' : 'Latest',
                ]}
              />

              <div
                className="segmented-bar"
                role="img"
                aria-label={`${t.overview.distTitle}: ${totalReports}`}
              >
                {totalReports > 0
                  ? severityRows
                      .filter((row) => row.count > 0)
                      .map((row) => (
                        <div
                          key={row.key}
                          className={`segmented-bar-seg ${row.segClass}`}
                          style={{ flexGrow: row.count }}
                          title={`${t.enums.severity[row.key]}: ${row.count}`}
                        />
                      ))
                  : null}
              </div>

              <ul className="severity-legend">
                {severityRows.map((row) => {
                  const pct =
                    totalReports > 0 ? Math.round((row.count / totalReports) * 100) : 0;
                  return (
                    <li key={row.key} className="severity-legend-row">
                      <span className={`docket-dot ${row.dotClass}`} aria-hidden="true" />
                      <span className="severity-legend-label">
                        {t.enums.severity[row.key]}
                      </span>
                      <span className="severity-legend-pct">{pct}%</span>
                      <span className="severity-legend-count">{row.count}</span>
                    </li>
                  );
                })}
              </ul>

              <GlassExpandable label={locale === 'zh' ? '统计与账本详情' : 'Telemetry & Ledger Details'}>
                <div
                  className="spec-grid"
                  style={{ gridTemplateColumns: 'repeat(2, 1fr)', paddingTop: 14 }}
                >
                  <div className="spec-item">
                    <span className="spec-label">{t.reports.filterConfirmed}</span>
                    <span className="spec-value tabular" style={{ fontSize: 16, fontWeight: 620 }}>
                      {confirmedCount}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">{t.reports.filterOverturned}</span>
                    <span className="spec-value tabular" style={{ fontSize: 16, fontWeight: 620 }}>
                      {overturnedCount}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">Merkle STH</span>
                    <span className="spec-value mono" style={{ fontSize: 12 }}>
                      {health?.rootHashHex ? shortHash(health.rootHashHex, 10, 6) : '—'}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">Hub Ed25519</span>
                    <span className="spec-value mono" style={{ fontSize: 12 }}>
                      {health?.hubKeyId ? shortHash(health.hubKeyId, 10, 6) : '—'}
                    </span>
                  </div>
                </div>
              </GlassExpandable>
            </div>
          </GlassSurface>

          <GlassSurface as="section" className="panel" radius={28}>
            <div className="panel-header">
              <div className="panel-title-group">
                <h2 className="panel-title">{t.overview.tickerTitle}</h2>
                <p className="panel-subtitle">{t.overview.tickerSub}</p>
              </div>
              <span className="topbar-sync mono" style={{ fontSize: 11 }}>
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
              <div className="empty-state" style={{ padding: '28px 18px' }}>
                <Activity size={18} aria-hidden="true" />
                <p className="empty-state-desc">{t.overview.tickerEmpty}</p>
              </div>
            ) : (
              <ul className="activity-timeline">
                {liveEvents.slice(0, 10).map((evt) => (
                  <li key={evt.id} className="timeline-item">
                    <span
                      className={`timeline-dot ${timelineDotTone(evt.type)}`}
                      aria-hidden="true"
                    />
                    <div className="timeline-content">
                      <span className="timeline-event mono">{evt.type}</span>
                      <span className="timeline-detail" title={formatEventSummary(evt)}>
                        {formatEventSummary(evt)}
                      </span>
                    </div>
                    <span className="timeline-time mono">
                      {formatEpochSec(Math.floor(evt.receivedAtMs / 1000), locale).slice(11)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </GlassSurface>
        </div>
      </div>
    </>
  );
}
