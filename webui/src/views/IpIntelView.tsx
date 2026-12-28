import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Database,
  Globe,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { ApiError, sentinelApi } from '../api/client';
import { ResponsiveTable, type TableColumn } from '../components/ResponsiveTable';
import { GlassSurface } from '../components/LiquidGlass';
import { IpCategoryBadge } from '../components/StatusBadges';
import { useAuth } from '../context/AuthContext';
import { useI18n } from '../i18n/I18nContext';
import type { IpFeedInfo, IpFeedsResponse, IpRiskVerdict } from '../types/api';
import { formatEpochSec, formatNumber } from '../utils/format';

const IP_PRESETS = [
  { label: 'CGNAT', ip: '100.64.0.1' },
  { label: 'Cloudflare', ip: '1.1.1.1' },
  { label: 'IPv6 /64', ip: '2001:db8:abcd:12::42' },
  { label: 'Tor Sample', ip: '185.220.101.1' },
  { label: 'Datacenter', ip: '45.33.32.156' },
  { label: 'Private', ip: '192.168.1.10' },
];

export function IpIntelView() {
  const { t, locale } = useI18n();
  const { pushToast } = useAuth();

  const [ipInput, setIpInput] = useState('');
  const [verdict, setVerdict] = useState<IpRiskVerdict | null>(null);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);

  const [feedsData, setFeedsData] = useState<IpFeedsResponse | null>(null);
  const [feedsLoading, setFeedsLoading] = useState(true);
  const [refreshingFeeds, setRefreshingFeeds] = useState(false);

  const loadFeeds = useCallback(async () => {
    setFeedsLoading(true);
    try {
      const data = await sentinelApi.getIpFeeds();
      setFeedsData(data);
    } catch {
      setFeedsData(null);
    } finally {
      setFeedsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadFeeds();
  }, [loadFeeds]);

  const runLookup = useCallback(
    async (targetIp: string) => {
      const trimmed = targetIp.trim();
      if (!trimmed) return;
      setIpInput(trimmed);
      setLookupLoading(true);
      setLookupError(null);
      try {
        const res = await sentinelApi.lookupIp(trimmed);
        setVerdict(res);
      } catch (err) {
        setVerdict(null);
        if (err instanceof ApiError) {
          setLookupError(`HTTP ${err.status}: ${err.message}`);
        } else {
          setLookupError(t.common.hubUnreachable);
        }
      } finally {
        setLookupLoading(false);
      }
    },
    [t.common.hubUnreachable],
  );

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runLookup(ipInput);
  };

  const handleRefreshFeeds = async () => {
    setRefreshingFeeds(true);
    try {
      await sentinelApi.refreshIpFeeds();
      pushToast(t.ipdb.refreshSuccess, 'ok');
      await loadFeeds();
    } catch (err) {
      const msg = err instanceof ApiError ? `HTTP ${err.status}: ${err.message}` : t.common.hubUnreachable;
      pushToast(msg, 'err');
    } finally {
      setRefreshingFeeds(false);
    }
  };

  const scoreFillTone = (score: number): string => {
    if (score >= 80) return 'meter-fill--critical';
    if (score >= 55) return 'meter-fill--danger';
    if (score >= 30) return 'meter-fill--orange';
    if (score >= 15) return 'meter-fill--warn';
    return '';
  };

  const feedColumns: TableColumn<IpFeedInfo>[] = [
    {
      key: 'name',
      label: t.ipdb.colFeedName,
      render: (f) => (
        <div className="cell-stack">
          <span className="truncate" style={{ fontWeight: 600 }} title={f.name || f.id || undefined}>
            {f.name || f.id || '—'}
          </span>
          {f.url || f.source ? (
            <span className="cell-sub mono" title={f.url || f.source}>
              {f.url || f.source}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      key: 'category',
      label: t.ipdb.colFeedCategory,
      width: '136px',
      nowrap: true,
      render: (f) => (
        <span className="chip chip--mono">{f.category || 'IP_INTEL'}</span>
      ),
    },
    {
      key: 'entries',
      label: t.ipdb.colFeedEntries,
      width: '96px',
      alignEnd: true,
      nowrap: true,
      render: (f) => {
        const total = f.entries ?? f.count ?? ((f.ipv4Count ?? 0) + (f.ipv6Count ?? 0));
        return (
          <span className="mono" style={{ fontWeight: 650 }}>
            {formatNumber(total)}
          </span>
        );
      },
    },
    {
      key: 'status',
      label: t.ipdb.colFeedStatus,
      width: '104px',
      nowrap: true,
      render: (f) => {
        const ok = !f.error && (f.status ?? 'LOADED').toUpperCase() !== 'FAILED';
        return (
          <span className={`dot-badge mono ${ok ? 'dot-badge--l0' : 'dot-badge--l4'}`}>
            <span className="dot-badge-dot" aria-hidden="true" />
            {f.status || (ok ? 'LOADED' : 'ERROR')}
          </span>
        );
      },
    },
    {
      key: 'updated',
      label: t.ipdb.colFeedUpdated,
      width: '150px',
      alignEnd: true,
      nowrap: true,
      render: (f) => (
        <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
          {formatEpochSec(f.lastUpdatedEpochSec, locale)}
        </span>
      ),
    },
  ];

  return (
    <>
      {/* Instant Lookup Bar + Test Presets */}
      <GlassSurface as="section" className="panel" radius={28}>
        <div className="panel-body">
          <form className="search-bar" onSubmit={handleSubmit}>
            <div className="search-input-wrap">
              <Search size={15} className="search-input-icon" aria-hidden="true" />
              <input
                type="search"
                className="input mono"
                aria-label={t.ipdb.lookupBtn}
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                placeholder={t.ipdb.lookupPlaceholder}
              />
            </div>
            <button
              type="submit"
              className="btn btn--primary"
              disabled={lookupLoading || !ipInput.trim()}
            >
              <Globe size={15} aria-hidden="true" />
              {lookupLoading ? t.common.loading : t.ipdb.lookupBtn}
            </button>
          </form>

          <div className="chip-row">
            <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
              {t.ipdb.presetsLabel}
            </span>
            {IP_PRESETS.map((preset) => (
              <button
                key={preset.ip}
                type="button"
                className="btn btn--sm"
                onClick={() => void runLookup(preset.ip)}
              >
                <span>{preset.label}</span>
                <span className="mono" style={{ color: 'var(--ink-muted)', fontSize: 11.5 }}>
                  {preset.ip}
                </span>
              </button>
            ))}
          </div>

          {lookupError ? (
            <div className="callout callout--danger" role="alert">
              <AlertTriangle size={16} className="callout-icon" aria-hidden="true" />
              <span>{lookupError}</span>
            </div>
          ) : null}
        </div>
      </GlassSurface>

      {/* Detailed IP Risk Verdict Card */}
      {verdict ? (
        <GlassSurface as="section" className="panel" radius={28}>
          <div className="panel-header">
            <div className="chip-row">
              <h2 className="panel-title">
                <Shield size={15} aria-hidden="true" />
                {t.ipdb.verdictTitle}
              </h2>
              <span className="chip chip--mono chip--accent">
                {verdict.ipv6 ? 'IPv6' : 'IPv4'}
              </span>
              <span className="mono" style={{ fontWeight: 700, fontSize: 14 }}>
                {verdict.normalizedPrefix}
              </span>
            </div>
            <span
              className={`chip chip--mono ${
                verdict.riskScore >= 70
                  ? 'chip--l5'
                  : verdict.riskScore >= 40
                    ? 'chip--l3'
                    : verdict.riskScore >= 15
                      ? 'chip--l2'
                      : 'chip--l0'
              }`}
            >
              RISK {verdict.riskScore} / 100
            </span>
          </div>

          <div className="panel-body">
            <div className="split-grid-50-50">
              {/* Left: Core network identity & categories */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <div className="spec-grid" style={{ gridTemplateColumns: 'repeat(2, 1fr)' }}>
                  <div className="spec-item">
                    <span className="spec-label">{t.ipdb.normalizedPrefix}</span>
                    <span className="spec-value mono" style={{ fontWeight: 650 }}>
                      {verdict.normalizedPrefix}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">{t.ipdb.countryLabel}</span>
                    <span className="spec-value mono" style={{ fontWeight: 650 }}>
                      {verdict.countryCode || '—'}
                    </span>
                  </div>
                  <div className="spec-item" style={{ gridColumn: '1 / -1' }}>
                    <span className="spec-label">{t.ipdb.asnLabel}</span>
                    <span className="spec-value mono">
                      {verdict.asn > 0 ? `AS${verdict.asn}` : 'AS0'} ·{' '}
                      <span style={{ fontFamily: 'var(--font-sans)' }}>
                        {verdict.asnOrg || t.common.unknown}
                      </span>
                    </span>
                  </div>
                </div>

                <div className="spec-item">
                  <span className="spec-label">{t.ipdb.categoriesLabel}</span>
                  <div className="chip-row" style={{ marginTop: 4 }}>
                    {verdict.categories && verdict.categories.length > 0 ? (
                      verdict.categories.map((cat) => (
                        <IpCategoryBadge key={cat} category={cat} />
                      ))
                    ) : (
                      <span className="chip">{t.common.unknown}</span>
                    )}
                  </div>
                </div>
              </div>

              {/* Right: Risk Gauge + Shared-Network Dampening Multiplier + Feeds */}
              <div className="stat-tile">
                <div className="meter-block">
                  <div className="meter-header">
                    <strong>{t.ipdb.riskScoreLabel}</strong>
                    <span className="tabular" style={{ fontSize: 19, fontWeight: 650 }}>
                      {verdict.riskScore}
                      <span style={{ fontSize: 12.5, fontWeight: 500, color: 'var(--ink-muted)' }}>
                        {' '}/ 100
                      </span>
                    </span>
                  </div>
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${scoreFillTone(verdict.riskScore)}`}
                      style={{ width: `${Math.min(100, Math.max(0, verdict.riskScore))}%` }}
                    />
                  </div>
                </div>

                <div className="spec-grid" style={{ gridTemplateColumns: 'repeat(2, 1fr)' }}>
                  <div className="spec-item">
                    <span className="spec-label">{t.ipdb.multiplierLabel}</span>
                    <span
                      className="tabular"
                      style={{ fontSize: 22, fontWeight: 650, color: 'var(--accent)' }}
                    >
                      {verdict.evasionWeightMultiplier.toFixed(2)}×
                    </span>
                    <span style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                      {t.ipdb.multiplierHint}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">{t.ipdb.sharedLabel}</span>
                    <span
                      className={`dot-badge ${verdict.sharedNetwork ? 'dot-badge--l2' : 'dot-badge--l0'}`}
                      style={{ whiteSpace: 'normal', alignSelf: 'flex-start', marginTop: 2 }}
                    >
                      <span className="dot-badge-dot" aria-hidden="true" />
                      {verdict.sharedNetwork ? t.ipdb.sharedYes : t.ipdb.sharedNo}
                    </span>
                  </div>
                </div>

                <div className="spec-item">
                  <span className="spec-label">{t.ipdb.matchedFeedsLabel}</span>
                  <div className="chip-row" style={{ marginTop: 4 }}>
                    {verdict.matchedFeeds && verdict.matchedFeeds.length > 0 ? (
                      verdict.matchedFeeds.map((feed) => (
                        <span key={feed} className="chip chip--mono chip--l4">
                          {feed}
                        </span>
                      ))
                    ) : (
                      <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                        <ShieldCheck
                          size={13}
                          style={{ verticalAlign: '-2px', marginInlineEnd: 4, color: 'var(--accent)' }}
                          aria-hidden="true"
                        />
                        {t.ipdb.noMatchedFeeds}
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </GlassSurface>
      ) : null}

      {/* IPDB Inventory Editorial Telemetry Ribbon */}
      <GlassSurface as="section" className="metrics-ribbon metrics-ribbon--4col" radius={30} ariaLabel={t.ipdb.feedsTitle}>
        <div className="metric-slot">
          <span className="metric-label">{t.ipdb.statTotal}</span>
          <span className="metric-value">
            {feedsData ? formatNumber(feedsData.totalEntries) : '—'}
          </span>
        </div>
        <div className="metric-slot">
          <span className="metric-label">{t.ipdb.statV4}</span>
          <span className="metric-value">
            {feedsData ? formatNumber(feedsData.ipv4Entries) : '—'}
          </span>
        </div>
        <div className="metric-slot">
          <span className="metric-label">{t.ipdb.statV6}</span>
          <span className="metric-value">
            {feedsData ? formatNumber(feedsData.ipv6Entries) : '—'}
          </span>
        </div>
        <div className="metric-slot">
          <span className="metric-label">{t.ipdb.statAsn}</span>
          <span className="metric-value">
            {feedsData ? formatNumber(feedsData.asnEntries) : '—'}
          </span>
        </div>
      </GlassSurface>

      {/* Feed Inventory Table */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="toolbar-row">
          <div className="panel-title-group">
            <h2 className="panel-title">
              <Database size={15} aria-hidden="true" />
              {t.ipdb.feedsTitle}
            </h2>
            <p className="panel-subtitle">{t.ipdb.feedsSub}</p>
          </div>
          <button
            type="button"
            className="btn btn--primary btn--sm"
            disabled={refreshingFeeds}
            onClick={() => void handleRefreshFeeds()}
          >
            <RefreshCw size={13} aria-hidden="true" />
            {refreshingFeeds ? t.ipdb.refreshingBtn : t.ipdb.refreshFeedsBtn}
          </button>
        </div>

        <ResponsiveTable
          ariaLabel={t.ipdb.tableAria}
          columns={feedColumns}
          rows={feedsData?.feeds ?? []}
          rowKey={(f) => f.id || f.name}
          fixedLayout
          minTableWidth={760}
          emptyState={
            <div className="empty-state">
              <Globe size={20} aria-hidden="true" />
              <p className="empty-state-title">
                {feedsLoading ? t.common.loading : t.common.noData}
              </p>
            </div>
          }
        />
      </section>
    </>
  );
}
