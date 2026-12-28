import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Gavel,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  UserSearch,
} from 'lucide-react';
import { ApiError, sentinelApi } from '../api/client';
import { ModalDialog } from '../components/ModalDialog';
import { GlassSurface } from '../components/LiquidGlass';
import { ResponsiveTable, type TableColumn } from '../components/ResponsiveTable';
import {
  CopyHashButton,
  EnforcementBadge,
  ReportStatusBadge,
  SeverityBadge,
  WantedBadge,
} from '../components/StatusBadges';
import { useAuth } from '../context/AuthContext';
import { useI18n } from '../i18n/I18nContext';
import type {
  EnforcementAction,
  PlayerRiskLookupResponse,
  PunishmentSyncEvent,
  WantedLevel,
} from '../types/api';

const WANTED_TO_ACTION: Record<WantedLevel, EnforcementAction> = {
  L0_CLEAN: 'NONE',
  L1_ADVISORY: 'STAFF_ALERT',
  L2_CAUTION: 'ELEVATED_MONITOR',
  L3_WATCHLIST: 'SOFT_QUARANTINE',
  L4_WANTED: 'DENY_JOIN',
  L5_CRITICAL_THREAT: 'DENY_JOIN',
};
import { formatEpochSec, formatPlayerDisplay, shortHash } from '../utils/format';

interface PlayerRiskViewProps {
  refreshSignal: number;
  onInspectReport: (reportId: string) => void;
}

export function PlayerRiskView({
  refreshSignal,
  onInspectReport,
}: PlayerRiskViewProps) {
  const { t, locale } = useI18n();
  const { identity, openSignIn, pushToast } = useAuth();

  const [query, setQuery] = useState('');
  const [lookupResult, setLookupResult] = useState<PlayerRiskLookupResponse | null>(null);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);

  const [punishments, setPunishments] = useState<PunishmentSyncEvent[]>([]);
  const [punishmentsLoading, setPunishmentsLoading] = useState(true);

  // Revoke Punishment Modal
  const [revokeTarget, setRevokeTarget] = useState<PunishmentSyncEvent | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const loadPunishments = useCallback(async () => {
    setPunishmentsLoading(true);
    try {
      const data = await sentinelApi.listPunishments(100);
      setPunishments(Array.isArray(data) ? data : []);
    } catch {
      setPunishments([]);
    } finally {
      setPunishmentsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPunishments();
  }, [loadPunishments, refreshSignal]);

  const executeLookup = useCallback(
    async (targetQuery: string) => {
      const trimmed = targetQuery.trim();
      if (!trimmed) return;
      setQuery(trimmed);
      setLookupLoading(true);
      setLookupError(null);
      try {
        const res = await sentinelApi.lookupPlayerRisk(trimmed);
        setLookupResult(res);
      } catch (err) {
        setLookupResult(null);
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

  const handleSearchSubmit = (e: FormEvent) => {
    e.preventDefault();
    void executeLookup(query);
  };

  const handleRevokeSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!revokeTarget) return;
    setRevokeError(null);
    setRevoking(true);
    try {
      await sentinelApi.revokePunishment(revokeTarget.eventId, revokeReason.trim());
      pushToast(t.players.revokeSuccess, 'ok');
      setRevokeTarget(null);
      setRevokeReason('');
      await loadPunishments();
      if (query.trim()) {
        void executeLookup(query);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setRevokeError(`HTTP ${err.status}: ${err.message}`);
      } else {
        setRevokeError(t.common.hubUnreachable);
      }
    } finally {
      setRevoking(false);
    }
  };

  const riskBarTone = (score: number): string => {
    if (score >= 80) return 'meter-fill--critical';
    if (score >= 55) return 'meter-fill--danger';
    if (score >= 30) return 'meter-fill--orange';
    if (score >= 15) return 'meter-fill--warn';
    return '';
  };

  const punishmentColumns: TableColumn<PunishmentSyncEvent>[] = [
    {
      key: 'eventId',
      label: t.players.colEventId,
      width: '146px',
      render: (p) => {
        const originLabel = p.operatorClusterId || p.serverKeyId;
        return (
          <div className="cell-stack">
            <CopyHashButton value={p.eventId} head={12} tail={0} compact />
            <span className="cell-sub mono" title={originLabel}>
              {shortHash(originLabel, 14, 0)}
            </span>
          </div>
        );
      },
    },
    {
      key: 'target',
      label: t.players.colTarget,
      width: '142px',
      render: (p) => {
        const player = formatPlayerDisplay(p.target);
        return (
          <button
            type="button"
            className="btn btn--ghost btn--sm btn--table-player"
            onClick={() => void executeLookup(p.target.uuid || p.target.username)}
          >
            <div className="cell-stack" style={{ alignItems: 'flex-start' }}>
              <span
                className="truncate"
                style={{ fontWeight: 600, color: 'var(--ink-primary)' }}
                title={player.name}
              >
                {player.name}
              </span>
              <span className="cell-sub mono" title={p.target.uuid}>
                {player.sub}
              </span>
            </div>
          </button>
        );
      },
    },
    {
      key: 'action',
      label: t.players.colAction,
      width: '156px',
      nowrap: true,
      render: (p) => <EnforcementBadge action={p.action} />,
    },
    {
      key: 'reason',
      label: t.players.colReason,
      render: (p) => (
        <div className="cell-stack">
          <div className="truncate" title={p.reason || undefined}>
            {p.reason || '—'}
          </div>
          {p.revoked && p.revokedReason ? (
            <div
              className="cell-sub"
              style={{ color: 'var(--accent)' }}
              title={`${t.players.revokedState}: ${p.revokedReason}`}
            >
              {t.players.revokedState}: {p.revokedReason}
            </div>
          ) : null}
        </div>
      ),
    },
    {
      key: 'issued',
      label: t.players.colIssued,
      width: '148px',
      nowrap: true,
      render: (p) => (
        <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
          {formatEpochSec(p.issuedAtEpochSec, locale)}
        </span>
      ),
    },
    {
      key: 'state',
      label: t.players.colState,
      width: '84px',
      nowrap: true,
      render: (p) =>
        p.revoked ? (
          <span className="dot-badge dot-badge--accent">
            <span className="dot-badge-dot" aria-hidden="true" />
            {t.players.revokedState}
          </span>
        ) : (
          <span className="dot-badge dot-badge--l4">
            <span className="dot-badge-dot" aria-hidden="true" />
            {t.players.activeState}
          </span>
        ),
    },
    {
      key: 'actions',
      label: t.common.actions,
      width: '106px',
      alignEnd: true,
      nowrap: true,
      render: (p) =>
        !p.revoked ? (
          <button
            type="button"
            className="btn btn--sm btn--danger"
            onClick={() => {
              setRevokeTarget(p);
              setRevokeReason('');
              setRevokeError(null);
            }}
          >
            <RotateCcw size={12} aria-hidden="true" />
            {t.players.revokeBtn}
          </button>
        ) : (
          <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>—</span>
        ),
    },
  ];

  const profile = lookupResult?.profile;

  return (
    <>
      {/* Player Lookup Search Bar */}
      <form className="search-bar" onSubmit={handleSearchSubmit}>
        <div className="search-input-wrap">
          <Search size={15} className="search-input-icon" aria-hidden="true" />
          <input
            type="search"
            className="input mono"
            aria-label={t.players.searchBtn}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.players.searchPlaceholder}
          />
        </div>
        <button
          type="submit"
          className="btn btn--primary"
          disabled={lookupLoading || !query.trim()}
        >
          <UserSearch size={15} aria-hidden="true" />
          {lookupLoading ? t.common.loading : t.players.searchBtn}
        </button>
      </form>

      {lookupError ? (
        <div className="callout callout--danger" role="alert">
          <AlertTriangle size={16} className="callout-icon" aria-hidden="true" />
          <span>{lookupError}</span>
        </div>
      ) : null}

      {/* Decoupled Trust (T) vs Dynamic Risk (R) Profile Card */}
      {profile ? (
        <GlassSurface as="section" className="panel" radius={28}>
          <div className="panel-header">
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <div className="chip-row">
                <h2 className="panel-title" style={{ fontSize: 16 }}>
                  {formatPlayerDisplay(profile.identity).name}
                </h2>
                <span className="chip chip--mono">{profile.identity.namespace}</span>
                <WantedBadge level={profile.wantedLevel} />
                <EnforcementBadge action={WANTED_TO_ACTION[profile.wantedLevel] ?? 'NONE'} />
              </div>
              <div className="chip-row">
                <CopyHashButton value={profile.identity.uuid} full />
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                  {formatEpochSec(profile.evaluatedAtEpochSec, locale)}
                </span>
              </div>
            </div>

            <div className="chip-row">
              <span className="chip chip--mono">
                {t.players.activeStrikes}: {profile.activeStrikeCount}
              </span>
              <span className="chip chip--mono">
                {t.players.corroboratingClusters}: {profile.corroboratingClusters}
              </span>
            </div>
          </div>

          <div className="panel-body">
            {/* Decoupled Trust (T) vs Dynamic Risk (R) Dual Meter */}
            <div className="split-grid-50-50">
              <div className="stat-tile">
                <div className="meter-block">
                  <div className="meter-header">
                    <strong>{t.players.trustLabel}</strong>
                    <span
                      className="tabular"
                      style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.02em', color: 'var(--accent)' }}
                    >
                      {profile.trustScore.toFixed(1)}
                      <span style={{ fontSize: 13, fontWeight: 500, color: 'var(--ink-muted)' }}>
                        {' '}/ 100
                      </span>
                    </span>
                  </div>
                  <div className="meter-track">
                    <div
                      className="meter-fill"
                      style={{ width: `${Math.min(100, Math.max(0, profile.trustScore))}%` }}
                    />
                  </div>
                  <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                    {t.players.trustDesc}
                  </span>
                </div>
              </div>

              <div className="stat-tile">
                <div className="meter-block">
                  <div className="meter-header">
                    <strong>{t.players.riskLabel}</strong>
                    <span
                      className="tabular"
                      style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.02em' }}
                    >
                      {profile.dynamicRisk.toFixed(1)}
                      <span style={{ fontSize: 13, fontWeight: 500, color: 'var(--ink-muted)' }}>
                        {' '}/ 100
                      </span>
                    </span>
                  </div>
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${riskBarTone(profile.dynamicRisk)}`}
                      style={{ width: `${Math.min(100, Math.max(0, profile.dynamicRisk))}%` }}
                    />
                  </div>
                  <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                    {t.players.riskDesc}
                  </span>
                </div>
              </div>
            </div>

            {/* Sub-Risk Breakdown */}
            <div className="spec-grid">
              {(
                [
                  [t.players.federatedRisk, profile.federatedRisk],
                  [t.players.localRisk, profile.localRisk],
                  [t.players.evasionRisk, profile.evasionRisk],
                  [t.players.velocityRisk, profile.velocityRisk],
                ] as const
              ).map(([label, val]) => (
                <div key={label} className="meter-block">
                  <div className="meter-header">
                    <span style={{ color: 'var(--ink-secondary)' }}>{label}</span>
                    <span className="mono" style={{ fontWeight: 650 }}>
                      {val.toFixed(1)}
                    </span>
                  </div>
                  <div className="meter-track">
                    <div
                      className={`meter-fill ${riskBarTone(val)}`}
                      style={{ width: `${Math.min(100, Math.max(0, val))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

            <hr className="divider" />

            {/* Explanations + Player Associated Reports */}
            <div className="split-grid-50-50">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <strong style={{ fontSize: 12.5 }}>{t.players.explanationsTitle}</strong>
                {profile.explanations && profile.explanations.length > 0 ? (
                  <ul
                    style={{
                      margin: 0,
                      paddingInlineStart: 18,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                      fontSize: 12.5,
                      color: 'var(--ink-secondary)',
                    }}
                  >
                    {profile.explanations.map((exp, idx) => (
                      <li key={idx} className="mono" style={{ fontSize: 12 }}>
                        {exp}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                    {t.players.noExplanations}
                  </span>
                )}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <strong style={{ fontSize: 12.5 }}>
                  {t.players.playerReportsTitle} ({lookupResult.reports?.length ?? 0})
                </strong>
                {lookupResult.reports && lookupResult.reports.length > 0 ? (
                  <ul className="ticker-list" style={{ border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-md)' }}>
                    {lookupResult.reports.map((r) => (
                      <li key={r.reportId} className="ticker-row" style={{ padding: '8px 10px' }}>
                        <div className="chip-row">
                          <ReportStatusBadge status={r.status} />
                          <SeverityBadge severity={r.severity} />
                        </div>
                        <span className="truncate" style={{ fontSize: 12 }}>
                          {t.enums.category[r.category] ?? r.category}
                        </span>
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={() => onInspectReport(r.reportId)}
                        >
                          {t.common.details}
                        </button>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                    {t.common.noData}
                  </span>
                )}
              </div>
            </div>
          </div>
        </GlassSurface>
      ) : !lookupLoading ? (
        <div className="panel">
          <div className="empty-state">
            <ShieldCheck size={22} style={{ color: 'var(--accent)' }} aria-hidden="true" />
            <p className="empty-state-title">{t.players.emptyLookupTitle}</p>
            <p className="empty-state-desc">{t.players.emptyLookupDesc}</p>
          </div>
        </div>
      ) : null}

      {/* Global Cross-Server Punishment Sync Stream */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="toolbar-row">
          <div className="panel-title-group">
            <h2 className="panel-title">
              <Gavel size={15} aria-hidden="true" />
              {t.players.punishmentsTitle}
            </h2>
            <p className="panel-subtitle">{t.players.punishmentsSub}</p>
          </div>
          <button type="button" className="btn btn--sm" onClick={() => void loadPunishments()}>
            <RefreshCw size={13} aria-hidden="true" />
            {t.topbar.refresh}
          </button>
        </div>

        <ResponsiveTable
          ariaLabel={t.players.tableAria}
          columns={punishmentColumns}
          rows={punishments}
          rowKey={(p) => p.eventId}
          fixedLayout
          minTableWidth={880}
          emptyState={
            <div className="empty-state">
              <Gavel size={20} aria-hidden="true" />
              <p className="empty-state-title">
                {punishmentsLoading ? t.common.loading : t.common.noData}
              </p>
            </div>
          }
        />
      </section>

      {/* Native <dialog> Revoke Punishment Confirmation */}
      <ModalDialog
        open={revokeTarget !== null}
        onClose={() => {
          setRevokeTarget(null);
          setRevokeError(null);
        }}
        title={t.players.revokeDialogTitle}
        subtitle={t.players.revokeDialogSub}
        size="narrow"
        footer={
          <>
            <button
              type="button"
              className="btn"
              autoFocus
              onClick={() => setRevokeTarget(null)}
            >
              {t.common.cancel}
            </button>
            <button
              type="submit"
              form="ys-revoke-form"
              className="btn btn--danger"
              disabled={revoking || !revokeReason.trim()}
            >
              <RotateCcw size={14} aria-hidden="true" />
              {t.players.revokeBtn}
            </button>
          </>
        }
      >
        {revokeTarget ? (
          <form
            id="ys-revoke-form"
            onSubmit={handleRevokeSubmit}
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
          >
            {!identity ? (
              <div className="callout callout--warn">
                <div className="callout-content">
                  <span>{t.common.authRequiredHint}</span>
                </div>
                <button type="button" className="btn btn--sm" onClick={openSignIn}>
                  {t.topbar.signIn}
                </button>
              </div>
            ) : null}

            <div className="spec-grid">
              <div className="spec-item">
                <span className="spec-label">{t.players.colEventId}</span>
                <span className="mono">{revokeTarget.eventId}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.players.colTarget}</span>
                <span>{formatPlayerDisplay(revokeTarget.target).name}</span>
              </div>
            </div>

            <div className="field">
              <label htmlFor="ys-revoke-reason" className="field-label">
                {t.players.revokeReasonLabel}
              </label>
              <textarea
                id="ys-revoke-reason"
                className="textarea"
                required
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                placeholder={t.players.revokeReasonPlaceholder}
              />
            </div>

            {revokeError ? (
              <div className="callout callout--danger" role="alert">
                <span>{revokeError}</span>
              </div>
            ) : null}
          </form>
        ) : null}
      </ModalDialog>
    </>
  );
}
