import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { ApiError, sentinelApi } from '../api/client';
import { ModalDialog } from '../components/ModalDialog';
import { GlassSurface } from '../components/LiquidGlass';
import { ResponsiveTable, type TableColumn } from '../components/ResponsiveTable';
import { CopyHashButton } from '../components/StatusBadges';
import { useAuth } from '../context/AuthContext';
import { useI18n } from '../i18n/I18nContext';
import type {
  GovernanceRole,
  ServerInviteResponse,
  ServerNodeInfo,
} from '../types/api';
import {
  copyText,
  formatEpochSec,
  formatRelativeSec,
  shortHash,
} from '../utils/format';

interface NodesViewProps {
  initialOpenEnroll?: boolean;
  onClearOpenEnroll?: () => void;
  refreshSignal: number;
}

export function NodesView({
  initialOpenEnroll,
  onClearOpenEnroll,
  refreshSignal,
}: NodesViewProps) {
  const { t, locale } = useI18n();
  const { identity, openSignIn, pushToast } = useAuth();

  const [servers, setServers] = useState<ServerNodeInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Server Enrollment Wizard Dialog
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [serverName, setServerName] = useState('');
  const [clusterId, setClusterId] = useState('');
  const [role, setRole] = useState<GovernanceRole>('MEMBER_SERVER');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [inviteResult, setInviteResult] = useState<ServerInviteResponse | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const hubUnreachableRef = useRef(t.common.hubUnreachable);
  hubUnreachableRef.current = t.common.hubUnreachable;

  const loadServers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.listServers();
      setServers(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : hubUnreachableRef.current);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadServers();
  }, [loadServers, refreshSignal]);

  useEffect(() => {
    if (initialOpenEnroll) {
      setEnrollOpen(true);
      setInviteResult(null);
      setCreateError(null);
      onClearOpenEnroll?.();
    }
  }, [initialOpenEnroll, onClearOpenEnroll]);

  const clusters = useMemo(() => {
    const map = new Map<
      string,
      { clusterId: string; nodes: ServerNodeInfo[]; avgCred: number; slashedCount: number; stewardCount: number }
    >();
    for (const s of servers) {
      const cid = s.operatorClusterId || 'default-cluster';
      const existing = map.get(cid);
      if (existing) {
        existing.nodes.push(s);
      } else {
        map.set(cid, {
          clusterId: cid,
          nodes: [s],
          avgCred: 0,
          slashedCount: 0,
          stewardCount: 0,
        });
      }
    }
    return Array.from(map.values()).map((c) => {
      const avg =
        c.nodes.reduce((sum, n) => sum + normalizeScore(n.credibilityScore), 0) /
        Math.max(c.nodes.length, 1);
      return {
        ...c,
        avgCred: avg,
        slashedCount: c.nodes.filter((n) => n.slashed).length,
        stewardCount: c.nodes.filter((n) => n.steward).length,
      };
    });
  }, [servers]);

  const handleCreateInvite = async (e: FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    setCreating(true);
    try {
      const res = await sentinelApi.createServerInvite({
        serverName: serverName.trim(),
        operatorClusterId: clusterId.trim(),
        role,
      });
      setInviteResult(res);
      pushToast(t.nodes.generatedTitle, 'ok');
    } catch (err) {
      if (err instanceof ApiError) {
        setCreateError(`HTTP ${err.status}: ${err.message}`);
      } else {
        setCreateError(t.common.hubUnreachable);
      }
    } finally {
      setCreating(false);
    }
  };

  const handleCopyCommand = async () => {
    if (!inviteResult) return;
    const cmd =
      inviteResult.oneLineJoinCommand ||
      `/ys join ${inviteResult.hubUrl} ${inviteResult.enrollmentToken}`;
    const ok = await copyText(cmd);
    if (ok) {
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1800);
    }
  };

  const columns: TableColumn<ServerNodeInfo>[] = [
    {
      key: 'node',
      label: t.nodes.colNode,
      render: (s) => (
        <div className="cell-stack">
          <span className="truncate" style={{ fontWeight: 650 }} title={s.serverName}>
            {s.serverName}
          </span>
          <span className="cell-sub mono" title={s.keyId}>
            {shortHash(s.keyId, 12, 6)}
          </span>
        </div>
      ),
    },
    {
      key: 'cluster',
      label: t.nodes.colCluster,
      width: '128px',
      render: (s) => (
        <span className="chip chip--mono" title={s.operatorClusterId || undefined}>
          <span className="truncate">{s.operatorClusterId || '—'}</span>
        </span>
      ),
    },
    {
      key: 'runtime',
      label: t.nodes.colRuntime,
      width: '138px',
      render: (s) => (
        <div className="cell-stack">
          <span
            className="mono truncate"
            style={{ fontSize: 12 }}
            title={`${s.platform || 'Paper'} ${s.platformVersion || ''}`.trim()}
          >
            {s.platform || 'Paper'} {s.platformVersion || ''}
          </span>
          <span className="cell-sub mono">YS {s.pluginVersion || '—'}</span>
        </div>
      ),
    },
    {
      key: 'credibility',
      label: t.nodes.colCredibility,
      width: '140px',
      render: (s) => {
        const pct = normalizeScore(s.credibilityScore);
        return (
          <div style={{ minInlineSize: 112, display: 'flex', flexDirection: 'column', gap: 4 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, gap: 6 }}>
              <span className="mono" style={{ fontWeight: 650, whiteSpace: 'nowrap' }}>
                {pct.toFixed(1)}%
              </span>
              <span className="mono" style={{ color: 'var(--ink-muted)', whiteSpace: 'nowrap' }}>
                {s.credibilityScore.toFixed(3)}
              </span>
            </div>
            <div className="meter-track">
              <div
                className={`meter-fill ${
                  s.slashed
                    ? 'meter-fill--danger'
                    : pct < 45
                      ? 'meter-fill--warn'
                      : ''
                }`}
                style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
              />
            </div>
          </div>
        );
      },
    },
    {
      key: 'survival',
      label: t.nodes.colSurvival,
      width: '130px',
      alignEnd: true,
      nowrap: true,
      render: (s) => {
        const pct = normalizeScore(s.appealSurvivalRate);
        return (
          <span
            className="mono"
            style={{
              fontWeight: 650,
              whiteSpace: 'nowrap',
              color: pct < 70 ? 'var(--lvl-4-fg)' : 'var(--ink-primary)',
            }}
          >
            {pct.toFixed(1)}%
          </span>
        );
      },
    },
    {
      key: 'flags',
      label: t.nodes.colFlags,
      width: '126px',
      nowrap: true,
      render: (s) => (
        <div className="chip-row">
          {s.steward ? (
            <span className="dot-badge dot-badge--accent">
              <span className="dot-badge-dot" aria-hidden="true" />
              {t.nodes.flagSteward}
            </span>
          ) : null}
          {s.slashed ? (
            <span className="dot-badge dot-badge--l5">
              <span className="dot-badge-dot" aria-hidden="true" />
              {t.nodes.flagSlashed}
            </span>
          ) : null}
          {!s.steward && !s.slashed ? (
            <span className="dot-badge dot-badge--l0">
              <span className="dot-badge-dot" aria-hidden="true" />
              {t.nodes.flagActive}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      key: 'lastSeen',
      label: t.nodes.colLastSeen,
      width: '106px',
      alignEnd: true,
      nowrap: true,
      render: (s) => (
        <span
          className="mono"
          style={{ fontSize: 12, color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}
          title={formatEpochSec(s.lastSeenEpochSec, locale)}
        >
          {formatRelativeSec(s.lastSeenEpochSec, locale)}
        </span>
      ),
    },
  ];

  return (
    <>
      <div className="toolbar-row">
        <div className="panel-title-group">
          <h2 className="panel-title">
            <Layers size={15} aria-hidden="true" />
            {t.nodes.clusterSummaryTitle}
          </h2>
          <p className="panel-subtitle">{t.nodes.clusterSummarySub}</p>
        </div>

        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="btn btn--sm" onClick={() => void loadServers()}>
            <RefreshCw size={13} aria-hidden="true" />
            {t.topbar.refresh}
          </button>
          <button
            type="button"
            className="btn btn--primary btn--sm"
            onClick={() => {
              setInviteResult(null);
              setCreateError(null);
              setEnrollOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            {t.nodes.enrollBtn}
          </button>
        </div>
      </div>

      {/* Operator Cluster Isolation Strip */}
      {clusters.length > 0 ? (
        <GlassSurface as="section" className="metrics-ribbon metrics-ribbon--auto" radius={30} ariaLabel={t.nodes.clusterSummaryTitle}>
          {clusters.map((c) => (
            <div key={c.clusterId} className="metric-slot">
              <span className="metric-label">
                <span className="mono truncate">{c.clusterId}</span>
                {c.slashedCount > 0 ? (
                  <span className="dot-badge dot-badge--l5" style={{ fontSize: 11, padding: '1px 7px' }}>
                    <span className="dot-badge-dot" aria-hidden="true" />
                    {c.slashedCount} SLASHED
                  </span>
                ) : c.stewardCount > 0 ? (
                  <span className="dot-badge dot-badge--accent" style={{ fontSize: 11, padding: '1px 7px' }}>
                    <span className="dot-badge-dot" aria-hidden="true" />
                    STEWARD
                  </span>
                ) : null}
              </span>
              <span className="metric-value">{c.nodes.length}</span>
              <span className="metric-caption mono">
                EigenTrust avg {c.avgCred.toFixed(1)}%
              </span>
            </div>
          ))}
        </GlassSurface>
      ) : null}

      {error ? (
        <div className="callout callout--danger" role="alert">
          <span>{error}</span>
        </div>
      ) : null}

      <ResponsiveTable
        ariaLabel={t.nodes.tableAria}
        caption={t.nodes.tableTitle}
        columns={columns}
        rows={servers}
        rowKey={(s) => s.keyId}
        fixedLayout
        minTableWidth={880}
        emptyState={
          <div className="empty-state">
            <Server size={22} aria-hidden="true" />
            <p className="empty-state-title">
              {loading ? t.common.loading : t.overview.onboardingTitle}
            </p>
            <p className="empty-state-desc">{t.overview.onboardingDesc}</p>
            <button
              type="button"
              className="btn btn--primary"
              onClick={() => {
                setInviteResult(null);
                setCreateError(null);
                setEnrollOpen(true);
              }}
            >
              <Plus size={14} aria-hidden="true" />
              {t.nodes.enrollBtn}
            </button>
          </div>
        }
      />

      {/* Native <dialog>: Server Enrollment Wizard */}
      <ModalDialog
        open={enrollOpen}
        onClose={() => {
          setEnrollOpen(false);
          setCreateError(null);
        }}
        title={t.nodes.enrollTitle}
        subtitle={t.nodes.enrollSub}
        footer={
          inviteResult ? (
            <button
              type="button"
              className="btn btn--primary"
              autoFocus
              onClick={() => {
                setEnrollOpen(false);
                void loadServers();
              }}
            >
              {t.common.close}
            </button>
          ) : (
            <>
              <button type="button" className="btn" onClick={() => setEnrollOpen(false)}>
                {t.common.cancel}
              </button>
              <button
                type="submit"
                form="ys-enroll-form"
                className="btn btn--primary"
                disabled={creating || !serverName.trim() || !clusterId.trim()}
              >
                <Terminal size={14} aria-hidden="true" />
                {t.nodes.generateBtn}
              </button>
            </>
          )
        }
      >
        {!identity ? (
          <div className="callout callout--warn">
            <div className="callout-content">
              <span>{t.common.authRequiredHint}</span>
            </div>
            <button type="button" className="btn btn--sm" onClick={openSignIn}>
              <KeyRound size={13} aria-hidden="true" />
              {t.topbar.signIn}
            </button>
          </div>
        ) : null}

        {inviteResult ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="callout callout--accent">
              <ShieldCheck size={17} className="callout-icon" aria-hidden="true" />
              <div className="callout-content">
                <span className="callout-title">{t.nodes.generatedTitle}</span>
                <span>{t.nodes.generatedHint}</span>
              </div>
            </div>

            <div className="field">
              <div className="toolbar-row">
                <span className="field-label">{t.nodes.oneLineLabel}</span>
                <button
                  type="button"
                  className="btn btn--sm btn--primary"
                  onClick={() => void handleCopyCommand()}
                >
                  {copiedCmd ? (
                    <Check size={13} aria-hidden="true" />
                  ) : (
                    <Copy size={13} aria-hidden="true" />
                  )}
                  {copiedCmd ? t.common.copied : t.common.copy}
                </button>
              </div>
              <pre className="code-block" style={{ color: 'var(--accent)', fontWeight: 600 }}>
                {inviteResult.oneLineJoinCommand ||
                  `/ys join ${inviteResult.hubUrl} ${inviteResult.enrollmentToken}`}
              </pre>
            </div>

            <div className="spec-grid">
              <div className="spec-item">
                <span className="spec-label">{t.nodes.hubUrlLabel}</span>
                <CopyHashButton value={inviteResult.hubUrl} full />
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.nodes.tokenLabel}</span>
                <CopyHashButton value={inviteResult.enrollmentToken} head={14} tail={8} />
              </div>
            </div>
          </div>
        ) : (
          <form
            id="ys-enroll-form"
            onSubmit={handleCreateInvite}
            style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
          >
            <div className="field">
              <label htmlFor="ys-enroll-name" className="field-label">
                {t.nodes.serverNameLabel}
              </label>
              <input
                id="ys-enroll-name"
                className="input"
                required
                autoFocus
                value={serverName}
                onChange={(e) => setServerName(e.target.value)}
                placeholder={t.nodes.serverNamePlaceholder}
              />
            </div>

            <div className="field">
              <label htmlFor="ys-enroll-cluster" className="field-label">
                {t.nodes.clusterIdLabel}
              </label>
              <input
                id="ys-enroll-cluster"
                className="input mono"
                required
                value={clusterId}
                onChange={(e) => setClusterId(e.target.value)}
                placeholder={t.nodes.clusterIdPlaceholder}
              />
              <span className="field-hint">{t.nodes.clusterIdHint}</span>
            </div>

            <div className="field">
              <label htmlFor="ys-enroll-role" className="field-label">
                {t.nodes.roleLabel}
              </label>
              <select
                id="ys-enroll-role"
                className="select"
                value={role}
                onChange={(e) => setRole(e.target.value as GovernanceRole)}
              >
                <option value="MEMBER_SERVER">{t.enums.role.MEMBER_SERVER}</option>
                <option value="MODERATOR">{t.enums.role.MODERATOR}</option>
                <option value="REVIEWER">{t.enums.role.REVIEWER}</option>
                <option value="STEWARD">{t.enums.role.STEWARD}</option>
                <option value="READONLY">{t.enums.role.READONLY}</option>
              </select>
            </div>

            {createError ? (
              <div className="callout callout--danger" role="alert">
                <span>{createError}</span>
              </div>
            ) : null}
          </form>
        )}
      </ModalDialog>
    </>
  );
}

function normalizeScore(raw: number): number {
  if (!Number.isFinite(raw)) return 0;
  return raw <= 1.001 ? raw * 100 : raw;
}
