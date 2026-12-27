import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  FileSearch,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldX,
  Vote,
} from 'lucide-react';
import { ApiError, sentinelApi } from '../api/client';
import { ModalDialog } from '../components/ModalDialog';
import { ResponsiveTable, type TableColumn } from '../components/ResponsiveTable';
import {
  CopyHashButton,
  EvidenceTierBadge,
  PrivilegedTargetBadge,
  ReportStatusBadge,
  SeverityBadge,
} from '../components/StatusBadges';
import { useAuth } from '../context/AuthContext';
import { useI18n } from '../i18n/I18nContext';
import type {
  EvidenceTier,
  FederationReport,
  ReportDetailResponse,
  ReportStatus,
  Severity,
  VoteSubmissionRequest,
} from '../types/api';
import {
  formatEpochSec,
  formatPlayerDisplay,
  prettyJson,
  shortHash,
} from '../utils/format';

type ReportFilter =
  | 'ALL'
  | 'OPEN'
  | 'ESCALATED_STEWARD'
  | 'CONFIRMED'
  | 'OVERTURNED';

interface ReportsViewProps {
  initialReportId?: string | null;
  onClearInitialReport?: () => void;
  refreshSignal: number;
}

export function ReportsView({
  initialReportId,
  onClearInitialReport,
  refreshSignal,
}: ReportsViewProps) {
  const { t, locale } = useI18n();
  const { identity, openSignIn, pushToast } = useAuth();

  const [filter, setFilter] = useState<ReportFilter>('ALL');
  const [reports, setReports] = useState<FederationReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Evidence Inspector Modal state
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ReportDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Reviewer Vote Form state
  const [decision, setDecision] = useState<'CONFIRM' | 'REJECT' | 'ESCALATE'>('CONFIRM');
  const [recSeverity, setRecSeverity] = useState<Severity>('SEVERE');
  const [verifiedTier, setVerifiedTier] = useState<EvidenceTier>('E2_PEER_VERIFIED');
  const [rationale, setRationale] = useState('');
  const [submittingVote, setSubmittingVote] = useState(false);
  const [voteError, setVoteError] = useState<string | null>(null);

  const hubUnreachableRef = useRef(t.common.hubUnreachable);
  hubUnreachableRef.current = t.common.hubUnreachable;

  const loadReports = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.listReports(filter as ReportStatus | 'ALL', 100);
      setReports(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : hubUnreachableRef.current);
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    void loadReports();
  }, [loadReports, refreshSignal]);

  const openInspector = useCallback(
    async (reportId: string) => {
      setSelectedId(reportId);
      setDetail(null);
      setDetailError(null);
      setVoteError(null);
      setDetailLoading(true);
      try {
        const res = await sentinelApi.getReportDetail(reportId);
        setDetail(res);
        setRecSeverity(res.report.severity);
        setVerifiedTier(
          res.report.evidenceTier === 'E0_ASSERTION'
            ? 'E1_TELEMETRY'
            : res.report.evidenceTier,
        );
      } catch (err) {
        setDetailError(err instanceof Error ? err.message : t.common.hubUnreachable);
      } finally {
        setDetailLoading(false);
      }
    },
    [t.common.hubUnreachable],
  );

  useEffect(() => {
    if (initialReportId) {
      void openInspector(initialReportId);
      onClearInitialReport?.();
    }
  }, [initialReportId, onClearInitialReport, openInspector]);

  const handleVoteSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    setVoteError(null);
    setSubmittingVote(true);
    try {
      const payload: VoteSubmissionRequest = {
        decision,
        recommendedSeverity: recSeverity,
        verifiedTier,
        rationale: rationale.trim(),
      };
      await sentinelApi.voteOnReport(selectedId, payload);
      pushToast(t.reports.voteSuccess, 'ok');
      setRationale('');
      await Promise.all([openInspector(selectedId), loadReports()]);
    } catch (err) {
      if (err instanceof ApiError) {
        setVoteError(`HTTP ${err.status}: ${err.message}`);
      } else {
        setVoteError(t.common.hubUnreachable);
      }
    } finally {
      setSubmittingVote(false);
    }
  };

  const filterTabs: { key: ReportFilter; label: string }[] = [
    { key: 'ALL', label: t.reports.filterAll },
    { key: 'OPEN', label: t.reports.filterOpen },
    { key: 'ESCALATED_STEWARD', label: t.reports.filterEscalated },
    { key: 'CONFIRMED', label: t.reports.filterConfirmed },
    { key: 'OVERTURNED', label: t.reports.filterOverturned },
  ];

  const columns: TableColumn<FederationReport>[] = [
    {
      key: 'reportId',
      label: t.reports.colId,
      width: '158px',
      render: (r) => (
        <div className="cell-stack">
          <CopyHashButton value={r.reportId} head={14} tail={0} compact />
          <span className="cell-sub mono" title={r.serverKeyId}>
            {shortHash(r.serverKeyId, 10, 4)}
          </span>
        </div>
      ),
    },
    {
      key: 'target',
      label: t.reports.colTarget,
      width: '156px',
      render: (r) => {
        const p = formatPlayerDisplay(r.target);
        return (
          <div className="cell-stack">
            <div className="chip-row" style={{ gap: 4 }}>
              <span className="truncate" style={{ fontWeight: 600 }} title={p.name}>
                {p.name}
              </span>
              {r.targetIsPrivileged ? <PrivilegedTargetBadge /> : null}
            </div>
            <span className="cell-sub mono" title={r.target.uuid}>
              {p.sub}
            </span>
          </div>
        );
      },
    },
    {
      key: 'category',
      label: t.reports.colCategory,
      render: (r) => {
        const catLabel = t.enums.category[r.category] ?? r.category;
        return (
          <div className="chip-row" style={{ flexWrap: 'nowrap', minInlineSize: 0 }}>
            <SeverityBadge severity={r.severity} />
            <span className="truncate" title={catLabel}>
              {catLabel}
            </span>
          </div>
        );
      },
    },
    {
      key: 'tier',
      label: t.reports.colTier,
      width: '138px',
      nowrap: true,
      render: (r) => <EvidenceTierBadge tier={r.evidenceTier} />,
    },
    {
      key: 'clusters',
      label: t.reports.colClusters,
      width: '76px',
      alignEnd: true,
      nowrap: true,
      render: (r) => (
        <span className="mono" style={{ fontWeight: 650 }}>
          {r.corroboratingClusters}
        </span>
      ),
    },
    {
      key: 'status',
      label: t.reports.colStatus,
      width: '104px',
      nowrap: true,
      render: (r) => <ReportStatusBadge status={r.status} />,
    },
    {
      key: 'created',
      label: t.reports.colCreated,
      width: '150px',
      alignEnd: true,
      nowrap: true,
      render: (r) => (
        <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
          {formatEpochSec(r.createdAtEpochSec, locale)}
        </span>
      ),
    },
  ];

  return (
    <>
      <div className="toolbar-row">
        <div className="filter-tabs" role="tablist" aria-label={t.reports.tableAria}>
          {filterTabs.map((tab) => (
            <button
              key={tab.key}
              type="button"
              role="tab"
              aria-selected={filter === tab.key}
              className="filter-tab"
              onClick={() => setFilter(tab.key)}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <button type="button" className="btn btn--sm" onClick={() => void loadReports()}>
          <RefreshCw size={13} aria-hidden="true" />
          {t.topbar.refresh}
        </button>
      </div>

      {error ? (
        <div className="callout callout--danger" role="alert">
          <span>{error}</span>
        </div>
      ) : null}

      <ResponsiveTable
        ariaLabel={t.reports.tableAria}
        columns={columns}
        rows={reports}
        rowKey={(r) => r.reportId}
        onRowClick={(r) => void openInspector(r.reportId)}
        fixedLayout
        minTableWidth={900}
        emptyState={
          <div className="empty-state">
            <FileSearch size={22} aria-hidden="true" />
            <p className="empty-state-title">
              {loading ? t.common.loading : t.common.noData}
            </p>
          </div>
        }
      />

      {/* Native <dialog> Evidence Bundle Inspector & Quorum Voting */}
      <ModalDialog
        open={selectedId !== null}
        onClose={() => {
          setSelectedId(null);
          setDetail(null);
          setVoteError(null);
        }}
        title={t.reports.inspectorTitle}
        subtitle={selectedId ? `${selectedId} · ${t.reports.inspectorSubtitle}` : undefined}
        size="wide"
        autoFocusClose
      >
        {detailLoading ? (
          <div className="empty-state">
            <span>{t.common.loading}</span>
          </div>
        ) : detailError ? (
          <div className="callout callout--danger" role="alert">
            <span>{detailError}</span>
          </div>
        ) : detail ? (
          <>
            {/* Signature Verification Banner */}
            {detail.bundle ? (
              <div
                className={`callout ${
                  detail.verification?.valid ? 'callout--accent' : 'callout--danger'
                }`}
              >
                {detail.verification?.valid ? (
                  <CheckCircle2 size={18} className="callout-icon" aria-hidden="true" />
                ) : (
                  <ShieldX size={18} className="callout-icon" aria-hidden="true" />
                )}
                <div className="callout-content">
                  <span className="callout-title">
                    {detail.verification?.valid ? t.reports.sigValid : t.reports.sigInvalid}
                  </span>
                  {detail.verification?.reason ? (
                    <span className="mono" style={{ fontSize: 12 }}>
                      {detail.verification.reason}
                    </span>
                  ) : null}
                </div>
              </div>
            ) : (
              <div className="callout callout--warn">
                <ShieldAlert size={18} className="callout-icon" aria-hidden="true" />
                <div className="callout-content">
                  <span className="callout-title">{t.reports.sigMissing}</span>
                </div>
              </div>
            )}

            {/* Privileged Target Safeguard Warning */}
            {detail.report.targetIsPrivileged ? (
              <div className="callout callout--danger">
                <ShieldAlert size={18} className="callout-icon" aria-hidden="true" />
                <div className="callout-content">
                  <span className="callout-title">{t.reports.privilegedWarnTitle}</span>
                  <span>{t.reports.privilegedWarnDesc}</span>
                </div>
              </div>
            ) : null}

            {/* Core Report Metadata */}
            <div className="panel">
              <div className="panel-body">
                <div className="chip-row">
                  <ReportStatusBadge status={detail.report.status} />
                  <SeverityBadge severity={detail.report.severity} />
                  <EvidenceTierBadge tier={detail.report.evidenceTier} />
                  {detail.report.targetIsPrivileged ? <PrivilegedTargetBadge /> : null}
                </div>

                <div className="spec-grid">
                  <div className="spec-item">
                    <span className="spec-label">{t.common.player}</span>
                    <span className="spec-value">
                      <strong>{formatPlayerDisplay(detail.report.target).name}</strong>{' '}
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                        ({detail.report.target.uuid})
                      </span>
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">{t.common.reporter}</span>
                    <span className="spec-value">
                      {formatPlayerDisplay(detail.report.reporter).name}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">{t.common.category}</span>
                    <span className="spec-value">
                      {t.enums.category[detail.report.category] ?? detail.report.category}
                    </span>
                  </div>
                  <div className="spec-item">
                    <span className="spec-label">{t.common.cluster}</span>
                    <span className="spec-value mono">
                      {detail.report.operatorClusterId || '—'} · {detail.report.serverKeyId}
                    </span>
                  </div>
                </div>

                <div className="spec-item">
                  <span className="spec-label">{t.common.reason}</span>
                  <span className="spec-value">{detail.report.reason || '—'}</span>
                </div>
              </div>
            </div>

            {/* Cryptographic Bundle Metadata & Redacted Forensic Artifacts */}
            {detail.bundle ? (
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">{t.reports.bundleMeta}</h2>
                  <span className="chip chip--mono">v{detail.bundle.bundleVersion}</span>
                </div>
                <div className="panel-body">
                  <div className="spec-grid">
                    <div className="spec-item">
                      <span className="spec-label">{t.reports.bundleId}</span>
                      <CopyHashButton value={detail.bundle.bundleId} full />
                    </div>
                    <div className="spec-item">
                      <span className="spec-label">{t.reports.merkleRoot}</span>
                      <CopyHashButton value={detail.bundle.artifactMerkleRoot} head={14} tail={8} />
                    </div>
                    <div className="spec-item">
                      <span className="spec-label">{t.reports.bundleSha}</span>
                      <CopyHashButton
                        value={detail.verification?.bundleSha256 || detail.report.bundleSha256}
                        head={14}
                        tail={8}
                      />
                    </div>
                    <div className="spec-item">
                      <span className="spec-label">{t.reports.prevHash}</span>
                      <CopyHashButton value={detail.bundle.prevServerBundleSha256} head={12} tail={6} />
                    </div>
                    <div className="spec-item">
                      <span className="spec-label">{t.reports.timeWindow}</span>
                      <span className="spec-value mono" style={{ fontSize: 12 }}>
                        {formatEpochSec(detail.bundle.windowStartEpochSec, locale)} →{' '}
                        {formatEpochSec(detail.bundle.windowEndEpochSec, locale)}
                      </span>
                    </div>
                    <div className="spec-item">
                      <span className="spec-label">Ed25519 Signature</span>
                      <CopyHashButton value={detail.bundle.serverSignature} head={14} tail={8} />
                    </div>
                  </div>

                  {detail.bundle.summary ? (
                    <p style={{ margin: 0, fontSize: 13, color: 'var(--ink-secondary)' }}>
                      {detail.bundle.summary}
                    </p>
                  ) : null}

                  <hr className="divider" />

                  <strong style={{ fontSize: 12.5 }}>
                    {t.reports.artifactsTitle} ({detail.bundle.artifacts?.length ?? 0})
                  </strong>

                  {(detail.bundle.artifacts ?? []).map((art) => (
                    <div
                      key={art.id}
                      style={{
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 'var(--radius-md)',
                        padding: 12,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                      }}
                    >
                      <div className="toolbar-row">
                        <div className="chip-row">
                          <span className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
                            {art.id}
                          </span>
                          <span className="chip chip--mono">{art.mediaType}</span>
                          <span className="chip chip--mono">{art.sizeBytes} B</span>
                        </div>
                        <CopyHashButton value={art.sha256Hex} head={10} tail={6} />
                      </div>
                      {art.redactedFields && art.redactedFields.length > 0 ? (
                        <div className="chip-row">
                          <span style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                            {t.reports.redactedFields}:
                          </span>
                          {art.redactedFields.map((field) => (
                            <span key={field} className="chip chip--mono">
                              {field}
                            </span>
                          ))}
                        </div>
                      ) : null}
                      <pre className="code-block">{prettyJson(art.contentJson)}</pre>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            {/* Recorded Reviewer Votes */}
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  {t.reports.votesTitle} ({detail.votes?.length ?? 0})
                </h2>
              </div>
              <div className="panel-body">
                {!detail.votes || detail.votes.length === 0 ? (
                  <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                    {t.reports.noVotes}
                  </span>
                ) : (
                  <ul className="ticker-list">
                    {detail.votes.map((v) => (
                      <li key={v.voteId} className="ticker-row" style={{ paddingInline: 0 }}>
                        <div className="chip-row">
                          <span
                            className={`chip chip--mono ${
                              v.decision === 'CONFIRM'
                                ? 'chip--l4'
                                : v.decision === 'REJECT'
                                  ? 'chip--l0'
                                  : 'chip--l3'
                            }`}
                          >
                            {v.decision}
                          </span>
                          <SeverityBadge severity={v.recommendedSeverity} />
                          <EvidenceTierBadge tier={v.verifiedTier} />
                        </div>
                        <div style={{ minInlineSize: 0 }}>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                            {v.reviewerKeyId} ({v.reviewerClusterId})
                          </div>
                          <div style={{ fontSize: 12.5 }}>{v.rationale || '—'}</div>
                        </div>
                        <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                          {formatEpochSec(v.votedAtEpochSec, locale)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            {/* Reviewer Quorum Vote Form */}
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">
                  <Vote size={15} aria-hidden="true" />
                  {t.reports.voteFormTitle}
                </h2>
                {!identity ? (
                  <button type="button" className="btn btn--sm" onClick={openSignIn}>
                    <KeyRound size={13} aria-hidden="true" />
                    {t.topbar.signIn}
                  </button>
                ) : (
                  <span className="chip chip--accent chip--mono">
                    {identity.displayName} · {identity.role}
                  </span>
                )}
              </div>
              <form className="panel-body" onSubmit={handleVoteSubmit}>
                {!identity ? (
                  <p style={{ margin: 0, fontSize: 12, color: 'var(--ink-muted)' }}>
                    {t.common.authRequiredHint}
                  </p>
                ) : null}

                <div className="field-grid">
                  <div className="field">
                    <label htmlFor="ys-vote-decision" className="field-label">
                      {t.reports.decisionLabel}
                    </label>
                    <select
                      id="ys-vote-decision"
                      className="select"
                      value={decision}
                      onChange={(e) =>
                        setDecision(e.target.value as 'CONFIRM' | 'REJECT' | 'ESCALATE')
                      }
                    >
                      <option value="CONFIRM">{t.reports.decisionConfirm}</option>
                      <option value="REJECT">{t.reports.decisionReject}</option>
                      <option value="ESCALATE">{t.reports.decisionEscalate}</option>
                    </select>
                  </div>

                  <div className="field">
                    <label htmlFor="ys-vote-severity" className="field-label">
                      {t.reports.recSeverityLabel}
                    </label>
                    <select
                      id="ys-vote-severity"
                      className="select"
                      value={recSeverity}
                      onChange={(e) => setRecSeverity(e.target.value as Severity)}
                    >
                      <option value="MINOR">{t.enums.severity.MINOR}</option>
                      <option value="MODERATE">{t.enums.severity.MODERATE}</option>
                      <option value="SEVERE">{t.enums.severity.SEVERE}</option>
                      <option value="CRITICAL">{t.enums.severity.CRITICAL}</option>
                    </select>
                  </div>

                  <div className="field">
                    <label htmlFor="ys-vote-tier" className="field-label">
                      {t.reports.verifiedTierLabel}
                    </label>
                    <select
                      id="ys-vote-tier"
                      className="select"
                      value={verifiedTier}
                      onChange={(e) => setVerifiedTier(e.target.value as EvidenceTier)}
                    >
                      <option value="E1_TELEMETRY">{t.enums.evidenceTier.E1_TELEMETRY}</option>
                      <option value="E2_PEER_VERIFIED">{t.enums.evidenceTier.E2_PEER_VERIFIED}</option>
                      <option value="E3_CORROBORATED">{t.enums.evidenceTier.E3_CORROBORATED}</option>
                    </select>
                  </div>
                </div>

                <div className="field">
                  <label htmlFor="ys-vote-rationale" className="field-label">
                    {t.reports.rationaleLabel}
                  </label>
                  <textarea
                    id="ys-vote-rationale"
                    className="textarea"
                    required
                    value={rationale}
                    onChange={(e) => setRationale(e.target.value)}
                    placeholder={t.reports.rationalePlaceholder}
                  />
                </div>

                {voteError ? (
                  <div className="callout callout--danger" role="alert">
                    <span>{voteError}</span>
                  </div>
                ) : null}

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="submit"
                    className="btn btn--primary"
                    disabled={submittingVote || !rationale.trim()}
                  >
                    <Vote size={14} aria-hidden="true" />
                    {t.reports.submitVote}
                  </button>
                </div>
              </form>
            </div>
          </>
        ) : null}
      </ModalDialog>
    </>
  );
}
