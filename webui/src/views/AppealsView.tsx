import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Gavel,
  KeyRound,
  MessageSquarePlus,
  RefreshCw,
  Scale,
} from 'lucide-react';
import { ApiError, sentinelApi } from '../api/client';
import { ModalDialog } from '../components/ModalDialog';
import { ResponsiveTable, type TableColumn } from '../components/ResponsiveTable';
import { CopyHashButton, CopyIconButton, ReportStatusBadge } from '../components/StatusBadges';
import { useAuth } from '../context/AuthContext';
import { useI18n } from '../i18n/I18nContext';
import type { AppealCase } from '../types/api';
import { formatEpochSec, formatPlayerDisplay, shortHash } from '../utils/format';

interface AppealsViewProps {
  refreshSignal: number;
  onInspectReport: (reportId: string) => void;
}

export function AppealsView({ refreshSignal, onInspectReport }: AppealsViewProps) {
  const { t, locale } = useI18n();
  const { identity, openSignIn, pushToast } = useAuth();

  const [appeals, setAppeals] = useState<AppealCase[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Public Submit Appeal Dialog
  const [submitOpen, setSubmitOpen] = useState(false);
  const [reportIdInput, setReportIdInput] = useState('');
  const [tokenInput, setTokenInput] = useState('');
  const [statementInput, setStatementInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  // Adjudication Dialog
  const [activeAppeal, setActiveAppeal] = useState<AppealCase | null>(null);
  const [decision, setDecision] = useState<'OVERTURN' | 'UPHOLD'>('OVERTURN');
  const [verdictNote, setVerdictNote] = useState('');
  const [resolving, setResolving] = useState(false);
  const [resolveError, setResolveError] = useState<string | null>(null);

  const hubUnreachableRef = useRef(t.common.hubUnreachable);
  hubUnreachableRef.current = t.common.hubUnreachable;

  const loadAppeals = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.listAppeals();
      setAppeals(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : hubUnreachableRef.current);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAppeals();
  }, [loadAppeals, refreshSignal]);

  const handlePublicAppealSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    setSubmitting(true);
    try {
      await sentinelApi.submitAppeal({
        reportId: reportIdInput.trim(),
        appealToken: tokenInput.trim(),
        statement: statementInput.trim(),
      });
      pushToast(t.appeals.submitSuccess, 'ok');
      setSubmitOpen(false);
      setReportIdInput('');
      setTokenInput('');
      setStatementInput('');
      await loadAppeals();
    } catch (err) {
      if (err instanceof ApiError) {
        setSubmitError(`HTTP ${err.status}: ${err.message}`);
      } else {
        setSubmitError(t.common.hubUnreachable);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResolveSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeAppeal) return;
    setResolveError(null);
    setResolving(true);
    try {
      await sentinelApi.resolveAppeal(activeAppeal.appealId, {
        decision,
        verdictNote: verdictNote.trim(),
      });
      pushToast(t.appeals.resolveSuccess, 'ok');
      setActiveAppeal(null);
      setVerdictNote('');
      await loadAppeals();
    } catch (err) {
      if (err instanceof ApiError) {
        setResolveError(`HTTP ${err.status}: ${err.message}`);
      } else {
        setResolveError(t.common.hubUnreachable);
      }
    } finally {
      setResolving(false);
    }
  };

  const isAppealPending = (status: string): boolean => {
    const upper = status.toUpperCase();
    return upper === 'OPEN' || upper === 'PENDING' || upper === 'APPEALED' || upper === 'UNDER_REVIEW';
  };

  const columns: TableColumn<AppealCase>[] = [
    {
      key: 'appealId',
      label: t.appeals.colAppealId,
      width: '144px',
      render: (a) => <CopyHashButton value={a.appealId} head={12} tail={0} compact />,
    },
    {
      key: 'reportId',
      label: t.appeals.colReportId,
      width: '144px',
      render: (a) => (
        <div className="id-link-group">
          <button
            type="button"
            className="btn btn--ghost btn--sm mono"
            style={{ padding: '2px 4px', minInlineSize: 0, maxInlineSize: '100%' }}
            title={a.reportId}
            aria-label={`${t.overview.inspectReport}: ${a.reportId}`}
            onClick={() => onInspectReport(a.reportId)}
          >
            <span className="truncate">{shortHash(a.reportId, 12, 0)}</span>
          </button>
          <CopyIconButton value={a.reportId} />
        </div>
      ),
    },
    {
      key: 'appellant',
      label: t.appeals.colAppellant,
      width: '138px',
      render: (a) => {
        const p = formatPlayerDisplay(a.appellant);
        return (
          <div className="cell-stack">
            <span className="truncate" style={{ fontWeight: 600 }} title={p.name}>
              {p.name}
            </span>
            <span className="cell-sub mono" title={a.appellant.uuid}>
              {p.sub}
            </span>
          </div>
        );
      },
    },
    {
      key: 'statement',
      label: t.appeals.colStatement,
      render: (a) => (
        <div className="cell-stack">
          <div className="truncate" title={a.statement || undefined}>
            {a.statement || '—'}
          </div>
          {a.verdictNote ? (
            <div className="cell-sub" title={a.verdictNote}>
              {a.verdictNote}
            </div>
          ) : null}
        </div>
      ),
    },
    {
      key: 'status',
      label: t.appeals.colStatus,
      width: '96px',
      nowrap: true,
      render: (a) => <ReportStatusBadge status={a.status} />,
    },
    {
      key: 'created',
      label: t.appeals.colCreated,
      width: '148px',
      nowrap: true,
      render: (a) => (
        <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
          {formatEpochSec(a.createdAtEpochSec, locale)}
        </span>
      ),
    },
    {
      key: 'actions',
      label: t.common.actions,
      width: '118px',
      alignEnd: true,
      nowrap: true,
      render: (a) =>
        isAppealPending(a.status) ? (
          <button
            type="button"
            className="btn btn--sm btn--primary"
            onClick={() => {
              setActiveAppeal(a);
              setDecision('OVERTURN');
              setVerdictNote('');
              setResolveError(null);
            }}
          >
            <Gavel size={12} aria-hidden="true" />
            {t.appeals.adjudicateBtn}
          </button>
        ) : (
          <span
            className="mono"
            style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}
            title={a.reviewerKeyId || undefined}
          >
            {a.reviewerKeyId ? shortHash(a.reviewerKeyId, 10, 4) : '—'}
          </span>
        ),
    },
  ];

  return (
    <>
      {/* Dual-Mode Top Card: Public Self-Service Player Appeal Intake */}
      <section className="onboarding-card">
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 11, maxInlineSize: '68ch' }}>
          <Scale size={18} className="callout-icon" style={{ color: 'var(--accent)' }} aria-hidden="true" />
          <div className="callout-content">
            <span className="callout-title" style={{ color: 'var(--ink-primary)' }}>
              {t.appeals.publicBannerTitle}
            </span>
            <span style={{ color: 'var(--ink-secondary)' }}>{t.appeals.publicBannerDesc}</span>
          </div>
        </div>
        <button
          type="button"
          className="btn btn--primary"
          onClick={() => {
            setSubmitError(null);
            setSubmitOpen(true);
          }}
        >
          <MessageSquarePlus size={15} aria-hidden="true" />
          {t.appeals.openSubmitModal}
        </button>
      </section>

      <div className="toolbar-row">
        <h2 className="panel-title">{t.appeals.tableTitle}</h2>
        <button type="button" className="btn btn--sm" onClick={() => void loadAppeals()}>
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
        ariaLabel={t.appeals.tableAria}
        columns={columns}
        rows={appeals}
        rowKey={(a) => a.appealId}
        fixedLayout
        minTableWidth={880}
        emptyState={
          <div className="empty-state">
            <Scale size={22} aria-hidden="true" />
            <p className="empty-state-title">
              {loading ? t.common.loading : t.common.noData}
            </p>
          </div>
        }
      />

      {/* Native <dialog>: Public Submit Appeal Form */}
      <ModalDialog
        open={submitOpen}
        onClose={() => {
          setSubmitOpen(false);
          setSubmitError(null);
        }}
        title={t.appeals.submitTitle}
        subtitle={t.appeals.submitSub}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setSubmitOpen(false)}>
              {t.common.cancel}
            </button>
            <button
              type="submit"
              form="ys-public-appeal-form"
              className="btn btn--primary"
              disabled={
                submitting ||
                !reportIdInput.trim() ||
                !tokenInput.trim() ||
                !statementInput.trim()
              }
            >
              <MessageSquarePlus size={14} aria-hidden="true" />
              {t.appeals.submitBtn}
            </button>
          </>
        }
      >
        <form
          id="ys-public-appeal-form"
          onSubmit={handlePublicAppealSubmit}
          style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
        >
          <div className="field-grid">
            <div className="field">
              <label htmlFor="ys-appeal-report" className="field-label">
                {t.appeals.reportIdLabel}
              </label>
              <input
                id="ys-appeal-report"
                className="input mono"
                required
                autoFocus
                value={reportIdInput}
                onChange={(e) => setReportIdInput(e.target.value)}
                placeholder={t.appeals.reportIdPlaceholder}
              />
            </div>

            <div className="field">
              <label htmlFor="ys-appeal-token" className="field-label">
                {t.appeals.appealTokenLabel}
              </label>
              <input
                id="ys-appeal-token"
                className="input mono"
                required
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder={t.appeals.appealTokenPlaceholder}
              />
            </div>
          </div>

          <div className="field">
            <label htmlFor="ys-appeal-statement" className="field-label">
              {t.appeals.statementLabel}
            </label>
            <textarea
              id="ys-appeal-statement"
              className="textarea"
              required
              value={statementInput}
              onChange={(e) => setStatementInput(e.target.value)}
              placeholder={t.appeals.statementPlaceholder}
            />
          </div>

          {submitError ? (
            <div className="callout callout--danger" role="alert">
              <span>{submitError}</span>
            </div>
          ) : null}
        </form>
      </ModalDialog>

      {/* Native <dialog>: Reviewer Appeal Adjudication (Overturn / Uphold) */}
      <ModalDialog
        open={activeAppeal !== null}
        onClose={() => {
          setActiveAppeal(null);
          setResolveError(null);
        }}
        title={t.appeals.resolveTitle}
        subtitle={t.appeals.resolveSub}
        footer={
          <>
            <button
              type="button"
              className="btn"
              autoFocus
              onClick={() => setActiveAppeal(null)}
            >
              {t.common.cancel}
            </button>
            <button
              type="submit"
              form="ys-resolve-appeal-form"
              className={`btn ${decision === 'OVERTURN' ? 'btn--primary' : 'btn--danger'}`}
              disabled={resolving || !verdictNote.trim()}
            >
              <Gavel size={14} aria-hidden="true" />
              {t.appeals.resolveBtn}
            </button>
          </>
        }
      >
        {activeAppeal ? (
          <form
            id="ys-resolve-appeal-form"
            onSubmit={handleResolveSubmit}
            style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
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

            <div className="spec-grid">
              <div className="spec-item">
                <span className="spec-label">{t.appeals.colAppealId}</span>
                <CopyHashButton value={activeAppeal.appealId} full />
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.appeals.colReportId}</span>
                <CopyHashButton value={activeAppeal.reportId} full />
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.appeals.colAppellant}</span>
                <span>{formatPlayerDisplay(activeAppeal.appellant).name}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.appeals.colCreated}</span>
                <span className="mono">
                  {formatEpochSec(activeAppeal.createdAtEpochSec, locale)}
                </span>
              </div>
            </div>

            <div className="code-block" style={{ fontFamily: 'var(--font-sans)' }}>
              {activeAppeal.statement}
            </div>

            {decision === 'OVERTURN' ? (
              <div className="callout callout--warn">
                <AlertTriangle size={16} className="callout-icon" aria-hidden="true" />
                <div className="callout-content">
                  <span className="callout-title">{t.appeals.overturnImpactTitle}</span>
                  <span>{t.appeals.overturnImpactDesc}</span>
                </div>
              </div>
            ) : null}

            <div className="field">
              <label htmlFor="ys-appeal-decision" className="field-label">
                {t.appeals.decisionLabel}
              </label>
              <select
                id="ys-appeal-decision"
                className="select"
                value={decision}
                onChange={(e) => setDecision(e.target.value as 'OVERTURN' | 'UPHOLD')}
              >
                <option value="OVERTURN">{t.appeals.decisionOverturn}</option>
                <option value="UPHOLD">{t.appeals.decisionUphold}</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="ys-appeal-note" className="field-label">
                {t.appeals.verdictNoteLabel}
              </label>
              <textarea
                id="ys-appeal-note"
                className="textarea"
                required
                value={verdictNote}
                onChange={(e) => setVerdictNote(e.target.value)}
                placeholder={t.appeals.verdictNotePlaceholder}
              />
            </div>

            {resolveError ? (
              <div className="callout callout--danger" role="alert">
                <span>{resolveError}</span>
              </div>
            ) : null}
          </form>
        ) : null}
      </ModalDialog>
    </>
  );
}
