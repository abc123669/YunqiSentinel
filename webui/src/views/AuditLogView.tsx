import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  EyeOff,
  FileCode2,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { sentinelApi } from '../api/client';
import { ModalDialog } from '../components/ModalDialog';
import { GlassSurface } from '../components/LiquidGlass';
import { ResponsiveTable, type TableColumn } from '../components/ResponsiveTable';
import { CopyHashButton } from '../components/StatusBadges';
import { useI18n } from '../i18n/I18nContext';
import type { AuditEntriesResponse, AuditLogEntry } from '../types/api';
import {
  formatEpochSec,
  formatNumber,
  prettyJson,
  shortHash,
} from '../utils/format';

interface AuditLogViewProps {
  refreshSignal: number;
}

export function AuditLogView({ refreshSignal }: AuditLogViewProps) {
  const { t, locale } = useI18n();
  const [data, setData] = useState<AuditEntriesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [eventFilter, setEventFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEntry, setSelectedEntry] = useState<AuditLogEntry | null>(null);

  const hubUnreachableRef = useRef(t.common.hubUnreachable);
  hubUnreachableRef.current = t.common.hubUnreachable;

  const loadAudit = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.getAuditEntries(100);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : hubUnreachableRef.current);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit, refreshSignal]);

  const entries = data?.entries ?? [];

  const eventTypes = useMemo(() => {
    const set = new Set<string>();
    for (const e of entries) {
      if (e.eventType) set.add(e.eventType);
    }
    return Array.from(set).sort();
  }, [entries]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((e) => {
      if (eventFilter !== 'ALL' && e.eventType !== eventFilter) return false;
      if (!q) return true;
      return (
        String(e.seq).includes(q) ||
        e.eventType.toLowerCase().includes(q) ||
        e.actorKeyId.toLowerCase().includes(q) ||
        e.entryHash.toLowerCase().includes(q) ||
        e.subjectHash.toLowerCase().includes(q) ||
        e.payloadJson.toLowerCase().includes(q)
      );
    });
  }, [entries, eventFilter, searchQuery]);

  const columns: TableColumn<AuditLogEntry>[] = [
    {
      key: 'seq',
      label: t.audit.colSeq,
      width: '64px',
      nowrap: true,
      render: (e) => (
        <span className="mono" style={{ fontWeight: 700 }}>
          #{e.seq}
        </span>
      ),
    },
    {
      key: 'eventType',
      label: t.audit.colEvent,
      width: '178px',
      nowrap: true,
      render: (e) => (
        <span className="chip chip--mono chip--l1" title={e.eventType}>
          <span className="truncate">{e.eventType}</span>
        </span>
      ),
    },
    {
      key: 'actor',
      label: t.audit.colActor,
      render: (e) => (
        <span className="mono truncate" style={{ fontSize: 12, display: 'block' }} title={e.actorKeyId}>
          {shortHash(e.actorKeyId, 14, 6)}
        </span>
      ),
    },
    {
      key: 'entryHash',
      label: t.audit.colEntryHash,
      width: '170px',
      render: (e) => <CopyHashButton value={e.entryHash} head={10} tail={6} compact />,
    },
    {
      key: 'subjectHash',
      label: t.audit.colSubjectHash,
      width: '170px',
      render: (e) => <CopyHashButton value={e.subjectHash} head={10} tail={6} compact />,
    },
    {
      key: 'time',
      label: t.audit.colTime,
      width: '150px',
      alignEnd: true,
      nowrap: true,
      render: (e) => (
        <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
          {formatEpochSec(e.timestampEpochSec, locale)}
        </span>
      ),
    },
  ];

  const sth = data?.sth ?? null;
  const witnessCount = sth?.witnessSignatures
    ? Object.keys(sth.witnessSignatures).length
    : 0;

  return (
    <>
      {/* Signed Tree Head (STH) Cryptographic Panel */}
      <GlassSurface as="section" className="panel" radius={28}>
        <div className="panel-header">
          <div className="chip-row">
            <h2 className="panel-title">
              <ShieldCheck size={15} aria-hidden="true" />
              {t.audit.sthTitle}
            </h2>
            {data ? (
              data.chainValid ? (
                <span className="dot-badge dot-badge--l0">
                  <span className="dot-badge-dot" aria-hidden="true" />
                  {t.audit.chainValid}
                </span>
              ) : (
                <span className="dot-badge dot-badge--l5">
                  <span className="dot-badge-dot" aria-hidden="true" />
                  {t.audit.chainInvalid}
                </span>
              )
            ) : null}
          </div>

          <button type="button" className="btn btn--sm" onClick={() => void loadAudit()}>
            <RefreshCw size={13} aria-hidden="true" />
            {t.topbar.refresh}
          </button>
        </div>

        <div className="panel-body">
          {sth ? (
            <div className="spec-grid">
              <div className="spec-item">
                <span className="spec-label">{t.audit.originLabel}</span>
                <span className="spec-value mono">{sth.origin || '—'}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.audit.treeSizeLabel}</span>
                <span className="spec-value mono" style={{ fontSize: 16, fontWeight: 700 }}>
                  {formatNumber(sth.treeSize)}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.audit.timestampLabel}</span>
                <span className="spec-value mono">
                  {formatEpochSec(sth.timestampEpochSec, locale)}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.audit.witnessesLabel}</span>
                <span className="spec-value mono">{witnessCount}</span>
              </div>
              <div className="spec-item" style={{ gridColumn: '1 / -1' }}>
                <span className="spec-label">{t.audit.rootHashLabel}</span>
                <CopyHashButton value={sth.rootHashHex} full />
              </div>
              <div className="spec-item" style={{ gridColumn: '1 / -1' }}>
                <span className="spec-label">{t.audit.hubSigLabel}</span>
                <CopyHashButton value={sth.hubSignature} head={24} tail={16} />
              </div>
            </div>
          ) : (
            <span style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
              {loading ? t.common.loading : t.common.noData}
            </span>
          )}
        </div>
      </GlassSurface>

      {/* Zero-PII Guarantee Notice */}
      <div className="callout callout--accent">
        <EyeOff size={16} className="callout-icon" style={{ color: 'var(--accent)' }} aria-hidden="true" />
        <div className="callout-content">
          <span className="callout-title">{t.audit.zeroPiiTitle}</span>
          <span>{t.audit.zeroPiiDesc}</span>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="search-bar">
        <div className="search-input-wrap">
          <Search size={15} className="search-input-icon" aria-hidden="true" />
          <input
            type="search"
            className="input mono"
            aria-label={t.audit.searchPlaceholder}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={t.audit.searchPlaceholder}
          />
        </div>
        <select
          className="select"
          aria-label={t.audit.filterEventLabel}
          style={{ inlineSize: 'auto', minInlineSize: 190 }}
          value={eventFilter}
          onChange={(e) => setEventFilter(e.target.value)}
        >
          <option value="ALL">
            {t.audit.filterEventLabel}: {t.common.all}
          </option>
          {eventTypes.map((evt) => (
            <option key={evt} value={evt}>
              {evt}
            </option>
          ))}
        </select>
      </div>

      {error ? (
        <div className="callout callout--danger" role="alert">
          <span>{error}</span>
        </div>
      ) : null}

      <ResponsiveTable
        ariaLabel={t.audit.tableAria}
        columns={columns}
        rows={filteredEntries}
        rowKey={(e) => String(e.seq)}
        onRowClick={(e) => setSelectedEntry(e)}
        fixedLayout
        minTableWidth={880}
        emptyState={
          <div className="empty-state">
            <FileCode2 size={20} aria-hidden="true" />
            <p className="empty-state-title">
              {loading ? t.common.loading : t.common.noData}
            </p>
          </div>
        }
      />

      {/* Native <dialog>: Audit Entry Cryptographic Payload Inspector */}
      <ModalDialog
        open={selectedEntry !== null}
        onClose={() => setSelectedEntry(null)}
        title={
          selectedEntry
            ? `${t.audit.entryDetailTitle} · #${selectedEntry.seq}`
            : t.audit.entryDetailTitle
        }
        subtitle={selectedEntry?.eventType}
        autoFocusClose
      >
        {selectedEntry ? (
          <>
            <div className="spec-grid">
              <div className="spec-item">
                <span className="spec-label">{t.audit.colSeq}</span>
                <span className="mono" style={{ fontWeight: 700 }}>
                  #{selectedEntry.seq}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.audit.colTime}</span>
                <span className="mono">
                  {formatEpochSec(selectedEntry.timestampEpochSec, locale)}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.audit.colActor}</span>
                <CopyHashButton value={selectedEntry.actorKeyId} full />
              </div>
              <div className="spec-item">
                <span className="spec-label">{t.audit.colSubjectHash}</span>
                <CopyHashButton value={selectedEntry.subjectHash} head={14} tail={8} />
              </div>
              <div className="spec-item" style={{ gridColumn: '1 / -1' }}>
                <span className="spec-label">Previous Entry Hash</span>
                <CopyHashButton value={selectedEntry.prevEntryHash} full />
              </div>
              <div className="spec-item" style={{ gridColumn: '1 / -1' }}>
                <span className="spec-label">{t.audit.colEntryHash}</span>
                <CopyHashButton value={selectedEntry.entryHash} full />
              </div>
              <div className="spec-item" style={{ gridColumn: '1 / -1' }}>
                <span className="spec-label">Actor Ed25519 Signature</span>
                <CopyHashButton value={selectedEntry.actorSignature} head={20} tail={12} />
              </div>
            </div>

            <div className="field">
              <span className="field-label">Canonical Payload JSON</span>
              <pre className="code-block">{prettyJson(selectedEntry.payloadJson)}</pre>
            </div>
          </>
        ) : null}
      </ModalDialog>
    </>
  );
}
