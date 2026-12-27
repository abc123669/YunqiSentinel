import { useEffect, useRef, useState } from 'react';
import { Check, Copy, ShieldAlert } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import type {
  EnforcementAction,
  EvidenceTier,
  IpCategory,
  ReportStatus,
  Severity,
  WantedLevel,
} from '../types/api';
import { copyText, shortHash } from '../utils/format';

export function WantedBadge({ level }: { level: WantedLevel }) {
  const { t } = useI18n();
  const tone: Record<WantedLevel, string> = {
    L0_CLEAN: 'chip--l0',
    L1_ADVISORY: 'chip--l1',
    L2_CAUTION: 'chip--l2',
    L3_WATCHLIST: 'chip--l3',
    L4_WANTED: 'chip--l4',
    L5_CRITICAL_THREAT: 'chip--l5',
  };
  return (
    <span className={`chip chip--mono ${tone[level] ?? 'chip--l0'}`}>
      {t.enums.wanted[level] ?? level}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = useI18n();
  const tone: Record<Severity, string> = {
    MINOR: 'chip--l1',
    MODERATE: 'chip--l2',
    SEVERE: 'chip--l4',
    CRITICAL: 'chip--l5',
  };
  return (
    <span className={`chip ${tone[severity] ?? 'chip--l1'}`}>
      {t.enums.severity[severity] ?? severity}
    </span>
  );
}

export function ReportStatusBadge({ status }: { status: ReportStatus | string }) {
  const { t } = useI18n();
  const tone: Record<string, string> = {
    OPEN: 'chip--l1',
    UNDER_REVIEW: 'chip--l2',
    CONFIRMED: 'chip--l4',
    REJECTED: 'chip--l0',
    APPEALED: 'chip--l3',
    OVERTURNED: 'chip--accent',
    ESCALATED_STEWARD: 'chip--l5',
    PENDING: 'chip--l2',
    UPHELD: 'chip--l4',
  };
  const label =
    (t.enums.reportStatus as Record<string, string>)[status] ?? status;
  return (
    <span className={`chip ${tone[status] ?? ''}`} title={label}>
      <span className="truncate">{label}</span>
    </span>
  );
}

export function EvidenceTierBadge({ tier }: { tier: EvidenceTier }) {
  const { t } = useI18n();
  const tone: Record<EvidenceTier, string> = {
    E0_ASSERTION: '',
    E1_TELEMETRY: 'chip--l1',
    E2_PEER_VERIFIED: 'chip--accent',
    E3_CORROBORATED: 'chip--l0',
  };
  const label = t.enums.evidenceTier[tier] ?? tier;
  return (
    <span className={`chip chip--mono ${tone[tier] ?? ''}`} title={label}>
      <span className="truncate">{label}</span>
    </span>
  );
}

export function EnforcementBadge({ action }: { action: EnforcementAction }) {
  const { t } = useI18n();
  const tone: Record<EnforcementAction, string> = {
    NONE: 'chip--l0',
    STAFF_ALERT: 'chip--l1',
    ELEVATED_MONITOR: 'chip--l2',
    SOFT_QUARANTINE: 'chip--l3',
    TEMP_BAN: 'chip--l4',
    DENY_JOIN: 'chip--l5',
    UNBAN_REVOKE: 'chip--accent',
  };
  const label = t.enums.enforcement[action] ?? action;
  return (
    <span className={`chip ${tone[action] ?? ''}`} title={label}>
      <span className="truncate">{label}</span>
    </span>
  );
}

export function IpCategoryBadge({ category }: { category: IpCategory }) {
  const { t } = useI18n();
  const tone: Record<IpCategory, string> = {
    RESIDENTIAL: 'chip--l0',
    TRUSTED_CDN: 'chip--l0',
    PRIVATE_BOGON: 'chip--l1',
    MOBILE_CGNAT: 'chip--l2',
    GAME_ACCELERATOR: 'chip--l2',
    CN_CLOUD_RELAY: 'chip--l2',
    DATACENTER: 'chip--l3',
    VPN: 'chip--l3',
    PROXY: 'chip--l4',
    TOR_EXIT: 'chip--l4',
    MALICIOUS_DROP: 'chip--l5',
    UNKNOWN: '',
  };
  return (
    <span className={`chip ${tone[category] ?? ''}`}>
      {t.enums.ipCategory[category] ?? category}
    </span>
  );
}

export function PrivilegedTargetBadge() {
  const { t } = useI18n();
  return (
    <span className="chip chip--l5">
      <ShieldAlert size={12} aria-hidden="true" />
      {t.reports.privilegedTag}
    </span>
  );
}

export function CopyHashButton({
  value,
  head = 10,
  tail = 6,
  full = false,
  compact = false,
}: {
  value: string | null | undefined;
  head?: number;
  tail?: number;
  full?: boolean;
  compact?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);
  const { t } = useI18n();

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  if (!value) {
    return <span className="mono" style={{ color: 'var(--ink-muted)' }}>—</span>;
  }

  const displayValue = full ? value : shortHash(value, head, tail);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const ok = await copyText(value);
    if (ok) {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      setCopied(true);
      timerRef.current = window.setTimeout(() => {
        setCopied(false);
        timerRef.current = null;
      }, 1600);
    }
  };

  return (
    <span className="copy-wrap">
      <button
        type="button"
        className={compact ? 'copy-inline copy-inline--compact' : 'copy-inline'}
        title={value}
        aria-label={`${t.common.copy}: ${value}`}
        onClick={handleCopy}
      >
        <span className="truncate">{displayValue}</span>
        {copied ? (
          <Check size={12} style={{ color: 'var(--accent)', flexShrink: 0 }} aria-hidden="true" />
        ) : (
          <Copy size={12} style={{ color: 'var(--ink-muted)', flexShrink: 0 }} aria-hidden="true" />
        )}
      </button>
      <span className="sr-only" role="status">
        {copied ? t.common.copied : ''}
      </span>
    </span>
  );
}

export function CopyIconButton({ value }: { value: string | null | undefined }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);
  const { t } = useI18n();

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  if (!value) {
    return null;
  }

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const ok = await copyText(value);
    if (ok) {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      setCopied(true);
      timerRef.current = window.setTimeout(() => {
        setCopied(false);
        timerRef.current = null;
      }, 1600);
    }
  };

  return (
    <span className="copy-wrap">
      <button
        type="button"
        className="copy-icon-btn"
        title={`${t.common.copy}: ${value}`}
        aria-label={`${t.common.copy}: ${value}`}
        onClick={handleCopy}
      >
        {copied ? (
          <Check size={12} style={{ color: 'var(--accent)' }} aria-hidden="true" />
        ) : (
          <Copy size={12} aria-hidden="true" />
        )}
      </button>
      <span className="sr-only" role="status">
        {copied ? t.common.copied : ''}
      </span>
    </span>
  );
}
