import type { Locale } from '../i18n/translations';
import type { PlayerIdentity } from '../types/api';

export function formatEpochSec(epochSec: number | null | undefined, locale: Locale): string {
  if (!epochSec || !Number.isFinite(epochSec) || epochSec <= 0) return '—';
  const date = new Date(epochSec * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  const y = date.getFullYear();
  const m = pad(date.getMonth() + 1);
  const d = pad(date.getDate());
  const hh = pad(date.getHours());
  const mm = pad(date.getMinutes());
  const ss = pad(date.getSeconds());
  return locale === 'zh' ? `${y}-${m}-${d} ${hh}:${mm}:${ss}` : `${y}-${m}-${d} ${hh}:${mm}:${ss}`;
}

export function formatRelativeSec(epochSec: number | null | undefined, locale: Locale): string {
  if (!epochSec || epochSec <= 0) return '—';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSec);
  if (diff < 60) return locale === 'zh' ? `${diff} 秒前` : `${diff}s ago`;
  if (diff < 3600) return locale === 'zh' ? `${Math.floor(diff / 60)} 分钟前` : `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return locale === 'zh' ? `${Math.floor(diff / 3600)} 小时前` : `${Math.floor(diff / 3600)}h ago`;
  return locale === 'zh' ? `${Math.floor(diff / 86400)} 天前` : `${Math.floor(diff / 86400)}d ago`;
}

export function formatUptime(uptimeSec: number | null | undefined, locale: Locale): string {
  if (uptimeSec == null || !Number.isFinite(uptimeSec) || uptimeSec < 0) return '—';
  const days = Math.floor(uptimeSec / 86400);
  const hours = Math.floor((uptimeSec % 86400) / 3600);
  const mins = Math.floor((uptimeSec % 3600) / 60);
  const secs = Math.floor(uptimeSec % 60);
  if (days > 0) return locale === 'zh' ? `${days}天 ${hours}时` : `${days}d ${hours}h`;
  if (hours > 0) return locale === 'zh' ? `${hours}时 ${mins}分` : `${hours}h ${mins}m`;
  if (mins > 0) return locale === 'zh' ? `${mins}分 ${secs}秒` : `${mins}m ${secs}s`;
  return locale === 'zh' ? `${secs}秒` : `${secs}s`;
}

export function shortHash(value: string | null | undefined, head = 10, tail = 6): string {
  if (!value) return '—';
  const safeHead = Math.max(0, head);
  const safeTail = Math.max(0, tail);
  if (safeTail === 0) {
    if (value.length <= safeHead + 1) return value;
    return `${value.slice(0, safeHead)}…`;
  }
  if (value.length <= safeHead + safeTail + 3) return value;
  return `${value.slice(0, safeHead)}…${value.slice(-safeTail)}`;
}

export function formatNumber(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}

export function formatPlayerDisplay(identity: PlayerIdentity | null | undefined): {
  name: string;
  sub: string;
} {
  if (!identity) return { name: '—', sub: '' };
  const name = identity.username || shortHash(identity.uuid, 8, 6);
  const nsPrefix =
    identity.namespace === 'BEDROCK_XUID'
      ? 'XUID'
      : identity.namespace === 'OFFLINE_LOCAL'
        ? `LOCAL:${identity.localServerId || '?'}`
        : 'MOJANG';
  return {
    name,
    sub: `${nsPrefix} · ${shortHash(identity.uuid, 8, 4)}`,
  };
}

export function prettyJson(raw: string | unknown): string {
  if (typeof raw !== 'string') {
    try {
      return JSON.stringify(raw, null, 2);
    } catch {
      return String(raw);
    }
  }
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fallback below
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}
