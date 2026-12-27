import type {
  AppealCase,
  AppealResolveRequest,
  AppealSubmitRequest,
  AuditEntriesResponse,
  AuthVerifyResponse,
  FederationReport,
  HubHealthResponse,
  IpFeedsResponse,
  IpRiskVerdict,
  LiveSecurityEvent,
  PlayerRiskLookupResponse,
  PunishmentSyncEvent,
  ReportDetailResponse,
  ReportStatus,
  ServerInviteRequest,
  ServerInviteResponse,
  ServerNodeInfo,
  SseEventType,
  VoteSubmissionRequest,
} from '../types/api';

const TOKEN_STORAGE_KEY = 'ys_admin_token';

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, message: string, detail = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

export function getStoredToken(): string {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

export function setStoredToken(token: string): void {
  try {
    if (token.trim()) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Storage unavailable in restricted browsing mode
  }
}

function apiBase(): string {
  const configured = (import.meta.env.VITE_API_BASE as string | undefined) ?? '';
  return configured.replace(/\/+$/, '');
}

async function requestJson<T>(
  path: string,
  init: RequestInit = {},
  tokenOverride?: string,
): Promise<T> {
  const token = tokenOverride !== undefined ? tokenOverride : getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(`${apiBase()}${path}`, {
    ...init,
    headers,
  });

  const text = await res.text();
  if (!res.ok) {
    let parsedMsg = `HTTP ${res.status}`;
    let detail = text;
    if (text) {
      try {
        const obj = JSON.parse(text) as Record<string, unknown>;
        const msg = obj.error ?? obj.message ?? obj.reason ?? obj.title;
        if (typeof msg === 'string' && msg.trim()) {
          parsedMsg = msg;
        }
      } catch {
        parsedMsg = text.slice(0, 180);
      }
    }
    throw new ApiError(res.status, parsedMsg, detail);
  }

  if (!text) {
    return {} as T;
  }
  return JSON.parse(text) as T;
}

export const sentinelApi = {
  getHealth: (): Promise<HubHealthResponse> =>
    requestJson<HubHealthResponse>('/api/v1/health'),

  verifyAuth: (token?: string): Promise<AuthVerifyResponse> =>
    requestJson<AuthVerifyResponse>(
      '/api/v1/auth/verify',
      { method: 'POST', body: '{}' },
      token,
    ),

  listReports: (status?: ReportStatus | 'ALL', limit = 100): Promise<FederationReport[]> => {
    const params = new URLSearchParams();
    if (status && status !== 'ALL') params.set('status', status);
    params.set('limit', String(limit));
    return requestJson<FederationReport[]>(`/api/v1/reports?${params.toString()}`);
  },

  getReportDetail: (reportId: string): Promise<ReportDetailResponse> =>
    requestJson<ReportDetailResponse>(`/api/v1/reports/${encodeURIComponent(reportId)}`),

  voteOnReport: (reportId: string, body: VoteSubmissionRequest): Promise<unknown> =>
    requestJson<unknown>(`/api/v1/reports/${encodeURIComponent(reportId)}/vote`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  lookupPlayerRisk: (query: string): Promise<PlayerRiskLookupResponse> =>
    requestJson<PlayerRiskLookupResponse>(
      `/api/v1/players/${encodeURIComponent(query.trim())}/risk`,
    ),

  listPunishments: (limit = 100): Promise<PunishmentSyncEvent[]> =>
    requestJson<PunishmentSyncEvent[]>(`/api/v1/punishments?limit=${limit}`),

  revokePunishment: (eventId: string, reason: string): Promise<unknown> =>
    requestJson<unknown>(`/api/v1/punishments/${encodeURIComponent(eventId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),

  listAppeals: (): Promise<AppealCase[]> => requestJson<AppealCase[]>('/api/v1/appeals'),

  submitAppeal: (body: AppealSubmitRequest): Promise<AppealCase> =>
    requestJson<AppealCase>('/api/v1/appeals', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  resolveAppeal: (appealId: string, body: AppealResolveRequest): Promise<unknown> =>
    requestJson<unknown>(`/api/v1/appeals/${encodeURIComponent(appealId)}/resolve`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  lookupIp: (ip: string): Promise<IpRiskVerdict> =>
    requestJson<IpRiskVerdict>(`/api/v1/ip/lookup?ip=${encodeURIComponent(ip.trim())}`),

  getIpFeeds: (): Promise<IpFeedsResponse> =>
    requestJson<IpFeedsResponse>('/api/v1/ip/feeds'),

  refreshIpFeeds: (): Promise<unknown> =>
    requestJson<unknown>('/api/v1/ip/refresh', { method: 'POST', body: '{}' }),

  listServers: (): Promise<ServerNodeInfo[]> =>
    requestJson<ServerNodeInfo[]>('/api/v1/servers'),

  createServerInvite: (body: ServerInviteRequest): Promise<ServerInviteResponse> =>
    requestJson<ServerInviteResponse>('/api/v1/servers/invite', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getAuditEntries: (limit = 50): Promise<AuditEntriesResponse> =>
    requestJson<AuditEntriesResponse>(`/api/v1/audit/entries?limit=${limit}`),
};

export type SseStatus = 'connecting' | 'live' | 'reconnecting' | 'offline';

const SSE_EVENT_TYPES: SseEventType[] = [
  'REPORT_CREATED',
  'REVIEW_VOTED',
  'APPEAL_UPDATED',
  'PUNISHMENT_SYNCED',
  'ANOMALY_ALERT',
  'SERVER_REGISTERED',
];

export function subscribeEventStream(
  onEvent: (event: LiveSecurityEvent) => void,
  onStatus: (status: SseStatus) => void,
): () => void {
  if (typeof window === 'undefined' || typeof EventSource === 'undefined') {
    onStatus('offline');
    return () => {};
  }

  let closed = false;
  let source: EventSource | null = null;
  let seqCounter = 0;

  const parsePayload = (raw: string): Record<string, unknown> => {
    try {
      const parsed = JSON.parse(raw) as unknown;
      return typeof parsed === 'object' && parsed !== null
        ? (parsed as Record<string, unknown>)
        : { raw: parsed };
    } catch {
      return { raw };
    }
  };

  const emit = (type: string, rawData: string) => {
    const payload = parsePayload(rawData);
    const derivedType =
      type === 'message' && typeof payload.type === 'string' ? payload.type : type;
    seqCounter += 1;
    onEvent({
      id: `${Date.now()}-${seqCounter}`,
      type: derivedType,
      receivedAtMs: Date.now(),
      payload,
    });
  };

  const connect = () => {
    if (closed) return;
    onStatus('connecting');
    const url = `${apiBase()}/api/v1/events/stream`;
    source = new EventSource(url);

    source.onopen = () => {
      if (!closed) onStatus('live');
    };

    source.onerror = () => {
      if (closed) return;
      if (source?.readyState === EventSource.CLOSED) {
        onStatus('offline');
      } else {
        onStatus('reconnecting');
      }
    };

    source.onmessage = (evt) => {
      if (evt.data) emit('message', String(evt.data));
    };

    for (const eventName of SSE_EVENT_TYPES) {
      source.addEventListener(eventName, (evt) => {
        const msg = evt as MessageEvent;
        if (msg.data) emit(eventName, String(msg.data));
      });
    }
  };

  connect();

  return () => {
    closed = true;
    source?.close();
    source = null;
  };
}
