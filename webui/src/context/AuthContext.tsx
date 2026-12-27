import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import { getStoredToken, sentinelApi, setStoredToken } from '../api/client';
import type { AuthVerifyResponse } from '../types/api';

interface ToastItem {
  id: number;
  kind: 'ok' | 'err';
  text: string;
}

interface AuthContextValue {
  token: string;
  identity: AuthVerifyResponse | null;
  verifying: boolean;
  signInOpen: boolean;
  openSignIn: () => void;
  closeSignIn: () => void;
  verifyAndStoreToken: (candidate: string) => Promise<AuthVerifyResponse>;
  signOut: () => void;
  toasts: ToastItem[];
  pushToast: (text: string, kind?: 'ok' | 'err') => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string>(() => getStoredToken());
  const [identity, setIdentity] = useState<AuthVerifyResponse | null>(null);
  const [verifying, setVerifying] = useState<boolean>(false);
  const [signInOpen, setSignInOpen] = useState<boolean>(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((text: string, kind: 'ok' | 'err' = 'ok') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3600);
  }, []);

  // Verify stored token on boot if present
  useEffect(() => {
    const initial = getStoredToken();
    if (!initial) return;
    let cancelled = false;
    setVerifying(true);
    sentinelApi
      .verifyAuth(initial)
      .then((res) => {
        if (!cancelled) setIdentity(res);
      })
      .catch(() => {
        if (!cancelled) setIdentity(null);
      })
      .finally(() => {
        if (!cancelled) setVerifying(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const verifyAndStoreToken = useCallback(async (candidate: string) => {
    const trimmed = candidate.trim();
    setVerifying(true);
    try {
      const verified = await sentinelApi.verifyAuth(trimmed);
      setStoredToken(trimmed);
      setToken(trimmed);
      setIdentity(verified);
      return verified;
    } finally {
      setVerifying(false);
    }
  }, []);

  const signOut = useCallback(() => {
    setStoredToken('');
    setToken('');
    setIdentity(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        token,
        identity,
        verifying,
        signInOpen,
        openSignIn: () => setSignInOpen(true),
        closeSignIn: () => setSignInOpen(false),
        verifyAndStoreToken,
        signOut,
        toasts,
        pushToast,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
