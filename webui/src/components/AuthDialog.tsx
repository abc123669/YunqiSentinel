import { useState, type FormEvent } from 'react';
import { KeyRound, LogOut, ShieldCheck } from 'lucide-react';
import { ApiError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useI18n } from '../i18n/I18nContext';
import { ModalDialog } from './ModalDialog';

export function AuthDialog() {
  const {
    signInOpen,
    closeSignIn,
    identity,
    verifying,
    verifyAndStoreToken,
    signOut,
    pushToast,
  } = useAuth();
  const { t } = useI18n();
  const [tokenInput, setTokenInput] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const candidate = tokenInput.trim();
    if (!candidate) return;
    setError(null);
    try {
      const res = await verifyAndStoreToken(candidate);
      setTokenInput('');
      pushToast(`${t.auth.verifiedToast}: ${res.displayName} (${res.role})`, 'ok');
      closeSignIn();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.status}: ${err.message}`);
      } else {
        setError(t.common.hubUnreachable);
      }
    }
  };

  const handleSignOut = () => {
    signOut();
    setError(null);
    pushToast(t.auth.signedOutToast, 'ok');
    closeSignIn();
  };

  return (
    <ModalDialog
      open={signInOpen}
      onClose={() => {
        setError(null);
        closeSignIn();
      }}
      title={t.auth.title}
      subtitle={t.auth.subtitle}
      size="narrow"
      footer={
        <>
          {identity ? (
            <button type="button" className="btn btn--danger" onClick={handleSignOut}>
              <LogOut size={14} aria-hidden="true" />
              {t.topbar.signOut}
            </button>
          ) : null}
          <button type="button" className="btn" onClick={closeSignIn}>
            {t.common.cancel}
          </button>
          <button
            type="submit"
            form="ys-auth-form"
            className="btn btn--primary"
            disabled={verifying || !tokenInput.trim()}
          >
            <KeyRound size={14} aria-hidden="true" />
            {verifying ? t.auth.verifying : t.auth.verifyBtn}
          </button>
        </>
      }
    >
      {identity ? (
        <div className="callout callout--accent">
          <ShieldCheck size={16} className="callout-icon" aria-hidden="true" />
          <div className="callout-content">
            <span className="callout-title">{t.auth.currentIdentity}</span>
            <span>
              <strong>{identity.displayName}</strong> ·{' '}
              <span className="chip chip--accent chip--mono">{identity.role}</span>
            </span>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>
              {t.auth.actorKeyLabel}: {identity.actorKeyId}
            </span>
            <span style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
              {t.auth.switchTokenHint}
            </span>
          </div>
        </div>
      ) : null}

      <form id="ys-auth-form" onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="field">
          <label htmlFor="ys-admin-token" className="field-label">
            {t.auth.tokenLabel}
          </label>
          <input
            id="ys-admin-token"
            type="password"
            className="input mono"
            autoComplete="off"
            autoFocus
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder={t.auth.tokenPlaceholder}
          />
        </div>

        {error ? (
          <div className="callout callout--danger" role="alert">
            <span>{error}</span>
          </div>
        ) : null}
      </form>
    </ModalDialog>
  );
}
