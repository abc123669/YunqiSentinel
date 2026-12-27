import { useEffect, useId, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';

interface ModalDialogProps {
  open: boolean;
  onClose: (returnValue?: string) => void;
  title: string;
  subtitle?: string;
  size?: 'narrow' | 'default' | 'wide';
  closedBy?: 'any' | 'closerequest' | 'none';
  autoFocusClose?: boolean;
  footer?: ReactNode;
  children: ReactNode;
}

export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  size = 'default',
  closedBy = 'any',
  autoFocusClose = false,
  footer,
  children,
}: ModalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const { t } = useI18n();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // Synchronize native top-layer showModal() / close() with open prop
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open) {
      if (!dialog.open) {
        dialog.returnValue = '';
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  // Listen to native close event, capture & reset dialog.returnValue = ''
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      const rv = dialog.returnValue;
      dialog.returnValue = '';
      onCloseRef.current(rv);
    };

    dialog.addEventListener('close', handleClose);
    return () => {
      dialog.removeEventListener('close', handleClose);
    };
  }, []);

  // Fallback light-dismiss for browsers lacking HTMLDialogElement.prototype.closedBy
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || closedBy !== 'any') return;
    if ('closedBy' in HTMLDialogElement.prototype) return;

    let pressedOutside = false;

    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      );
    };

    const onPointerDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };

    const onPointerUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e) && dialog.open) {
        dialog.close();
      }
      pressedOutside = false;
    };

    dialog.addEventListener('pointerdown', onPointerDown);
    dialog.addEventListener('pointerup', onPointerUp);
    return () => {
      dialog.removeEventListener('pointerdown', onPointerDown);
      dialog.removeEventListener('pointerup', onPointerUp);
    };
  }, [closedBy]);

  const sizeClass =
    size === 'wide'
      ? 'ys-dialog ys-dialog--wide'
      : size === 'narrow'
        ? 'ys-dialog ys-dialog--narrow'
        : 'ys-dialog';

  // Spread newly standardized HTML closedby attribute safely for TS
  const nativeAttrs = { closedby: closedBy } as Record<string, string>;

  return (
    <dialog
      ref={dialogRef}
      className={sizeClass}
      aria-labelledby={titleId}
      {...nativeAttrs}
    >
      <div className="ys-dialog-header">
        <div>
          <h1 id={titleId} className="ys-dialog-title">
            {title}
          </h1>
          {subtitle ? <p className="ys-dialog-subtitle">{subtitle}</p> : null}
        </div>
        <button
          type="button"
          className="ys-dialog-close"
          aria-label={t.common.close}
          autoFocus={autoFocusClose}
          onClick={() => dialogRef.current?.close('dismiss')}
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>

      <div className="ys-dialog-body">{children}</div>

      {footer ? <div className="ys-dialog-footer">{footer}</div> : null}
    </dialog>
  );
}
