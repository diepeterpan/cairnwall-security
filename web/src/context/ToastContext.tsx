import React, { createContext, useCallback, useContext, useRef, useState } from 'react';
import { CheckCircle2, AlertCircle, Info, Loader2, X } from 'lucide-react';

export type ToastTone = 'info' | 'success' | 'error';

interface ToastItem {
  id: string;
  tone: ToastTone;
  message: string;
  busy?: boolean;
}

interface LiveActivity {
  message: string;
  onClick?: () => void;
}

interface ToastContextValue {
  push: (tone: ToastTone, message: string, opts?: { busy?: boolean; durationMs?: number; id?: string }) => string;
  dismiss: (id: string) => void;
  runAction: <T>(startMessage: string, successMessage: string | ((res: T) => string), fn: () => Promise<T>) => Promise<T>;
  setLiveActivity: (activity: LiveActivity | null) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [liveActivity, setLiveActivity] = useState<LiveActivity | null>(null);
  const timersRef = useRef<Record<string, number>>({});

  const dismiss = useCallback((id: string) => {
    if (timersRef.current[id]) {
      window.clearTimeout(timersRef.current[id]);
      delete timersRef.current[id];
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const push = useCallback(
    (tone: ToastTone, message: string, opts?: { busy?: boolean; durationMs?: number; id?: string }) => {
      const id = opts?.id ?? `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      if (timersRef.current[id]) {
        window.clearTimeout(timersRef.current[id]);
        delete timersRef.current[id];
      }
      setToasts((prev) => {
        const exists = prev.some((t) => t.id === id);
        if (exists) {
          return prev.map((t) => (t.id === id ? { id, tone, message, busy: opts?.busy } : t));
        }
        return [...prev.slice(-3), { id, tone, message, busy: opts?.busy }];
      });
      if (!opts?.busy) {
        const ms = opts?.durationMs ?? (tone === 'error' ? 7000 : 4000);
        timersRef.current[id] = window.setTimeout(() => dismiss(id), ms);
      }
      return id;
    },
    [dismiss],
  );

  const runAction = useCallback(
    async <T,>(startMessage: string, successMessage: string | ((res: T) => string), fn: () => Promise<T>): Promise<T> => {
      const id = push('info', startMessage, { busy: true });
      try {
        const res = await fn();
        const msg = typeof successMessage === 'function' ? successMessage(res) : successMessage;
        push('success', msg, { id, busy: false });
        return res;
      } catch (err) {
        push('error', (err as Error).message || 'Action failed', { id, busy: false });
        throw err;
      }
    },
    [push],
  );

  const busyToasts = toasts.filter((t) => t.busy);
  const doneToasts = toasts.filter((t) => !t.busy);
  const hasBusyCard = Boolean(liveActivity) || busyToasts.length > 0;

  return (
    <ToastContext.Provider value={{ push, dismiss, runAction, setLiveActivity }}>
      {children}
      {(hasBusyCard || doneToasts.length > 0) && (
        <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none px-4 sm:px-0">
          {hasBusyCard && (
            <div className="pointer-events-auto flex flex-col gap-1.5 px-3.5 py-2.5 rounded-xl border border-blue-400 bg-blue-50 text-blue-900 dark:bg-blue-950/95 dark:border-blue-700 dark:text-blue-100 shadow-lg text-xs font-medium animate-pulse">
              {liveActivity && (
                <button
                  type="button"
                  onClick={liveActivity.onClick}
                  className="flex items-start gap-2.5 text-left hover:underline"
                >
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin mt-0.5 text-blue-600 dark:text-blue-400" />
                  <span className="flex-1 break-words">{liveActivity.message}</span>
                </button>
              )}
              {busyToasts.map((t) => (
                <div key={t.id} className="flex items-start gap-2.5">
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin mt-0.5 text-blue-600 dark:text-blue-400" />
                  <span className="flex-1 break-words">{t.message}</span>
                </div>
              ))}
            </div>
          )}
          {doneToasts.map((t) => (
            <div
              key={t.id}
              className={`pointer-events-auto flex items-start gap-2.5 px-3.5 py-2.5 rounded-xl border shadow-lg text-xs font-medium transition-all ${
                t.tone === 'success'
                  ? 'bg-emerald-50 border-emerald-300 text-emerald-900 dark:bg-emerald-950/95 dark:border-emerald-800 dark:text-emerald-100'
                  : t.tone === 'error'
                    ? 'bg-red-50 border-red-300 text-red-900 dark:bg-red-950/95 dark:border-red-800 dark:text-red-100'
                    : 'bg-blue-50 border-blue-300 text-blue-900 dark:bg-blue-950/95 dark:border-blue-800 dark:text-blue-100'
              }`}
            >
              {t.tone === 'success' ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400 mt-0.5" />
              ) : t.tone === 'info' ? (
                <Info className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400 mt-0.5" />
              ) : (
                <AlertCircle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400 mt-0.5" />
              )}
              <span className="flex-1 break-words">{t.message}</span>
              <button type="button" onClick={() => dismiss(t.id)} className="opacity-60 hover:opacity-100">
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used inside ToastProvider');
  return ctx;
}
