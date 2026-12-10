import { ReactNode, useState } from 'react';

interface InlineConfirmButtonProps {
  onConfirm: () => void | Promise<void>;
  confirmLabel: string;
  cancelLabel?: string;
  tone?: 'danger' | 'warning';
  disabled?: boolean;
  title?: string;
  className?: string;
  compact?: boolean;
  children: ReactNode;
}

export function InlineConfirmButton({
  onConfirm,
  confirmLabel,
  cancelLabel = 'Cancel',
  tone = 'danger',
  disabled = false,
  title,
  className = '',
  compact = false,
  children,
}: InlineConfirmButtonProps) {
  const [confirming, setConfirming] = useState(false);

  if (confirming) {
    const confirmBg =
      tone === 'warning'
        ? 'bg-amber-600 hover:bg-amber-700 text-white'
        : 'bg-red-600 hover:bg-red-700 text-white';
    const pad = compact ? 'px-2 py-0.5' : 'px-2.5 py-1.5';
    return (
      <span className="inline-flex items-center gap-1.5">
        <button
          type="button"
          disabled={disabled}
          onClick={() => {
            setConfirming(false);
            void onConfirm();
          }}
          className={`inline-flex items-center gap-1 ${pad} rounded-lg text-xs font-medium disabled:opacity-40 ${confirmBg}`}
        >
          {confirmLabel}
        </button>
        <button
          type="button"
          onClick={() => setConfirming(false)}
          className={`${pad} rounded-lg border border-stone-300 dark:border-stone-700 text-xs hover:bg-stone-100 dark:hover:bg-stone-800`}
        >
          {cancelLabel}
        </button>
      </span>
    );
  }

  return (
    <button
      type="button"
      disabled={disabled}
      title={title}
      onClick={() => setConfirming(true)}
      className={className}
    >
      {children}
    </button>
  );
}
