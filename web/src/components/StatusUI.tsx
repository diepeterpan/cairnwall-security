import React from 'react';

export type SemanticTone = 'good' | 'running' | 'warning' | 'error' | 'neutral' | 'info';

const TONE_CLASSES: Record<SemanticTone, string> = {
  good: 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-900',
  running: 'bg-blue-50 text-blue-800 border-blue-200 dark:bg-blue-950/60 dark:text-blue-300 dark:border-blue-900',
  info: 'bg-sky-50 text-sky-800 border-sky-200 dark:bg-sky-950/60 dark:text-sky-300 dark:border-sky-900',
  warning: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:border-amber-900',
  error: 'bg-red-50 text-red-800 border-red-200 dark:bg-red-950/60 dark:text-red-300 dark:border-red-900',
  neutral: 'bg-stone-100 text-stone-700 border-stone-200 dark:bg-stone-800 dark:text-stone-300 dark:border-stone-700',
};

const DOT_CLASSES: Record<SemanticTone, string> = {
  good: 'bg-emerald-500',
  running: 'bg-blue-500 animate-pulse',
  info: 'bg-sky-500',
  warning: 'bg-amber-500',
  error: 'bg-red-500',
  neutral: 'bg-stone-400',
};

export function StatusBadge({
  tone,
  children,
  dot = false,
}: {
  tone: SemanticTone;
  children: React.ReactNode;
  dot?: boolean;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-xs font-medium ${TONE_CLASSES[tone]}`}
    >
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${DOT_CLASSES[tone]}`} />}
      {children}
    </span>
  );
}

export function HealthBar({ percent }: { percent: number }) {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const barColor =
    clamped > 85 ? 'bg-red-500' : clamped >= 65 ? 'bg-amber-500' : 'bg-emerald-500';
  return (
    <div className="w-full h-1.5 rounded-full bg-stone-200 dark:bg-stone-800 overflow-hidden mt-2">
      <div className={`h-full rounded-full transition-all ${barColor}`} style={{ width: `${clamped}%` }} />
    </div>
  );
}

export const PRIORITY_META: Record<
  string,
  { label: string; tone: SemanticTone; selectClass: string }
> = {
  ultra_low: {
    label: 'Ultra Low (20% · Gentlest)',
    tone: 'info',
    selectClass: 'border-sky-300 text-sky-800 dark:border-sky-800 dark:text-sky-300',
  },
  low: {
    label: 'Low (40%)',
    tone: 'running',
    selectClass: 'border-blue-300 text-blue-800 dark:border-blue-800 dark:text-blue-300',
  },
  medium: {
    label: 'Medium (60% · Default)',
    tone: 'good',
    selectClass: 'border-emerald-300 text-emerald-800 dark:border-emerald-800 dark:text-emerald-300',
  },
  normal: {
    label: 'Normal (80%)',
    tone: 'warning',
    selectClass: 'border-amber-300 text-amber-800 dark:border-amber-800 dark:text-amber-300',
  },
  high: {
    label: 'High (100% · Max Load)',
    tone: 'error',
    selectClass: 'border-red-300 text-red-800 dark:border-red-800 dark:text-red-300',
  },
};
