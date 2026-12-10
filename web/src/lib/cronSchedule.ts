import { extractRunTimestamp, ScanRunRecord } from '../components/LastRunStatus';

export type ScheduleMode = 'daily' | 'weekly' | 'monthly' | 'interval_hours' | 'custom';

export interface ScheduleDraft {
  mode: ScheduleMode;
  hour: number;
  minute: number;
  weekday: number; // 0 = Sun .. 6 = Sat
  dayOfMonth: number; // 1 .. 28
  intervalHours: number; // 1, 2, 4, 6, 12
  customExpr: string;
  enabled: boolean;
}

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

export function parseCronToDraft(expr: string, enabled: boolean): ScheduleDraft {
  const parts = expr.trim().split(/\s+/);
  const base: ScheduleDraft = {
    mode: 'custom',
    hour: 3,
    minute: 0,
    weekday: 0,
    dayOfMonth: 1,
    intervalHours: 6,
    customExpr: expr.trim(),
    enabled,
  };
  if (parts.length !== 5) return base;
  const [minStr, hrStr, domStr, monStr, dowStr] = parts;
  const min = Number(minStr);
  const hr = Number(hrStr);

  if (minStr === '0' && hrStr.startsWith('*/') && domStr === '*' && monStr === '*' && dowStr === '*') {
    const iv = Number(hrStr.slice(2));
    if (Number.isInteger(iv) && iv >= 1 && iv <= 23) {
      return { ...base, mode: 'interval_hours', intervalHours: iv };
    }
  }
  if (Number.isInteger(min) && min >= 0 && min <= 59 && Number.isInteger(hr) && hr >= 0 && hr <= 23 && monStr === '*') {
    if (domStr === '*' && dowStr === '*') {
      return { ...base, mode: 'daily', hour: hr, minute: min };
    }
    if (domStr === '*' && /^[0-6]$/.test(dowStr)) {
      return { ...base, mode: 'weekly', hour: hr, minute: min, weekday: Number(dowStr) };
    }
    const dom = Number(domStr);
    if (Number.isInteger(dom) && dom >= 1 && dom <= 28 && dowStr === '*') {
      return { ...base, mode: 'monthly', hour: hr, minute: min, dayOfMonth: dom };
    }
  }
  return base;
}

export function draftToCron(d: ScheduleDraft): string {
  switch (d.mode) {
    case 'daily':
      return `${d.minute} ${d.hour} * * *`;
    case 'weekly':
      return `${d.minute} ${d.hour} * * ${d.weekday}`;
    case 'monthly':
      return `${d.minute} ${d.hour} ${d.dayOfMonth} * *`;
    case 'interval_hours':
      return `0 */${d.intervalHours} * * *`;
    default:
      return d.customExpr.trim();
  }
}

export function describeCron(expr: string): string {
  const d = parseCronToDraft(expr, true);
  switch (d.mode) {
    case 'daily':
      return `Daily at ${pad2(d.hour)}:${pad2(d.minute)}`;
    case 'weekly':
      return `Every ${WEEKDAYS[d.weekday] ?? 'week'} at ${pad2(d.hour)}:${pad2(d.minute)}`;
    case 'monthly':
      return `Monthly on day ${d.dayOfMonth} at ${pad2(d.hour)}:${pad2(d.minute)}`;
    case 'interval_hours':
      return d.intervalHours === 1 ? 'Every hour' : `Every ${d.intervalHours} hours`;
    default:
      return expr;
  }
}

function matchCronField(field: string, val: number, minVal: number, maxVal: number): boolean {
  for (const part of field.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [rangePart, stepStr] = trimmed.split('/');
    const step = stepStr ? Number(stepStr) : 1;
    if (!Number.isInteger(step) || step <= 0) continue;

    let start = minVal;
    let end = maxVal;
    if (rangePart !== '*') {
      if (rangePart.includes('-')) {
        const [a, b] = rangePart.split('-').map(Number);
        if (!Number.isInteger(a) || !Number.isInteger(b)) continue;
        start = a;
        end = b;
      } else {
        const n = Number(rangePart);
        if (!Number.isInteger(n)) continue;
        start = n;
        end = stepStr ? maxVal : n;
      }
    }
    if (val >= start && val <= end && (val - start) % step === 0) {
      return true;
    }
  }
  return false;
}

export function isValidCron(expr: string): boolean {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return false;
  return parts.every((p) => /^(\*|[0-9]+(-[0-9]+)?)(,[0-9]+(-[0-9]+)?)*(\/[1-9][0-9]*)?$/.test(p) || /^\*\/[1-9][0-9]*$/.test(p));
}

export function nextCronOccurrences(expr: string, from: Date, maxCount = 8, horizonHours = 168): Date[] {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5 || !isValidCron(expr)) return [];
  const [minF, hrF, domF, monF, dowF] = parts;
  const out: Date[] = [];
  const cur = new Date(from.getTime());
  cur.setSeconds(0, 0);
  cur.setMinutes(cur.getMinutes() + 1);

  const totalMinutes = horizonHours * 60;
  for (let i = 0; i < totalMinutes && out.length < maxCount; i++) {
    if (
      matchCronField(minF, cur.getMinutes(), 0, 59) &&
      matchCronField(hrF, cur.getHours(), 0, 23) &&
      matchCronField(domF, cur.getDate(), 1, 31) &&
      matchCronField(monF, cur.getMonth() + 1, 1, 12) &&
      matchCronField(dowF, cur.getDay(), 0, 6)
    ) {
      out.push(new Date(cur.getTime()));
    }
    cur.setMinutes(cur.getMinutes() + 1);
  }
  return out;
}

export interface ModuleRuntimeStats {
  avgSeconds: number;
  maxSeconds: number;
  sampleCount: number;
}

export function computeModuleRuntimes(runs: ScanRunRecord[]): Record<string, ModuleRuntimeStats> {
  const grouped: Record<string, number[]> = {};
  for (const r of runs) {
    if (r.status !== 'done' || !r.started_at) continue;
    const fin = extractRunTimestamp(r);
    if (!fin) continue;
    const s = new Date(r.started_at).getTime();
    const e = new Date(fin).getTime();
    if (Number.isNaN(s) || Number.isNaN(e) || e <= s) continue;
    const sec = Math.round((e - s) / 1000);
    if (sec < 2) continue; // skip instant synthetic/baseline entries
    grouped[r.module] = grouped[r.module] ?? [];
    grouped[r.module].push(sec);
  }
  const stats: Record<string, ModuleRuntimeStats> = {};
  for (const [mod, secs] of Object.entries(grouped)) {
    const sum = secs.reduce((a, b) => a + b, 0);
    stats[mod] = {
      avgSeconds: Math.round(sum / secs.length),
      maxSeconds: Math.max(...secs),
      sampleCount: secs.length,
    };
  }
  return stats;
}

export interface ScheduleConflict {
  moduleA: string;
  moduleB: string;
  timeA: Date;
  timeB: Date;
  gapMinutes: number;
  bufferMinutes: number;
  observedNote: string;
}

export function findScheduleConflicts(
  schedules: Array<{ module: string; cron_expr: string; enabled: boolean }>,
  runtimes: Record<string, ModuleRuntimeStats>,
  now = new Date(),
): ScheduleConflict[] {
  const active = schedules.filter((s) => s.enabled && isValidCron(s.cron_expr));
  const occs: Record<string, Date[]> = {};
  for (const s of active) {
    occs[s.module] = nextCronOccurrences(s.cron_expr, now, 10, 168);
  }
  const conflicts: ScheduleConflict[] = [];
  for (let i = 0; i < active.length; i++) {
    for (let j = i + 1; j < active.length; j++) {
      const a = active[i];
      const b = active[j];
      const statA = runtimes[a.module];
      const statB = runtimes[b.module];
      const maxObservedSec = Math.max(statA?.maxSeconds ?? 0, statB?.maxSeconds ?? 0);
      const bufferMinutes = maxObservedSec > 0 ? Math.max(15, Math.ceil(maxObservedSec / 60) + 10) : 30;
      const observedNote =
        maxObservedSec > 0
          ? `based on logged runtime (~${Math.max(1, Math.round(maxObservedSec / 60))}m + 10m buffer)`
          : '30m default safety gap (no timed runs logged yet)';

      let best: ScheduleConflict | null = null;
      for (const tA of occs[a.module] ?? []) {
        for (const tB of occs[b.module] ?? []) {
          const gapMin = Math.round(Math.abs(tA.getTime() - tB.getTime()) / 60000);
          if (gapMin < bufferMinutes && (!best || gapMin < best.gapMinutes)) {
            best = {
              moduleA: a.module,
              moduleB: b.module,
              timeA: tA,
              timeB: tB,
              gapMinutes: gapMin,
              bufferMinutes,
              observedNote,
            };
          }
        }
      }
      if (best) conflicts.push(best);
    }
  }
  return conflicts;
}
