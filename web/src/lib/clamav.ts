const CLAMAV_DB_STALE_MS = 48 * 3600 * 1000;

export interface ParsedClamAVVersion {
  version: string;
  dbNumber?: string;
  dbDate?: string;
  isStale: boolean;
  ageLabel: string;
}

export function parseClamAVVersion(id: string, raw?: string): ParsedClamAVVersion {
  if (!raw) return { version: '', isStale: false, ageLabel: '' };
  if (id === 'clamav' && raw.includes('/')) {
    const parts = raw.split('/').map((s) => s.trim());
    const version = parts[1] ? `${parts[0]} (DB #${parts[1]})` : parts[0];
    const dbDate = parts[2] || undefined;
    let isStale = false;
    let ageLabel = '';
    if (dbDate) {
      const parsedMs = Date.parse(dbDate);
      if (!Number.isNaN(parsedMs)) {
        const ageMs = Date.now() - parsedMs;
        if (ageMs > CLAMAV_DB_STALE_MS) {
          isStale = true;
          const hours = Math.floor(ageMs / (3600 * 1000));
          ageLabel = hours >= 48 ? `${Math.floor(hours / 24)}d old` : `${hours}h old`;
        }
      }
    }
    return { version, dbNumber: parts[1] || undefined, dbDate, isStale, ageLabel };
  }
  return { version: raw, isStale: false, ageLabel: '' };
}
