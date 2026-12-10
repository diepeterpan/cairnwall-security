export function CairnLogo({ className = 'h-9 w-9' }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-label="Cairnwall Logo"
    >
      <rect width="64" height="64" rx="14" fill="#e2e8f0" />
      <rect x="1.5" y="1.5" width="61" height="61" rx="12.5" stroke="#94a3b8" strokeWidth="1.5" />
      {/* Ground shadow */}
      <ellipse cx="32" cy="54.5" rx="20" ry="3.2" fill="#64748b" opacity="0.35" />
      {/* Bottom base stone */}
      <path
        d="M12 49c0-4.2 5.4-7.5 20-7.5s20 3.3 20 7.5c0 3.6-4.8 5.2-20 5.2s-20-1.6-20-5.2Z"
        fill="#334155"
        stroke="#0f172a"
        strokeWidth="1.6"
      />
      <path d="M16 48.5c4.5-1.5 11-2 16-2" stroke="#64748b" strokeWidth="1.2" strokeLinecap="round" />
      <path d="M22 51.8h18M34 49.6h12" stroke="#0f172a" strokeWidth="1.1" strokeLinecap="round" />
      {/* Second stone */}
      <path
        d="M15.5 39.2c0-3.8 4.8-6.4 16.5-6.4s16.5 2.6 16.5 6.4c0 3.2-4.2 4.6-16.5 4.6s-16.5-1.4-16.5-4.6Z"
        fill="#475569"
        stroke="#0f172a"
        strokeWidth="1.6"
      />
      <path d="M19 38.2c3.8-1.2 8.5-1.6 12.5-1.6" stroke="#94a3b8" strokeWidth="1.2" strokeLinecap="round" />
      <path d="M25 41.2h15M32 39h11" stroke="#1e293b" strokeWidth="1.1" strokeLinecap="round" />
      {/* Third stone */}
      <path
        d="M19.5 30.2c0-3.2 4-5.4 12.5-5.4s12.5 2.2 12.5 5.4c0 2.7-3.6 3.8-12.5 3.8s-12.5-1.1-12.5-3.8Z"
        fill="#64748b"
        stroke="#0f172a"
        strokeWidth="1.6"
      />
      <path d="M22.5 29c3-1 6.8-1.3 10-1.3" stroke="#cbd5e1" strokeWidth="1.1" strokeLinecap="round" />
      <path d="M26 32h12" stroke="#334155" strokeWidth="1.1" strokeLinecap="round" />
      {/* Fourth stone */}
      <path
        d="M23.5 22c0-2.6 3.2-4.4 8.5-4.4s8.5 1.8 8.5 4.4c0 2.2-2.6 3.2-8.5 3.2s-8.5-1-8.5-3.2Z"
        fill="#94a3b8"
        stroke="#0f172a"
        strokeWidth="1.5"
      />
      <path d="M26 20.8c2-.7 4.4-1 6.5-1" stroke="#f1f5f9" strokeWidth="1.1" strokeLinecap="round" />
      <path d="M29 23.4h7" stroke="#475569" strokeWidth="1" strokeLinecap="round" />
      {/* Top balancing capstone */}
      <path
        d="M27.2 14.4c0-2 2.1-3.6 4.8-3.6s4.8 1.6 4.8 3.6c0 1.8-1.8 2.8-4.8 2.8s-4.8-1-4.8-2.8Z"
        fill="#475569"
        stroke="#0f172a"
        strokeWidth="1.5"
      />
      <path d="M29 13.4c1-.6 2.2-.8 3.4-.8" stroke="#e2e8f0" strokeWidth="1" strokeLinecap="round" />
    </svg>
  );
}
