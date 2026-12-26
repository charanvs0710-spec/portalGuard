import { AlertTriangle, HelpCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Verdict } from '@shared/schemas.js';
import { VERDICT_STYLES } from '../lib/verdictStyles.js';

interface TrustBadgeProps {
  verdict: Verdict;
  size?: 'sm' | 'md' | 'lg';
  showNote?: boolean;
}

export function VerdictIcon({ verdict, className = 'w-4 h-4' }: { verdict: Verdict; className?: string }) {
  switch (verdict) {
    case 'Verified':
      return <ShieldCheck className={className} aria-hidden="true" />;
    case 'Caution':
      return <AlertTriangle className={className} aria-hidden="true" />;
    case 'Unverified':
      return <HelpCircle className={className} aria-hidden="true" />;
    case 'Blocked':
      return <ShieldAlert className={className} aria-hidden="true" />;
  }
}

export function TrustBadge({ verdict, size = 'sm', showNote = false }: TrustBadgeProps) {
  const style = VERDICT_STYLES[verdict];
  const sizeClasses =
    size === 'lg'
      ? 'px-3.5 py-1.5 text-sm gap-2 font-semibold'
      : size === 'md'
        ? 'px-2.5 py-1 text-xs gap-1.5 font-semibold'
        : 'px-2 py-0.5 text-[11px] gap-1 font-medium';

  return (
    <span
      className={`inline-flex items-center rounded-full border ${style.badgeBg} ${style.badgeText} ${style.badgeBorder} ${sizeClasses}`}
      role="status"
      aria-label={`PortalGuard trust verdict: ${verdict}`}
    >
      <VerdictIcon verdict={verdict} className={size === 'lg' ? 'w-4 h-4' : 'w-3.5 h-3.5'} />
      <span>{style.label}</span>
      {showNote && <span className="font-normal opacity-80 hidden sm:inline">· {style.shortNote}</span>}
    </span>
  );
}
