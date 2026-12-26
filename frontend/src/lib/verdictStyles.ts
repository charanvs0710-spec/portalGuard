import type { Verdict } from '@shared/schemas.js';

export interface VerdictStyle {
  label: Verdict;
  badgeBg: string;
  badgeText: string;
  badgeBorder: string;
  panelHeaderBg: string;
  panelAccent: string;
  barFill: string;
  dotColor: string;
  shortNote: string;
}

export const VERDICT_STYLES: Record<Verdict, VerdictStyle> = {
  Verified: {
    label: 'Verified',
    badgeBg: 'bg-emerald-50',
    badgeText: 'text-emerald-800',
    badgeBorder: 'border-emerald-200',
    panelHeaderBg: 'bg-emerald-50/80 border-emerald-200',
    panelAccent: 'text-emerald-700',
    barFill: 'bg-emerald-600',
    dotColor: 'bg-emerald-500',
    shortNote: 'Matched auditable official registry',
  },
  Caution: {
    label: 'Caution',
    badgeBg: 'bg-amber-50',
    badgeText: 'text-amber-900',
    badgeBorder: 'border-amber-200',
    panelHeaderBg: 'bg-amber-50/80 border-amber-200',
    panelAccent: 'text-amber-700',
    barFill: 'bg-amber-500',
    dotColor: 'bg-amber-500',
    shortNote: 'Warning signals require verification',
  },
  Unverified: {
    label: 'Unverified',
    badgeBg: 'bg-slate-100',
    badgeText: 'text-slate-800',
    badgeBorder: 'border-slate-300',
    panelHeaderBg: 'bg-slate-100 border-slate-200',
    panelAccent: 'text-blue-700',
    barFill: 'bg-blue-600',
    dotColor: 'bg-blue-500',
    shortNote: 'Insufficient evidence to confirm',
  },
  Blocked: {
    label: 'Blocked',
    badgeBg: 'bg-red-50',
    badgeText: 'text-red-800',
    badgeBorder: 'border-red-200',
    panelHeaderBg: 'bg-red-50/90 border-red-200',
    panelAccent: 'text-red-700',
    barFill: 'bg-red-600',
    dotColor: 'bg-red-600',
    shortNote: 'High-risk phishing indicators',
  },
};

export function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function formatDateTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString([], {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}
