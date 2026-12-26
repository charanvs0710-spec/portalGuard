import { useEffect } from 'react';
import { CheckCircle2, Clock, ExternalLink, ShieldCheck, X } from 'lucide-react';
import type { DiscoveryCandidate } from '@shared/schemas.js';
import { formatDateTime } from '../lib/verdictStyles.js';
import { TrustBadge } from './TrustBadge.js';

interface OpenSiteDialogProps {
  candidate: DiscoveryCandidate | null;
  onConfirmOpen: (candidate: DiscoveryCandidate) => void;
  onCancel: () => void;
}

/**
 * Confirmation modal shown BEFORE opening any verified website from Discovery.
 * Never permits opening Blocked candidates as verified.
 */
export function OpenSiteDialog({ candidate, onConfirmOpen, onCancel }: OpenSiteDialogProps) {
  useEffect(() => {
    if (!candidate) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [candidate, onCancel]);

  if (!candidate || candidate.verdict === 'Blocked') return null;

  const isCaution = candidate.verdict === 'Caution';
  const topEvidence = candidate.evidence.slice(0, 3);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-[2px] p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="pg-open-site-title"
    >
      <div className="w-full max-w-md rounded-2xl bg-white border border-slate-200 shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-3 px-5 py-4 bg-emerald-50/70 border-b border-emerald-200">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-emerald-100 text-emerald-700">
              <ShieldCheck className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 id="pg-open-site-title" className="text-sm font-semibold text-slate-900">
                Confirm Before Opening Website
              </h2>
              <p className="text-xs text-slate-600">{candidate.organization}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCancel}
            className="p-1 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-200/70"
            aria-label="Close confirmation dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="text-[10px] uppercase tracking-wide font-semibold text-slate-500">Domain</p>
                <p className="text-sm font-mono font-bold text-slate-900 truncate">{candidate.domain}</p>
              </div>
              <TrustBadge verdict={candidate.verdict} size="sm" />
            </div>

            <div>
              <p className="text-[10px] uppercase tracking-wide text-slate-500">Full URL</p>
              <p className="text-[11px] font-mono text-slate-800 break-all">{candidate.url}</p>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs pt-1 border-t border-slate-200">
              <div>
                <p className="text-[10px] uppercase tracking-wide text-slate-500">Confidence</p>
                <p className="font-semibold text-slate-900">
                  {candidate.confidence} ({candidate.confidenceScore}%)
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wide text-slate-500">Last Checked</p>
                <p className="font-medium text-slate-800 inline-flex items-center gap-1">
                  <Clock className="w-3 h-3 text-slate-500" aria-hidden="true" />
                  {formatDateTime(candidate.lastCheckedAt)}
                </p>
              </div>
            </div>
          </div>

          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Evidence Summary</p>
            <ul className="space-y-1.5">
              {topEvidence.map((ev) => (
                <li key={ev.id} className="flex items-start gap-2 text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>
                    <strong className="text-slate-900">{ev.title}</strong> — {ev.source}
                  </span>
                </li>
              ))}
            </ul>
          </div>

          <p className="text-[11px] text-amber-900 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
            <strong>Warning:</strong> No automated system guarantees safety. Double-check the address bar matches{' '}
            <span className="font-mono text-slate-900">{candidate.domain}</span> before entering sensitive data.
          </p>
        </div>

        <div className="flex items-center justify-end gap-2 px-5 py-3.5 bg-slate-50 border-t border-slate-200">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-2 rounded-lg text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 transition"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => onConfirmOpen(candidate)}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold text-white transition shadow-sm ${
              isCaution ? 'bg-amber-600 hover:bg-amber-700' : 'bg-emerald-700 hover:bg-emerald-800'
            }`}
          >
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            {isCaution ? 'Proceed cautiously' : 'Open verified website'}
          </button>
        </div>
      </div>
    </div>
  );
}
