import { useEffect } from 'react';
import { CheckCircle2, Flag, Lock, ShieldCheck, X } from 'lucide-react';
import type { InspectedFormField, Verdict } from '@shared/schemas.js';
import { TrustBadge } from './TrustBadge.js';

interface ApprovalDialogProps {
  open: boolean;
  domain: string;
  verdict: Verdict;
  fieldsToFill: InspectedFormField[];
  previewValues: Record<string, string>;
  excludedSensitiveCount: number;
  onApprove: () => void;
  onCancel: () => void;
  onReport: () => void;
}

export function ApprovalDialog({
  open,
  domain,
  verdict,
  fieldsToFill,
  previewValues,
  excludedSensitiveCount,
  onApprove,
  onCancel,
  onReport,
}: ApprovalDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onCancel]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-[2px] p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="pg-approval-title"
    >
      <div className="w-full max-w-md rounded-2xl bg-white border border-slate-200 shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-3 px-5 py-4 bg-slate-50 border-b border-slate-200">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-blue-100 text-blue-700">
              <ShieldCheck className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 id="pg-approval-title" className="text-sm font-semibold text-slate-900">
                Confirm Non-Sensitive Autofill
              </h2>
              <p className="text-xs text-slate-600">PortalGuard requires explicit approval</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCancel}
            className="p-1 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-200/70"
            aria-label="Close approval dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
            <div className="min-w-0">
              <p className="text-[11px] uppercase tracking-wide font-medium text-slate-500">Target domain</p>
              <p className="text-xs font-mono font-semibold text-slate-900 truncate">{domain}</p>
            </div>
            <TrustBadge verdict={verdict} size="sm" />
          </div>

          <div>
            <p className="text-xs font-medium text-slate-700 mb-2">
              Exact fields to be populated (form will <strong>NOT</strong> be submitted):
            </p>
            <div className="rounded-lg border border-slate-200 divide-y divide-slate-100 bg-white">
              {fieldsToFill.map((field) => (
                <div key={field.id} className="flex items-center justify-between px-3 py-2 text-xs">
                  <span className="text-slate-600 font-medium">{field.label}</span>
                  <span className="font-mono text-slate-900 bg-slate-100 px-2 py-0.5 rounded">
                    {previewValues[field.category] ?? 'Demo Value'}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {excludedSensitiveCount > 0 && (
            <div className="flex items-start gap-2 rounded-lg bg-emerald-50 border border-emerald-200 p-3 text-xs text-emerald-900">
              <Lock className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" aria-hidden="true" />
              <p>
                <strong>{excludedSensitiveCount} sensitive field(s)</strong> (passwords, OTPs, PINs, card or ID info)
                are excluded and will remain untouched for manual entry only.
              </p>
            </div>
          )}

          {verdict !== 'Verified' && (
            <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
              This domain is currently <strong>{verdict}</strong>. Only proceed if you independently trust the site.
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3.5 bg-slate-50 border-t border-slate-200">
          <button
            type="button"
            onClick={onReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 transition"
          >
            <Flag className="w-3.5 h-3.5" aria-hidden="true" />
            Report
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onCancel}
              className="px-3.5 py-2 rounded-lg text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 transition"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={onApprove}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 transition shadow-sm"
            >
              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
              Approve Autofill
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
