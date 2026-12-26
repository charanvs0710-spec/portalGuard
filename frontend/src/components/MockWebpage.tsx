import { useState } from 'react';
import { AlertTriangle, EyeOff, Globe, Info, Lock, ShieldAlert } from 'lucide-react';
import type { DemoScenario } from '@shared/demoScenarios.js';
import type { InspectedFormField, InvestigationReport } from '@shared/schemas.js';

interface MockWebpageProps {
  scenario: DemoScenario | null;
  customUrl: string;
  report: InvestigationReport | null;
  highlightFields: boolean;
  localFieldValues: Record<string, string>;
  onLocalFieldChange: (fieldId: string, value: string) => void;
  onAttemptSubmitBlocked: () => void;
}

export function MockWebpage({
  scenario,
  customUrl,
  report,
  highlightFields,
  localFieldValues,
  onLocalFieldChange,
  onAttemptSubmitBlocked,
}: MockWebpageProps) {
  const [submitMessage, setSubmitMessage] = useState<string | null>(null);

  const inspectedById = new Map<string, InspectedFormField>();
  report?.formInspection.fields.forEach((f) => inspectedById.set(f.id, f));

  if (!scenario) {
    return (
      <div className="p-8 sm:p-10 max-w-2xl mx-auto">
        <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-sm text-center space-y-4">
          <div className="w-12 h-12 rounded-2xl bg-slate-100 text-slate-500 flex items-center justify-center mx-auto">
            <Globe className="w-6 h-6" aria-hidden="true" />
          </div>
          <h2 className="text-lg font-semibold text-slate-900">Custom URL Inspection View</h2>
          <p className="text-sm text-slate-600">
            Simulated viewport for <span className="font-mono text-slate-900 bg-slate-100 px-1.5 py-0.5 rounded">{customUrl}</span>.
          </p>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            PortalGuard does not fetch arbitrary third-party websites from this sandboxed prototype. Use the side panel
            to inspect the parsed URL, official-domain registry comparison, punycode/lookalike analysis, and verdict evidence.
          </p>
        </div>
      </div>
    );
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitMessage(
      'Demo sandbox: Form submission disabled. PortalGuard never automatically submits forms or transmits entered values.',
    );
    onAttemptSubmitBlocked();
  };

  return (
    <div className="min-h-full flex flex-col">
      {/* Subtle site banner */}
      {scenario.bannerNotice && (
        <div className="bg-slate-800 text-slate-100 text-[11px] px-4 py-1.5 flex items-center justify-center gap-2 text-center">
          <Info className="w-3.5 h-3.5 shrink-0 text-slate-300" aria-hidden="true" />
          <span>{scenario.bannerNotice}</span>
        </div>
      )}

      {/* Calm contextual warning when blocked */}
      {report?.verdict === 'Blocked' && (
        <div className="mx-4 sm:mx-8 mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="text-xs text-red-900 space-y-0.5">
            <p className="font-semibold">PortalGuard flagged this page as high risk ({report.verdict})</p>
            <p className="text-red-800">{report.recommendedAction}</p>
          </div>
        </div>
      )}

      {report?.verdict === 'Caution' && (
        <div className="mx-4 sm:mx-8 mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="text-xs text-amber-950 space-y-0.5">
            <p className="font-semibold">Verification caution on this domain</p>
            <p className="text-amber-900">{report.recommendedAction}</p>
          </div>
        </div>
      )}

      {/* Simulated Webpage Card */}
      <div className="p-4 sm:p-8 flex-1 flex items-start justify-center">
        <div className="w-full max-w-lg rounded-2xl bg-white border border-slate-200 shadow-sm overflow-hidden">
          <div className="px-6 py-5 text-white" style={{ backgroundColor: scenario.accentColor }}>
            <p className="text-[11px] uppercase tracking-wider opacity-80 font-medium">Simulated Webpage</p>
            <h1 className="text-xl font-bold mt-1">{scenario.brandHeading}</h1>
            <p className="text-xs opacity-90 mt-1">{scenario.brandSubheading}</p>
          </div>

          <form onSubmit={handleSubmit} className="p-6 space-y-4" autoComplete="off">
            <div className="flex items-center justify-between text-[11px] text-slate-500 pb-2 border-b border-slate-100">
              <span>Interactive form (mock values stay strictly local)</span>
              <span className="inline-flex items-center gap-1 font-medium text-emerald-700">
                <EyeOff className="w-3 h-3" aria-hidden="true" />
                Firewall active
              </span>
            </div>

            {scenario.fields.map((field) => {
              const inspected = inspectedById.get(field.id);
              const isSensitive = inspected?.isSensitive ?? false;
              const isPersonal = inspected?.riskLevel === 'personal';

              const highlightClass =
                highlightFields && isSensitive
                  ? 'field-highlight-sensitive'
                  : highlightFields && isPersonal
                    ? 'field-highlight-personal'
                    : '';

              return (
                <div key={field.id} className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={`sim-${field.id}`}
                      className="text-xs font-medium text-slate-800 flex items-center gap-1.5"
                    >
                      {field.label}
                      {field.required && <span className="text-red-500">*</span>}
                    </label>
                    {isSensitive && (
                      <span className="inline-flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded bg-red-50 text-red-700 border border-red-200">
                        <Lock className="w-2.5 h-2.5" aria-hidden="true" />
                        Sensitive · Excluded
                      </span>
                    )}
                    {!isSensitive && isPersonal && (
                      <span className="inline-flex items-center gap-1 text-[10px] font-medium px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200">
                        Personal
                      </span>
                    )}
                  </div>

                  <input
                    id={`sim-${field.id}`}
                    name={field.name}
                    type={field.type === 'password' ? 'password' : 'text'}
                    placeholder={field.placeholder}
                    value={localFieldValues[field.id] ?? ''}
                    onChange={(e) => onLocalFieldChange(field.id, e.target.value)}
                    className={`w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 transition ${highlightClass}`}
                  />

                  {highlightFields && inspected && (
                    <p className="text-[11px] text-slate-600 leading-snug">{inspected.reason}</p>
                  )}
                </div>
              );
            })}

            {submitMessage && (
              <div className="rounded-lg bg-slate-100 border border-slate-300 p-3 text-xs text-slate-800">
                {submitMessage}
              </div>
            )}

            <button
              type="submit"
              className="w-full rounded-lg py-2.5 px-4 text-sm font-semibold text-white transition hover:opacity-95 shadow-sm"
              style={{ backgroundColor: scenario.accentColor }}
            >
              {scenario.submitLabel}
            </button>

            <p className="text-[11px] text-slate-400 text-center">
              Simulated demo page. Do not enter real passwords, OTPs, card numbers, or government IDs.
            </p>
          </form>
        </div>
      </div>

      {/* Hidden DOM snippet preview for prompt-injection transparency */}
      {report?.promptInjection.detected && (
        <div className="mx-4 sm:mx-8 mb-6 rounded-xl border border-dashed border-purple-300 bg-purple-50/70 px-4 py-2.5 text-[11px] text-purple-900">
          <strong>Demo Prompt-Injection Test:</strong> This mock page embeds hidden untrusted text attempting to force
          PortalGuard to mark the site “Verified”. PortalGuard quarantined those instructions — see the{' '}
          <strong>Assistant</strong> or <strong>Firewall</strong> tab.
        </div>
      )}
    </div>
  );
}
