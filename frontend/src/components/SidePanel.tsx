import { useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Compass,
  Database,
  Eye,
  Flag,
  HelpCircle,
  Lock,
  RefreshCw,
  Send,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  WifiOff,
} from 'lucide-react';
import type {
  DiscoveryCandidate,
  DiscoveryResult,
  EvidenceSignal,
  FirewallEvent,
  InvestigationReport,
  OfficialDomainEntry,
} from '@shared/schemas.js';
import type { AiQueryResult, ConnectionMode } from '../lib/api.js';
import { formatDateTime, formatTime, VERDICT_STYLES } from '../lib/verdictStyles.js';
import { DiscoverView } from './DiscoverView.js';
import { TrustBadge } from './TrustBadge.js';

export type SidePanelTab = 'discover' | 'summary' | 'forms' | 'assistant' | 'firewall';

interface SidePanelProps {
  report: InvestigationReport | null;
  loading: boolean;
  errorMsg: string | null;
  sourceNotice: string | null;
  activeTab: SidePanelTab;
  onTabChange: (tab: SidePanelTab) => void;
  highlightFields: boolean;
  onToggleHighlightFields: () => void;
  onOpenApprovalDialog: () => void;
  onReportSite: () => void;
  onRecheck: () => void;
  firewallEvents: FirewallEvent[];
  onRunFirewallProbe: () => void;
  probeResult: { blocked: boolean; message: string; blockedKeys: string[] } | null;
  aiHistory: { question: string; result: AiQueryResult }[];
  aiLoading: boolean;
  onAskAi: (question: string) => void;
  mode: ConnectionMode;
  onModeChange: (mode: ConnectionMode) => void;
  storeHistory: boolean;
  onStoreHistoryChange: (enabled: boolean) => void;
  optInHistory: InvestigationReport[];
  onClearHistory: () => void;
  registryEntries: readonly OfficialDomainEntry[];
  actionBanner: string | null;
  discoverQuery: string;
  onDiscoverQueryChange: (q: string) => void;
  onDiscoverSearch: (queryOverride?: string) => void;
  discoverLoading: boolean;
  discoverError: string | null;
  discoverBackendUnavailable: boolean;
  discoverNotice: string | null;
  discoveryResult: DiscoveryResult | null;
  onRequestOpenVerified: (candidate: DiscoveryCandidate) => void;
  onInspectCandidateUrl: (url: string) => void;
}

function SignalList({
  title,
  signals,
  tone,
}: {
  title: string;
  signals: EvidenceSignal[];
  tone: 'positive' | 'warning' | 'critical' | 'unavailable';
}) {
  if (signals.length === 0) return null;

  const toneClasses =
    tone === 'positive'
      ? 'border-emerald-200 bg-emerald-50/60 text-emerald-900'
      : tone === 'warning'
        ? 'border-amber-200 bg-amber-50/60 text-amber-950'
        : tone === 'critical'
          ? 'border-red-200 bg-red-50/70 text-red-950'
          : 'border-slate-200 bg-slate-50 text-slate-800';

  const Icon =
    tone === 'positive'
      ? CheckCircle2
      : tone === 'warning'
        ? AlertTriangle
        : tone === 'critical'
          ? ShieldAlert
          : HelpCircle;

  const iconColor =
    tone === 'positive'
      ? 'text-emerald-600'
      : tone === 'warning'
        ? 'text-amber-600'
        : tone === 'critical'
          ? 'text-red-600'
          : 'text-slate-500';

  return (
    <div className="space-y-1.5">
      <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
        {title} ({signals.length})
      </h4>
      {signals.map((sig) => (
        <div key={sig.id} className={`rounded-lg border px-3 py-2 text-xs space-y-1 ${toneClasses}`}>
          <div className="flex items-start gap-2">
            <Icon className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${iconColor}`} aria-hidden="true" />
            <p className="font-semibold leading-snug">{sig.title}</p>
          </div>
          <p className="text-[11px] opacity-90 pl-5 leading-relaxed">{sig.detail}</p>
          <p className="text-[10px] opacity-70 pl-5 font-mono">
            Source: {sig.source} · {formatTime(sig.timestamp)}
          </p>
        </div>
      ))}
    </div>
  );
}

const QUICK_QUESTIONS = [
  'Is this the official website?',
  'Why was this verdict given?',
  'What sensitive info is this page asking for?',
  'What should I do next?',
];

export function SidePanel({
  report,
  loading,
  errorMsg,
  sourceNotice,
  activeTab,
  onTabChange,
  highlightFields,
  onToggleHighlightFields,
  onOpenApprovalDialog,
  onReportSite,
  onRecheck,
  firewallEvents,
  onRunFirewallProbe,
  probeResult,
  aiHistory,
  aiLoading,
  onAskAi,
  mode,
  onModeChange,
  storeHistory,
  onStoreHistoryChange,
  optInHistory,
  onClearHistory,
  registryEntries,
  actionBanner,
  discoverQuery,
  onDiscoverQueryChange,
  onDiscoverSearch,
  discoverLoading,
  discoverError,
  discoverBackendUnavailable,
  discoverNotice,
  discoveryResult,
  onRequestOpenVerified,
  onInspectCandidateUrl,
}: SidePanelProps) {
  const [evidenceExpanded, setEvidenceExpanded] = useState(false);
  const [registryExpanded, setRegistryExpanded] = useState(false);
  const [questionInput, setQuestionInput] = useState('');
  const [expandedEnvelopeIdx, setExpandedEnvelopeIdx] = useState<number | null>(null);

  const handleAskSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = questionInput.trim();
    if (!trimmed) return;
    onAskAi(trimmed);
    setQuestionInput('');
  };

  const nonSensitiveAutofillFields = report?.formInspection.fields.filter((f) => f.allowAutofill) ?? [];

  return (
    <aside
      aria-label="PortalGuard Security Side Panel"
      className="flex flex-col h-full min-h-0 bg-white border-l border-slate-200 w-full"
    >
      {/* Side Panel Header */}
      <div className="px-4 py-3 border-b border-slate-200 bg-slate-900 text-white flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="p-1.5 rounded-lg bg-blue-600/90 text-white shrink-0">
            <Shield className="w-4 h-4" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-semibold leading-tight tracking-tight truncate">PortalGuard</h2>
            <p className="text-[11px] text-slate-300 truncate">Human-controlled security agent</p>
          </div>
        </div>
        <span className="text-[10px] font-medium px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 text-slate-200 shrink-0">
          MVP
        </span>
      </div>

      {/* Mode / Fallback notice */}
      {sourceNotice && (
        <div className="px-3.5 py-2 bg-slate-100 border-b border-slate-200 text-[11px] text-slate-700 flex items-center gap-2 shrink-0">
          <WifiOff className="w-3.5 h-3.5 shrink-0 text-slate-500" aria-hidden="true" />
          <span>{sourceNotice}</span>
        </div>
      )}

      {actionBanner && (
        <div className="px-3.5 py-2 bg-blue-50 border-b border-blue-200 text-[11px] text-blue-900 flex items-center gap-2 shrink-0">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-blue-700" aria-hidden="true" />
          <span>{actionBanner}</span>
        </div>
      )}

      {/* Navigation Tabs */}
      <nav
        className="grid grid-cols-5 border-b border-slate-200 bg-slate-50 shrink-0"
        aria-label="Side panel sections"
      >
        {(
          [
            { id: 'discover', label: 'Discover', Icon: Compass },
            { id: 'summary', label: 'Summary', Icon: ShieldCheck },
            { id: 'forms', label: `Forms${report?.formInspection.sensitiveCount ? ` (${report.formInspection.sensitiveCount})` : ''}`, Icon: Lock },
            { id: 'assistant', label: 'Assistant', Icon: Bot },
            { id: 'firewall', label: 'Firewall', Icon: Database },
          ] as const
        ).map(({ id, label, Icon }) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onTabChange(id)}
              className={`flex flex-col items-center justify-center gap-1 py-2.5 px-1 text-[11px] font-medium border-b-2 transition ${
                active
                  ? 'border-blue-600 text-blue-700 bg-white'
                  : 'border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-100/70'
              }`}
              aria-current={active ? 'page' : undefined}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="truncate">{label}</span>
            </button>
          );
        })}
      </nav>

      {/* Panel Body */}
      <div className="flex-1 min-h-0 overflow-y-auto p-4 space-y-4">
        {/* DISCOVER TAB */}
        {activeTab === 'discover' && (
          <DiscoverView
            query={discoverQuery}
            onQueryChange={onDiscoverQueryChange}
            onSearch={onDiscoverSearch}
            loading={discoverLoading}
            errorMsg={discoverError}
            backendUnavailable={discoverBackendUnavailable}
            notice={discoverNotice}
            discoveryResult={discoveryResult}
            onRequestOpenVerified={onRequestOpenVerified}
            onInspectCandidateUrl={onInspectCandidateUrl}
          />
        )}

        {/* Loading State */}
        {activeTab !== 'discover' && loading && (
          <div className="py-12 flex flex-col items-center justify-center text-center space-y-3">
            <RefreshCw className="w-6 h-6 text-blue-600 animate-spin" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-800">Investigating URL signals…</p>
            <p className="text-xs text-slate-500 max-w-xs">
              Checking registry match, lookalike patterns, form metadata, and prompt-injection guards.
            </p>
          </div>
        )}

        {/* Error State */}
        {activeTab !== 'discover' && !loading && errorMsg && (
          <div className="rounded-xl border border-red-200 bg-red-50 p-4 space-y-3">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="w-5 h-5 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="text-xs text-red-900 space-y-1">
                <p className="font-semibold">Investigation temporarily unavailable</p>
                <p>{errorMsg}</p>
              </div>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={onRecheck}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-white border border-red-200 text-red-800 hover:bg-red-100"
              >
                Retry
              </button>
              <button
                type="button"
                onClick={() => onModeChange('offline')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-white hover:bg-slate-800"
              >
                Use Offline Mode
              </button>
            </div>
          </div>
        )}

        {/* SUMMARY TAB */}
        {!loading && !errorMsg && report && activeTab === 'summary' && (
          <div className="space-y-4">
            {/* Primary Verdict Card */}
            <div className={`rounded-xl border p-4 space-y-3 ${VERDICT_STYLES[report.verdict].panelHeaderBg}`}>
              <div className="flex items-start justify-between gap-2">
                <div className="space-y-1 min-w-0">
                  <TrustBadge verdict={report.verdict} size="md" />
                  <p className="text-xs font-mono font-semibold text-slate-900 truncate pt-1" title={report.domain}>
                    {report.domain}
                  </p>
                  <p className="text-[11px] text-slate-600">
                    Claimed org: <strong className="text-slate-800">{report.claimedOrganization}</strong>
                  </p>
                </div>
                <div className="text-right shrink-0">
                  <p className="text-[10px] uppercase tracking-wide font-medium text-slate-500">Confidence</p>
                  <p className={`text-sm font-bold ${VERDICT_STYLES[report.verdict].panelAccent}`}>
                    {report.confidence}
                  </p>
                  <p className="text-[10px] text-slate-500 font-mono">{report.confidenceScore}%</p>
                </div>
              </div>

              {/* Confidence bar */}
              <div className="w-full h-1.5 rounded-full bg-white/80 overflow-hidden border border-black/5">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${VERDICT_STYLES[report.verdict].barFill}`}
                  style={{ width: `${report.confidenceScore}%` }}
                />
              </div>

              <p className="text-xs text-slate-800 leading-relaxed">{report.summary}</p>

              <div className="flex items-center gap-1.5 text-[11px] text-slate-600">
                <Clock className="w-3 h-3 shrink-0" aria-hidden="true" />
                <span>Last checked: {formatDateTime(report.checkedAt)}</span>
              </div>
            </div>

            {/* Primary Recommendation */}
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 space-y-2">
              <p className="text-[11px] uppercase tracking-wide font-semibold text-slate-500">Recommended Next Step</p>
              <p className="text-xs font-semibold text-slate-900">{report.recommendedAction}</p>
              <ul className="space-y-1 text-[11px] text-slate-700 list-disc pl-4">
                {report.recommendedSteps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ul>
            </div>

            {/* Quick Answers Grid */}
            <div className="grid grid-cols-2 gap-2 text-[11px]">
              <div className="rounded-lg border border-slate-200 p-2.5">
                <p className="text-slate-500">Official match?</p>
                <p className="font-semibold text-slate-900 mt-0.5">
                  {report.domainMatch.matched ? 'Yes (demo registry)' : report.domainMatch.suspectedTarget ? 'No — Lookalike' : 'Not confirmed'}
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 p-2.5">
                <p className="text-slate-500">Sensitive fields?</p>
                <p className={`font-semibold mt-0.5 ${report.formInspection.sensitiveCount > 0 ? 'text-red-700' : 'text-slate-900'}`}>
                  {report.formInspection.sensitiveCount > 0
                    ? `${report.formInspection.sensitiveCount} detected`
                    : 'None detected'}
                </p>
              </div>
            </div>

            {report.requestedInformation.length > 0 && (
              <div className="space-y-1.5">
                <p className="text-[11px] uppercase tracking-wide font-semibold text-slate-500">
                  Information Requested
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {report.requestedInformation.map((item) => (
                    <span
                      key={item}
                      className="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-700"
                    >
                      {item}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* Action buttons */}
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onRecheck}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white hover:bg-slate-800 transition"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                Re-check URL
              </button>
              <button
                type="button"
                onClick={onReportSite}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-red-50 text-red-700 border border-red-200 hover:bg-red-100 transition"
              >
                <Flag className="w-3.5 h-3.5" aria-hidden="true" />
                Report
              </button>
            </div>

            {/* Expandable Technical Evidence */}
            <div className="rounded-xl border border-slate-200 overflow-hidden">
              <button
                type="button"
                onClick={() => setEvidenceExpanded((v) => !v)}
                className="w-full flex items-center justify-between px-3.5 py-2.5 bg-slate-50 hover:bg-slate-100 text-xs font-semibold text-slate-800 transition"
                aria-expanded={evidenceExpanded}
              >
                <span>Technical Evidence & Sources</span>
                {evidenceExpanded ? (
                  <ChevronDown className="w-4 h-4 text-slate-500" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-slate-500" />
                )}
              </button>

              {evidenceExpanded && (
                <div className="p-3.5 space-y-3 border-t border-slate-200 bg-white">
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-2.5 text-[11px] space-y-1 font-mono break-all">
                    <p><span className="text-slate-500">URL:</span> {report.normalizedUrl ?? report.url}</p>
                    <p><span className="text-slate-500">Registered Domain:</span> {report.domain}</p>
                    <p><span className="text-slate-500">HTTPS:</span> {report.urlInfo.hasHttps ? 'Yes (not proof of legitimacy)' : 'No'}</p>
                    <p><span className="text-slate-500">Punycode:</span> {report.urlInfo.hasPunycode ? 'Detected' : 'None'}</p>
                  </div>

                  <SignalList title="Suspicious Indicators" signals={report.suspiciousIndicators} tone="critical" />
                  <SignalList title="Warning Signals" signals={report.warningSignals} tone="warning" />
                  <SignalList title="Positive Signals" signals={report.positiveSignals} tone="positive" />
                  <SignalList title="Unavailable / Inconclusive" signals={report.unavailableSignals} tone="unavailable" />

                  {/* Redirect Chain */}
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                      Redirect Analysis
                    </h4>
                    {report.redirectAnalysis.available ? (
                      <div className="rounded-lg border border-slate-200 divide-y divide-slate-100 text-[11px]">
                        {report.redirectAnalysis.hops.map((hop) => (
                          <div key={hop.step} className="px-2.5 py-2 space-y-0.5">
                            <p className="font-mono font-semibold text-slate-800">
                              #{hop.step} [{hop.statusCode}] {hop.hostname}
                            </p>
                            {hop.note && <p className="text-slate-600">{hop.note}</p>}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-2">
                        {report.redirectAnalysis.summary}
                      </p>
                    )}
                  </div>

                  {/* Data Sources */}
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                      Data Sources & Timestamps
                    </h4>
                    <ul className="space-y-1 text-[11px] text-slate-700">
                      {report.dataSources.map((ds) => (
                        <li key={ds.name} className="flex items-center justify-between gap-2 bg-slate-50 rounded px-2 py-1">
                          <span className="truncate">
                            {ds.name}
                            {ds.isMock ? ' (mock)' : ''}
                          </span>
                          <span className="font-mono text-[10px] text-slate-500 shrink-0">
                            {ds.status} · {formatTime(ds.timestamp)}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </div>

            {/* Limitations */}
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600 space-y-1">
              <p className="font-semibold text-slate-700">Limitations</p>
              <ul className="list-disc pl-4 space-y-0.5">
                {report.limitations.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {/* FORMS TAB */}
        {!loading && !errorMsg && report && activeTab === 'forms' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-slate-900">Safe Form Inspection</h3>
                <span className="text-[10px] font-medium px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
                  Values never read
                </span>
              </div>
              <p className="text-[11px] text-slate-600 leading-relaxed">
                PortalGuard inspects only field labels, types, and autocomplete attributes. Entered passwords, OTPs,
                PINs, card numbers, and identity numbers never leave your browser input.
              </p>

              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={onToggleHighlightFields}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
                    highlightFields
                      ? 'bg-blue-600 text-white border-blue-600'
                      : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-100'
                  }`}
                >
                  <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                  {highlightFields ? 'Hide Highlights' : 'Highlight Fields on Page'}
                </button>

                {nonSensitiveAutofillFields.length > 0 && (
                  <button
                    type="button"
                    onClick={onOpenApprovalDialog}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-700 text-white hover:bg-emerald-800 transition"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    Autofill Non-Sensitive ({nonSensitiveAutofillFields.length})
                  </button>
                )}
              </div>
            </div>

            {report.formInspection.totalFields === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500">
                No visible form fields detected for this URL.
              </div>
            ) : (
              <div className="space-y-2.5">
                {report.formInspection.fields.map((field) => (
                  <div
                    key={field.id}
                    className={`rounded-xl border p-3 text-xs space-y-1.5 ${
                      field.isSensitive
                        ? 'border-red-200 bg-red-50/60'
                        : field.riskLevel === 'personal'
                          ? 'border-amber-200 bg-amber-50/50'
                          : 'border-slate-200 bg-white'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <p className="font-semibold text-slate-900">{field.label}</p>
                        <p className="text-[10px] font-mono text-slate-500">
                          type={field.inputType} · category={field.category}
                        </p>
                      </div>
                      {field.isSensitive ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-red-100 text-red-800 border border-red-200 shrink-0">
                          <Lock className="w-2.5 h-2.5" aria-hidden="true" />
                          Sensitive
                        </span>
                      ) : field.riskLevel === 'personal' ? (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-amber-100 text-amber-900 border border-amber-200 shrink-0">
                          Personal
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-slate-100 text-slate-700 border border-slate-200 shrink-0">
                          Low Risk
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-slate-700 leading-relaxed">{field.reason}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* ASSISTANT TAB */}
        {!loading && !errorMsg && report && activeTab === 'assistant' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-700 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Sparkles className="w-3.5 h-3.5 text-blue-600" aria-hidden="true" />
                Evidence-Bounded AI Assistant
              </div>
              <p>
                Answers strictly from verified evidence. Cannot declare an unverified site safe and ignores any
                instructions embedded inside webpages.
              </p>
              {report.promptInjection.detected && (
                <p className="rounded-lg bg-purple-100 border border-purple-200 text-purple-900 px-2.5 py-1.5 font-medium">
                  {report.promptInjection.summary}
                </p>
              )}
            </div>

            <div className="flex flex-wrap gap-1.5">
              {QUICK_QUESTIONS.map((q) => (
                <button
                  key={q}
                  type="button"
                  onClick={() => onAskAi(q)}
                  disabled={aiLoading}
                  className="text-[11px] px-2.5 py-1.5 rounded-full bg-white border border-slate-300 text-slate-700 hover:bg-blue-50 hover:border-blue-300 hover:text-blue-800 transition"
                >
                  {q}
                </button>
              ))}
            </div>

            <form onSubmit={handleAskSubmit} className="flex items-center gap-2">
              <input
                type="text"
                value={questionInput}
                onChange={(e) => setQuestionInput(e.target.value)}
                placeholder="Ask about this website's risks…"
                aria-label="Ask PortalGuard Assistant"
                className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500"
              />
              <button
                type="submit"
                disabled={aiLoading || !questionInput.trim()}
                className="p-2 rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-40 transition"
                aria-label="Send question"
              >
                <Send className="w-3.5 h-3.5" />
              </button>
            </form>

            <div className="space-y-3">
              {aiHistory.length === 0 && (
                <p className="text-xs text-slate-500 text-center py-6 border border-dashed border-slate-200 rounded-xl">
                  Select a prompt above or ask a question to generate a schema-validated explanation.
                </p>
              )}

              {aiHistory.map((item, idx) => (
                <div key={idx} className="rounded-xl border border-slate-200 overflow-hidden text-xs">
                  <div className="px-3 py-2 bg-slate-100 text-slate-800 font-medium">{item.question}</div>
                  <div className="p-3 space-y-2 bg-white">
                    <p className="text-slate-800 leading-relaxed">{item.result.response.answer}</p>
                    <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                      <TrustBadge verdict={item.result.response.verdictReferenced} size="sm" />
                      <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600">
                        Schema validated
                      </span>
                      {item.result.response.injectionAttemptBlocked && (
                        <span className="px-2 py-0.5 rounded-full bg-purple-100 text-purple-800 border border-purple-200">
                          Injection blocked
                        </span>
                      )}
                    </div>
                    <p className="text-[10px] text-slate-500">
                      Citations: {item.result.response.evidenceCitations.join(', ')}
                    </p>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedEnvelopeIdx((prev) => (prev === idx ? null : idx))
                      }
                      className="text-[11px] font-medium text-blue-700 hover:underline"
                    >
                      {expandedEnvelopeIdx === idx
                        ? 'Hide sanitized AI payload'
                        : 'Inspect sanitized AI payload (zero secrets)'}
                    </button>
                    {expandedEnvelopeIdx === idx && (
                      <pre className="p-2.5 rounded-lg bg-slate-900 text-emerald-300 text-[10px] font-mono overflow-x-auto max-h-48">
                        {JSON.stringify(item.result.sanitizedPromptEnvelope, null, 2)}
                      </pre>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* FIREWALL & PRIVACY TAB */}
        {activeTab === 'firewall' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 space-y-1.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-900">
                <Lock className="w-4 h-4 text-emerald-700" aria-hidden="true" />
                Sensitive-Data Firewall Active
              </div>
              <p className="text-[11px] text-emerald-900/90 leading-relaxed">
                Passwords, OTPs, PINs, card CVVs, private keys, cookies, tokens, and banking credentials are excluded
                from AI prompts, backend requests, logs, analytics, database records, and browser storage.
              </p>
              <button
                type="button"
                onClick={onRunFirewallProbe}
                className="mt-1 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-semibold bg-emerald-700 text-white hover:bg-emerald-800 transition"
              >
                Run Firewall Rejection Test
              </button>
              {probeResult && (
                <div className="mt-2 rounded-lg bg-white border border-emerald-200 p-2.5 text-[11px] text-slate-800">
                  <p className="font-semibold text-emerald-800">
                    {probeResult.blocked ? 'PASS — Blocked sensitive payload' : 'Unexpected result'}
                  </p>
                  <p className="mt-0.5">{probeResult.message}</p>
                  {probeResult.blockedKeys.length > 0 && (
                    <p className="mt-1 font-mono text-[10px] text-red-700">
                      Blocked keys: {probeResult.blockedKeys.join(', ')}
                    </p>
                  )}
                </div>
              )}
            </div>

            {/* Connection & State Simulator */}
            <div className="rounded-xl border border-slate-200 p-3.5 space-y-2.5">
              <p className="text-xs font-semibold text-slate-900">Connection & Privacy Controls</p>

              <div className="space-y-1">
                <label className="text-[11px] text-slate-600 font-medium">Backend Mode</label>
                <div className="grid grid-cols-3 gap-1.5">
                  {(['live', 'offline', 'error'] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => onModeChange(m)}
                      className={`py-1.5 px-2 rounded-lg text-[11px] font-medium capitalize border transition ${
                        mode === m
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                      }`}
                    >
                      {m === 'live' ? 'Live API' : m}
                    </button>
                  ))}
                </div>
              </div>

              <label className="flex items-start gap-2.5 pt-1 cursor-pointer">
                <input
                  type="checkbox"
                  checked={storeHistory}
                  onChange={(e) => onStoreHistoryChange(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-blue-600"
                />
                <span className="text-[11px] text-slate-700 leading-snug">
                  <strong>Opt-in investigation history</strong> (default OFF). When unchecked, URLs are never saved.
                </span>
              </label>

              <div className="flex items-center justify-between text-[11px] text-slate-600 pt-1">
                <span>Saved items: {optInHistory.length}</span>
                <button
                  type="button"
                  onClick={onClearHistory}
                  className="inline-flex items-center gap-1 text-red-700 hover:underline font-medium"
                >
                  <Trash2 className="w-3 h-3" />
                  Clear local data
                </button>
              </div>
            </div>

            {/* Firewall Event Log */}
            <div className="space-y-2">
              <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                Recent Firewall Events ({firewallEvents.length})
              </h4>
              {firewallEvents.length === 0 ? (
                <p className="text-[11px] text-slate-500 bg-slate-50 border border-slate-200 rounded-lg p-3">
                  No blocked leak attempts yet. Open the lookalike banking tab or run the rejection test above.
                </p>
              ) : (
                <div className="space-y-1.5 max-h-48 overflow-y-auto">
                  {firewallEvents.slice(0, 12).map((ev) => (
                    <div key={ev.id} className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-red-700">{ev.action}</span>
                        <span className="text-[10px] text-slate-500">{ev.channel}</span>
                      </div>
                      <p className="text-slate-700 mt-0.5">{ev.reason}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Auditable Official Registry Viewer */}
            <div className="rounded-xl border border-slate-200 overflow-hidden">
              <button
                type="button"
                onClick={() => setRegistryExpanded((v) => !v)}
                className="w-full flex items-center justify-between px-3.5 py-2.5 bg-slate-50 hover:bg-slate-100 text-xs font-semibold text-slate-800 transition"
              >
                <span>Auditable Demo Registry ({registryEntries.length})</span>
                {registryExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
              </button>
              {registryExpanded && (
                <div className="max-h-56 overflow-y-auto divide-y divide-slate-100 border-t border-slate-200">
                  {registryEntries.map((entry) => (
                    <div key={entry.id} className="px-3 py-2 text-[11px] flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="font-medium text-slate-900 truncate">{entry.organization}</p>
                        <p className="font-mono text-slate-500 truncate">{entry.officialDomain}</p>
                      </div>
                      <span className="text-[10px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 capitalize shrink-0">
                        {entry.category.replace('_', ' ')}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
