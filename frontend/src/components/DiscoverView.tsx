import { useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Clock,
  Compass,
  ExternalLink,
  HelpCircle,
  Info,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import type { DiscoveryCandidate, DiscoveryRankTier, DiscoveryResult } from '@shared/schemas.js';
import { formatDateTime, formatTime } from '../lib/verdictStyles.js';
import { TrustBadge } from './TrustBadge.js';

const DEMO_QUERIES = [
  'Official passport website',
  'Official government tax website',
  'Official ChatGPT website',
  'Official SSP website',
  'Official SSP website in Karnataka',
  'Genuine SBI website',
  'Official scholarship portal',
];

const DATA_MODE_BADGES: Record<string, { label: string; className: string }> = {
  live: { label: 'Live data', className: 'bg-emerald-100 text-emerald-900 border-emerald-200' },
  mock: { label: 'Mock data', className: 'bg-blue-50 text-blue-800 border-blue-200' },
  cached: { label: 'Cached data', className: 'bg-slate-100 text-slate-800 border-slate-300' },
  fallback: { label: 'Fallback data', className: 'bg-amber-100 text-amber-900 border-amber-200' },
};

const RANK_LABELS: Record<DiscoveryRankTier, { label: string; className: string }> = {
  exact_official: {
    label: 'Exact Official Match',
    className: 'bg-emerald-100 text-emerald-900 border-emerald-200',
  },
  trusted_source: {
    label: 'Trusted Source Confirmed',
    className: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  },
  strong_match: {
    label: 'Strong Match',
    className: 'bg-blue-50 text-blue-800 border-blue-200',
  },
  search_only: {
    label: 'Search-Only (Unverified)',
    className: 'bg-slate-100 text-slate-700 border-slate-300',
  },
  blocked_or_suspicious: {
    label: 'Never Recommended as Official',
    className: 'bg-red-100 text-red-900 border-red-200',
  },
};

interface DiscoverViewProps {
  query: string;
  onQueryChange: (q: string) => void;
  onSearch: (queryOverride?: string) => void;
  loading: boolean;
  errorMsg: string | null;
  backendUnavailable: boolean;
  notice: string | null;
  discoveryResult: DiscoveryResult | null;
  onRequestOpenVerified: (candidate: DiscoveryCandidate) => void;
  onInspectCandidateUrl: (url: string) => void;
}

export function DiscoverView({
  query,
  onQueryChange,
  onSearch,
  loading,
  errorMsg,
  backendUnavailable,
  notice,
  discoveryResult,
  onRequestOpenVerified,
  onInspectCandidateUrl,
}: DiscoverViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSearch();
  };

  return (
    <div className="space-y-4">
      {/* Intro & Search Form */}
      <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
          <Compass className="w-4 h-4 text-blue-700" aria-hidden="true" />
          Official Website Discovery
        </div>
        <p className="text-[11px] text-slate-600 leading-relaxed">
          Search in plain language. PortalGuard checks official-domain directories, lookalike patterns, and threat
          feeds — search rankings alone never prove authenticity.
        </p>

        <form onSubmit={handleSubmit} className="flex items-center gap-1.5">
          <div className="relative flex-1 min-w-0">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
            <input
              type="text"
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              placeholder="Find the official SSP website…"
              aria-label="Search for an official website"
              className="w-full rounded-lg border border-slate-300 bg-white pl-8 pr-2.5 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !query.trim()}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-40 transition shrink-0"
          >
            Search
          </button>
        </form>

        {/* Demo Searches */}
        <div className="space-y-1">
          <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Demo Searches</p>
          <div className="flex flex-wrap gap-1.5">
            {DEMO_QUERIES.map((dq) => (
              <button
                key={dq}
                type="button"
                onClick={() => {
                  onQueryChange(dq);
                  onSearch(dq);
                }}
                disabled={loading}
                className="text-[10px] px-2 py-1 rounded-full bg-white border border-slate-300 text-slate-700 hover:bg-blue-50 hover:border-blue-300 hover:text-blue-800 transition"
              >
                {dq}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* State: Backend Unavailable / Fallback Notice */}
      {(backendUnavailable || notice) && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900 flex items-start gap-2">
          <WifiOff className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-700" aria-hidden="true" />
          <span>{notice ?? 'Backend API unavailable.'}</span>
        </div>
      )}

      {/* State: Error */}
      {!loading && errorMsg && (
        <div className="rounded-xl border border-red-200 bg-red-50 p-3.5 text-xs text-red-900 space-y-2">
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <p className="font-semibold">Backend unavailable</p>
              <p className="text-[11px] mt-0.5">{errorMsg}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onSearch()}
            className="px-2.5 py-1 rounded-md text-[11px] font-medium bg-white border border-red-200 hover:bg-red-100"
          >
            Retry search
          </button>
        </div>
      )}

      {/* State: Searching */}
      {loading && (
        <div className="py-10 flex flex-col items-center text-center gap-2.5">
          <RefreshCw className="w-5 h-5 text-blue-600 animate-spin" aria-hidden="true" />
          <p className="text-xs font-semibold text-slate-800">Searching & verifying candidates…</p>
          <p className="text-[11px] text-slate-500 max-w-xs">
            Cross-checking official-domain registry, lookalikes, punycode risks, and threat feeds.
          </p>
        </div>
      )}

      {/* Results Area */}
      {!loading && !errorMsg && discoveryResult && (
        <div className="space-y-3">
          {/* Data Mode Badge Banner */}
          {(() => {
            const rawMode = discoveryResult.dataMode ?? (discoveryResult.isUsingDemoData ? 'mock' : 'live');
            const effectiveMode =
              discoveryResult.status === 'search_provider_unavailable' ||
              !discoveryResult.providers.search.available
                ? 'fallback'
                : rawMode === 'live' && discoveryResult.providers.search.isMock
                  ? 'mock'
                  : rawMode;
            const badge =
              discoveryResult.status === 'search_provider_unavailable'
                ? { label: 'Provider unavailable', className: 'bg-amber-100 text-amber-900 border-amber-200' }
                : DATA_MODE_BADGES[effectiveMode] ?? DATA_MODE_BADGES.mock;
            return (
              <div className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-700 space-y-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={`px-2 py-0.5 rounded-full border text-[10px] font-semibold ${badge.className}`}>
                    {badge.label}
                  </span>
                  {discoveryResult.cached && discoveryResult.cachedAt && (
                    <span className="text-[10px] text-slate-500">
                      Cached at {formatTime(discoveryResult.cachedAt)}
                    </span>
                  )}
                  <span className="text-[10px] font-mono text-slate-500 ml-auto">
                    {discoveryResult.apiState}
                  </span>
                </div>
                {discoveryResult.fallbackReason && (
                  <p className="text-[10px] text-amber-800">
                    Fallback reason: {discoveryResult.fallbackReason}
                  </p>
                )}
                {effectiveMode === 'mock' && (
                  <p className="text-[10px] text-blue-800 flex items-center gap-1">
                    <Info className="w-3 h-3 shrink-0" aria-hidden="true" />
                    Using clearly labeled demo/mock provider until live search credentials are configured.
                  </p>
                )}
              </div>
            );
          })()}

          {/* Parsed Query Summary */}
          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-700 space-y-1">
            <div className="flex flex-wrap gap-x-3 gap-y-0.5">
              <span>
                <strong className="text-slate-900">Service:</strong> {discoveryResult.parsedQuery.intendedOrganization}
              </span>
              {discoveryResult.parsedQuery.category && (
                <span>
                  <strong className="text-slate-900">Category:</strong>{' '}
                  <span className="capitalize">{discoveryResult.parsedQuery.category.replace('_', ' ')}</span>
                </span>
              )}
              {discoveryResult.parsedQuery.country && (
                <span>
                  <strong className="text-slate-900">Region:</strong> {discoveryResult.parsedQuery.country}
                </span>
              )}
            </div>
            <p className="text-[10px] text-slate-500">
              Search provider: {discoveryResult.providers.search.name}
            </p>
          </div>

          {/* State: Search Provider Unavailable */}
          {discoveryResult.status === 'search_provider_unavailable' && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-950 space-y-1.5">
              <div className="flex items-start gap-2">
                <WifiOff className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <p className="font-semibold">Search provider unavailable</p>
                  <p className="text-[11px] mt-0.5">{discoveryResult.message}</p>
                </div>
              </div>
            </div>
          )}

          {/* State: Ambiguous Request */}
          {discoveryResult.status === 'ambiguous' && (
            <div className="rounded-xl border border-amber-300 bg-amber-50 p-3.5 space-y-3">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
                <div className="text-xs text-amber-950 space-y-1">
                  <p className="font-semibold">Clarification needed — PortalGuard did not guess</p>
                  <p className="text-[11px] leading-relaxed">{discoveryResult.clarificationPrompt}</p>
                </div>
              </div>

              <div className="space-y-1.5">
                <p className="text-[10px] font-semibold uppercase tracking-wide text-amber-900">
                  Possible interpretations
                </p>
                {discoveryResult.interpretations.map((interp) => (
                  <button
                    key={interp.id}
                    type="button"
                    onClick={() => {
                      onQueryChange(interp.suggestedQuery);
                      onSearch(interp.suggestedQuery);
                    }}
                    className="w-full text-left rounded-lg border border-amber-200 bg-white hover:bg-amber-100/50 p-2.5 transition space-y-0.5"
                  >
                    <p className="text-xs font-semibold text-slate-900">{interp.label}</p>
                    <p className="text-[11px] text-slate-600">{interp.description}</p>
                    {interp.exampleOfficialDomain && (
                      <p className="text-[10px] font-mono text-emerald-700">
                        Official example: {interp.exampleOfficialDomain}
                      </p>
                    )}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* State: No Verified Result */}
          {discoveryResult.status === 'no_verified_result' && (
            <div className="rounded-xl border border-slate-300 bg-slate-100 p-3.5 text-xs text-slate-800 space-y-1.5">
              <div className="flex items-start gap-2">
                <HelpCircle className="w-4 h-4 text-slate-600 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <p className="font-semibold">No verified official website found</p>
                  <p className="text-[11px] mt-0.5">{discoveryResult.message}</p>
                </div>
              </div>
            </div>
          )}

          {/* State: Results Found */}
          {discoveryResult.status === 'results_found' && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-[11px] text-emerald-900 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0" aria-hidden="true" />
              <span>{discoveryResult.message}</span>
            </div>
          )}

          {/* Ranked Candidate Cards */}
          {discoveryResult.candidates.length > 0 && (
            <div className="space-y-2.5">
              {discoveryResult.candidates.map((cand) => {
                const rankMeta = RANK_LABELS[cand.rankTier];
                const isExpanded = expandedId === cand.id;
                const isBlocked = cand.verdict === 'Blocked';
                const canOpenVerified = cand.verdict === 'Verified' && cand.recommendedAsOfficial;

                return (
                  <div
                    key={cand.id}
                    className={`rounded-xl border p-3 space-y-2 text-xs ${
                      isBlocked
                        ? 'border-red-200 bg-red-50/50'
                        : cand.verdict === 'Verified'
                          ? 'border-emerald-200 bg-white shadow-sm'
                          : cand.verdict === 'Caution'
                            ? 'border-amber-200 bg-amber-50/40'
                            : 'border-slate-200 bg-white'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="font-semibold text-slate-900 leading-snug">{cand.organization}</p>
                        <p className="font-mono text-[11px] text-slate-700 truncate">{cand.domain}</p>
                      </div>
                      <TrustBadge verdict={cand.verdict} size="sm" />
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                      <span className={`px-2 py-0.5 rounded-full border font-medium ${rankMeta.className}`}>
                        {rankMeta.label}
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600">
                        {cand.confidence} ({cand.confidenceScore}%)
                      </span>
                      {cand.region && (
                        <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600">
                          {cand.region}
                        </span>
                      )}
                      {(() => {
                        const cMode = cand.dataMode ?? (cand.isMock ? 'mock' : 'live');
                        const cBadge = DATA_MODE_BADGES[cMode] ?? DATA_MODE_BADGES.mock;
                        return (
                          <span className={`px-2 py-0.5 rounded-full border ${cBadge.className}`}>
                            {cBadge.label}
                          </span>
                        );
                      })()}
                    </div>

                    <p className="text-[11px] text-slate-700 leading-relaxed">{cand.recommendedAction}</p>
                    {cand.rankingReason && (
                      <p className="text-[10px] text-slate-600 bg-slate-50 border border-slate-200 rounded px-2 py-1">
                        <strong>Why ranked here:</strong> {cand.rankingReason}
                      </p>
                    )}

                    <div className="text-[10px] text-slate-500 space-y-0.5">
                      <p className="truncate">
                        <strong>Source:</strong> {cand.sourceName} ({cand.sourceType?.replace('_', ' ')}) · {formatDateTime(cand.sourceTimestamp)}
                      </p>
                      {cand.sourceUrl && cand.sourceUrl.startsWith('https://') && (
                        <p className="truncate font-mono text-[10px] text-blue-700">
                          Source URL: {cand.sourceUrl}
                        </p>
                      )}
                      <p className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" aria-hidden="true" />
                        Checked {formatTime(cand.lastCheckedAt)}
                      </p>
                    </div>

                    {/* Action Buttons */}
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {canOpenVerified && (
                        <button
                          type="button"
                          onClick={() => onRequestOpenVerified(cand)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-emerald-700 text-white hover:bg-emerald-800 transition"
                        >
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                          Open verified website
                        </button>
                      )}
                      {cand.verdict === 'Caution' && (
                        <button
                          type="button"
                          onClick={() => onRequestOpenVerified(cand)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-amber-600 text-white hover:bg-amber-700 transition"
                        >
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                          Review before opening
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => onInspectCandidateUrl(cand.url)}
                        className="px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 transition"
                      >
                        Inspect details
                      </button>

                      <button
                        type="button"
                        onClick={() => setExpandedId((prev) => (prev === cand.id ? null : cand.id))}
                        className="ml-auto inline-flex items-center gap-1 text-[11px] text-blue-700 hover:underline font-medium"
                      >
                        {isExpanded ? 'Hide evidence' : 'Evidence'}
                        {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                      </button>
                    </div>

                    {isExpanded && (
                      <div className="pt-2 border-t border-slate-200 space-y-2 text-[11px]">
                        <p className="text-slate-700 bg-slate-50 rounded-lg p-2 border border-slate-200">
                          <strong>Strategy:</strong> {cand.trustedSourceStrategy}
                        </p>
                        <ul className="space-y-1">
                          {cand.evidence.map((ev) => (
                            <li key={ev.id} className="rounded bg-slate-50 border border-slate-200 px-2 py-1.5">
                              <p className="font-semibold text-slate-800">{ev.title}</p>
                              <p className="text-slate-600">{ev.detail}</p>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Initial Empty Prompt */}
      {!loading && !errorMsg && !discoveryResult && (
        <div className="rounded-xl border border-dashed border-slate-300 p-6 text-center space-y-1.5 text-xs text-slate-500">
          <p className="font-medium text-slate-700">Search for any official website above</p>
          <p className="text-[11px]">
            Try a demo chip like <strong>“Official SSP website”</strong> to see ambiguity handling or{' '}
            <strong>“Official passport website”</strong> to see ranked verification.
          </p>
        </div>
      )}
    </div>
  );
}
