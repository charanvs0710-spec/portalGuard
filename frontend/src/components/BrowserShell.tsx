import { useEffect, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Lock,
  PanelRightClose,
  PanelRightOpen,
  RotateCw,
  Shield,
  Unlock,
  WifiOff,
} from 'lucide-react';
import type { DemoScenario } from '@shared/demoScenarios.js';
import type { InvestigationReport } from '@shared/schemas.js';
import type { ConnectionMode } from '../lib/api.js';
import { TrustBadge } from './TrustBadge.js';

interface BrowserShellProps {
  scenarios: readonly DemoScenario[];
  activeScenarioId: string | null;
  urlBarValue: string;
  onSelectScenario: (scenarioId: string) => void;
  onNavigateUrl: (url: string) => void;
  onRefresh: () => void;
  report: InvestigationReport | null;
  loading: boolean;
  errorMsg: string | null;
  mode: ConnectionMode;
  sidePanelOpen: boolean;
  onToggleSidePanel: () => void;
  children: React.ReactNode;
}

export function BrowserShell({
  scenarios,
  activeScenarioId,
  urlBarValue,
  onSelectScenario,
  onNavigateUrl,
  onRefresh,
  report,
  loading,
  errorMsg,
  mode,
  sidePanelOpen,
  onToggleSidePanel,
  children,
}: BrowserShellProps) {
  const [draftUrl, setDraftUrl] = useState(urlBarValue);

  useEffect(() => {
    setDraftUrl(urlBarValue);
  }, [urlBarValue]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (draftUrl.trim()) {
      onNavigateUrl(draftUrl.trim());
    }
  };

  const hasHttps = report?.urlInfo.hasHttps ?? draftUrl.toLowerCase().startsWith('https://');

  return (
    <div className="flex flex-col h-full min-h-0 bg-slate-100">
      {/* Simulated Browser Tab Strip */}
      <div className="bg-slate-200/90 border-b border-slate-300 px-3 pt-2 flex items-end gap-1.5 overflow-x-auto">
        <div className="hidden sm:flex items-center gap-1.5 pr-2 pb-2 shrink-0" aria-hidden="true">
          <span className="w-2.5 h-2.5 rounded-full bg-rose-400" />
          <span className="w-2.5 h-2.5 rounded-full bg-amber-400" />
          <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
        </div>

        {scenarios.map((sc) => {
          const isActive = sc.id === activeScenarioId;
          const dotColor =
            sc.shortTag === 'Verified'
              ? 'bg-emerald-500'
              : sc.shortTag === 'Caution'
                ? 'bg-amber-500'
                : sc.shortTag === 'Unverified'
                  ? 'bg-blue-500'
                  : 'bg-red-500';
          return (
            <button
              key={sc.id}
              type="button"
              onClick={() => onSelectScenario(sc.id)}
              className={`group flex items-center gap-2 px-3 py-1.5 rounded-t-lg text-xs font-medium whitespace-nowrap transition border border-b-0 ${
                isActive
                  ? 'bg-white text-slate-900 border-slate-300 shadow-[0_-1px_2px_rgba(0,0,0,0.03)]'
                  : 'bg-slate-200/60 text-slate-600 border-transparent hover:bg-slate-100/80 hover:text-slate-800'
              }`}
            >
              <span className={`w-2 h-2 rounded-full shrink-0 ${dotColor}`} aria-hidden="true" />
              <span>{sc.label}</span>
            </button>
          );
        })}
      </div>

      {/* Browser Address Toolbar + PortalGuard Extension Action */}
      <div className="bg-white border-b border-slate-200 px-3 py-2 flex items-center gap-2 flex-wrap sm:flex-nowrap">
        <div className="hidden md:flex items-center gap-1 text-slate-400 shrink-0" aria-hidden="true">
          <span className="p-1.5 rounded-md"><ArrowLeft className="w-3.5 h-3.5" /></span>
          <span className="p-1.5 rounded-md"><ArrowRight className="w-3.5 h-3.5" /></span>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          className="p-1.5 rounded-md text-slate-500 hover:text-slate-800 hover:bg-slate-100 shrink-0"
          aria-label="Re-check current URL"
          title="Re-check current URL"
        >
          <RotateCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>

        {/* Address Bar */}
        <form onSubmit={handleSubmit} className="flex-1 min-w-[200px] flex items-center">
          <div className="flex-1 flex items-center gap-2 rounded-full bg-slate-100 border border-slate-300 focus-within:border-blue-500 focus-within:bg-white px-3 py-1.5 transition">
            <span
              className={`shrink-0 ${hasHttps ? 'text-emerald-700' : 'text-amber-700'}`}
              title={
                hasHttps
                  ? 'HTTPS encrypts traffic in transit, but HTTPS alone does NOT prove a site is official.'
                  : 'Unencrypted HTTP connection.'
              }
            >
              {hasHttps ? <Lock className="w-3.5 h-3.5" /> : <Unlock className="w-3.5 h-3.5" />}
            </span>
            <input
              type="text"
              value={draftUrl}
              onChange={(e) => setDraftUrl(e.target.value)}
              placeholder="Enter any URL to inspect (e.g. https://xn--pypal-4ve.com or www.irs.gov)"
              aria-label="Browser address bar"
              className="flex-1 bg-transparent text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:outline-none min-w-0"
            />
            <button
              type="submit"
              className="text-[11px] font-medium px-2.5 py-0.5 rounded-full bg-slate-800 text-white hover:bg-slate-900 shrink-0 transition"
            >
              Inspect
            </button>
          </div>
        </form>

        {/* Offline / Error Status Pill */}
        {mode === 'offline' && (
          <span
            className="hidden lg:inline-flex items-center gap-1 text-[11px] font-medium px-2 py-1 rounded-md bg-slate-100 text-slate-700 border border-slate-300 shrink-0"
            title="Running locally without backend server"
          >
            <WifiOff className="w-3 h-3" aria-hidden="true" />
            Offline
          </span>
        )}

        {/* Toolbar Trust Badge + Side Panel Toggle */}
        <div className="flex items-center gap-2 shrink-0">
          {!loading && !errorMsg && report && <TrustBadge verdict={report.verdict} size="sm" />}

          <button
            type="button"
            onClick={onToggleSidePanel}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-semibold border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100 transition"
            aria-expanded={sidePanelOpen}
            aria-label="Toggle PortalGuard side panel"
          >
            <Shield className="w-3.5 h-3.5 text-blue-700" aria-hidden="true" />
            <span className="hidden sm:inline">PortalGuard</span>
            {sidePanelOpen ? (
              <PanelRightClose className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            ) : (
              <PanelRightOpen className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {/* Viewport */}
      <div className="flex-1 min-h-0 overflow-y-auto bg-slate-50">{children}</div>
    </div>
  );
}
