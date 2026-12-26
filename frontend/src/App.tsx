import { useCallback, useEffect, useMemo, useState } from 'react';
import { DEMO_SCENARIOS } from '@shared/demoScenarios.js';
import type {
  DiscoveryCandidate,
  DiscoveryResult,
  FirewallEvent,
  InvestigationReport,
  OfficialDomainEntry,
} from '@shared/schemas.js';
import { createFirewallEvent } from '@shared/sensitiveFirewall.js';
import { ApprovalDialog } from './components/ApprovalDialog.js';
import { BrowserShell } from './components/BrowserShell.js';
import { MockWebpage } from './components/MockWebpage.js';
import { OpenSiteDialog } from './components/OpenSiteDialog.js';
import { SidePanel, type SidePanelTab } from './components/SidePanel.js';
import {
  discoverWebsites,
  fetchRegistryEntries,
  queryAiAssistant,
  runInvestigation,
  submitApprovalEvent,
  testBackendFirewallRejection,
  type AiQueryResult,
  type ConnectionMode,
} from './lib/api.js';

const DEMO_AUTOFILL_VALUES: Record<string, string> = {
  name: 'Jordan Patel (Demo)',
  email: 'jordan.patel@example.com',
  phone: '+1 (555) 010-2040',
  address: '123 Maple Ave, Austin, TX',
};

export function App() {
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(DEMO_SCENARIOS[0].id);
  const [urlBarValue, setUrlBarValue] = useState<string>(DEMO_SCENARIOS[0].url);
  const [sidePanelOpen, setSidePanelOpen] = useState(true);
  const [activeTab, setActiveTab] = useState<SidePanelTab>('discover');

  const [mode, setMode] = useState<ConnectionMode>('live');
  const [storeHistory, setStoreHistory] = useState(false);
  const [optInHistory, setOptInHistory] = useState<InvestigationReport[]>([]);

  const [report, setReport] = useState<InvestigationReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [sourceNotice, setSourceNotice] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  const [highlightFields, setHighlightFields] = useState(true);
  const [localFieldValues, setLocalFieldValues] = useState<Record<string, string>>({});
  const [approvalOpen, setApprovalOpen] = useState(false);

  const [firewallEvents, setFirewallEvents] = useState<FirewallEvent[]>([]);
  const [probeResult, setProbeResult] = useState<{
    blocked: boolean;
    message: string;
    blockedKeys: string[];
  } | null>(null);

  const [aiHistory, setAiHistory] = useState<{ question: string; result: AiQueryResult }[]>([]);
  const [aiLoading, setAiLoading] = useState(false);
  const [registryEntries, setRegistryEntries] = useState<readonly OfficialDomainEntry[]>([]);

  const [discoverQuery, setDiscoverQuery] = useState('');
  const [discoverLoading, setDiscoverLoading] = useState(false);
  const [discoverError, setDiscoverError] = useState<string | null>(null);
  const [discoverBackendUnavailable, setDiscoverBackendUnavailable] = useState(false);
  const [discoverNotice, setDiscoverNotice] = useState<string | null>(null);
  const [discoveryResult, setDiscoveryResult] = useState<DiscoveryResult | null>(null);
  const [pendingOpenCandidate, setPendingOpenCandidate] = useState<DiscoveryCandidate | null>(null);

  const activeScenario = useMemo(
    () => DEMO_SCENARIOS.find((s) => s.id === activeScenarioId) ?? null,
    [activeScenarioId],
  );

  const showNotice = useCallback((msg: string) => {
    setActionBanner(msg);
    window.setTimeout(() => setActionBanner((prev) => (prev === msg ? null : prev)), 4500);
  }, []);

  const executeInvestigation = useCallback(
    async (targetUrl: string, scenarioId: string | null) => {
      const scenario = scenarioId ? DEMO_SCENARIOS.find((s) => s.id === scenarioId) ?? null : null;
      setLoading(true);
      setErrorMsg(null);
      setSourceNotice(null);

      try {
        const result = await runInvestigation({
          url: targetUrl,
          claimedOrganization: scenario?.claimedOrganization,
          fields: scenario?.fields ?? [],
          untrustedPageText: scenario?.untrustedPageText ?? '',
          redirectChain: scenario?.redirectChain,
          storeHistory,
          mode,
        });

        setReport(result.report);
        setSourceNotice(result.notice ?? null);
        if (result.firewallEvents.length > 0) {
          setFirewallEvents((prev) => [...result.firewallEvents, ...prev].slice(0, 40));
        }
        if (storeHistory) {
          setOptInHistory((prev) => [result.report, ...prev].slice(0, 25));
        }
      } catch (err) {
        setReport(null);
        setErrorMsg(err instanceof Error ? err.message : 'Unable to inspect URL.');
      } finally {
        setLoading(false);
      }
    },
    [mode, storeHistory],
  );

  useEffect(() => {
    void executeInvestigation(urlBarValue, activeScenarioId);
  }, [activeScenarioId, urlBarValue, mode, executeInvestigation]);

  useEffect(() => {
    void fetchRegistryEntries(mode).then(setRegistryEntries);
  }, [mode]);

  const handleSelectScenario = (scenarioId: string) => {
    const scenario = DEMO_SCENARIOS.find((s) => s.id === scenarioId);
    if (!scenario) return;
    setActiveScenarioId(scenario.id);
    setUrlBarValue(scenario.url);
    setLocalFieldValues({});
    setAiHistory([]);
    setSidePanelOpen(true);
  };

  const handleNavigateUrl = (url: string) => {
    const matchingScenario = DEMO_SCENARIOS.find(
      (s) => s.url.toLowerCase() === url.toLowerCase(),
    );
    setActiveScenarioId(matchingScenario ? matchingScenario.id : null);
    setUrlBarValue(url);
    setLocalFieldValues({});
    setAiHistory([]);
    setSidePanelOpen(true);
  };

  const handleLocalFieldChange = (fieldId: string, value: string) => {
    // Values stay strictly inside local React input state and are NEVER passed to API, AI, logs, or storage.
    setLocalFieldValues((prev) => ({ ...prev, [fieldId]: value }));
  };

  const handleAttemptSubmitBlocked = () => {
    setFirewallEvents((prev) => [
      createFirewallEvent(
        'form_inspector',
        'stripped_value',
        'form_submit',
        'Blocked automatic form submission in demo sandbox; field values were never transmitted.',
      ),
      ...prev,
    ]);
  };

  const handleApproveAutofill = async () => {
    if (!report) return;
    const allowedFields = report.formInspection.fields.filter((f) => f.allowAutofill);
    const updated = { ...localFieldValues };
    allowedFields.forEach((f) => {
      updated[f.id] = DEMO_AUTOFILL_VALUES[f.category] ?? 'Demo Value';
    });
    setLocalFieldValues(updated);
    setApprovalOpen(false);

    await submitApprovalEvent(
      {
        id: `apr-${Date.now()}`,
        actionType: 'non_sensitive_autofill',
        domain: report.domain,
        decision: 'approve',
        fieldIds: allowedFields.map((f) => f.id),
        timestamp: new Date().toISOString(),
      },
      mode,
    );

    showNotice(`Approved autofill for ${allowedFields.length} non-sensitive field(s). Sensitive fields untouched.`);
  };

  const handleCancelAutofill = async () => {
    setApprovalOpen(false);
    if (report) {
      await submitApprovalEvent(
        {
          id: `apr-${Date.now()}`,
          actionType: 'non_sensitive_autofill',
          domain: report.domain,
          decision: 'cancel',
          fieldIds: [],
          timestamp: new Date().toISOString(),
        },
        mode,
      );
    }
    showNotice('Autofill cancelled. No fields were modified.');
  };

  const handleReportSite = async () => {
    setApprovalOpen(false);
    if (!report) return;
    await submitApprovalEvent(
      {
        id: `rep-${Date.now()}`,
        actionType: 'report_site',
        domain: report.domain,
        decision: 'report',
        fieldIds: [],
        note: `User reported domain with verdict ${report.verdict}`,
        timestamp: new Date().toISOString(),
      },
      mode,
    );
    showNotice(`Recorded report for "${report.domain}". In production, this notifies the verified abuse feed.`);
  };

  const handleAskAi = async (question: string) => {
    if (!report) return;
    setAiLoading(true);
    try {
      const result = await queryAiAssistant({
        question,
        report,
        untrustedPageText: activeScenario?.untrustedPageText ?? '',
        mode,
      });
      setAiHistory((prev) => [{ question, result }, ...prev]);
      if (result.firewallEvents.length > 0) {
        setFirewallEvents((prev) => [...result.firewallEvents, ...prev].slice(0, 40));
      }
    } finally {
      setAiLoading(false);
    }
  };

  const handleRunFirewallProbe = async () => {
    const res = await testBackendFirewallRejection();
    setProbeResult(res);
    setFirewallEvents((prev) => [
      createFirewallEvent(
        'backend_request',
        'blocked_key',
        res.blockedKeys.join(', ') || 'sensitive_probe',
        res.message,
      ),
      ...prev,
    ]);
  };

  const handleClearHistory = () => {
    setOptInHistory([]);
    setFirewallEvents([]);
    setAiHistory([]);
    setProbeResult(null);
    showNotice('Cleared local session history and firewall log.');
  };

  const handleDiscoverSearch = async (queryOverride?: string) => {
    const q = (queryOverride ?? discoverQuery).trim();
    if (!q) return;
    setDiscoverLoading(true);
    setDiscoverError(null);
    setDiscoverNotice(null);
    setDiscoverBackendUnavailable(false);

    try {
      const res = await discoverWebsites(q, mode);
      setDiscoveryResult(res.result);
      setDiscoverBackendUnavailable(res.backendUnavailable);
      setDiscoverNotice(res.notice ?? null);
    } catch (err) {
      setDiscoveryResult(null);
      setDiscoverBackendUnavailable(true);
      setDiscoverError(err instanceof Error ? err.message : 'Discovery service unavailable.');
    } finally {
      setDiscoverLoading(false);
    }
  };

  const handleInspectCandidateUrl = (url: string) => {
    handleNavigateUrl(url);
    setActiveTab('summary');
  };

  const handleConfirmOpenVerified = (candidate: DiscoveryCandidate) => {
    setPendingOpenCandidate(null);
    handleNavigateUrl(candidate.url);
    setActiveTab('summary');
    showNotice(`Confirmed and loaded "${candidate.domain}" (${candidate.verdict}) inside PortalGuard.`);
  };

  const fieldsToFill = report?.formInspection.fields.filter((f) => f.allowAutofill) ?? [];

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col lg:flex-row bg-slate-100">
      {/* Main Simulated Browser */}
      <main className="flex-1 min-w-0 min-h-0 h-full">
        <BrowserShell
          scenarios={DEMO_SCENARIOS}
          activeScenarioId={activeScenarioId}
          urlBarValue={urlBarValue}
          onSelectScenario={handleSelectScenario}
          onNavigateUrl={handleNavigateUrl}
          onRefresh={() => void executeInvestigation(urlBarValue, activeScenarioId)}
          report={report}
          loading={loading}
          errorMsg={errorMsg}
          mode={mode}
          sidePanelOpen={sidePanelOpen}
          onToggleSidePanel={() => setSidePanelOpen((v) => !v)}
        >
          <MockWebpage
            scenario={activeScenario}
            customUrl={urlBarValue}
            report={report}
            highlightFields={highlightFields}
            localFieldValues={localFieldValues}
            onLocalFieldChange={handleLocalFieldChange}
            onAttemptSubmitBlocked={handleAttemptSubmitBlocked}
          />
        </BrowserShell>
      </main>

      {/* PortalGuard Side Panel */}
      {sidePanelOpen && (
        <div className="w-full lg:w-[410px] xl:w-[440px] shrink-0 h-[48vh] lg:h-full border-t lg:border-t-0 border-slate-300 shadow-xl lg:shadow-none">
          <SidePanel
            report={report}
            loading={loading}
            errorMsg={errorMsg}
            sourceNotice={sourceNotice}
            activeTab={activeTab}
            onTabChange={setActiveTab}
            highlightFields={highlightFields}
            onToggleHighlightFields={() => setHighlightFields((v) => !v)}
            onOpenApprovalDialog={() => setApprovalOpen(true)}
            onReportSite={() => void handleReportSite()}
            onRecheck={() => void executeInvestigation(urlBarValue, activeScenarioId)}
            firewallEvents={firewallEvents}
            onRunFirewallProbe={() => void handleRunFirewallProbe()}
            probeResult={probeResult}
            aiHistory={aiHistory}
            aiLoading={aiLoading}
            onAskAi={(q) => void handleAskAi(q)}
            mode={mode}
            onModeChange={setMode}
            storeHistory={storeHistory}
            onStoreHistoryChange={setStoreHistory}
            optInHistory={optInHistory}
            onClearHistory={handleClearHistory}
            registryEntries={registryEntries}
            actionBanner={actionBanner}
            discoverQuery={discoverQuery}
            onDiscoverQueryChange={setDiscoverQuery}
            onDiscoverSearch={(q) => void handleDiscoverSearch(q)}
            discoverLoading={discoverLoading}
            discoverError={discoverError}
            discoverBackendUnavailable={discoverBackendUnavailable}
            discoverNotice={discoverNotice}
            discoveryResult={discoveryResult}
            onRequestOpenVerified={(cand) => setPendingOpenCandidate(cand)}
            onInspectCandidateUrl={handleInspectCandidateUrl}
          />
        </div>
      )}

      {/* Human-in-the-loop Approval Dialog */}
      <ApprovalDialog
        open={approvalOpen}
        domain={report?.domain ?? 'unknown'}
        verdict={report?.verdict ?? 'Unverified'}
        fieldsToFill={fieldsToFill}
        previewValues={DEMO_AUTOFILL_VALUES}
        excludedSensitiveCount={report?.formInspection.sensitiveCount ?? 0}
        onApprove={() => void handleApproveAutofill()}
        onCancel={() => void handleCancelAutofill()}
        onReport={() => void handleReportSite()}
      />

      {/* Confirmation Dialog before opening a verified website from Discovery */}
      <OpenSiteDialog
        candidate={pendingOpenCandidate}
        onConfirmOpen={handleConfirmOpenVerified}
        onCancel={() => setPendingOpenCandidate(null)}
      />
    </div>
  );
}

export default App;
