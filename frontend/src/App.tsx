
import { useEffect, useMemo, useState } from "react";
import {
  Shield,
  LayoutDashboard,
  ScanSearch,
  History,
  ShieldAlert,
  Settings,
  Bell,
  Plus,
  Menu,
  Search,
  Trash2,
  ExternalLink,
  Download,
} from "lucide-react";

import {
  ShieldCheck,
  // keep your other existing imports
} from "lucide-react";

import URLScanner from "./components/URLScanner";
import InvestigationSummary from "./components/InvestigationSummary";
import ForensicDetails from "./components/ForensicDetails";
import type { InvestigationResult } from "./services/api";
import { exportPDF } from "./utils/pdfReport";

type Page =
  | "overview"
  | "investigation"
  | "history"
  | "intelligence"
  | "settings";

interface HistoryEntry {
  id: string;
  analyzedAt: string;
  url: string;
  hostname: string;
  riskScore: number;
  severity: string;
  result: InvestigationResult;
}

const HISTORY_STORAGE_KEY = "phishlens_investigation_history";
const MAX_HISTORY_ITEMS = 50;

function loadHistory(): HistoryEntry[] {
  try {
    const saved = localStorage.getItem(HISTORY_STORAGE_KEY);

    if (!saved) return [];

    const parsed: unknown = JSON.parse(saved);

    if (!Array.isArray(parsed)) return [];

    return parsed
      .filter(
        (item): item is HistoryEntry =>
          item !== null &&
          typeof item === "object" &&
          typeof item.id === "string" &&
          typeof item.analyzedAt === "string" &&
          typeof item.url === "string" &&
          typeof item.hostname === "string" &&
          typeof item.riskScore === "number" &&
          typeof item.severity === "string" &&
          item.result !== null &&
          typeof item.result === "object"
      )
      .slice(0, MAX_HISTORY_ITEMS);
  } catch {
    return [];
  }
}

function getSeverityStyle(severity: string) {
  switch (severity.toLowerCase()) {
    case "critical":
      return "text-red-400 bg-red-500/10 border-red-500/20";
    case "high":
      return "text-orange-400 bg-orange-500/10 border-orange-500/20";
    case "medium":
      return "text-amber-400 bg-amber-500/10 border-amber-500/20";
    case "low":
      return "text-blue-400 bg-blue-500/10 border-blue-500/20";
    default:
      return "text-emerald-400 bg-emerald-500/10 border-emerald-500/20";
  }
}

function App() {
  const [page, setPage] = useState<Page>("overview");
  const [result, setResult] = useState<InvestigationResult | null>(null);

  const [history, setHistory] = useState<HistoryEntry[]>(loadHistory);
  const [historySearch, setHistorySearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");

  // Persist history whenever it changes.
  useEffect(() => {
    try {
      localStorage.setItem(
        HISTORY_STORAGE_KEY,
        JSON.stringify(history)
      );
    } catch (error) {
      console.error("Unable to save investigation history:", error);
    }
  }, [history]);

  function handleResult(data: InvestigationResult) {
    setResult(data);
    setPage("investigation");

    const entry: HistoryEntry = {
      id: crypto.randomUUID(),
      analyzedAt: new Date().toISOString(),
      url: data.analyzed_url,
      hostname: data.hostname,
      riskScore: data.risk_assessment.risk_score,
      severity: data.risk_assessment.severity,
      result: data,
    };

    setHistory((previous) =>
      [entry, ...previous].slice(0, MAX_HISTORY_ITEMS)
    );
  }

  function exportJSON() {
  if (!result) return;

  const report = {
    exported_at: new Date().toISOString(),
    platform: "PhishLens X",
    report_version: "1.0",
    investigation: result,
  };

  const json = JSON.stringify(report, null, 2);

  const blob = new Blob([json], {
    type: "application/json",
  });

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  const hostname = result.hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
  const date = new Date().toISOString().slice(0, 10);

  link.href = url;
  link.download = `PhishLens_${hostname}_${date}.json`;

  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  URL.revokeObjectURL(url);
  }

  function handleExportPDF() {
  if (!result) return;

  try {
    exportPDF(result);
  } catch (error) {
    console.error("PDF export failed:", error);
    alert("Unable to generate the PDF report. Please try again.");
  }
  }

  function openHistoryEntry(entry: HistoryEntry) {
    setResult(entry.result);
    setPage("investigation");
  }

  function deleteHistoryEntry(id: string) {
    setHistory((previous) =>
      previous.filter((entry) => entry.id !== id)
    );
  }

  function clearHistory() {
    const confirmed = window.confirm(
      "Delete all saved investigation history? This cannot be undone."
    );

    if (confirmed) {
      setHistory([]);
    }
  }

  const filteredHistory = useMemo(() => {
    const query = historySearch.trim().toLowerCase();

    return history.filter((entry) => {
      const matchesSearch =
        !query ||
        entry.url.toLowerCase().includes(query) ||
        entry.hostname.toLowerCase().includes(query);

      const matchesSeverity =
        severityFilter === "all" ||
        entry.severity.toLowerCase() === severityFilter;

      return matchesSearch && matchesSeverity;
    });
  }, [history, historySearch, severityFilter]);

  const highRiskCount = history.filter((entry) =>
    ["high", "critical"].includes(entry.severity.toLowerCase())
  ).length;

  const averageRiskScore =
    history.length > 0
      ? Math.round(
          history.reduce((total, entry) => total + entry.riskScore, 0) /
            history.length
        )
      : 0;

  const latestInvestigation = history[0] ?? null;

  const navigation = [
    { label: "Overview", icon: LayoutDashboard, page: "overview" as Page },
    { label: "New Investigation", icon: ScanSearch, page: "investigation" as Page },
    { label: "Investigation History", icon: History, page: "history" as Page },
    { label: "Threat Intelligence", icon: ShieldAlert, page: "intelligence" as Page },
  ];

  const pageTitles: Record<Page, string> = {
    overview: "Overview",
    investigation: "New Investigation",
    history: "Investigation History",
    intelligence: "Threat Intelligence",
    settings: "Settings",
  };

  return (
    <div className="min-h-screen bg-[#090d18] text-slate-200 flex">

      {/* Sidebar */}
      <aside className="hidden lg:flex w-64 shrink-0 border-r border-slate-800/80 bg-[#0c1220] flex-col">
        <div className="h-20 px-6 flex items-center gap-3 border-b border-slate-800/80">
          <div className="h-10 w-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center">
            <Shield className="text-emerald-400" size={23} />
          </div>

          <div>
            <h1 className="text-lg font-bold text-white">
              PhishLens <span className="text-emerald-400">X</span>
            </h1>
            <p className="text-[10px] tracking-widest text-slate-500 uppercase">
              URL Intelligence Platform
            </p>
          </div>
        </div>

        <div className="px-4 py-6 flex-1">
          <p className="text-[10px] font-semibold tracking-widest text-slate-500 uppercase px-3 mb-4">
            Workspace
          </p>

          <nav className="space-y-2">
            {navigation.map((item) => {
              const Icon = item.icon;
              const active = page === item.page;

              return (
                <button
                  key={item.page}
                  onClick={() => setPage(item.page)}
                  className={`w-full flex items-center gap-3 px-3 py-3 rounded-lg text-sm transition ${
                    active
                      ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                      : "text-slate-400 hover:bg-slate-800/60 hover:text-white"
                  }`}
                >
                  <Icon size={18} />
                  {item.label}
                </button>
              );
            })}
          </nav>

          <p className="text-[10px] font-semibold tracking-widest text-slate-500 uppercase px-3 mt-10 mb-4">
            System
          </p>

          <button
            onClick={() => setPage("settings")}
            className={`w-full flex items-center gap-3 px-3 py-3 rounded-lg text-sm ${
              page === "settings"
                ? "bg-emerald-500/10 text-emerald-400"
                : "text-slate-400 hover:bg-slate-800/60 hover:text-white"
            }`}
          >
            <Settings size={18} />
            Settings
          </button>
        </div>

        <div className="p-4 border-t border-slate-800/80">
          <div className="rounded-xl bg-slate-800/40 border border-slate-700/50 p-4">
            <div className="flex items-center gap-2 mb-2">
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
              <span className="text-xs font-medium text-emerald-400">
                API connection configured
              </span>
            </div>
            <p className="text-xs text-slate-500">
              Backend availability is checked when an investigation runs.
            </p>
          </div>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 min-w-0">
        <header className="h-20 border-b border-slate-800/80 px-5 md:px-8 flex items-center justify-between bg-[#0c1220]/80">
          <div className="flex items-center gap-3">
            <button className="lg:hidden text-slate-400">
              <Menu size={22} />
            </button>

            <div>
              <h2 className="text-lg font-semibold text-white">
                {pageTitles[page]}
              </h2>
              <p className="text-xs text-slate-500">
                PhishLens X Security Investigation Platform
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button className="relative p-2 text-slate-400">
              <Bell size={19} />
            </button>

            <div className="h-9 w-9 rounded-full bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-sm font-semibold text-emerald-400">
              PX
            </div>
          </div>
        </header>

        <div className="p-5 md:p-8 max-w-[1500px] mx-auto">

          
      {/* Overview */}
        {page === "overview" && (
          <div className="space-y-8">

            {/* Dashboard heading */}
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="mb-2 text-xs font-semibold uppercase tracking-widest text-violet-400">
                  Security Operations
                </p>
                <h2 className="text-2xl font-bold text-white">
                  Security Overview
                </h2>
                <p className="mt-1 text-sm text-slate-400">
                  Monitor URL investigations and review security findings.
                </p>
              </div>

              <button
                onClick={() => setPage("investigation")}
                className="flex items-center justify-center gap-2 rounded-lg bg-violet-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-violet-500"
              >
                <Plus size={17} />
                New Investigation
              </button>
            </div>

            {/* Metrics */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">

              <div className="rounded-xl border border-slate-800 bg-[#101a2c] p-5">
                <div className="flex items-center justify-between">
                  <p className="text-sm text-slate-400">Total Investigations</p>
                  <History size={19} className="text-violet-400" />
                </div>
                <p className="mt-4 text-3xl font-semibold text-white tabular-nums">
                  {history.length}
                </p>
                <p className="mt-2 text-xs text-slate-500">
                  Saved investigation reports
                </p>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#101a2c] p-5">
                <div className="flex items-center justify-between">
                  <p className="text-sm text-slate-400">High / Critical</p>
                  <ShieldAlert size={19} className="text-red-400" />
                </div>
                <p className="mt-4 text-3xl font-semibold text-white tabular-nums">
                  {highRiskCount}
                </p>
                <p className="mt-2 text-xs text-slate-500">
                  Investigations with elevated severity
                </p>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#101a2c] p-5">
                <div className="flex items-center justify-between">
                  <p className="text-sm text-slate-400">Average Risk Score</p>
                  <ScanSearch size={19} className="text-amber-400" />
                </div>
                <p className="mt-4 text-3xl font-semibold text-white tabular-nums">
                  {history.length > 0 ? averageRiskScore : "N/A"}
                  {history.length > 0 && (
                    <span className="ml-1 text-sm font-normal text-slate-500">
                      /100
                    </span>
                  )}
                </p>
                <p className="mt-2 text-xs text-slate-500">
                  Across saved investigations
                </p>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#101a2c] p-5">
                <div className="flex items-center justify-between">
                  <p className="text-sm text-slate-400">Latest Severity</p>
                  <Shield size={19} className="text-violet-400" />
                </div>
                <div className="mt-4">
                  {latestInvestigation ? (
                    <span
                      className={`inline-flex rounded-lg border px-3 py-1.5 text-sm font-semibold ${getSeverityStyle(
                        latestInvestigation.severity
                      )}`}
                    >
                      {latestInvestigation.severity}
                    </span>
                  ) : (
                    <p className="text-2xl font-semibold text-slate-500">N/A</p>
                  )}
                </div>
                <p className="mt-3 text-xs text-slate-500">
                  Most recent investigation
                </p>
              </div>
            </div>

            {/* Main dashboard content */}
            <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">

              {/* Recent investigations */}
              <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#101a2c] xl:col-span-2">

                <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
                  <div>
                    <h3 className="font-semibold text-white">
                      Recent Investigations
                    </h3>
                    <p className="mt-1 text-xs text-slate-500">
                      Latest saved URL analysis reports
                    </p>
                  </div>

                  <button
                    onClick={() => setPage("history")}
                    className="text-xs font-medium text-violet-400 transition hover:text-violet-300"
                  >
                    View all
                  </button>
                </div>

                {history.length === 0 ? (
                  <div className="px-6 py-12 text-center">
                    <History
                      size={30}
                      className="mx-auto mb-3 text-slate-600"
                    />
                    <h4 className="font-medium text-slate-300">
                      No investigations yet
                    </h4>
                    <p className="mt-2 text-sm text-slate-500">
                      Your completed URL investigations will appear here.
                    </p>
                    <button
                      onClick={() => setPage("investigation")}
                      className="mt-5 text-sm font-medium text-violet-400 hover:text-violet-300"
                    >
                      Start your first investigation
                    </button>
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {history.slice(0, 5).map((entry) => (
                      <div
                        key={entry.id}
                        className="flex flex-col gap-3 px-5 py-4 transition hover:bg-violet-500/[0.03] sm:flex-row sm:items-center sm:justify-between"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <h4 className="break-all text-sm font-medium text-slate-200">
                              {entry.hostname}
                            </h4>

                            <span
                              className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${getSeverityStyle(
                                entry.severity
                              )}`}
                            >
                              {entry.severity}
                            </span>
                          </div>

                          <p className="mt-1 break-all text-xs text-slate-500">
                            {entry.url}
                          </p>

                          <p className="mt-2 text-xs text-slate-600">
                            {new Date(entry.analyzedAt).toLocaleString()}
                          </p>
                        </div>

                        <div className="flex items-center justify-between gap-4 sm:justify-end">
                          <div className="text-right">
                            <p className="text-[10px] uppercase tracking-wider text-slate-500">
                              Risk Score
                            </p>
                            <p className="mt-1 text-lg font-semibold text-white tabular-nums">
                              {entry.riskScore}
                              <span className="text-xs font-normal text-slate-500">
                                /100
                              </span>
                            </p>
                          </div>

                          <button
                            onClick={() => openHistoryEntry(entry)}
                            className="rounded-lg border border-violet-500/20 bg-violet-500/10 px-3 py-2 text-xs font-medium text-violet-300 transition hover:bg-violet-500/20"
                          >
                            Open Report
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Quick actions */}
              <div className="space-y-4">

                <div className="rounded-xl border border-violet-500/20 bg-gradient-to-br from-violet-500/10 to-[#101a2c] p-5">
                  <div className="mb-4 flex h-10 w-10 items-center justify-center rounded-xl border border-violet-500/20 bg-violet-500/10">
                    <ScanSearch size={21} className="text-violet-400" />
                  </div>

                  <h3 className="font-semibold text-white">
                    URL Investigation
                  </h3>

                  <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    Analyze suspicious URLs, inspect technical indicators and
                    generate investigation reports.
                  </p>

                  <button
                    onClick={() => setPage("investigation")}
                    className="mt-5 flex w-full items-center justify-center gap-2 rounded-lg bg-violet-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-violet-500"
                  >
                    <Plus size={16} />
                    Start Investigation
                  </button>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#101a2c] p-5">
                  <div className="flex items-center gap-2">
                    <ShieldCheck size={18} className="text-emerald-400" />
                    <h3 className="text-sm font-semibold text-slate-200">
                      Investigation Workflow
                    </h3>
                  </div>

                  <div className="mt-4 space-y-3">
                    {[
                      "Submit a URL for analysis",
                      "Review risk assessment",
                      "Inspect forensic evidence",
                      "Export the investigation report",
                    ].map((step, index) => (
                      <div key={step} className="flex items-start gap-3">
                        <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md border border-slate-700 bg-slate-800 text-[10px] font-semibold text-violet-300">
                          {index + 1}
                        </span>
                        <p className="text-xs leading-relaxed text-slate-400">
                          {step}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* Footer note */}
            <p className="text-xs text-slate-600">
              Metrics are calculated from investigation history stored in this browser.
            </p>
          </div>
        )}


          {/* Investigation */}
          {page === "investigation" && (
            <>
              <URLScanner onResult={handleResult} />

              {result && (
                <>
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mt-8 mb-2">
                    <h2 className="text-xl font-bold text-white">
                      Investigation Report
                    </h2>

                    <div className="flex items-center gap-3 flex-wrap">
                      <button
                        onClick={handleExportPDF}
                        className="flex items-center gap-2 rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-400 hover:bg-blue-500/20 px-3 py-2 text-sm"
                      >
                        <Download size={16} />
                        Export PDF
                      </button>

                      <button
                        onClick={exportJSON}
                        className="flex items-center gap-2 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 hover:bg-emerald-500/20 px-3 py-2 text-sm"
                      >
                        <Download size={16} />
                        Export JSON
                      </button>

                      <button
                        onClick={() => setResult(null)}
                        className="text-xs text-slate-400 hover:text-white"
                      >
                        Clear report
                      </button>
                    </div>
                  </div>

                  <InvestigationSummary result={result} />
                  <ForensicDetails result={result} />
                </>
              )}
            </>
          )}

          {/* Investigation History */}
          {page === "history" && (
            <div>
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-6">
                <div>
                  <h2 className="text-2xl font-bold text-white">
                    Investigation History
                  </h2>
                  <p className="text-sm text-slate-500 mt-1">
                    Review and reopen your previous URL investigations.
                  </p>
                </div>

                {history.length > 0 && (
                  <button
                    onClick={clearHistory}
                    className="flex items-center justify-center gap-2 rounded-lg border border-red-500/20 text-red-400 hover:bg-red-500/10 px-4 py-2.5 text-sm"
                  >
                    <Trash2 size={16} />
                    Clear History
                  </button>
                )}
              </div>

              <div className="flex flex-col md:flex-row gap-3 mb-6">
                <div className="relative flex-1">
                  <Search
                    size={18}
                    className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
                  />
                  <input
                    type="text"
                    value={historySearch}
                    onChange={(event) =>
                      setHistorySearch(event.target.value)
                    }
                    placeholder="Search by URL or domain..."
                    className="w-full bg-[#0f1727] border border-slate-800 rounded-lg pl-10 pr-4 py-3 text-sm text-white placeholder:text-slate-500 outline-none focus:border-emerald-500/50"
                  />
                </div>

                <select
                  value={severityFilter}
                  onChange={(event) =>
                    setSeverityFilter(event.target.value)
                  }
                  className="bg-[#0f1727] border border-slate-800 rounded-lg px-4 py-3 text-sm text-slate-300 outline-none focus:border-emerald-500/50"
                >
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="informational">Informational</option>
                </select>
              </div>

              {history.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-[#0f1727] p-10 text-center">
                  <History
                    size={36}
                    className="mx-auto text-slate-500 mb-4"
                  />
                  <h3 className="text-white font-semibold">
                    No investigations yet
                  </h3>
                  <p className="text-sm text-slate-500 mt-2">
                    Completed investigations will appear here automatically.
                  </p>
                  <button
                    onClick={() => setPage("investigation")}
                    className="mt-5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-sm px-5 py-3"
                  >
                    Start an Investigation
                  </button>
                </div>
              ) : filteredHistory.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-[#0f1727] p-8 text-center">
                  <Search
                    size={30}
                    className="mx-auto text-slate-500 mb-3"
                  />
                  <p className="text-white font-medium">
                    No matching investigations
                  </p>
                  <p className="text-sm text-slate-500 mt-2">
                    Try another search term or severity filter.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredHistory.map((entry) => (
                    <div
                      key={entry.id}
                      className="rounded-xl border border-slate-800 bg-[#0f1727] p-5 hover:border-slate-700 transition"
                    >
                      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-3 mb-2">
                            <h3 className="font-semibold text-white break-all">
                              {entry.hostname}
                            </h3>

                            <span
                              className={`text-xs font-semibold px-2.5 py-1 rounded-md border ${getSeverityStyle(entry.severity)}`}
                            >
                              {entry.severity}
                            </span>
                          </div>

                          <p className="text-sm text-slate-400 break-all">
                            {entry.url}
                          </p>

                          <p className="text-xs text-slate-500 mt-3">
                            {new Date(entry.analyzedAt).toLocaleString()}
                          </p>
                        </div>

                        <div className="flex items-center justify-between lg:justify-end gap-5">
                          <div className="text-left lg:text-right">
                            <p className="text-xs text-slate-500">
                              Risk Score
                            </p>
                            <p className="text-2xl font-bold text-white">
                              {entry.riskScore}
                              <span className="text-xs text-slate-500 font-normal">
                                /100
                              </span>
                            </p>
                          </div>

                          <button
                            onClick={() => openHistoryEntry(entry)}
                            title="Open investigation report"
                            className="flex items-center gap-2 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 hover:bg-emerald-500/20 px-3 py-2.5 text-sm"
                          >
                            <ExternalLink size={15} />
                            Open Report
                          </button>

                          <button
                            onClick={() => deleteHistoryEntry(entry.id)}
                            title="Delete investigation"
                            className="p-2.5 rounded-lg text-slate-500 hover:text-red-400 hover:bg-red-500/10"
                          >
                            <Trash2 size={17} />
                          </button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <p className="text-xs text-slate-600 mt-5">
                Showing {filteredHistory.length} of {history.length} saved
                investigations. History is stored locally in this browser.
              </p>
            </div>
          )}

          {/* Threat intelligence */}
          {page === "intelligence" && (
            <div className="rounded-xl border border-slate-800 bg-[#0f1727] p-8 text-center">
              <ShieldAlert
                size={32}
                className="mx-auto text-slate-500 mb-4"
              />
              <h3 className="text-white font-semibold">
                Threat Intelligence
              </h3>
              <p className="text-sm text-slate-500 mt-2">
                Threat intelligence details will be available through
                individual investigation reports.
              </p>
            </div>
          )}

          {/* Settings */}
          {page === "settings" && (
            <div className="rounded-xl border border-slate-800 bg-[#0f1727] p-8 text-center">
              <Settings
                size={32}
                className="mx-auto text-slate-500 mb-4"
              />
              <h3 className="text-white font-semibold">Settings</h3>
              <p className="text-sm text-slate-500 mt-2">
                Application settings will be implemented in a later phase.
              </p>
            </div>
          )}

          <footer className="flex justify-between text-xs text-slate-600 mt-10">
            <span>PhishLens X · URL Intelligence Platform</span>
            <span>Development build</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;
