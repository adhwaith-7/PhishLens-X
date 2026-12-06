
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Activity,
  XCircle,
  Info,
  ChevronRight,
} from "lucide-react";

import type { InvestigationResult } from "../services/api";

interface Props {
  result: InvestigationResult;
}

type DataObject = Record<string, unknown>;

function asObject(value: unknown): DataObject | null {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as DataObject;
  }
  return null;
}

function getText(value: unknown): string {
  if (typeof value === "string" || typeof value === "number") {
    return String(value);
  }
  return "";
}

function getItemTitle(item: unknown): string {
  if (typeof item === "string") return item;

  const object = asObject(item);
  if (!object) return "Investigation indicator";

  return (
    getText(object.indicator) ||
    getText(object.title) ||
    getText(object.name) ||
    getText(object.label) ||
    getText(object.type) ||
    "Investigation indicator"
  );
}

function getItemDescription(item: unknown): string {
  const object = asObject(item);
  if (!object) return "";

  return (
    getText(object.reason) ||
    getText(object.description) ||
    getText(object.message) ||
    getText(object.details) ||
    ""
  );
}

function getItemSeverity(item: unknown): string {
  const object = asObject(item);
  if (!object) return "unknown";

  return (
    getText(object.type) ||
    getText(object.severity) ||
    getText(object.level) ||
    getText(object.priority) ||
    "unknown"
  ).toLowerCase();
}

function getSeverityRank(item: unknown): number {
  const severity = getItemSeverity(item);

  if (severity === "critical") return 5;
  if (severity === "high") return 4;
  if (severity === "warning" || severity === "medium") return 3;
  if (severity === "low") return 2;
  if (severity === "info" || severity === "informational") return 1;

  return 0;
}

export default function InvestigationSummary({ result }: Props) {
  const risk = result.risk_assessment;
  const coverage = result.analysis_coverage;

  const score = Math.min(100, Math.max(0, Number(risk.risk_score) || 0));
  const severity = (risk.severity || "Informational").toLowerCase();

  const isCritical = severity === "critical";
  const isHigh = severity === "high";
  const isMedium = severity === "medium";
  const isLow = severity === "low";

  const severityStyle =
    isCritical || isHigh
      ? {
          text: "text-red-400",
          bg: "bg-red-500/10",
          border: "border-red-500/30",
          ring: "#ef4444",
          label: "Elevated threat detected",
        }
      : isMedium
      ? {
          text: "text-amber-400",
          bg: "bg-amber-500/10",
          border: "border-amber-500/30",
          ring: "#f59e0b",
          label: "Suspicious characteristics detected",
        }
      : isLow
      ? {
          text: "text-yellow-400",
          bg: "bg-yellow-500/10",
          border: "border-yellow-500/30",
          ring: "#eab308",
          label: "Limited risk indicators detected",
        }
      : {
          text: "text-emerald-400",
          bg: "bg-emerald-500/10",
          border: "border-emerald-500/30",
          ring: "#10b981",
          label: "No configured risk indicators detected",
        };

  const RiskIcon =
    isCritical || isHigh
      ? ShieldAlert
      : isMedium
      ? AlertTriangle
      : ShieldCheck;

  const sortedFindings = [...(result.key_findings || [])].sort(
    (a, b) => getSeverityRank(b) - getSeverityRank(a)
  );

  const completed = coverage.completed_count || 0;
  const partial = coverage.partial_count || 0;
  const blocked = coverage.blocked_count || 0;
  const failed = coverage.failed_count || 0;
  const skipped = coverage.skipped_count || 0;
  const total = coverage.total_count || 0;

  const progress = total > 0 ? Math.min(100, (completed / total) * 100) : 0;

  const coverageSegments = [
    { count: completed, color: "bg-emerald-400" },
    { count: partial, color: "bg-amber-400" },
    { count: blocked, color: "bg-violet-400" },
    { count: failed, color: "bg-red-400" },
    { count: skipped, color: "bg-slate-600" },
  ];

  return (
    <section className="space-y-5 mt-6">

      {/* Investigation header */}
      <div className="relative overflow-hidden rounded-2xl border border-slate-800 bg-[#101a2c] p-6">
        <div className="absolute left-0 top-0 h-full w-1 bg-violet-500" />

        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-slate-500">
              <Activity size={14} className="text-violet-400" />
              Investigation report
            </div>

            <h2 className="mt-3 break-all text-2xl font-semibold tracking-tight text-white">
              {result.hostname}
            </h2>

            <p className="mt-2 break-all text-sm text-slate-400">
              {result.analyzed_url}
            </p>
          </div>

          <div className="flex shrink-0 items-center gap-2 self-start rounded-lg border border-emerald-500/20 bg-emerald-500/10 px-3 py-2 sm:self-center">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span className="text-xs font-medium text-emerald-400">
              {result.status}
            </span>
          </div>
        </div>
      </div>

      {/* Risk assessment and coverage */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">

        {/* Risk assessment */}
        <div className="lg:col-span-3 overflow-hidden rounded-2xl border border-slate-800 bg-[#101a2c] p-6">
          <div className="flex items-center justify-between gap-3 mb-6">
            <div className="flex items-center gap-2">
              <RiskIcon className={severityStyle.text} size={20} />
              <h3 className="font-semibold text-white">
                Risk Assessment
              </h3>
            </div>

            <span className="text-xs text-slate-500">
              Overall risk score
            </span>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-7">
            <div
              className="h-40 w-40 rounded-full flex items-center justify-center shrink-0 shadow-lg"
              style={{
                background: `conic-gradient(${severityStyle.ring} ${score * 3.6}deg, #263244 0deg)`,
              }}
            >
              <div className="h-[128px] w-[128px] rounded-full bg-[#101a2c] flex flex-col items-center justify-center">
                <span className="text-4xl font-bold text-white tabular-nums">
                  {score}
                </span>
                <span className="text-xs text-slate-500 mt-1">
                  OUT OF 100
                </span>
              </div>
            </div>

            <div className="flex-1 text-center sm:text-left">
              <span
                className={`inline-flex items-center border rounded-lg px-3 py-1.5 text-sm font-semibold uppercase tracking-wide ${severityStyle.text} ${severityStyle.bg} ${severityStyle.border}`}
              >
                {risk.severity}
              </span>

              <p className={`text-sm font-medium mt-3 ${severityStyle.text}`}>
                {severityStyle.label}
              </p>

              <p className="text-sm text-slate-400 mt-2 leading-relaxed">
                {risk.assessment}
              </p>

              <div className="flex items-center justify-center sm:justify-start gap-2 mt-4 text-xs text-slate-500">
                <AlertTriangle size={14} />
                {risk.evidence_count} risk indicators reported
              </div>
            </div>
          </div>

          <div className="mt-7">
            <div className="h-2 rounded-full overflow-hidden flex bg-slate-800">
              <div className="w-1/4 bg-emerald-500" />
              <div className="w-1/4 bg-yellow-500" />
              <div className="w-1/4 bg-amber-500" />
              <div className="w-1/4 bg-red-500" />
            </div>

            <div className="flex justify-between mt-2 text-[10px] text-slate-500">
              <span>Low</span>
              <span>Moderate</span>
              <span>High</span>
              <span>Critical</span>
            </div>
          </div>
        </div>

        {/* Analysis coverage */}
        <div className="lg:col-span-2 rounded-2xl border border-slate-800 bg-[#101a2c] p-6">
          <div className="flex items-center gap-2 mb-5">
            <Activity size={19} className="text-violet-400" />
            <h3 className="font-semibold text-white">
              Analysis Coverage
            </h3>
          </div>

          <div className="flex items-end gap-2">
            <p className="text-4xl font-bold text-white tabular-nums">
              {completed}
            </p>
            <p className="text-sm text-slate-500 mb-1">
              / {total} modules completed
            </p>
          </div>

          <div className="h-2 rounded-full bg-slate-800 overflow-hidden mt-5 flex">
            {coverageSegments.map((segment, index) => (
              <div
                key={index}
                className={`${segment.color} h-full`}
                style={{
                  width: total > 0 ? `${(segment.count / total) * 100}%` : "0%",
                }}
              />
            ))}
          </div>

          <div className="grid grid-cols-2 gap-x-5 gap-y-5 mt-6">
          <div>
            <p className="text-xl font-semibold text-emerald-400">{completed}</p>
            <p className="text-xs text-slate-500">Completed</p>
          </div>

          <div>
            <p className="text-xl font-semibold text-amber-400">{partial}</p>
            <p className="text-xs text-slate-500">Partial</p>
          </div>

          <div>
            <p className="text-xl font-semibold text-violet-400">{blocked}</p>
            <p className="text-xs text-slate-500">Blocked</p>
          </div>

          <div>
            <p className="text-xl font-semibold text-red-400">{failed}</p>
            <p className="text-xs text-slate-500">Failed</p>
          </div>

          <div>
            <p className="text-xl font-semibold text-slate-400">{skipped}</p>
            <p className="text-xs text-slate-500">Skipped</p>
          </div>
        </div>

          <p className="text-xs text-slate-500 mt-5">
            {Math.round(progress)}% of all analysis modules completed.
          </p>
        </div>
      </div>

      {/* Risk evidence */}
      <div className="rounded-2xl border border-slate-800 bg-[#101a2c] p-6 shadow-sm shadow-black/10">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h3 className="font-semibold text-white">
              Risk Evidence
            </h3>
            <p className="text-xs text-slate-500 mt-1">
              Indicators contributing to the risk assessment
            </p>
          </div>

          <span className="text-xs bg-slate-800 text-slate-400 px-2.5 py-1 rounded-md">
            {risk.evidence.length} indicators
          </span>
        </div>

        {risk.evidence.length === 0 ? (
          <div className="flex items-center gap-3 text-sm text-slate-400 p-4 rounded-lg bg-slate-800/30">
            <CheckCircle2 size={19} className="text-emerald-400 shrink-0" />
            No configured high-risk indicators were reported.
          </div>
        ) : (
          <div className="space-y-3">
            {risk.evidence.map((item, index) => {
              const object = asObject(item);

              return (
                <div
                  key={index}
                  className="flex items-start gap-3 p-4 rounded-lg bg-slate-800/30 border border-slate-700/50"
                >
                  <AlertTriangle
                    size={17}
                    className="text-amber-400 mt-0.5 shrink-0"
                  />

                  <div className="flex-1 min-w-0">
                    <p className="text-sm text-slate-200 font-medium break-words">
                      {getText(object?.indicator) || getItemTitle(item)}
                    </p>

                    <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                      {getText(object?.reason) || getItemDescription(item)}
                    </p>

                    {object?.points !== undefined && (
                      <span className="inline-block text-[10px] text-amber-300 bg-amber-500/10 px-2 py-1 rounded mt-2">
                        Risk contribution: +{String(object.points)}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Key findings */}
      <div className="rounded-2xl border border-slate-800 bg-[#101a2c] p-6 shadow-sm shadow-black/10">
        <div className="mb-5">
          <h3 className="font-semibold text-white">
            Key Findings
          </h3>
          <p className="text-xs text-slate-500 mt-1">
            Important observations, prioritised by severity
          </p>
        </div>

        {sortedFindings.length === 0 ? (
          <div className="flex items-center gap-3 text-sm text-slate-400">
            <Info size={18} />
            No key findings were reported.
          </div>
        ) : (
          <div className="space-y-3">
            {sortedFindings.map((finding, index) => {
              const object = asObject(finding);
              const title = getText(object?.indicator) || getItemTitle(finding);
              const description =
                getText(object?.description) || getItemDescription(finding);
              const itemSeverity = getItemSeverity(finding);

              const isCriticalFinding =
                itemSeverity === "critical" || itemSeverity === "high";

              const isWarning =
                itemSeverity === "warning" || itemSeverity === "medium";

              const findingStyle = isCriticalFinding
                ? "border-red-500/30 bg-red-500/5"
                : isWarning
                ? "border-amber-500/30 bg-amber-500/5"
                : "border-slate-700/50 bg-slate-800/30";

              const FindingIcon = isCriticalFinding
                ? ShieldAlert
                : isWarning
                ? AlertTriangle
                : Info;

              const badgeStyle = isCriticalFinding
                ? "text-red-400 bg-red-500/10"
                : isWarning
                ? "text-amber-400 bg-amber-500/10"
                : "text-slate-400 bg-slate-700/50";

              return (
                <div
                  key={index}
                  className={`flex items-start gap-3 p-4 rounded-lg border ${findingStyle}`}
                >
                  <FindingIcon
                    size={18}
                    className={isCriticalFinding ? "text-red-400" : isWarning ? "text-amber-400" : "text-slate-400"}
                  />

                  <div className="flex-1 min-w-0">
                    <p className="text-sm text-slate-200 font-medium break-words">
                      {title}
                    </p>

                    {description && (
                      <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                        {description}
                      </p>
                    )}
                  </div>

                  {itemSeverity !== "unknown" && (
                    <span className={`text-[10px] uppercase font-semibold px-2 py-1 rounded shrink-0 ${badgeStyle}`}>
                      {itemSeverity}
                    </span>
                  )}

                  <ChevronRight size={16} className="text-slate-600 shrink-0 mt-1" />
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Recommendations */}
      <div className="rounded-2xl border border-slate-800 bg-[#101a2c] p-6 shadow-sm shadow-black/10">
        <div className="flex items-center gap-2 mb-5">
          <CheckCircle2 size={19} className="text-emerald-400" />
          <h3 className="font-semibold text-white">
            Recommendations
          </h3>
        </div>

        {result.recommendations.length === 0 ? (
          <p className="text-sm text-slate-500">
            No recommendations were generated.
          </p>
        ) : (
          <div className="space-y-3">
            {result.recommendations.map((recommendation, index) => (
              <div
                key={index}
                className="flex items-start gap-3 text-sm text-slate-300"
              >
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-violet-500/20 bg-violet-500/10 text-xs font-semibold text-violet-400">
                  {index + 1}
                </span>
                <p className="leading-relaxed pt-0.5">{recommendation}</p>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Incomplete analysis warning */}
      {(skipped > 0 || failed > 0 || partial > 0) && (
        <div className="rounded-xl border border-amber-500/20 bg-amber-500/5 p-4">
          <div className="flex gap-3">
            {failed > 0 ? (
              <XCircle size={19} className="text-red-400 shrink-0" />
            ) : (
              <Clock size={19} className="text-amber-400 shrink-0" />
            )}

            <div className="min-w-0">
              <p className="text-sm font-medium text-amber-400">
                Investigation was not fully completed
              </p>

              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                This report is based only on the modules that successfully ran.
                A low risk score does not guarantee that a URL is safe.
              </p>

              {coverage.details.partial.length > 0 && (
                <p className="text-xs text-slate-500 mt-2 break-words">
                  Partial: {coverage.details.partial.join(", ")}
                </p>
              )}

              {coverage.details.failed.length > 0 && (
                <p className="text-xs text-red-400 mt-2 break-words">
                  Failed: {coverage.details.failed.join(", ")}
                </p>
              )}

              {coverage.details.skipped.length > 0 && (
                <p className="text-xs text-slate-500 mt-2 break-words">
                  Skipped: {coverage.details.skipped.join(", ")}
                </p>
              )}
            </div>
          </div>
        </div>
      )}

    </section>
  );
}
