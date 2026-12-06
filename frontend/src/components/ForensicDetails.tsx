
import { useState } from "react";
import type { ReactNode } from "react";

import {
  Globe,
  Globe2,
  Fingerprint,
  Network,
  Server,
  Building2,
  Database,
  ExternalLink,
  ChevronDown,
  Copy,
  Check,
  Route,
  ArrowDown,
  CircleCheck,
  CircleX,
  Clock,
} from "lucide-react";

import { ShieldAlert, CheckCircle2 } from "lucide-react";

import type { InvestigationResult } from "../services/api";

interface Props {
  result: InvestigationResult;
}

const tabs = [
  { id: "url", label: "URL Analysis", icon: Globe },
  { id: "redirects", label: "Redirects", icon: Route },
  { id: "unicode", label: "Unicode", icon: Fingerprint },
  { id: "brand", label: "Brand Detection", icon: ShieldAlert },
  { id: "dns", label: "DNS", icon: Network },
  { id: "ip", label: "IP & ASN", icon: Server },
  { id: "domain", label: "Registration", icon: Building2 },
  { id: "external", label: "Threat Intel", icon: Database },
] as const;

type TabId = (typeof tabs)[number]["id"];



function DataRow({
  label,
  value,
}: {
  label: string;
  value: unknown;
}) {
  const unavailable =
    value === null || value === undefined || value === "";

  return (
    <div className="group flex flex-col gap-2 border-b border-slate-800/80 py-3 last:border-0 sm:flex-row sm:items-start sm:justify-between sm:gap-6">
      <span className="shrink-0 text-xs font-medium text-slate-500">
        {label}
      </span>

      <span
        className={`min-w-0 break-all text-sm leading-relaxed sm:max-w-[65%] sm:text-right ${
          unavailable
            ? "text-slate-600 italic"
            : "text-slate-200"
        }`}
      >
        {unavailable ? "Not available" : String(value)}
      </span>
    </div>
  );
}



function Section({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  const [isOpen, setIsOpen] = useState(true);

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#101a2c]">
      <button
        type="button"
        onClick={() => setIsOpen((previous) => !previous)}
        aria-expanded={isOpen}
        className="flex w-full items-center justify-between gap-4 p-5 text-left transition hover:bg-violet-500/[0.04]"
      >
        <h3 className="font-semibold text-white">{title}</h3>

        <ChevronDown
          size={18}
          className={`text-slate-400 shrink-0 transition-transform duration-200 ${
            isOpen ? "rotate-180" : ""
          }`}
        />
      </button>

      {isOpen && (
        <div className="px-5 pb-5">
          {children}
        </div>
      )}
    </div>
  );
}

function RecordList({ records }: { records: unknown[] }) {
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  if (!records.length) {
    return (
      <p className="text-sm text-slate-500 py-2">
        No records found.
      </p>
    );
  }

  async function copyRecord(text: string, index: number) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedIndex(index);

      setTimeout(() => {
        setCopiedIndex(null);
      }, 1500);
    } catch {
      console.error("Unable to copy record to clipboard.");
    }
  }

  return (
    <div className="space-y-2">
      {records.map((record, index) => {
        const text =
          typeof record === "string"
            ? record
            : JSON.stringify(record, null, 2);

        const copied = copiedIndex === index;

        return (
          <div
            key={index}
            className="group flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-[#0b1322] px-4 py-3 transition hover:border-violet-500/30 hover:bg-violet-500/[0.03]"
          >
            <p className="min-w-0 flex-1 break-all whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-300">
              {text}
            </p>

            <button
              type="button"
              onClick={() => copyRecord(text, index)}
              title={copied ? "Copied" : "Copy record"}
              aria-label={copied ? "Copied record" : "Copy record"}
              className="shrink-0 rounded-lg border border-transparent p-2 text-slate-500 transition hover:border-violet-500/20 hover:bg-violet-500/10 hover:text-violet-400"
            >
              {copied ? (
                <Check size={15} className="text-emerald-400" />
              ) : (
                <Copy size={15} />
              )}
            </button>
          </div>
        );
      })}
    </div>
  );
}

function RedirectDetails({ result }: Props) {
  const redirect = result.redirect_analysis;

  if (!redirect) {
    return (
      <Section title="Redirect Analysis">
        <p className="text-sm text-slate-500">
          Redirect analysis data is not available in this report.
        </p>
      </Section>
    );
  }

  const chain = redirect.redirect_chain ?? [];
  const successful = redirect.status === "success";

  return (
    <div className="space-y-4">
      <Section title="Redirect Overview">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
          <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-5 transition hover:border-violet-500/30">
            <p className="text-xs text-slate-500 mb-2">
              Redirects followed
            </p>
            <p className="text-2xl font-bold text-white tabular-nums">
              {redirect.redirect_count ?? chain.length - 1}
            </p>
          </div>

          <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-5 transition hover:border-violet-500/30">
            <p className="text-xs text-slate-500 mb-2">
              Analysis status
            </p>
            <div className="mt-1 flex items-center gap-2">
              {successful ? (
                <CircleCheck size={17} className="text-emerald-400" />
              ) : redirect.status === "blocked" ? (
                <ShieldAlert size={17} className="text-violet-400" />
              ) : (
                <CircleX size={17} className="text-red-400" />
              )}

              <span
                className={`text-sm font-semibold ${
                  successful
                    ? "text-emerald-400"
                    : redirect.status === "blocked"
                      ? "text-violet-400"
                      : "text-red-400"
                }`}
              >
                {redirect.status ?? "Unknown"}
              </span>
            </div>
          </div>

          <div className="rounded-lg bg-slate-800/50 border border-slate-700/60 p-4">
            <p className="text-xs text-slate-500 mb-2">
              Chain entries
            </p>
            <p className="text-2xl font-bold text-white tabular-nums">
              {chain.length}
            </p>
          </div>
        </div>

        <DataRow
          label="Original URL"
          value={redirect.original_url}
        />

        <DataRow
          label="Final destination"
          value={redirect.final_url}
        />

        {redirect.error && (
          <div className={`mt-5 rounded-xl border p-4 ${
            redirect.status === "blocked"
              ? "border-violet-500/25 bg-violet-500/[0.07]"
              : "border-red-500/25 bg-red-500/[0.07]"
          }`}>
            <div className="flex items-start gap-3">
              <ShieldAlert
                size={19}
                className={`mt-0.5 shrink-0 ${
                  redirect.status === "blocked"
                    ? "text-violet-400"
                    : "text-red-400"
                }`}
              />

              <div className="min-w-0">
                <p className={`text-sm font-semibold ${
                  redirect.status === "blocked"
                    ? "text-violet-300"
                    : "text-red-300"
                }`}>
                  {redirect.status === "blocked"
                    ? "Request blocked by security validation"
                    : "Redirect analysis error"}
                </p>

                <p className="mt-1 break-all text-xs leading-relaxed text-slate-400">
                  {redirect.error}
                </p>
              </div>
            </div>
          </div>
        )}
      </Section>


      <Section title="Redirect Chain">
        {chain.length > 0 ? (
          <div className="relative space-y-0">
            {chain.map((hop, index) => {
              const isLast = index === chain.length - 1;
              const statusCode = hop.status_code;

              const statusStyle =
                statusCode >= 200 && statusCode < 300
                  ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                  : statusCode >= 300 && statusCode < 400
                    ? "border-sky-500/20 bg-sky-500/10 text-sky-400"
                    : statusCode >= 400
                      ? "border-red-500/20 bg-red-500/10 text-red-400"
                      : "border-slate-700 bg-slate-800/50 text-slate-400";

              return (
                <div key={`${hop.url}-${index}`} className="relative">
                  <div className="rounded-xl border border-slate-700/70 bg-[#0b1322] p-4 transition hover:border-violet-500/30">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex items-center gap-3">
                        <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-violet-500/20 bg-violet-500/10 text-sm font-bold text-violet-300">
                          {String(index + 1).padStart(2, "0")}
                        </span>

                        <div>
                          <p className="text-sm font-semibold text-slate-200">
                            {index === 0
                              ? "Original URL"
                              : isLast
                                ? "Final destination"
                                : `Redirect hop ${index}`}
                          </p>

                          <p className="mt-0.5 text-xs text-slate-500">
                            {isLast ? "Last recorded endpoint" : "Recorded endpoint"}
                          </p>
                        </div>
                      </div>

                      <span className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${statusStyle}`}>
                        HTTP {statusCode ?? "Unknown"}
                      </span>
                    </div>

                    <div className="mt-4 rounded-lg border border-slate-800 bg-[#080f1d] p-3">
                      <p className="break-all font-mono text-xs leading-relaxed text-slate-300">
                        {hop.url}
                      </p>
                    </div>

                    <div className="mt-3 border-t border-slate-800 pt-2">
                      <DataRow
                        label="Resolved IP"
                        value={hop.resolved_ip}
                      />
                    </div>
                  </div>

                  {!isLast && (
                    <div className="flex h-10 items-center pl-4">
                      <div className="flex h-full flex-col items-center">
                        <div className="h-5 w-px bg-violet-500/40" />
                        <ArrowDown
                          size={15}
                          className="text-violet-400"
                        />
                      </div>
                      <span className="ml-3 text-xs text-slate-600">
                        Next redirect
                      </span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-700 bg-[#0b1322] px-5 py-8 text-center">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-violet-500/20 bg-violet-500/10">
              <ArrowDown
                size={20}
                className="text-violet-400"
              />
            </div>

            <h3 className="mt-4 text-sm font-semibold text-slate-200">
              {redirect.status === "blocked"
                ? "Redirect analysis was blocked"
                : "No redirect chain available"}
            </h3>

            <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-slate-500">
              {redirect.status === "blocked"
                ? "The request was stopped by security validation before a network connection was made. No redirect hops were recorded."
                : "No redirect chain entries were returned by the analysis module. This may mean that no redirects were detected."}
            </p>

            {redirect.status === "blocked" && (
              <span className="mt-4 inline-flex items-center gap-2 rounded-lg border border-violet-500/20 bg-violet-500/10 px-3 py-2 text-xs font-medium text-violet-300">
                <ShieldAlert size={14} />
                Blocked by security validation
              </span>
            )}
          </div>
        )}
      </Section>


      <p className="text-xs text-slate-500 flex items-center gap-2">
        <Clock size={14} />
        Redirect analysis records the HTTP response and destination at each hop.
        A redirect alone does not indicate malicious activity.
      </p>
    </div>
  );
}

export default function ForensicDetails({ result }: Props) {
  const [activeTab, setActiveTab] = useState<TabId>("url");

  const url = result.url_analysis;
  const unicode = result.unicode_analysis;
  const brand = result.brand_impersonation;
  const dns = result.dns_analysis;
  const ips = result.ip_analysis ?? [];
  const asns = result.asn_analysis ?? [];
  const registration = result.domain_registration;
  const external = result.external_intelligence;

  return (
    <section className="mt-6">
      <div className="mb-5 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="mb-2 flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-violet-400" />
            <span className="text-xs font-semibold uppercase tracking-widest text-violet-400">
              Technical investigation
            </span>
          </div>

          <h2 className="text-xl font-bold text-white">
            Forensic Intelligence
          </h2>

          <p className="mt-1 text-sm text-slate-400">
            Detailed evidence collected across analysis modules.
          </p>
        </div>

        <span className="text-xs text-slate-500">
          8 analysis modules
        </span>
      </div>

      {/* Tab navigation */}
      <div className="mb-5 overflow-x-auto rounded-xl border border-slate-800 bg-[#0b1322] p-2">
        <div className="flex min-w-max gap-1">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;

          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`shrink-0 flex items-center gap-2 rounded-lg px-4 py-2.5 text-xs font-medium border transition ${
                active
                    ? "bg-violet-500/15 border-violet-500/30 text-violet-300 shadow-sm shadow-violet-950/20"
                    : "border-transparent bg-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
              }`}
            >
              <Icon size={15} />
              {tab.label}
            </button>
          );
        })}
        </div>
      </div>

      <div className="space-y-4">

        {/* URL ANALYSIS */}
        {activeTab === "url" && (url ? (
          <>
            <Section title="URL Structure">
              <DataRow label="Original URL" value={url.original_url} />
              <DataRow label="Scheme" value={url.scheme} />
              <DataRow label="Hostname" value={url.hostname} />
              <DataRow label="Port" value={url.port} />
              <DataRow label="Path" value={url.path} />
              <DataRow label="Query" value={url.query} />
              <DataRow label="Fragment" value={url.fragment} />
              <DataRow label="URL Length" value={url.url_length} />
              <DataRow label="Hostname Length" value={url.hostname_length} />
              <DataRow label="HTTPS" value={url.uses_https ? "Yes" : "No"} />
              <DataRow
                label="IP Address URL"
                value={url.is_ip_address ? "Yes" : "No"}
              />
            </Section>

            <Section title="Suspicious URL Characteristics">
              {(
                [
                  ["Suspicious keywords", url.suspicious_keywords],
                  ["Contains @ symbol", url.has_at_symbol],
                  ["Encoded characters", url.has_encoded_characters],
                  ["Double slash in path", url.has_double_slash_path],
                ] as [string, unknown][]
              ).map(([label, value]) => (
                <DataRow
                  key={label}
                  label={label}
                  value={
                    Array.isArray(value)
                      ? value.join(", ") || "None"
                      : value
                        ? "Yes"
                        : "No"
                  }
                />
              ))}
            </Section>
          </>
        ) : (
          <p className="text-sm text-slate-500">URL analysis data is not available.</p>
        ))}

        {/* REDIRECT ANALYSIS */}
        {activeTab === "redirects" && (
          <RedirectDetails result={result} />
        )}


        {/* UNICODE ANALYSIS */}
        {activeTab === "unicode" && unicode && (
          <>
            <Section title="Internationalized Domain Analysis">
              <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-slate-700/70 bg-[#0b1322] p-4">
                  <p className="text-xs font-medium text-slate-500">
                    Unicode detected
                  </p>
                  <p className={`mt-2 text-lg font-bold ${
                    unicode.contains_unicode
                      ? "text-amber-400"
                      : "text-emerald-400"
                  }`}>
                    {unicode.contains_unicode ? "Yes" : "No"}
                  </p>
                </div>

                <div className="rounded-xl border border-slate-700/70 bg-[#0b1322] p-4">
                  <p className="text-xs font-medium text-slate-500">
                    Mixed scripts detected
                  </p>
                  <p className={`mt-2 text-lg font-bold ${
                    unicode.mixed_scripts
                      ? "text-amber-400"
                      : "text-emerald-400"
                  }`}>
                    {unicode.mixed_scripts ? "Yes" : "No"}
                  </p>
                </div>
              </div>

              <DataRow
                label="Original domain"
                value={unicode.original_domain}
              />
              <DataRow
                label="Unicode domain"
                value={unicode.unicode_domain}
              />
              <DataRow
                label="ASCII / Punycode"
                value={unicode.ascii_punycode}
              />
              <DataRow
                label="Scripts detected"
                value={unicode.scripts_detected?.join(", ")}
              />
            </Section>

            <Section title="Confusable Characters">
              <p className="mb-4 text-xs leading-relaxed text-slate-500">
                Characters that may visually resemble other characters and
                could be used to imitate legitimate domains.
              </p>

              <RecordList
                records={unicode.confusable_characters ?? []}
              />
            </Section>

            <Section title="Character Analysis">
              {(unicode.character_analysis ?? []).length > 0 ? (
                <div className="overflow-x-auto rounded-xl border border-slate-800">
                  <table className="w-full min-w-[580px] text-left text-xs">
                    <thead className="bg-[#0b1322] text-[11px] uppercase tracking-wider text-slate-500">
                      <tr>
                        <th className="px-4 py-3">Character</th>
                        <th className="px-4 py-3">Unicode</th>
                        <th className="px-4 py-3">Character name</th>
                        <th className="px-4 py-3">Script</th>
                      </tr>
                    </thead>

                    <tbody>
                      {(unicode.character_analysis ?? []).map(
                        (item: any, index: number) => (
                          <tr
                            key={index}
                            className="border-t border-slate-800 transition hover:bg-violet-500/[0.04]"
                          >
                            <td className="px-4 py-3 font-mono text-base font-semibold text-white">
                              {item.character}
                            </td>

                            <td className="px-4 py-3 font-mono text-violet-400">
                              {item.unicode}
                            </td>

                            <td className="px-4 py-3 text-slate-300">
                              {item.name}
                            </td>

                            <td className="px-4 py-3 text-slate-400">
                              {item.script}
                            </td>
                          </tr>
                        )
                      )}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-slate-700 bg-[#0b1322] px-5 py-7 text-center">
                  <p className="text-sm font-medium text-slate-300">
                    No character-level anomalies recorded
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    The analysis did not return individual character records.
                  </p>
                </div>
              )}
            </Section>
          </>
        )}


        {/* BRAND DETECTION */}
        {activeTab === "brand" && (
          brand ? (
            <div className="space-y-4">
              <Section title="Brand Impersonation Analysis">
                <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-5 transition hover:border-violet-500/30">
                    <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
                      Total Detections
                    </p>
                    <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-100">
                      {brand.detection_count ?? 0}
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      Potential brand impersonation matches
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-5">
                    <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
                      Analysis Status
                    </p>
                    <div className="mt-3 flex items-center gap-2">
                      {brand.findings?.length ? (
                        <>
                          <ShieldAlert size={18} className="text-amber-400" />
                          <span className="text-sm font-medium text-amber-400">
                            Findings detected
                          </span>
                        </>
                      ) : (
                        <>
                          <CheckCircle2 size={18} className="text-emerald-400" />
                          <span className="text-sm font-medium text-emerald-400">
                            No findings reported
                          </span>
                        </>
                      )}
                    </div>
                    <p className="mt-2 text-xs text-slate-500">
                      Based on the available brand analysis results
                    </p>
                  </div>
                </div>

                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Detection Findings
                  </h3>
                  <span className="rounded-md border border-slate-700 bg-slate-800/60 px-2 py-1 text-xs text-slate-400">
                    {brand.findings?.length ?? 0} records
                  </span>
                </div>

                {brand.findings?.length ? (
                  <RecordList records={brand.findings} />
                ) : (
                  <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-5">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 size={18} className="text-emerald-400" />
                      <p className="text-sm font-medium text-emerald-400">
                        No brand impersonation findings reported
                      </p>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-500">
                      The brand analysis returned no findings for this investigation.
                    </p>
                  </div>
                )}
              </Section>
            </div>
          ) : (
            <p className="rounded-xl border border-slate-800 bg-[#101a2c] p-5 text-sm text-slate-500">
              Brand analysis data is not available.
            </p>
          )
        )}

        {/* DNS ANALYSIS */}
        {activeTab === "dns" && (dns ? (
          <>
            <Section title="DNS Overview">
              <DataRow label="Hostname" value={dns.hostname} />
              <DataRow label="DNS status" value={dns.status} />
            </Section>

            {(
              Object.entries(dns.hostname_records ?? {})
            ).map(([type, data]) => (
              <Section key={type} title={`${type} Records`}>
                <DataRow label="Status" value={data.status} />
                <DataRow label="Record count" value={data.count} />
                <RecordList records={data.records ?? []} />
              </Section>
            ))}

            {(
              Object.entries(dns.domain_records ?? {})
            ).map(([type, data]) => (
              <Section key={type} title={`${type} Records`}>
                <DataRow label="Status" value={data.status} />
                <DataRow label="Record count" value={data.count} />
                <RecordList records={data.records ?? []} />
              </Section>
            ))}


            <Section title="Email Security">
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {/* SPF */}
                <div className="rounded-xl border border-slate-800 bg-[#0b1322] p-4">
                  <div className="mb-4 flex items-center justify-between gap-3">
                    <div>
                      <p className="text-sm font-semibold text-slate-200">
                        SPF
                      </p>
                      <p className="mt-1 text-xs text-slate-500">
                        Sender Policy Framework
                      </p>
                    </div>

                    <span
                      className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                        dns.email_security?.spf?.found
                          ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                          : "border-amber-500/20 bg-amber-500/10 text-amber-400"
                      }`}
                    >
                      {dns.email_security?.spf?.found ? "Found" : "Not found"}
                    </span>
                  </div>

                  <div className="border-t border-slate-800 pt-2">
                    <RecordList
                      records={dns.email_security?.spf?.records ?? []}
                    />
                  </div>
                </div>

                {/* DMARC */}
                <div className="rounded-xl border border-slate-800 bg-[#0b1322] p-4">
                  <div className="mb-4 flex items-center justify-between gap-3">
                    <div>
                      <p className="text-sm font-semibold text-slate-200">
                        DMARC
                      </p>
                      <p className="mt-1 text-xs text-slate-500">
                        Domain-based Message Authentication
                      </p>
                    </div>

                    <span
                      className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                        dns.email_security?.dmarc?.found
                          ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                          : "border-amber-500/20 bg-amber-500/10 text-amber-400"
                      }`}
                    >
                      {dns.email_security?.dmarc?.found ? "Found" : "Not found"}
                    </span>
                  </div>

                  <div className="border-t border-slate-800 pt-2">
                    <RecordList
                      records={dns.email_security?.dmarc?.records ?? []}
                    />
                  </div>
                </div>
              </div>
            </Section>

          </>
        ) : (
          <p className="text-sm text-slate-500">DNS analysis data is not available.</p>
        ))}

        {/* IP AND ASN */}
        {activeTab === "ip" && (
          <div className="space-y-4">
            <Section title="Resolved IP Addresses">
              {ips.length ? (
                <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                  {ips.map((ip, index) => {
                    const relatedAsn = asns.find(
                      (asn) => asn.ip === ip.ip_address
                    );

                    const isGlobal = ip.is_global === true;
                    const ipVersion = String(ip.ip_address).includes(":")
                      ? "IPv6"
                      : "IPv4";

                    return (
                      <div
                        key={`${ip.ip_address}-${index}`}
                        className="space-y-4 rounded-2xl border border-slate-700/70 bg-[#0b1322] p-5 shadow-sm shadow-black/10 transition hover:border-violet-500/30"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 mb-2">
                              <Globe2
                                size={16}
                                className="text-violet-400"
                              />

                              <span className="text-xs text-slate-400">
                                {ipVersion} ADDRESS
                              </span>
                            </div>

                            <p className="text-sm font-semibold text-white break-all">
                              {ip.ip_address}
                            </p>
                          </div>

                          <button
                            type="button"
                            onClick={async () => {
                              try {
                                await navigator.clipboard.writeText(
                                  String(ip.ip_address)
                                );
                              } catch {
                                console.error("Unable to copy IP address.");
                              }
                            }}
                            title="Copy IP address"
                            aria-label="Copy IP address"
                            className="shrink-0 rounded-lg border border-slate-700 bg-slate-800/50 p-2.5 text-slate-400 transition hover:border-violet-500/30 hover:bg-violet-500/10 hover:text-violet-400"
                          >
                            <Copy size={15} />
                          </button>
                        </div>

                        <div className="flex flex-wrap gap-2">
                          <span
                            className={`inline-flex items-center rounded-lg border px-3 py-1.5 text-xs font-medium ${
                              isGlobal
                                ? "text-emerald-400 bg-emerald-500/10 border-emerald-500/20"
                                : "text-amber-400 bg-amber-500/10 border-amber-500/20"
                            }`}
                          >
                            {ip.classification ?? "Unknown"}
                          </span>

                          <span className="text-xs px-2.5 py-1 rounded-md border border-slate-600 bg-slate-700/30 text-slate-300">
                            {isGlobal
                              ? "Globally reachable"
                              : "Not globally reachable"}
                          </span>
                        </div>

                        <div className="border-t border-slate-700/60 pt-3 space-y-1">
                          <DataRow
                            label="IP version"
                            value={ipVersion}
                          />

                          <DataRow
                            label="Reverse DNS"
                            value={ip.reverse_dns_name}
                          />

                          <DataRow
                            label="Private"
                            value={ip.is_private ? "Yes" : "No"}
                          />

                          <DataRow
                            label="Loopback"
                            value={ip.is_loopback ? "Yes" : "No"}
                          />
                        </div>

                        {relatedAsn && (
                          <div className="rounded-xl border border-violet-500/15 bg-violet-500/[0.04] p-4">
                            <p className="mb-3 text-[11px] font-semibold uppercase tracking-widest text-violet-400">
                              Network Intelligence
                            </p>

                            <DataRow label="ASN" value={relatedAsn.asn} />

                            <DataRow
                              label="Organization"
                              value={relatedAsn.organization}
                            />

                            <DataRow
                              label="Organization domain"
                              value={relatedAsn.organization_domain}
                            />

                            <DataRow
                              label="Country"
                              value={relatedAsn.country}
                            />

                            <DataRow
                              label="Data source"
                              value={relatedAsn.source}
                            />
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="text-sm text-slate-500">
                  <div className="rounded-xl border border-dashed border-slate-700 bg-[#0b1322] px-5 py-7 text-center">
                    <Globe2 size={22} className="mx-auto text-slate-500" />
                    <p className="mt-3 text-sm font-medium text-slate-300">
                      No IP addresses resolved
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      The investigation did not return any IP address records.
                    </p>
                  </div>
                </p>
              )}
            </Section>

            <Section title="ASN Intelligence Overview">
              {asns.length ? (
                asns.map((asn, index) => (
                  <div
                    key={`${asn.ip}-${index}`}
                    className="mb-3 rounded-xl border border-slate-800 bg-[#0b1322] p-4 last:mb-0"
                  >
                    <DataRow label="IP address" value={asn.ip} />
                    <DataRow label="ASN" value={asn.asn} />
                    <DataRow label="Organization" value={asn.organization} />
                    <DataRow
                      label="Organization domain"
                      value={asn.organization_domain}
                    />
                    <DataRow label="Country" value={asn.country} />
                    <DataRow label="Country code" value={asn.country_code} />
                    <DataRow label="Source" value={asn.source} />
                  </div>
                ))
              ) : (
                <p className="text-sm text-slate-500">
                  <div className="rounded-xl border border-dashed border-slate-700 bg-[#0b1322] px-5 py-7 text-center">
                    <Network size={22} className="mx-auto text-slate-500" />
                    <p className="mt-3 text-sm font-medium text-slate-300">
                      No ASN intelligence available
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      Network ownership information was not returned for this investigation.
                    </p>
                  </div>
                </p>
              )}
            </Section>
          </div>
        )}

        {/* DOMAIN REGISTRATION */}
        {activeTab === "domain" && (
          registration ? (
            <Section title="Domain Registration Intelligence">
              {/* Domain identity */}
              <div className="mb-4 rounded-xl border border-slate-700/60 bg-[#0b1322] p-5">
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                  Registered Domain
                </p>
                <p className="mt-2 break-all text-lg font-semibold text-slate-100">
                  {registration.domain ?? "Not available"}
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  <span className="rounded-md border border-violet-500/20 bg-violet-500/10 px-2.5 py-1 text-xs font-medium text-violet-300">
                    WHOIS / Registration Data
                  </span>
                  {registration.registrar && (
                    <span className="rounded-md border border-slate-700 bg-slate-800/60 px-2.5 py-1 text-xs text-slate-400">
                      {registration.registrar}
                    </span>
                  )}
                </div>
              </div>

              {/* Registration details */}
              <div className="mb-5 grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-4">
                  <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Registration Details
                  </h4>
                  <DataRow label="Status" value={registration.status} />
                  <DataRow label="Registrar" value={registration.registrar} />
                  <DataRow
                    label="Domain age (days)"
                    value={registration.domain_age_days}
                  />
                  <DataRow label="Data source" value={registration.source} />
                </div>

                <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-4">
                  <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Registration Timeline
                  </h4>
                  <DataRow
                    label="Creation date"
                    value={registration.creation_date}
                  />
                  <DataRow
                    label="Expiration date"
                    value={registration.expiration_date}
                  />
                  <DataRow
                    label="Last updated"
                    value={registration.updated_date}
                  />
                </div>
              </div>

              {/* Nameservers and registration status */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-4">
                  <div className="mb-3 flex items-center justify-between">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Nameservers
                    </h4>
                    <span className="rounded-md border border-slate-700 bg-slate-800/60 px-2 py-1 text-xs text-slate-400">
                      {registration.nameservers?.length ?? 0} records
                    </span>
                  </div>

                  <RecordList records={registration.nameservers ?? []} />
                </div>

                <div className="rounded-xl border border-slate-700/60 bg-[#0b1322] p-4">
                  <div className="mb-3 flex items-center justify-between">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Registration Status Codes
                    </h4>
                    <span className="rounded-md border border-slate-700 bg-slate-800/60 px-2 py-1 text-xs text-slate-400">
                      {registration.registration_status?.length ?? 0} records
                    </span>
                  </div>

                  <RecordList records={registration.registration_status ?? []} />
                </div>
              </div>

              <p className="mt-4 text-xs text-slate-500">
                Registration data source: {registration.source ?? "Not available"}
              </p>
            </Section>
          ) : (
            <p className="rounded-xl border border-slate-800 bg-[#101a2c] p-5 text-sm text-slate-500">
              Domain registration data is not available.
            </p>
          )
        )}

        {/* EXTERNAL THREAT INTELLIGENCE */}
        {activeTab === "external" && (
          external ? (
            <div className="space-y-4">
              <Section title="External Threat Intelligence">

                {/* Lookup configuration */}
                <div className="mb-5 rounded-xl border border-slate-700/60 bg-[#0b1322] p-5">
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                        External Intelligence Lookups
                      </p>
                      <p className="mt-1 text-sm text-slate-300">
                        Provider-based URL reputation checks
                      </p>
                    </div>

                    <span
                      className={`w-fit rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                        external.enabled
                          ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                          : "border-amber-500/20 bg-amber-500/10 text-amber-400"
                      }`}
                    >
                      {external.enabled ? "Enabled" : "Disabled"}
                    </span>
                  </div>
                </div>

                {/* Provider results */}
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  {(
                    [
                      ["URLhaus", external.urlhaus],
                      ["VirusTotal", external.virustotal],
                    ] as const
                  ).map(([name, data]) => {
                    const providerData =
                      data && typeof data === "object" ? data : null;

                    const details = providerData
                      ? Object.entries(providerData).filter(
                          ([key]) => key !== "status" && key !== "reason"
                        )
                      : [];

                    return (
                      <div
                        key={name}
                        className="overflow-hidden rounded-xl border border-slate-700/60 bg-[#0b1322]"
                      >
                        {/* Provider header */}
                        <div className="border-b border-slate-800 px-5 py-4">
                          <div className="flex items-center justify-between gap-3">
                            <div>
                              <p className="text-xs font-semibold uppercase tracking-wider text-violet-400">
                                Intelligence Provider
                              </p>
                              <h3 className="mt-1 text-base font-semibold text-slate-100">
                                {name}
                              </h3>
                            </div>

                            <div className="rounded-lg border border-violet-500/20 bg-violet-500/10 p-2">
                              <ExternalLink
                                size={17}
                                className="text-violet-400"
                              />
                            </div>
                          </div>
                        </div>

                        {/* Provider details */}
                        <div className="p-5">
                          {providerData ? (
                            <>
                              <div className="mb-4">
                                <DataRow
                                  label="Status"
                                  value={providerData.status}
                                />
                                <DataRow
                                  label="Reason"
                                  value={providerData.reason}
                                />
                              </div>

                              <div className="border-t border-slate-800 pt-4">
                                <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                                  Provider Evidence
                                </h4>

                                {details.length > 0 ? (
                                  <div className="space-y-1">
                                    {details.map(([key, value]) => (
                                      <DataRow
                                        key={key}
                                        label={key.replaceAll("_", " ")}
                                        value={
                                          value === null ||
                                          value === undefined
                                            ? "Not available"
                                            : typeof value === "object"
                                              ? JSON.stringify(value, null, 2)
                                              : value
                                        }
                                      />
                                    ))}
                                  </div>
                                ) : (
                                  <p className="text-sm text-slate-500">
                                    No additional provider evidence returned.
                                  </p>
                                )}
                              </div>
                            </>
                          ) : (
                            <p className="text-sm text-slate-500">
                              Provider data is not available for this investigation.
                            </p>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </Section>

              {/* Source disclaimer */}
              <div className="flex items-start gap-2 rounded-xl border border-slate-800 bg-[#101a2c] p-4">
                <ExternalLink
                  size={15}
                  className="mt-0.5 shrink-0 text-slate-500"
                />
                <p className="text-xs leading-relaxed text-slate-500">
                  External intelligence results depend on provider availability,
                  API configuration, lookup permissions and response data.
                  A missing result does not indicate that a URL is safe.
                </p>
              </div>
            </div>
          ) : (
            <p className="rounded-xl border border-slate-800 bg-[#101a2c] p-5 text-sm text-slate-500">
              External intelligence data is not available.
            </p>
          )
        )}
              </div>
    </section>
  );
}
