
import { useState } from "react";
import {
  Search,
  ShieldCheck,
  Loader2,
  AlertCircle,
  Globe,
} from "lucide-react";
import { analyzeURL, type InvestigationResult } from "../services/api";

interface URLScannerProps {
  onResult: (result: InvestigationResult) => void;
}

export default function URLScanner({ onResult }: URLScannerProps) {
  const [url, setUrl] = useState("");
  const [includeExternalIntel, setIncludeExternalIntel] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleAnalyze() {
    setError("");

    if (!url.trim()) {
      setError("Please enter a URL to investigate.");
      return;
    }

    try {
      setLoading(true);

      const result = await analyzeURL({
        url: url.trim(),
        include_external_intel: includeExternalIntel,
      });

      onResult(result);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "An unexpected error occurred."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="relative overflow-hidden rounded-2xl border border-slate-800 bg-[#101a2c]">
      {/* Accent decoration */}
      <div className="absolute top-0 left-0 h-1 w-full bg-gradient-to-r from-violet-600 via-purple-400 to-transparent" />

      <div className="p-6 sm:p-8">
        {/* Header */}
        <div className="flex items-start gap-4 mb-8">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-violet-500/20 bg-violet-500/10">
            <ShieldCheck size={24} className="text-violet-400" />
          </div>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold text-white">
                URL Investigation
              </h2>

              <span className="rounded-md border border-violet-500/20 bg-violet-500/10 px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-violet-300">
                PhishLens X
              </span>
            </div>

            <p className="mt-1 text-sm text-slate-400">
              Analyze suspicious URLs and inspect their domain,
              infrastructure, and security indicators.
            </p>
          </div>
        </div>

        {/* URL input */}
        <div>
          <div className="mb-2 flex items-center justify-between gap-3">
            <label
              htmlFor="target-url"
              className="text-sm font-medium text-slate-200"
            >
              Target URL
            </label>

            <span className="text-xs text-slate-500">
              HTTP / HTTPS
            </span>
          </div>

          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="flex min-w-0 flex-1 items-center gap-3 rounded-xl border border-slate-700 bg-[#090f1d] px-4 transition focus-within:border-violet-500 focus-within:ring-2 focus-within:ring-violet-500/10">
              <Globe
                size={19}
                className="shrink-0 text-slate-500"
              />

              <input
                id="target-url"
                type="url"
                value={url}
                onChange={(e) => {
                  setUrl(e.target.value);
                  if (error) setError("");
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !loading) {
                    handleAnalyze();
                  }
                }}
                placeholder="https://example.com"
                className="w-full min-w-0 bg-transparent py-4 text-sm text-white outline-none placeholder:text-slate-600"
                disabled={loading}
              />
            </div>

            <button
              onClick={handleAnalyze}
              disabled={loading}
              className="flex shrink-0 items-center justify-center gap-2 rounded-xl bg-violet-600 px-6 py-4 text-sm font-semibold text-white transition hover:bg-violet-500 disabled:cursor-not-allowed disabled:opacity-50 sm:min-w-[175px]"
            >
              {loading ? (
                <>
                  <Loader2 size={17} className="animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Search size={17} />
                  Analyze URL
                </>
              )}
            </button>
          </div>

          <p className="mt-2 text-xs text-slate-500">
            Enter the complete URL you want to investigate.
          </p>
        </div>

        {/* External intelligence option */}
        <div className="mt-7 rounded-xl border border-slate-800 bg-[#0b1322] p-4">
          <label className="flex cursor-pointer items-start gap-3">
            <input
              type="checkbox"
              checked={includeExternalIntel}
              onChange={(e) =>
                setIncludeExternalIntel(e.target.checked)
              }
              disabled={loading}
              className="mt-1 h-4 w-4 shrink-0 accent-violet-500"
            />

            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium text-slate-200">
                  External threat intelligence
                </span>

                <span className="rounded border border-amber-500/20 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-400">
                  Optional
                </span>
              </span>

              <span className="mt-1 block text-xs leading-relaxed text-slate-500">
                Request additional URLhaus and VirusTotal lookups.
                This can increase investigation time and may use
                external API quotas.
              </span>
            </span>
          </label>
        </div>

        {/* Error message */}
        {error && (
          <div
            role="alert"
            className="mt-5 flex items-start gap-3 rounded-xl border border-red-500/20 bg-red-500/10 p-4"
          >
            <AlertCircle
              size={19}
              className="mt-0.5 shrink-0 text-red-400"
            />

            <div>
              <p className="text-sm font-medium text-red-400">
                Investigation could not be started
              </p>
              <p className="mt-1 break-words text-xs text-red-300/80">
                {error}
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Bottom information strip */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-slate-800 bg-[#0c1525] px-6 py-3 sm:px-8">
        <span className="flex items-center gap-2 text-xs text-slate-400">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          Explainable analysis
        </span>

        <span className="flex items-center gap-2 text-xs text-slate-400">
          <span className="h-1.5 w-1.5 rounded-full bg-violet-400" />
          Multi-module investigation
        </span>

        <span className="flex items-center gap-2 text-xs text-slate-400">
          <span className="h-1.5 w-1.5 rounded-full bg-slate-500" />
          Risk assessment
        </span>
      </div>
    </section>
  );
}
