import { Fragment, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Filter,
  Search,
} from 'lucide-react';
import { formatUtcTimestamp, truncateIndicator } from '../lib/formatters';
import { countTrackedIocs } from '../lib/threatLookup';
import type { TelemetryData, ThreatEntry } from '../types/data';
import { buildThreatSlugMap } from '../utils/threatSlug.mjs';

interface ThreatFeedTableProps {
  threats: ThreatEntry[];
  telemetry?: TelemetryData | null;
  onInspectIndicator?: (indicator: string) => void;
  onOpenExports?: () => void;
}

const PREVIEW_IOC_LIMIT = 3;

export function ThreatFeedTable({
  threats,
  telemetry = null,
  onInspectIndicator,
  onOpenExports,
}: ThreatFeedTableProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [vendorFilter, setVendorFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const vendors = useMemo(() => {
    const unique = Array.from(new Set(threats.map((t) => t.vendorName)));
    return ['ALL', ...unique];
  }, [threats]);

  const slugMap = useMemo(() => buildThreatSlugMap(threats), [threats]);
  const totalTrackedIocs = useMemo(() => countTrackedIocs(threats), [threats]);

  const filtered = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return threats.filter((entry) => {
      if (vendorFilter !== 'ALL' && entry.vendorName !== vendorFilter) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        entry.title,
        entry.malwareFamily,
        entry.lureType,
        entry.vendorName,
        ...entry.displayIndicators,
        ...entry.indicators,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [threats, searchTerm, vendorFilter]);

  const toggleExpand = (id: string) => {
    setExpandedId((prev) => (prev === id ? null : id));
  };

  return (
    <section
      aria-label="Published Vendor Advisories"
      className="rounded-xl border border-slate-800 bg-[#111827] p-5 sm:p-6"
    >
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-wider text-slate-400">
            Vendor Threat Intelligence
          </p>
          <h1 className="mt-1 text-xl font-bold text-slate-50 sm:text-2xl">
            Tracked Vendor Advisories &amp; IOC Feed
          </h1>
          <p className="mt-1 text-xs text-slate-400 sm:text-sm">
            Showing {filtered.length} of {threats.length} published advisories ·{' '}
            {totalTrackedIocs} tracked IOCs. Expand any row for full SHA-256 hashes, host
            artifacts, and vendor writeups.{' '}
            <a
              href="/threats/"
              className="font-mono text-sky-400 underline hover:text-sky-300"
            >
              Browse Static Threat Guides →
            </a>
            {onOpenExports && (
              <>
                {' '}
                <button
                  type="button"
                  onClick={onOpenExports}
                  className="font-mono text-sky-400 underline hover:text-sky-300 cursor-pointer"
                >
                  Export blocklist / CSV / JSON →
                </button>
              </>
            )}
          </p>
        </div>

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter IOCs, families..."
              aria-label="Filter vendor threat feed"
              className="w-full rounded-lg border border-slate-700 bg-[#0b0f17] py-2 pl-8 pr-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none sm:w-52"
            />
          </div>

          <div className="relative flex items-center">
            <Filter className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-slate-400" />
            <select
              value={vendorFilter}
              onChange={(e) => setVendorFilter(e.target.value)}
              aria-label="Filter by vendor"
              className="w-full appearance-none rounded-lg border border-slate-700 bg-[#0b0f17] py-2 pl-8 pr-7 font-mono text-xs text-slate-100 focus:border-sky-400 focus:outline-none cursor-pointer"
            >
              {vendors.map((vendor) => (
                <option key={vendor} value={vendor}>
                  {vendor === 'ALL' ? 'All Vendors' : vendor}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Collapsible Live Lookalike Domain Radar (Unverified Telemetry) */}
      {telemetry && (
        <details
          data-testid="lookalike-radar-drawer"
          className="mt-4 rounded-lg border border-amber-500/35 bg-[#0b0f17]"
        >
          <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 px-4 py-3 text-left select-none hover:bg-slate-800/30">
            <div className="flex flex-wrap items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
              <span className="font-mono text-xs font-semibold text-slate-100 sm:text-sm">
                Live Lookalike Domain Radar (Unverified)
              </span>
              <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                {telemetry.lookalikeDomains30d} in 30d (+{telemetry.lookalikeDomains7d} in 7d)
              </span>
            </div>
            <span className="font-mono text-[11px] text-slate-400">
              {telemetry.recentSightings.length} recent sightings · Click to expand
            </span>
          </summary>

          <div className="space-y-3 border-t border-slate-800 p-4">
            <div className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-950/15 p-3 text-xs leading-relaxed text-amber-100">
              <p className="max-w-3xl">
                <strong>Unverified Automated Telemetry:</strong> Hosts listed below are newly observed
                SSL/TLS certificates, urlscan.io public scans, and open phishing feeds matching GTA 6 /
                GTA VI keywords. Newly minted lookalikes are elevated-risk lures,{' '}
                <strong>not automatically confirmed malware advisories</strong>.
              </p>
              <span className="font-mono text-[11px] text-amber-200/80">
                Updated: {formatUtcTimestamp(telemetry.updatedAt)}
              </span>
            </div>

            {telemetry.recentSightings.length === 0 ? (
              <p className="font-mono text-xs text-slate-400">
                No recent unverified sightings captured in the current telemetry snapshot.
              </p>
            ) : (
              <div className="grid gap-2.5 sm:grid-cols-2">
                {telemetry.recentSightings.map((sighting) => (
                  <div
                    key={`${sighting.source}-${sighting.indicator}`}
                    className="flex min-w-0 flex-col justify-between gap-2 rounded-md border border-slate-800 bg-[#111827] p-3"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px]">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-semibold ${
                            sighting.isSuspicious
                              ? 'border-red-500/40 bg-red-500/15 text-red-300'
                              : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                          }`}
                        >
                          {sighting.riskTag}
                        </span>
                        <span className="text-slate-400">
                          {sighting.source} · {sighting.firstSeen.slice(0, 10)}
                        </span>
                      </div>
                      <p className="mt-1.5 break-all font-mono text-xs font-semibold text-slate-100">
                        {sighting.display}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      {onInspectIndicator && (
                        <button
                          type="button"
                          onClick={() => onInspectIndicator(sighting.indicator)}
                          className="rounded border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 font-semibold text-sky-300 transition hover:bg-sky-500/20 cursor-pointer"
                        >
                          Inspect in Verifier
                        </button>
                      )}
                      {sighting.referenceUrl && (
                        <a
                          href={sighting.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-[#0b0f17] px-2.5 py-1 text-slate-300 hover:border-slate-500 hover:text-white"
                        >
                          Source
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </details>
      )}

      {/* Mobile Cards (< md) */}
      <div className="mt-4 space-y-3 md:hidden">
        {filtered.length === 0 ? (
          <div className="rounded-lg border border-slate-800 bg-[#0b0f17] p-6 text-center font-mono text-xs text-slate-400">
            No matching advisories for your current filter.
          </div>
        ) : (
          filtered.map((entry) => {
            const isExpanded = expandedId === entry.id;
            const previewIocs = entry.displayIndicators.slice(0, PREVIEW_IOC_LIMIT);
            const remainingCount = entry.displayIndicators.length - previewIocs.length;

            return (
              <div
                key={entry.id}
                className="rounded-lg border border-slate-800 bg-[#0b0f17] p-4 space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="rounded bg-red-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-400">
                    {entry.severity}
                  </span>
                  <a
                    href={entry.advisoryUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300 hover:text-white"
                  >
                    {entry.vendorName} · {entry.advisoryDate}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                </div>

                <div>
                  <h2 className="text-sm font-semibold text-slate-100">{entry.title}</h2>
                  <p className="mt-0.5 font-mono text-xs text-slate-400">{entry.malwareFamily}</p>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {previewIocs.map((ind) => (
                    <code
                      key={ind}
                      title={ind}
                      className="rounded border border-slate-800 bg-[#111827] px-2 py-0.5 font-mono text-[11px] text-slate-200"
                    >
                      {truncateIndicator(ind)}
                    </code>
                  ))}
                  {remainingCount > 0 && (
                    <button
                      type="button"
                      onClick={() => toggleExpand(entry.id)}
                      className="rounded border border-slate-700 bg-[#111827] px-2 py-0.5 font-mono text-[11px] text-sky-300 cursor-pointer"
                    >
                      +{remainingCount} more
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-4">
                  <button
                    type="button"
                    onClick={() => toggleExpand(entry.id)}
                    className="inline-flex items-center gap-1 font-mono text-xs text-slate-300 hover:text-white cursor-pointer"
                  >
                    {isExpanded ? (
                      <>
                        Hide details <ChevronUp className="h-3.5 w-3.5" />
                      </>
                    ) : (
                      <>
                        View full IOCs &amp; summary <ChevronDown className="h-3.5 w-3.5" />
                      </>
                    )}
                  </button>
                  {slugMap.get(entry.id) && (
                    <a
                      href={`/threat/${slugMap.get(entry.id)}/`}
                      className="font-mono text-xs text-sky-400 underline hover:text-sky-300"
                    >
                      IOC &amp; Removal Guide →
                    </a>
                  )}
                </div>

                {isExpanded && (
                  <ExpandedAdvisoryPanel
                    entry={entry}
                    onInspectIndicator={onInspectIndicator}
                  />
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Desktop Table (md+) */}
      <div className="mt-4 hidden overflow-x-auto rounded-lg border border-slate-800 bg-[#0b0f17] md:block">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 bg-[#111827] font-mono text-[11px] uppercase tracking-wider text-slate-400">
              <th className="w-[34%] px-4 py-3">Campaign / Lure</th>
              <th className="w-[20%] px-4 py-3">Malware Family</th>
              <th className="w-[28%] px-4 py-3">Key Indicators</th>
              <th className="w-[18%] px-4 py-3 text-right">Vendor Source</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center font-mono text-xs text-slate-400">
                  No matching advisories for your current filter.
                </td>
              </tr>
            ) : (
              filtered.map((entry) => {
                const isExpanded = expandedId === entry.id;
                const previewIocs = entry.displayIndicators.slice(0, PREVIEW_IOC_LIMIT);
                const remainingCount = entry.displayIndicators.length - previewIocs.length;

                return (
                  <Fragment key={entry.id}>
                    <tr className="align-top transition hover:bg-[#111827]/40">
                      <td className="px-4 py-3.5">
                        <div className="flex items-start gap-2.5">
                          <span className="mt-0.5 shrink-0 rounded bg-red-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-400">
                            {entry.severity}
                          </span>
                          <div>
                            <p className="font-semibold leading-snug text-slate-100">
                              {entry.title}
                            </p>
                            <p className="mt-1 text-xs text-slate-400">{entry.lureType}</p>
                          </div>
                        </div>
                      </td>

                      <td className="px-4 py-3.5 font-mono text-xs leading-relaxed text-slate-200">
                        {entry.malwareFamily}
                      </td>

                      <td className="px-4 py-3.5">
                        <div className="flex flex-wrap gap-1.5">
                          {previewIocs.map((ind) => (
                            <code
                              key={ind}
                              title={ind}
                              className="rounded border border-slate-800 bg-[#111827] px-2 py-0.5 font-mono text-[11px] text-slate-200"
                            >
                              {truncateIndicator(ind)}
                            </code>
                          ))}
                        </div>
                        <div className="mt-2 flex flex-wrap items-center gap-3">
                          <button
                            type="button"
                            onClick={() => toggleExpand(entry.id)}
                            className="inline-flex items-center gap-1 font-mono text-[11px] text-sky-400 hover:text-sky-300 cursor-pointer"
                          >
                            {isExpanded ? (
                              <>
                                Hide details <ChevronUp className="h-3 w-3" />
                              </>
                            ) : remainingCount > 0 ? (
                              <>
                                +{remainingCount} more IOCs &amp; details{' '}
                                <ChevronDown className="h-3 w-3" />
                              </>
                            ) : (
                              <>
                                View artifacts &amp; summary <ChevronDown className="h-3 w-3" />
                              </>
                            )}
                          </button>
                          {slugMap.get(entry.id) && (
                            <a
                              href={`/threat/${slugMap.get(entry.id)}/`}
                              className="font-mono text-[11px] text-slate-300 underline hover:text-sky-300"
                            >
                              Removal Guide →
                            </a>
                          )}
                        </div>
                      </td>

                      <td className="px-4 py-3.5 text-right">
                        <a
                          href={entry.advisoryUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:text-white"
                        >
                          <span>{entry.vendorName}</span>
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                        <p className="mt-1 font-mono text-[11px] text-slate-500">
                          {entry.advisoryDate}
                        </p>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="bg-[#0b0f17]">
                        <td colSpan={4} className="px-4 pb-4 pt-1">
                          <ExpandedAdvisoryPanel
                            entry={entry}
                            onInspectIndicator={onInspectIndicator}
                          />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function ExpandedAdvisoryPanel({
  entry,
  onInspectIndicator,
}: {
  entry: ThreatEntry;
  onInspectIndicator?: (indicator: string) => void;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#111827]/70 p-4 space-y-3">
      <p className="text-xs leading-relaxed text-slate-300 sm:text-sm">{entry.summary}</p>

      <div className="grid gap-3 md:grid-cols-2">
        <div className="rounded border border-slate-800 bg-[#0b0f17] p-3">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
            Targeted Data
          </p>
          <ul className="mt-1.5 space-y-1 text-xs text-slate-300">
            {entry.targetedData.map((item) => (
              <li key={item}>• {item}</li>
            ))}
          </ul>
        </div>

        <div className="rounded border border-slate-800 bg-[#0b0f17] p-3">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
            Host Artifacts
          </p>
          <ul className="mt-1.5 space-y-1 font-mono text-xs text-slate-300">
            {entry.hostArtifacts.map((art) => (
              <li key={art} className="break-all">
                {art}
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div>
        <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
          All Defanged Indicators ({entry.displayIndicators.length})
        </p>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {entry.displayIndicators.map((ind) => (
            <button
              key={ind}
              type="button"
              onClick={() => onInspectIndicator?.(ind)}
              title="Run lookup on this indicator"
              className="rounded border border-slate-700/80 bg-[#0b0f17] px-2 py-1 font-mono text-[11px] text-slate-200 transition hover:border-sky-500/60 hover:text-sky-200 break-all text-left cursor-pointer"
            >
              {ind}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
