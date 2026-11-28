import type { ThreatEntry } from '../types/data';

export interface PrimaryIndicatorLabels {
  normalized: string;
  display: string;
  searchLabel: string;
}

export function selectPrimaryIndicator(threat: ThreatEntry): string;
export function resolvePrimaryIndicatorLabels(threat: ThreatEntry): PrimaryIndicatorLabels;
export function toUrlSlug(raw: string): string;
export function buildThreatSlugMap(threats: ThreatEntry[]): Map<string, string>;
