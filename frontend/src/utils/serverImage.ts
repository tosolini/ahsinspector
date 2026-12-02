import catalogData from "../data/serverImageCatalog.json";
import type { AhsMetadata } from "../types/ahs";

export interface ServerCatalogItem {
  slug: string;
  model: string;
  manufacturer: string;
  part_number: string | null;
  u_height: number | null;
  front_image: string | null;
  rear_image: string | null;
}

export type ServerMatchType = "exact" | "slug" | "normalized" | "sku";

export interface ServerImageMatch extends ServerCatalogItem {
  matchType: ServerMatchType;
}

const VENDOR_PREFIX_RE =
  /^(?:hewlett\s+packard\s+enterprise|hewlett-packard|hpe|hp)\s+/i;
const CHASSIS_SUFFIX_RE =
  /(?:\s+(?:configure-to-order|cto|\d+\s*sff|\d+\s*lff|sff|lff|server))+$/i;

export function normalizeServerModel(raw: string): string {
  return raw
    .trim()
    .replace(/\+/g, " plus ")
    .replace(/\s+/g, " ")
    .replace(VENDOR_PREFIX_RE, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

function stripChassisSuffixes(normalized: string): string {
  return normalized.replace(CHASSIS_SUFFIX_RE, "").replace(/\s+/g, " ").trim();
}

function toSlugCandidates(normalized: string): string[] {
  const base = normalized
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!base) return [];
  return [`hpe-${base}`, `hp-${base}`, base];
}

const items: ServerCatalogItem[] = catalogData.items as ServerCatalogItem[];

const byNormalizedModel = new Map<string, ServerCatalogItem>();
const bySlug = new Map<string, ServerCatalogItem>();
const partNumberCounts = new Map<string, number>();
const partNumberFirst = new Map<string, ServerCatalogItem>();

for (const item of items) {
  const normModel = normalizeServerModel(item.model);
  if (normModel && !byNormalizedModel.has(normModel)) {
    byNormalizedModel.set(normModel, item);
  }
  bySlug.set(item.slug.toLowerCase(), item);

  if (item.part_number) {
    const sku = item.part_number.trim().toUpperCase();
    if (sku) {
      partNumberCounts.set(sku, (partNumberCounts.get(sku) ?? 0) + 1);
      if (!partNumberFirst.has(sku)) {
        partNumberFirst.set(sku, item);
      }
    }
  }
}

const byUniquePartNumber = new Map<string, ServerCatalogItem>();
for (const [sku, count] of partNumberCounts.entries()) {
  if (count === 1) {
    const item = partNumberFirst.get(sku);
    if (item) byUniquePartNumber.set(sku, item);
  }
}

function findBySlugCandidates(normalized: string): ServerCatalogItem | undefined {
  for (const candidate of toSlugCandidates(normalized)) {
    const hit = bySlug.get(candidate);
    if (hit) return hit;
  }
  return undefined;
}

/**
 * Resolve an AHS server metadata record to local front/rear rack-elevation images.
 * Returns null when no reliable match exists so the UI can show a generic placeholder.
 */
export function resolveServerImage(
  metadata: Pick<AhsMetadata, "server_model" | "product_id">
): ServerImageMatch | null {
  if (metadata.server_model) {
    const norm = normalizeServerModel(metadata.server_model);
    if (norm) {
      const exact = byNormalizedModel.get(norm);
      if (exact) return { ...exact, matchType: "exact" };

      const slugHit = findBySlugCandidates(norm);
      if (slugHit) return { ...slugHit, matchType: "slug" };

      const stripped = stripChassisSuffixes(norm);
      if (stripped && stripped !== norm) {
        const strippedModelHit = byNormalizedModel.get(stripped);
        if (strippedModelHit) return { ...strippedModelHit, matchType: "normalized" };

        const strippedSlugHit = findBySlugCandidates(stripped);
        if (strippedSlugHit) return { ...strippedSlugHit, matchType: "normalized" };
      }
    }
  }

  if (metadata.product_id) {
    const sku = metadata.product_id.trim().toUpperCase();
    if (sku) {
      const skuHit = byUniquePartNumber.get(sku);
      if (skuHit) return { ...skuHit, matchType: "sku" };
    }
  }

  return null;
}
