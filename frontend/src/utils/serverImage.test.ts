import { normalizeServerModel, resolveServerImage } from "./serverImage";

function assertEqual<T>(actual: T, expected: T, label: string): void {
  if (actual !== expected) {
    throw new Error(`${label}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function assertOk<T>(value: T | null | undefined, label: string): asserts value is T {
  if (value === null || value === undefined) {
    throw new Error(`${label}: expected truthy value, got ${String(value)}`);
  }
}

export function runServerImageTests(): void {
  assertEqual(
    normalizeServerModel("  HPE ProLiant DL360 Gen10  "),
    "proliant dl360 gen10",
    "strip HPE prefix"
  );
  assertEqual(
    normalizeServerModel("HP ProLiant DL380p Gen8"),
    "proliant dl380p gen8",
    "strip HP prefix"
  );
  assertEqual(
    normalizeServerModel("ProLiant DL360 Gen10+"),
    "proliant dl360 gen10 plus",
    "normalize plus"
  );

  const dl360Gen11 = resolveServerImage({ server_model: "ProLiant DL360 Gen11", product_id: null });
  assertOk(dl360Gen11, "DL360 Gen11");
  assertEqual(dl360Gen11.slug, "hpe-proliant-dl360-gen11", "DL360 Gen11 slug");
  assertEqual(
    dl360Gen11.front_image,
    "/server-images/hpe-proliant-dl360-gen11.front.webp",
    "DL360 Gen11 front_image"
  );
  assertEqual(
    dl360Gen11.rear_image,
    "/server-images/hpe-proliant-dl360-gen11.rear.webp",
    "DL360 Gen11 rear_image"
  );

  const dl380eGen8 = resolveServerImage({ server_model: "ProLiant DL380e Gen8", product_id: null });
  assertOk(dl380eGen8, "DL380e Gen8");
  assertEqual(dl380eGen8.slug, "hpe-proliant-dl380e-gen8", "DL380e Gen8 slug");
  assertEqual(
    dl380eGen8.rear_image,
    "/server-images/hpe-proliant-dl380e-gen8.rear.webp",
    "DL380e Gen8 rear_image"
  );

  const withPrefix = resolveServerImage({
    server_model: "HPE ProLiant DL380 Gen10",
    product_id: null,
  });
  assertOk(withPrefix, "HPE prefix DL380 Gen10");
  assertEqual(withPrefix.slug, "hpe-proliant-dl380-gen10", "DL380 Gen10 slug");

  const withSuffix = resolveServerImage({
    server_model: "ProLiant DL360 Gen10 8SFF CTO",
    product_id: null,
  });
  assertOk(withSuffix, "DL360 Gen10 8SFF CTO");
  assertEqual(withSuffix.slug, "hpe-proliant-dl360-gen10", "DL360 Gen10 suffix slug");
  assertEqual(withSuffix.matchType, "normalized", "DL360 Gen10 suffix matchType");

  const ambiguousSku = resolveServerImage({ server_model: null, product_id: "P19766-B21" });
  assertEqual(ambiguousSku, null, "ambiguous SKU returns null");

  const uniqueSku = resolveServerImage({ server_model: null, product_id: "P52534-B21" });
  assertOk(uniqueSku, "unique SKU P52534-B21");
  assertEqual(uniqueSku.slug, "hpe-proliant-dl380-gen11", "unique SKU slug");
  assertEqual(uniqueSku.matchType, "sku", "unique SKU matchType");

  const missing = resolveServerImage({ server_model: "ProLiant DL560 Gen10", product_id: null });
  assertEqual(missing, null, "missing DL560 Gen10 returns null");
}

runServerImageTests();
console.log("All serverImage resolver tests passed.");
