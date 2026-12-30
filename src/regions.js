// Regions used for both DNS record names (<code>.<RECORD_SUFFIX>) and
// GeoIP bucketing of candidate Cloudflare IPs.

export const REGION_RULES = [
	{ code: 'hkg', cc: 'HK', city: 'hong kong' },
	{ code: 'sin', cc: 'SG', city: 'singapore' },
	{ code: 'tpe', cc: 'TW', city: 'taipei' },
	{ code: 'nrt', cc: 'JP', city: 'tokyo' },
	{ code: 'icn', cc: 'KR', city: 'seoul' },
	{ code: 'lax', cc: 'US', city: 'los angeles' },
	{ code: 'sjc', cc: 'US', city: 'san jose' },
	{ code: 'sea', cc: 'US', city: 'seattle' },
	{ code: 'iad', cc: 'US', city: 'ashburn' },
	{ code: 'fra', cc: 'DE', city: 'frankfurt' },
	{ code: 'lhr', cc: 'GB', city: 'london' },
	{ code: 'ams', cc: 'NL', city: 'amsterdam' },
	{ code: 'cdg', cc: 'FR', city: 'paris' },
];

export const REGION_CODES = REGION_RULES.map((r) => r.code);

// Wildcard record (*.<RECORD_SUFFIX>) mirrors this region's IPs.
export const DEFAULT_REGION = 'sjc';

/**
 * @param {{countryCode?: string, city?: string}} record GeoIP result (ip-api field names)
 * @returns {string|null} matching region code
 */
export function matchRegion(record) {
	if (!record) return null;
	const cc = String(record.countryCode || '').toUpperCase();
	const city = String(record.city || '').toLowerCase();
	for (const rule of REGION_RULES) {
		if (cc === rule.cc && city.includes(rule.city)) return rule.code;
	}
	return null;
}
