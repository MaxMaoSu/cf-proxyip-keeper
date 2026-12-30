import test from 'node:test';
import assert from 'node:assert/strict';
import { CLOUDFLARE_IPV4_CIDRS, generateCandidates, totalAddresses } from '../src/candidates.js';
import { matchRegion, REGION_CODES, DEFAULT_REGION } from '../src/regions.js';

function inOfficialRange(ip) {
	const n = ip.split('.').reduce((a, p) => a * 256 + Number(p), 0) >>> 0;
	return CLOUDFLARE_IPV4_CIDRS.some((cidr) => {
		const [base, prefix] = cidr.split('/');
		const start = base.split('.').reduce((a, p) => a * 256 + Number(p), 0) >>> 0;
		const size = 2 ** (32 - Number(prefix));
		return n >= start && n < start + size;
	});
}

test('official CIDR list matches the 15 published IPv4 ranges', () => {
	assert.equal(CLOUDFLARE_IPV4_CIDRS.length, 15);
	assert.equal(totalAddresses(), 1524736);
});

test('generateCandidates is deterministic per seed and advances the cursor', () => {
	const a = generateCandidates(12345, 50);
	const b = generateCandidates(12345, 50);
	assert.deepEqual(a.ips, b.ips);
	assert.equal(a.seed, b.seed);
	assert.notEqual(a.seed, 12345);
	assert.equal(new Set(a.ips).size, 50);
	for (const ip of a.ips) {
		assert.match(ip, /^\d+\.\d+\.\d+\.\d+$/);
		assert.ok(inOfficialRange(ip), ip);
	}
	const c = generateCandidates(a.seed, 50);
	assert.notDeepEqual(c.ips, a.ips);
});

test('matchRegion maps ip-api city/country fields', () => {
	assert.equal(matchRegion({ countryCode: 'HK', city: 'Hong Kong' }), 'hkg');
	assert.equal(matchRegion({ countryCode: 'SG', city: 'Singapore' }), 'sin');
	assert.equal(matchRegion({ countryCode: 'US', city: 'San Jose' }), 'sjc');
	assert.equal(matchRegion({ countryCode: 'US', city: 'Ashburn' }), 'iad');
	assert.equal(matchRegion({ countryCode: 'US', city: 'New York' }), null);
	assert.equal(matchRegion({ countryCode: 'JP', city: 'Osaka' }), null);
	assert.equal(matchRegion(null), null);
	assert.ok(REGION_CODES.includes(DEFAULT_REGION));
});
