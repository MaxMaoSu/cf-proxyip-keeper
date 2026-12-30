import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { runSync, STATE_KEY, TARGET_IPS } from '../src/index.js';
import { REGION_CODES, DEFAULT_REGION } from '../src/regions.js';

const NOW = 1_800_000_000_000;

function makeEnv(initial) {
	const store = new Map();
	if (initial) store.set(STATE_KEY, JSON.stringify(initial));
	return {
		STATE: {
			async get(key, type) {
				const v = store.get(key);
				if (v === undefined) return null;
				return type === 'json' ? JSON.parse(v) : v;
			},
			async put(key, value) {
				store.set(key, value);
			},
		},
		RECORD_SUFFIX: 'proxyip.example.com',
		ZONE_ID: 'zone1',
		TTL: 120,
		TOKEN: 'tok',
		_store: store,
	};
}

function readState(env) {
	return JSON.parse(env._store.get(STATE_KEY));
}

function fullRegions() {
	const regions = {};
	REGION_CODES.forEach((code, idx) => {
		regions[code] = [1, 2, 3, 4, 5].map((i) => ({ ip: `10.${idx}.0.${i}`, lat: 50, at: NOW - 1000 }));
	});
	return regions;
}

const unusedDial = () => {
	throw new Error('dial should not be used in tests');
};

test('fresh state: fills first deficient region and publishes its record', async () => {
	const env = makeEnv(null);
	const upserts = [];
	const summary = await runSync(env, {
		now: NOW,
		dial: unusedDial,
		probeIp: async (ip) => ({ ok: true, ip, ms: 20 }),
		geolocate: async (ips) =>
			ips.map((ip, i) =>
				i < 8
					? { query: ip, status: 'success', countryCode: 'HK', city: 'Hong Kong' }
					: { query: ip, status: 'success', countryCode: 'US', city: 'New York' }
			),
		upsertRecord: async (e, args) => {
			upserts.push(args);
			return { changed: true };
		},
	});

	assert.equal(summary.fill.region, 'hkg');
	assert.equal(summary.fill.added, TARGET_IPS);
	assert.deepEqual(summary.fill.error, null);
	const state = readState(env);
	assert.equal(state.regions.hkg.length, TARGET_IPS);
	assert.equal(state.spares.length, 3);
	assert.equal(state.dirty.length, 0);
	assert.equal(upserts.length, 1);
	assert.equal(upserts[0].name, 'hkg.proxyip.example.com');
	assert.equal(upserts[0].records.length, TARGET_IPS);
	assert.equal(upserts[0].ttl, 120);
});

test('health check drops failed IPs, quarantines them, refills and republishes', async () => {
	const state = { seed: 42, rr: 0, regions: fullRegions(), quarantine: {}, spares: [], dirty: [] };
	const env = makeEnv(state);
	const upserts = [];
	const summary = await runSync(env, {
		now: NOW,
		dial: unusedDial,
		probeIp: async (ip) => ({ ok: ip !== '10.0.0.3', ip, ms: 15, error: ip === '10.0.0.3' ? 'timeout' : undefined }),
		geolocate: async (ips) => ips.slice(0, 2).map((ip) => ({ query: ip, status: 'success', countryCode: 'HK', city: 'Hong Kong' })),
		upsertRecord: async (e, args) => {
			upserts.push(args);
			return { changed: true };
		},
	});

	const hkg = summary.health.find((h) => h.region === 'hkg');
	const sin = summary.health.find((h) => h.region === 'sin');
	assert.equal(hkg.lost, 1);
	assert.equal(sin.lost, 0);
	assert.equal(summary.fill.region, 'hkg');
	assert.equal(summary.fill.added, 1);

	const after = readState(env);
	assert.equal(after.regions.hkg.length, TARGET_IPS);
	assert.ok(after.regions.hkg.every((x) => x.ip !== '10.0.0.3'));
	assert.ok(after.quarantine['10.0.0.3'] >= NOW + 24 * 3600 * 1000);
	assert.equal(after.rr, 2);
	assert.equal(after.dirty.length, 0);
	assert.equal(upserts.length, 1);
	assert.equal(upserts[0].name, 'hkg.proxyip.example.com');
	assert.equal(upserts[0].records.length, TARGET_IPS);
});

test('default region publishes the wildcard record alongside', async () => {
	const regions = fullRegions();
	regions[DEFAULT_REGION] = regions[DEFAULT_REGION].slice(0, 4);
	const state = { seed: 7, rr: 0, regions, quarantine: {}, spares: [], dirty: [] };
	const env = makeEnv(state);
	const upserts = [];
	const summary = await runSync(env, {
		now: NOW,
		dial: unusedDial,
		probeIp: async (ip) => ({ ok: true, ip, ms: 12 }),
		geolocate: async (ips) => [{ query: ips[5], status: 'success', countryCode: 'US', city: 'San Jose' }],
		upsertRecord: async (e, args) => {
			upserts.push(args);
			return { changed: true };
		},
	});

	assert.equal(summary.fill.region, DEFAULT_REGION);
	assert.equal(summary.fill.added, 1);
	assert.equal(upserts.length, 2);
	assert.equal(upserts[0].name, `${DEFAULT_REGION}.proxyip.example.com`);
	assert.equal(upserts[1].name, '*.proxyip.example.com');
	assert.equal(upserts[1].records.length, TARGET_IPS);
});

test('geo API failure is reported and does not crash the run', async () => {
	const env = makeEnv(null);
	const summary = await runSync(env, {
		now: NOW,
		dial: unusedDial,
		probeIp: async (ip) => ({ ok: true, ip, ms: 12 }),
		geolocate: async () => {
			throw new Error('geo api HTTP 429');
		},
		upsertRecord: async () => ({ changed: true }),
	});
	assert.match(summary.fill.error, /geo api HTTP 429/);
	assert.equal(summary.errors[0].error.includes('geo api HTTP 429'), true);
	const state = readState(env);
	assert.equal(state.regions.hkg.length, 0);
	assert.ok(state.seed !== 0x9e3779b9, 'cursor still advances');
});

test('DNS publish failure keeps the region dirty for retry', async () => {
	const regions = fullRegions();
	regions.hkg = regions.hkg.slice(0, 4);
	const env = makeEnv({ seed: 1, rr: 0, regions, quarantine: {}, spares: [], dirty: ['hkg'] });
	const summary = await runSync(env, {
		now: NOW,
		dial: unusedDial,
		probeIp: async (ip) => ({ ok: true, ip, ms: 10 }),
		geolocate: async () => [],
		upsertRecord: async () => {
			throw new Error('update recordset failed: HTTP 403');
		},
	});
	assert.equal(summary.errors.some((e) => e.publish === 'hkg' && /403/.test(e.error)), true);
	assert.deepEqual(readState(env).dirty, ['hkg']);
});

test('HTTP routes require the token', async () => {
	const env = makeEnv(null);
	let res = await worker.fetch(new Request('https://keeper.example/status'), env);
	assert.equal(res.status, 403);
	res = await worker.fetch(new Request('https://keeper.example/status?token=tok'), env);
	assert.equal(res.status, 200);
	const body = await res.json();
	assert.equal(Object.keys(body.regions).length, REGION_CODES.length);
});
