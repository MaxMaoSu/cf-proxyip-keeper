// Cloudflare Worker: keeps 5 verified official Cloudflare "proxyIP" addresses per region,
// re-probes only what is in use, and publishes changes to Huawei Cloud DNS.

import { REGION_CODES, DEFAULT_REGION, matchRegion } from './regions.js';
import { generateCandidates } from './candidates.js';
import { probeIp, mapLimit } from './probe.js';
import { upsertRecord } from './huawei.js';

export const TARGET_IPS = 5;
export const STATE_KEY = 'state_v1';
const QUARANTINE_MS = 24 * 3600 * 1000;
const PROBE_CONCURRENCY = 5;
const HEALTH_REGIONS_PER_RUN = 2;
const SAMPLE_SIZE = 300;
const GEO_BATCH_SIZE = 100;
const MAX_FILL_PROBES_DEFAULT = 12;
const MAX_PUBLISH_PER_RUN = 3;
const DEFAULT_PROBE_HOSTNAME = 'www.cloudflare.com';
const DEFAULT_TTL = 120;
const MAX_SPARES = 30;

function emptyState() {
	const regions = {};
	for (const code of REGION_CODES) regions[code] = [];
	return { seed: 0x9e3779b9, rr: 0, regions, quarantine: {}, spares: [], dirty: [], lastRun: null };
}

export function normalizeState(raw) {
	const base = emptyState();
	if (!raw || typeof raw !== 'object') return base;
	const regions = { ...base.regions };
	for (const code of REGION_CODES) {
		if (Array.isArray(raw.regions?.[code])) regions[code] = raw.regions[code];
	}
	return {
		seed: Number.isFinite(raw.seed) ? raw.seed >>> 0 : base.seed,
		rr: Number.isFinite(raw.rr) ? raw.rr : 0,
		regions,
		quarantine: raw.quarantine && typeof raw.quarantine === 'object' ? raw.quarantine : {},
		spares: Array.isArray(raw.spares) ? raw.spares : [],
		dirty: Array.isArray(raw.dirty) ? raw.dirty : [],
		lastRun: raw.lastRun ?? null,
	};
}

function pruneState(state, now) {
	for (const [ip, until] of Object.entries(state.quarantine)) {
		if (!(until > now)) delete state.quarantine[ip];
	}
}

function markDirty(state, code) {
	if (!state.dirty.includes(code)) state.dirty.push(code);
}

function pickHealthRegions(state) {
	const picked = [];
	let scanned = 0;
	const n = REGION_CODES.length;
	while (picked.length < HEALTH_REGIONS_PER_RUN && scanned < n) {
		const code = REGION_CODES[state.rr % n];
		state.rr = (state.rr + 1) % n;
		scanned++;
		if ((state.regions[code] || []).length >= TARGET_IPS) picked.push(code);
	}
	return picked;
}

export async function geolocateBatch(env, ips, fetchImpl = fetch) {
	const endpoint = env.GEO_API || 'http://ip-api.com/batch?fields=status,countryCode,regionName,city,query';
	const out = [];
	for (let i = 0; i < ips.length; i += GEO_BATCH_SIZE) {
		const chunk = ips.slice(i, i + GEO_BATCH_SIZE);
		const res = await fetchImpl(endpoint, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(chunk.map((query) => ({ query }))),
		});
		if (!res.ok) throw new Error(`geo api HTTP ${res.status}`);
		const data = await res.json();
		if (!Array.isArray(data)) throw new Error('geo api returned non-array');
		out.push(...data);
	}
	return out;
}

async function fillRegion({ env, state, code, now, probe, dial, serverName, geolocate, budget }) {
	const list = state.regions[code];
	let probesLeft = budget;
	let added = 0;
	let probed = 0;
	const tried = new Set(list.map((x) => x.ip));

	const runProbes = async (candidates) => {
		const take = [];
		for (const ip of candidates) {
			if (take.length >= probesLeft) break;
			if (tried.has(ip) || state.quarantine[ip]) continue;
			tried.add(ip);
			take.push(ip);
		}
		if (!take.length) return;
		probed += take.length;
		probesLeft -= take.length;
		const results = await mapLimit(take, PROBE_CONCURRENCY, (ip) => probe(ip, { dial, serverName }));
		for (const r of results) {
			if (r.ok) {
				if (list.length < TARGET_IPS) {
					list.push({ ip: r.ip, lat: r.ms, at: now });
					added++;
					state.spares = state.spares.filter((s) => s.ip !== r.ip);
				} else if (!state.spares.some((s) => s.ip === r.ip)) {
					state.spares.push({ ip: r.ip, region: code, lat: r.ms, at: now });
				}
			} else {
				state.quarantine[r.ip] = now + QUARANTINE_MS;
				state.spares = state.spares.filter((s) => s.ip !== r.ip);
			}
		}
	};

	// Prefer spares already verified in this region before touching new candidates.
	await runProbes(state.spares.filter((s) => s.region === code).map((s) => s.ip));

	let geoCount = 0;
	let matched = 0;
	let error = null;
	if (list.length < TARGET_IPS && probesLeft > 0) {
		const { ips: sample, seed } = generateCandidates(state.seed, SAMPLE_SIZE);
		state.seed = seed;
		let geo = null;
		try {
			geo = await geolocate(sample);
		} catch (err) {
			error = `geo lookup failed: ${err?.message || err}`;
		}
		if (Array.isArray(geo)) {
			geoCount = geo.length;
			const matches = [];
			for (const rec of geo) {
				if (!rec || rec.status !== 'success') continue;
				if (matchRegion(rec) !== code) continue;
				matched++;
				matches.push(rec.query);
			}
			await runProbes(matches);
		}
	}

	if (state.spares.length > MAX_SPARES) state.spares = state.spares.slice(-MAX_SPARES);
	return { added, probed, total: list.length, geoCount, matched, error };
}

async function publishDirty(env, state, summary, deps = {}) {
	const upsert = deps.upsertRecord ?? upsertRecord;
	const ttl = Number(env.TTL || DEFAULT_TTL);
	if (!env.RECORD_SUFFIX) {
		summary.errors.push({ publish: 'config', error: 'RECORD_SUFFIX is not configured' });
		return;
	}
	let attempts = 0;
	for (const code of [...state.dirty]) {
		if (attempts >= MAX_PUBLISH_PER_RUN) break;
		const ips = (state.regions[code] || []).map((x) => x.ip);
		if (!ips.length) continue; // wait for a refill before touching DNS
		attempts++;
		try {
			const name = `${code}.${env.RECORD_SUFFIX}`;
			const res = await upsert(env, { name, type: 'A', ttl, records: ips });
			summary.published.push({ name, count: ips.length, changed: res?.changed !== false });
			if (code === DEFAULT_REGION) {
				const wildcard = `*.${env.RECORD_SUFFIX}`;
				const wres = await upsert(env, { name: wildcard, type: 'A', ttl, records: ips });
				summary.published.push({ name: wildcard, count: ips.length, changed: wres?.changed !== false });
			}
			state.dirty = state.dirty.filter((c) => c !== code);
		} catch (err) {
			summary.errors.push({ publish: code, error: err?.message || String(err) });
		}
	}
}

/**
 * One scheduled pass: health-check up to two regions, top up the most deficient
 * region, then publish dirty regions to Huawei Cloud DNS.
 */
export async function runSync(env, deps = {}) {
	if (!env?.STATE) throw new Error('STATE KV binding is missing');
	const now = deps.now ?? Date.now();
	const probe = deps.probeIp ?? probeIp;
	// cloudflare:sockets is unavailable under Node tests, so load the dialer lazily
	// only when the caller did not inject one.
	const dial = deps.dial ?? (await import('./sockets-dial.js')).socketsDial;
	const serverName = deps.serverName ?? env.PROBE_HOSTNAME ?? DEFAULT_PROBE_HOSTNAME;
	const geolocate = deps.geolocate ?? ((ips) => geolocateBatch(env, ips, deps.fetchImpl));
	const state = normalizeState(await env.STATE.get(STATE_KEY, 'json'));
	pruneState(state, now);
	const summary = { at: now, probeHostname: serverName, health: [], fill: null, published: [], errors: [] };

	for (const code of pickHealthRegions(state)) {
		const list = state.regions[code];
		const results = await mapLimit(list, PROBE_CONCURRENCY, (entry) => probe(entry.ip, { dial, serverName }));
		const kept = [];
		let lost = 0;
		results.forEach((r, i) => {
			if (r.ok) kept.push({ ip: list[i].ip, lat: r.ms, at: now });
			else {
				lost++;
				state.quarantine[list[i].ip] = now + QUARANTINE_MS;
			}
		});
		state.regions[code] = kept;
		summary.health.push({ region: code, ok: kept.length, lost });
		if (lost > 0) markDirty(state, code);
	}

	const deficient = REGION_CODES.filter((c) => state.regions[c].length < TARGET_IPS).sort(
		(a, b) => state.regions[a].length - state.regions[b].length
	);
	if (deficient.length) {
		const code = deficient[0];
		const budget = Math.max(1, Number(env.MAX_FILL_PROBES) || MAX_FILL_PROBES_DEFAULT);
		const result = await fillRegion({ env, state, code, now, probe, dial, serverName, geolocate, budget });
		summary.fill = { region: code, ...result };
		if (result.added > 0) markDirty(state, code);
		if (result.error) summary.errors.push({ fill: code, error: result.error });
	}

	await publishDirty(env, state, summary, deps);

	state.lastRun = summary;
	await env.STATE.put(STATE_KEY, JSON.stringify(state));
	return summary;
}

function viewState(state) {
	const regions = {};
	for (const code of REGION_CODES) {
		const list = state.regions[code] || [];
		regions[code] = { count: list.length, ips: list.map((x) => ({ ip: x.ip, lat: x.lat, at: x.at })) };
	}
	return {
		regions,
		dirty: state.dirty,
		quarantine: Object.keys(state.quarantine).length,
		spares: state.spares.length,
		rr: state.rr,
		seed: state.seed,
		lastRun: state.lastRun,
	};
}

function json(data, status = 200) {
	return new Response(JSON.stringify(data, null, 2), {
		status,
		headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
	});
}

export default {
	async scheduled(controller, env, ctx) {
		ctx.waitUntil(
			runSync(env).catch((err) => {
				console.error('sync failed:', err?.stack || err);
			})
		);
	},
	async fetch(request, env) {
		const url = new URL(request.url);
		const authorized = Boolean(env.TOKEN) && url.searchParams.get('token') === env.TOKEN;
		if (url.pathname === '/status') {
			if (!authorized) return json({ error: 'forbidden' }, 403);
			if (!env.STATE) return json({ error: 'STATE KV binding is missing' }, 500);
			const state = normalizeState(await env.STATE.get(STATE_KEY, 'json'));
			return json(viewState(state));
		}
		if (url.pathname === '/sync') {
			if (!authorized) return json({ error: 'forbidden' }, 403);
			try {
				return json(await runSync(env));
			} catch (err) {
				return json({ error: err?.message || String(err) }, 500);
			}
		}
		return json({ ok: true, routes: ['/status?token=...', '/sync?token=...'] });
	},
};
