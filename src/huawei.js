// Huawei Cloud DNS API client with SDK-HMAC-SHA256 request signing (Web Crypto).
// Endpoint: https://dns.myhuaweicloud.com, v2.1 recordsets API.

export const DNS_ENDPOINT = 'https://dns.myhuaweicloud.com';
const DNS_HOST = 'dns.myhuaweicloud.com';
const CONTENT_TYPE = 'application/json';

const encoder = new TextEncoder();

function toHex(bytes) {
	let out = '';
	for (const b of bytes) out += b.toString(16).padStart(2, '0');
	return out;
}

async function sha256Hex(text) {
	const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
	return toHex(new Uint8Array(digest));
}

async function hmacSha256Hex(key, text) {
	const cryptoKey = await crypto.subtle.importKey(
		'raw',
		encoder.encode(key),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const sig = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(text));
	return toHex(new Uint8Array(sig));
}

export function formatSdkDate(date) {
	// 2026-12-30T01:02:03.456Z -> 20261230T010203Z
	return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

function canonicalQueryString(query) {
	return Object.keys(query || {})
		.filter((k) => query[k] !== undefined && query[k] !== null)
		.sort()
		.map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(String(query[k]))}`)
		.join('&');
}

/**
 * Build signed headers for a Huawei Cloud API request.
 * Signing path must end with '/', while the actual request uses the raw path.
 */
export async function signRequest({ method, path, query = {}, body = '', ak, sk, date = new Date() }) {
	const sdkDate = formatSdkDate(date);
	const qs = canonicalQueryString(query);
	const signPath = path.endsWith('/') ? path : path + '/';
	const payloadHash = await sha256Hex(body);
	const canonicalHeaders = `content-type:${CONTENT_TYPE}\nhost:${DNS_HOST}\nx-sdk-date:${sdkDate}\n`;
	const signedHeaders = 'content-type;host;x-sdk-date';
	const canonicalRequest = [
		method.toUpperCase(),
		signPath,
		qs,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	].join('\n');
	const stringToSign = `SDK-HMAC-SHA256\n${sdkDate}\n${await sha256Hex(canonicalRequest)}`;
	const signature = await hmacSha256Hex(sk, stringToSign);
	return {
		queryString: qs,
		sdkDate,
		headers: {
			'Content-Type': CONTENT_TYPE,
			'X-Sdk-Date': sdkDate,
			Authorization: `SDK-HMAC-SHA256 Access=${ak}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
		},
	};
}

export async function dnsApi(env, { method, path, query, body }, { fetchImpl = fetch, now = new Date() } = {}) {
	const bodyText = body === undefined ? '' : JSON.stringify(body);
	const { headers, queryString } = await signRequest({
		method,
		path,
		query,
		body: bodyText,
		ak: env.HUAWEI_AK,
		sk: env.HUAWEI_SK,
		date: now,
	});
	const url = `${DNS_ENDPOINT}${path}${queryString ? '?' + queryString : ''}`;
	const res = await fetchImpl(url, {
		method,
		headers,
		body: method === 'GET' || method === 'DELETE' ? undefined : bodyText,
	});
	const text = await res.text();
	let data;
	try {
		data = text ? JSON.parse(text) : {};
	} catch {
		data = { raw: text };
	}
	return { status: res.status, ok: res.ok, data };
}

function sameRecordSet(a, b) {
	if (a.length !== b.length) return false;
	const x = [...a].sort();
	const y = [...b].sort();
	return x.every((v, i) => v === y[i]);
}

function errorText(res) {
	const d = res.data || {};
	return `HTTP ${res.status} ${d.error_code || d.code || ''} ${d.error_msg || d.message || JSON.stringify(d).slice(0, 200)}`.trim();
}

/**
 * Create or replace the A record set for `name` with exactly `records`.
 * @returns {Promise<{changed: boolean, id?: string}>}
 */
export async function upsertRecord(env, { name, type = 'A', ttl, records }, deps = {}) {
	if (!env.ZONE_ID) throw new Error('ZONE_ID is not configured');
	if (!Array.isArray(records) || records.length === 0) throw new Error('records must be a non-empty array');
	const fqdn = name.endsWith('.') ? name : name + '.';
	const basePath = `/v2.1/zones/${env.ZONE_ID}/recordsets`;

	const listed = await dnsApi(
		env,
		{ method: 'GET', path: basePath, query: { name: fqdn, type, search_mode: 'equal', limit: 50 } },
		deps
	);
	if (!listed.ok) throw new Error(`list recordsets failed: ${errorText(listed)}`);
	const existing = (listed.data.recordsets || []).find((r) => r.name === fqdn && r.type === type);

	if (existing) {
		if (sameRecordSet(existing.records || [], records) && existing.ttl === ttl) {
			return { changed: false, id: existing.id };
		}
		const updated = await dnsApi(
			env,
			{
				method: 'PUT',
				path: `${basePath}/${existing.id}`,
				body: { name: fqdn, type, ttl, records },
			},
			deps
		);
		if (!updated.ok) throw new Error(`update recordset failed: ${errorText(updated)}`);
		return { changed: true, id: existing.id };
	}

	const created = await dnsApi(
		env,
		{ method: 'POST', path: basePath, body: { name: fqdn, type, ttl, records } },
		deps
	);
	if (!created.ok) throw new Error(`create recordset failed: ${errorText(created)}`);
	return { changed: true, id: created.data.id };
}
