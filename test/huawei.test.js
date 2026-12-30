import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { signRequest, formatSdkDate, upsertRecord } from '../src/huawei.js';

test('formatSdkDate produces the compact UTC timestamp', () => {
	assert.equal(formatSdkDate(new Date('2026-12-30T01:02:03.456Z')), '20261230T010203Z');
});

test('signRequest signs canonical request with SDK-HMAC-SHA256', async () => {
	const date = new Date('2026-12-30T01:02:03Z');
	const body = JSON.stringify({ name: 'hkg.proxyip.example.com.', type: 'A', ttl: 120, records: ['1.1.1.1'] });
	const { headers, queryString } = await signRequest({
		method: 'post',
		path: '/v2.1/zones/z1/recordsets',
		query: { type: 'A', name: 'hkg.proxyip.example.com.' },
		body,
		ak: 'AKTEST',
		sk: 'SKTEST',
		date,
	});
	assert.equal(queryString, 'name=hkg.proxyip.example.com.&type=A');
	assert.equal(headers['X-Sdk-Date'], '20261230T010203Z');
	assert.ok(headers.Authorization.startsWith('SDK-HMAC-SHA256 Access=AKTEST, SignedHeaders=content-type;host;x-sdk-date, Signature='));

	// Recompute independently with node:crypto.
	const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
	const canonical = [
		'POST',
		'/v2.1/zones/z1/recordsets/',
		'name=hkg.proxyip.example.com.&type=A',
		'content-type:application/json\nhost:dns.myhuaweicloud.com\nx-sdk-date:20261230T010203Z\n',
		'content-type;host;x-sdk-date',
		sha(body),
	].join('\n');
	const sts = `SDK-HMAC-SHA256\n20261230T010203Z\n${sha(canonical)}`;
	const expected = crypto.createHmac('sha256', 'SKTEST').update(sts).digest('hex');
	assert.ok(headers.Authorization.endsWith(`Signature=${expected}`));
});

function fakeFetch(responses) {
	const calls = [];
	const fn = async (url, init) => {
		calls.push({ url, init });
		const next = responses.shift();
		return { ok: next.status < 400, status: next.status, text: async () => JSON.stringify(next.body) };
	};
	fn.calls = calls;
	return fn;
}

const env = { HUAWEI_AK: 'AK', HUAWEI_SK: 'SK', ZONE_ID: 'z1' };

test('upsertRecord creates a record set when absent', async () => {
	const f = fakeFetch([
		{ status: 200, body: { recordsets: [] } },
		{ status: 200, body: { id: 'r1' } },
	]);
	const r = await upsertRecord(
		env,
		{ name: 'hkg.proxyip.example.com', ttl: 120, records: ['1.1.1.1', '2.2.2.2'] },
		{ fetchImpl: f, now: new Date('2026-12-30T00:00:00Z') }
	);
	assert.equal(r.changed, true);
	assert.equal(r.id, 'r1');
	assert.equal(f.calls.length, 2);
	assert.equal(f.calls[0].init.method, 'GET');
	assert.match(f.calls[0].url, /names?=hkg\.proxyip\.example\.com\./);
	assert.equal(f.calls[1].init.method, 'POST');
	const body = JSON.parse(f.calls[1].init.body);
	assert.equal(body.name, 'hkg.proxyip.example.com.');
	assert.equal(body.type, 'A');
	assert.equal(body.ttl, 120);
	assert.deepEqual(body.records, ['1.1.1.1', '2.2.2.2']);
	assert.equal(f.calls[1].init.headers.Host, undefined);
});

test('upsertRecord updates an existing record set in place', async () => {
	const f = fakeFetch([
		{
			status: 200,
			body: { recordsets: [{ id: 'r2', name: 'hkg.proxyip.example.com.', type: 'A', ttl: 120, records: ['9.9.9.9'] }] },
		},
		{ status: 200, body: { id: 'r2' } },
	]);
	const r = await upsertRecord(
		env,
		{ name: 'hkg.proxyip.example.com', ttl: 120, records: ['1.1.1.1'] },
		{ fetchImpl: f, now: new Date('2026-12-30T00:00:00Z') }
	);
	assert.equal(r.changed, true);
	assert.equal(f.calls[1].init.method, 'PUT');
	assert.match(f.calls[1].url, /\/v2\.1\/zones\/z1\/recordsets\/r2$/);
});

test('upsertRecord skips when records and ttl already match', async () => {
	const f = fakeFetch([
		{
			status: 200,
			body: {
				recordsets: [{ id: 'r2', name: 'hkg.proxyip.example.com.', type: 'A', ttl: 120, records: ['2.2.2.2', '1.1.1.1'] }],
			},
		},
	]);
	const r = await upsertRecord(
		env,
		{ name: 'hkg.proxyip.example.com', ttl: 120, records: ['1.1.1.1', '2.2.2.2'] },
		{ fetchImpl: f, now: new Date('2026-12-30T00:00:00Z') }
	);
	assert.equal(r.changed, false);
	assert.equal(f.calls.length, 1);
});

test('upsertRecord surfaces API errors', async () => {
	const f = fakeFetch([{ status: 400, body: { error_code: 'DNS.0001', error_msg: 'bad zone' } }]);
	await assert.rejects(
		upsertRecord(env, { name: 'hkg.proxyip.example.com', ttl: 120, records: ['1.1.1.1'] }, { fetchImpl: f }),
		/update|list recordsets failed: HTTP 400 DNS\.0001 bad zone/
	);
});
