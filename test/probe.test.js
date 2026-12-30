import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { readFile } from 'node:fs/promises';
import { probeIp, mapLimit } from '../src/probe.js';
import { nodeDial } from '../scripts/node-dial.mjs';

const key = await readFile(new URL('./fixtures/server-key.pem', import.meta.url));
const cert = await readFile(new URL('./fixtures/server-cert.pem', import.meta.url));

async function withTlsServer(fn) {
	const server = tls.createServer({ key, cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }, (sock) => sock.end());
	await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
	try {
		await fn(server.address().port);
	} finally {
		await new Promise((resolve) => server.close(resolve));
	}
}

test('probeIp succeeds when the certificate matches the SNI', async () => {
	await withTlsServer(async (port) => {
		const r = await probeIp('127.0.0.1', { dial: nodeDial, serverName: 'probe.example.com', port, timeoutMs: 3000 });
		assert.equal(r.ok, true, r.error);
		assert.ok(r.ms >= 0);
	});
});

test('probeIp matches wildcard SAN', async () => {
	await withTlsServer(async (port) => {
		const r = await probeIp('127.0.0.1', { dial: nodeDial, serverName: 'x.wild.example.com', port, timeoutMs: 3000 });
		assert.equal(r.ok, true, r.error);
	});
});

test('probeIp rejects a certificate for another hostname', async () => {
	await withTlsServer(async (port) => {
		const r = await probeIp('127.0.0.1', { dial: nodeDial, serverName: 'other.example.com', port, timeoutMs: 3000 });
		assert.equal(r.ok, false);
		assert.match(r.error, /does not match/);
	});
});

test('probeIp fails when connection is refused', async () => {
	const r = await probeIp('127.0.0.1', { dial: nodeDial, serverName: 'probe.example.com', port: 1, timeoutMs: 1500 });
	assert.equal(r.ok, false);
});

test('mapLimit preserves order and bounds concurrency', async () => {
	let active = 0;
	let peak = 0;
	const out = await mapLimit([1, 2, 3, 4, 5, 6, 7], 3, async (n) => {
		active++;
		peak = Math.max(peak, active);
		await new Promise((r) => setTimeout(r, 5));
		active--;
		return n * 2;
	});
	assert.deepEqual(out, [2, 4, 6, 8, 10, 12, 14]);
	assert.ok(peak <= 3);
});
