import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { parseDnsNames, certMatchesHost } from '../src/x509.js';

const der = new Uint8Array(await readFile(new URL('./fixtures/server-cert.der', import.meta.url)));

test('parseDnsNames extracts SAN dNSName entries', () => {
	const names = parseDnsNames(der);
	assert.deepEqual(names.sort(), ['*.wild.example.com', 'probe.example.com']);
});

test('parseDnsNames returns [] on garbage input', () => {
	assert.deepEqual(parseDnsNames(new Uint8Array([0x30, 0x05, 1, 2, 3])), []);
	assert.deepEqual(parseDnsNames(new Uint8Array(0)), []);
});

test('certMatchesHost exact and wildcard matching', () => {
	const names = ['probe.example.com', '*.wild.example.com'];
	assert.equal(certMatchesHost(names, 'probe.example.com'), true);
	assert.equal(certMatchesHost(names, 'PROBE.example.com.'), true);
	assert.equal(certMatchesHost(names, 'a.wild.example.com'), true);
	assert.equal(certMatchesHost(names, 'a.b.wild.example.com'), false);
	assert.equal(certMatchesHost(names, 'wild.example.com'), false);
	assert.equal(certMatchesHost(names, 'other.example.com'), false);
	assert.equal(certMatchesHost([], 'probe.example.com'), false);
});
