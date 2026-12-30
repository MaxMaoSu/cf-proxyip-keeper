import test from 'node:test';
import assert from 'node:assert/strict';
import { buildClientHello, Tls12Session } from '../src/tls12.js';

test('buildClientHello produces a TLS handshake record carrying the SNI', () => {
	const hello = buildClientHello('probe.example.com');
	assert.equal(hello[0], 0x16); // handshake
	assert.equal(hello[1], 0x03);
	assert.equal(hello[2], 0x01);
	const recordLen = (hello[3] << 8) | hello[4];
	assert.equal(recordLen, hello.length - 5);
	assert.equal(hello[5], 0x01); // ClientHello
	const text = Buffer.from(hello).toString('latin1');
	assert.ok(text.includes('probe.example.com'));
	// no TLS 1.3 markers: no supported_versions extension
	assert.equal(text.includes('\x00\x2b'), false);
});

test('Tls12Session reports need-more until a full record arrives', () => {
	const session = new Tls12Session();
	const partial = new Uint8Array([0x16, 0x03, 0x03, 0x00, 0x02, 0x02]);
	assert.equal(session.feed(partial).status, 'need-more');
});

test('Tls12Session fails on alert records', () => {
	const session = new Tls12Session();
	const alert = new Uint8Array([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
	const outcome = session.feed(alert);
	assert.equal(outcome.status, 'fail');
	assert.match(outcome.error, /alert/);
});

test('Tls12Session fails when server hello has no certificate', () => {
	const session = new Tls12Session();
	// handshake message type 14 (ServerHelloDone) inside a handshake record
	const msg = [14, 0, 0, 0];
	const record = new Uint8Array([0x16, 0x03, 0x03, 0, msg.length, ...msg]);
	const outcome = session.feed(record);
	assert.equal(outcome.status, 'fail');
});
