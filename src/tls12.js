// Minimal TLS 1.2 client handshake just deep enough to receive the server Certificate
// message in plaintext (TLS 1.3 certificates are encrypted, so 1.3 is deliberately not offered).

const encoder = new TextEncoder();

function u16(n) {
	return [(n >> 8) & 0xff, n & 0xff];
}

function u24(n) {
	return [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

function concat(...parts) {
	const total = parts.reduce((n, p) => n + p.length, 0);
	const out = new Uint8Array(total);
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.length;
	}
	return out;
}

/**
 * Build a TLS 1.2 ClientHello record (no supported_versions / key_share extensions,
 * so the server sticks to TLS 1.2 and sends its Certificate unencrypted).
 */
export function buildClientHello(serverName) {
	const nameBytes = encoder.encode(serverName);
	const random = crypto.getRandomValues(new Uint8Array(32));
	const sessionId = crypto.getRandomValues(new Uint8Array(32));

	const cipherIds = [0xc02f, 0xc02b, 0xc030, 0xc023, 0x009e, 0xcca8];
	const ciphers = concat(...cipherIds.map((c) => new Uint8Array(u16(c))));

	const exts = [];
	// server_name
	{
		const entry = concat(new Uint8Array([0]), new Uint8Array(u16(nameBytes.length)), nameBytes);
		const list = concat(new Uint8Array(u16(entry.length)), entry);
		exts.push(new Uint8Array([...u16(0x0000), ...u16(list.length)]), list);
	}
	// supported_groups: x25519, secp256r1, secp384r1
	{
		const groups = concat(...[0x001d, 0x0017, 0x0018].map((g) => new Uint8Array(u16(g))));
		const body = concat(new Uint8Array(u16(groups.length)), groups);
		exts.push(new Uint8Array([...u16(0x000a), ...u16(body.length)]), body);
	}
	// ec_point_formats: uncompressed
	exts.push(new Uint8Array([...u16(0x000b), ...u16(2), 1, 0]));
	// signature_algorithms
	{
		const sigs = concat(
			...[0x0403, 0x0804, 0x0401, 0x0805, 0x0503, 0x0806, 0x0603, 0x0201].map((s) => new Uint8Array(u16(s)))
		);
		const body = concat(new Uint8Array(u16(sigs.length)), sigs);
		exts.push(new Uint8Array([...u16(0x000d), ...u16(body.length)]), body);
	}
	// ALPN: http/1.1
	{
		const proto = encoder.encode('http/1.1');
		const list = concat(new Uint8Array([proto.length]), proto);
		const body = concat(new Uint8Array(u16(list.length)), list);
		exts.push(new Uint8Array([...u16(0x0010), ...u16(body.length)]), body);
	}
	// extended_master_secret (empty)
	exts.push(new Uint8Array([...u16(0x0017), 0, 0]));
	// renegotiation_info (empty)
	exts.push(new Uint8Array([...u16(0xff01), 0, 1, 0]));

	const extensions = concat(...exts);
	const body = concat(
		new Uint8Array([0x03, 0x03]),
		random,
		new Uint8Array([sessionId.length]),
		sessionId,
		new Uint8Array(u16(ciphers.length)),
		ciphers,
		new Uint8Array([1, 0]),
		new Uint8Array(u16(extensions.length)),
		extensions
	);
	const handshake = concat(new Uint8Array([0x01, ...u24(body.length)]), body);
	return concat(new Uint8Array([0x16, 0x03, 0x01, ...u16(handshake.length)]), handshake);
}

function readU24(buf, off) {
	return ((buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2]) >>> 0;
}

/**
 * Incrementally consumes TLS records and handshake messages from the server.
 * feed() returns:
 *   { status: 'need-more' }
 *   { status: 'ok', certDer: Uint8Array }
 *   { status: 'fail', error: string }
 */
export class Tls12Session {
	constructor() {
		this.recordBuf = new Uint8Array(0);
		this.handshakeBuf = new Uint8Array(0);
		this.done = false;
	}

	feed(chunk) {
		if (this.done) return this.done;
		this.recordBuf = concat(this.recordBuf, chunk);
		while (this.recordBuf.length >= 5) {
			const type = this.recordBuf[0];
			const len = (this.recordBuf[3] << 8) | this.recordBuf[4];
			if (this.recordBuf.length < 5 + len) break;
			const fragment = this.recordBuf.slice(5, 5 + len);
			this.recordBuf = this.recordBuf.slice(5 + len);
			const outcome = this.handleRecord(type, fragment);
			if (outcome) {
				this.done = outcome;
				return outcome;
			}
		}
		return { status: 'need-more' };
	}

	handleRecord(type, fragment) {
		if (type === 21) {
			const desc = fragment.length >= 2 ? fragment[1] : -1;
			return { status: 'fail', error: `tls alert ${desc}` };
		}
		if (type === 20) return null; // ChangeCipherSpec
		if (type !== 22) return null; // ignore others until certificate arrives
		this.handshakeBuf = concat(this.handshakeBuf, fragment);
		while (this.handshakeBuf.length >= 4) {
			const msgType = this.handshakeBuf[0];
			const len = readU24(this.handshakeBuf, 1);
			if (this.handshakeBuf.length < 4 + len) break;
			const body = this.handshakeBuf.slice(4, 4 + len);
			this.handshakeBuf = this.handshakeBuf.slice(4 + len);
			const outcome = this.handleHandshake(msgType, body);
			if (outcome) return outcome;
		}
		return null;
	}

	handleHandshake(msgType, body) {
		if (msgType === 2) {
			// ServerHello: legacy_version(2) random(32) session_id_len(1) session_id cipher(2) compression(1) [extensions]
			if (body.length < 38) return { status: 'fail', error: 'short server hello' };
			const legacyVersion = (body[0] << 8) | body[1];
			if (legacyVersion !== 0x0303 && legacyVersion !== 0x0302 && legacyVersion !== 0x0301) {
				return { status: 'fail', error: `unexpected server version 0x${legacyVersion.toString(16)}` };
			}
			const sidLen = body[34];
			let off = 35 + sidLen;
			if (off + 3 > body.length) return { status: 'fail', error: 'malformed server hello' };
			const cipher = (body[off] << 8) | body[off + 1];
			off += 3; // cipher + compression
			if (off + 2 <= body.length) {
				const extLen = (body[off] << 8) | body[off + 1];
				let p = off + 2;
				const end = Math.min(body.length, off + 2 + extLen);
				while (p + 4 <= end) {
					const extType = (body[p] << 8) | body[p + 1];
					const l = (body[p + 2] << 8) | body[p + 3];
					if (extType === 0x002b && p + 4 + l <= end && l >= 2) {
						const selected = (body[p + 4] << 8) | body[p + 5];
						if (selected === 0x0304) return { status: 'fail', error: 'server selected TLS 1.3' };
					}
					p += 4 + l;
				}
			}
			// Any cipher outside our TLS 1.2 offer would mean the server ignored our version pin.
			const offered = new Set([0xc02f, 0xc02b, 0xc030, 0xc023, 0x009e, 0xcca8]);
			if (!offered.has(cipher)) return { status: 'fail', error: `unexpected cipher 0x${cipher.toString(16)}` };
			return null;
		}
		if (msgType === 11) {
			// Certificate: list_len(3) then entries of cert_len(3) + DER
			if (body.length < 6) return { status: 'fail', error: 'short certificate message' };
			const total = readU24(body, 0);
			if (3 + total > body.length) return { status: 'fail', error: 'truncated certificate list' };
			const certLen = readU24(body, 3);
			if (6 + certLen > body.length) return { status: 'fail', error: 'truncated certificate' };
			return { status: 'ok', certDer: body.slice(6, 6 + certLen) };
		}
		if (msgType === 14) {
			return { status: 'fail', error: 'server hello done without certificate' };
		}
		return null;
	}
}
