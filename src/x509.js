// Minimal DER parsing: extract dNSName entries from an X.509 certificate's SAN extension.

const SAN_OID = [0x55, 0x1d, 0x11]; // 2.5.29.17

function readTlv(buf, offset) {
	if (offset + 2 > buf.length) return null;
	const tag = buf[offset];
	let p = offset + 1;
	let len = buf[p++];
	if (len & 0x80) {
		const n = len & 0x7f;
		if (n === 0 || n > 3 || p + n > buf.length) return null;
		len = 0;
		for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
		p += n;
	}
	if (p + len > buf.length) return null;
	return { tag, start: p, end: p + len, next: p + len };
}

function children(buf, tlv) {
	const out = [];
	if (!tlv) return out;
	let p = tlv.start;
	while (p < tlv.end) {
		const child = readTlv(buf, p);
		if (!child || child.next <= p) break;
		out.push(child);
		p = child.next;
	}
	return out;
}

function bytesEqual(a, b) {
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
	return true;
}

function ascii(buf, start, end) {
	let s = '';
	for (let i = start; i < end; i++) s += String.fromCharCode(buf[i]);
	return s;
}

/**
 * @param {Uint8Array} der DER-encoded certificate
 * @returns {string[]} dNSName values from subjectAltName, or [] when absent/unparseable
 */
export function parseDnsNames(der) {
	try {
		const cert = readTlv(der, 0);
		if (!cert || cert.tag !== 0x30) return [];
		const tbs = children(der, cert)[0];
		if (!tbs || tbs.tag !== 0x30) return [];
		const extWrapper = children(der, tbs).find((c) => c.tag === 0xa3);
		if (!extWrapper) return [];
		const extsSeq = readTlv(der, extWrapper.start);
		if (!extsSeq || extsSeq.tag !== 0x30) return [];

		const names = [];
		for (const extTlv of children(der, extsSeq)) {
			if (extTlv.tag !== 0x30) continue;
			const parts = children(der, extTlv);
			if (parts.length < 2 || parts[0].tag !== 0x06) continue;
			const oid = der.subarray(parts[0].start, parts[0].end);
			if (!bytesEqual(oid, SAN_OID)) continue;
			const valueTlv = parts[parts.length - 1];
			if (valueTlv.tag !== 0x04) continue;
			const generalNames = readTlv(der, valueTlv.start);
			if (!generalNames || generalNames.tag !== 0x30) continue;
			for (const gn of children(der, generalNames)) {
				if (gn.tag === 0x82) names.push(ascii(der, gn.start, gn.end).toLowerCase());
			}
		}
		return names;
	} catch {
		return [];
	}
}

/**
 * Match a hostname against certificate dNSName entries, supporting a single-label
 * leftmost wildcard (RFC 6125 style).
 */
export function certMatchesHost(names, host) {
	const target = String(host || '').toLowerCase().replace(/\.$/, '');
	if (!target) return false;
	for (const raw of names) {
		const name = raw.replace(/\.$/, '');
		if (name === target) return true;
		if (name.startsWith('*.')) {
			const suffix = name.slice(1); // ".example.com"
			if (target.endsWith(suffix)) {
				const label = target.slice(0, target.length - suffix.length);
				if (label && !label.includes('.')) return true;
			}
		}
	}
	return false;
}
