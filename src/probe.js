// Probe whether an address behaves as a Cloudflare edge that routes TLS by SNI,
// which is exactly what edgetunnel needs from a "反代 IP" (proxyIP).
//
// The dialer is injected so the same logic runs inside a Worker (cloudflare:sockets)
// and in Node tests (net/tls).

import { buildClientHello, Tls12Session } from './tls12.js';
import { parseDnsNames, certMatchesHost } from './x509.js';

function withTimeout(promise, ms, onTimeout) {
	if (!(ms > 0)) {
		onTimeout?.();
		return Promise.reject(new Error('timeout'));
	}
	let timer;
	const timeout = new Promise((_, reject) => {
		timer = setTimeout(() => {
			onTimeout?.();
			reject(new Error('timeout'));
		}, ms);
	});
	return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * @param {string} ip
 * @param {object} options
 * @param {(address: {hostname: string, port: number}) => any} options.dial returns an object
 *   with `readable`/`writable` Web Streams (and optionally `opened`, `close`)
 * @param {string} options.serverName SNI + certificate hostname to require
 * @param {number} [options.timeoutMs]
 * @returns {Promise<{ok: boolean, ip: string, ms: number, error?: string}>}
 */
export async function probeIp(ip, { dial, serverName, timeoutMs = 2500, port = 443 }) {
	const started = Date.now();
	let socket;
	let reader;
	try {
		socket = dial({ hostname: ip, port });
		if (socket?.opened) await withTimeout(socket.opened, timeoutMs);

		const writer = socket.writable.getWriter();
		try {
			await withTimeout(writer.write(buildClientHello(serverName)), timeoutMs);
		} finally {
			try {
				writer.releaseLock();
			} catch {}
		}

		reader = socket.readable.getReader();
		const session = new Tls12Session();
		for (;;) {
			const remaining = timeoutMs - (Date.now() - started);
			let chunk;
			try {
				chunk = await withTimeout(reader.read(), remaining);
			} catch (err) {
				return { ok: false, ip, ms: Date.now() - started, error: err?.message || String(err) };
			}
			if (chunk.done) {
				return { ok: false, ip, ms: Date.now() - started, error: 'connection closed before certificate' };
			}
			const outcome = session.feed(chunk.value);
			if (outcome.status === 'need-more') continue;
			const ms = Date.now() - started;
			if (outcome.status === 'fail') return { ok: false, ip, ms, error: outcome.error };
			const names = parseDnsNames(outcome.certDer);
			if (certMatchesHost(names, serverName)) return { ok: true, ip, ms };
			return {
				ok: false,
				ip,
				ms,
				error: `certificate does not match ${serverName} (SAN: ${names.join(',') || 'none'})`,
			};
		}
	} catch (err) {
		return { ok: false, ip, ms: Date.now() - started, error: err?.message || String(err) };
	} finally {
		try {
			await reader?.cancel();
		} catch {}
		try {
			await socket?.close?.();
		} catch {}
	}
}

/** Run an async mapper with bounded concurrency, preserving input order. */
export async function mapLimit(items, limit, fn) {
	const results = new Array(items.length);
	let next = 0;
	const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
		for (;;) {
			const i = next++;
			if (i >= items.length) return;
			results[i] = await fn(items[i], i);
		}
	});
	await Promise.all(workers);
	return results;
}
