// Candidate official Cloudflare IPv4 addresses sampled uniformly across
// https://www.cloudflare.com/ips-v4 with a persisted deterministic PRNG cursor.

export const CLOUDFLARE_IPV4_CIDRS = [
	'173.245.48.0/20',
	'103.21.244.0/22',
	'103.22.200.0/22',
	'103.31.4.0/22',
	'141.101.64.0/18',
	'108.162.192.0/18',
	'190.93.240.0/20',
	'188.114.96.0/20',
	'197.234.240.0/22',
	'198.41.128.0/17',
	'162.158.0.0/15',
	'104.16.0.0/13',
	'104.24.0.0/14',
	'172.64.0.0/13',
	'131.0.72.0/22',
];

function ipToInt(ip) {
	return ip.split('.').reduce((acc, part) => acc * 256 + Number(part), 0) >>> 0;
}

function intToIp(n) {
	return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

const RANGES = CLOUDFLARE_IPV4_CIDRS.map((cidr) => {
	const [ip, prefix] = cidr.split('/');
	const size = 2 ** (32 - Number(prefix));
	return { start: ipToInt(ip), size };
});
const TOTAL_ADDRESSES = RANGES.reduce((n, r) => n + r.size, 0);

export function totalAddresses() {
	return TOTAL_ADDRESSES;
}

/**
 * Generate `count` distinct candidate IPs starting from `seed`.
 * Returns the advanced seed so callers can persist the cursor.
 * @param {number} seed uint32
 * @param {number} count
 * @returns {{ips: string[], seed: number}}
 */
export function generateCandidates(seed, count) {
	let s = (seed >>> 0) || 0x9e3779b9;
	const rng = () => {
		s = (s + 0x6d2b79f5) | 0;
		let t = Math.imul(s ^ (s >>> 15), 1 | s);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
	const ips = [];
	const seen = new Set();
	let guard = count * 20;
	while (ips.length < count && guard-- > 0) {
		let off = Math.floor(rng() * TOTAL_ADDRESSES);
		for (const range of RANGES) {
			if (off < range.size) {
				// skip first / last address of each block
				if (off !== 0 && off !== range.size - 1) {
					const ip = intToIp((range.start + off) >>> 0);
					if (!seen.has(ip)) {
						seen.add(ip);
						ips.push(ip);
					}
				}
				break;
			}
			off -= range.size;
		}
	}
	return { ips, seed: s >>> 0 };
}
