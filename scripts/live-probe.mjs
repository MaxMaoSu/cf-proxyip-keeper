// Manual check: node scripts/live-probe.mjs <ip> [serverName] [port]
import { probeIp } from '../src/probe.js';
import { nodeDial } from './node-dial.mjs';

const [ip = '162.158.92.50', serverName = 'www.cloudflare.com', port = '443'] = process.argv.slice(2);
const r = await probeIp(ip, { dial: nodeDial, serverName, port: Number(port), timeoutMs: 5000 });
console.log(JSON.stringify(r));
process.exit(r.ok ? 0 : 1);
