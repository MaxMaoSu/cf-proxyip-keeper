// Node dialer adapter matching the shape probeIp() expects from cloudflare:sockets.
import net from 'node:net';

export function nodeDial({ hostname, port }) {
	const sock = net.connect({ host: hostname, port });
	sock.on('error', () => {});
	const opened = new Promise((resolve, reject) => {
		sock.once('connect', resolve);
		sock.once('error', reject);
	});
	const readable = new ReadableStream({
		start(controller) {
			sock.on('data', (chunk) => controller.enqueue(new Uint8Array(chunk)));
			sock.on('end', () => {
				try {
					controller.close();
				} catch {}
			});
			sock.on('close', () => {
				try {
					controller.close();
				} catch {}
			});
			sock.on('error', (err) => {
				try {
					controller.error(err);
				} catch {}
			});
		},
		cancel() {
			sock.destroy();
		},
	});
	const writable = new WritableStream({
		write(chunk) {
			return new Promise((resolve, reject) => {
				sock.write(chunk, (err) => (err ? reject(err) : resolve()));
			});
		},
		close() {
			sock.end();
		},
		abort() {
			sock.destroy();
		},
	});
	return { opened, readable, writable, close: () => (sock.destroy(), Promise.resolve()) };
}
