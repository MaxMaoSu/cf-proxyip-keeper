import { connect } from 'cloudflare:sockets';

export function socketsDial({ hostname, port }) {
	return connect({ hostname, port });
}
