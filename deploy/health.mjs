import { get } from 'node:http';

const origin = new URL(process.env.PRICKLYPAIR_ORIGIN);
const probe = get({
  hostname: '127.0.0.1', port: 8787, path: '/api/health',
  headers: { host: origin.host },
  signal: AbortSignal.timeout(3000)
}, async response => {
  let body = '';
  for await (const chunk of response) body += chunk;
  const health = JSON.parse(body);
  if (response.statusCode !== 200 || health.status !== 'ok' ||
      health.name !== 'pricklypair' || health.origin !== origin.origin) process.exitCode = 1;
});
probe.on('error', () => { process.exitCode = 1; });
