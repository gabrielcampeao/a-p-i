import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { AppConfigService } from '../../src/config/app-config.service';
import { PinnedHttpClient, pinnedLookup } from '../../src/common/http/pinned-http-client';
import { UnsafeUrlError } from '../../src/common/http/url-safety';

/**
 * These tests open real sockets on loopback. The pinning `lookup` is only ever exercised
 * by Node's own connection code, and the defect they guard against - Node 24 calling it
 * with `{ all: true }` and rejecting the single-address answer - was invisible to every
 * test that stubbed the HTTP layer.
 */
describe('PinnedHttpClient', () => {
  let server: Server;
  let port: number;
  const received: Array<{ host?: string; body: string }> = [];

  beforeAll(async () => {
    server = createServer((req: IncomingMessage, res) => {
      if (req.url === '/silent') return; // never answers
      if (req.url === '/redirect') {
        // An attacker-controlled endpoint bouncing the request to an internal address.
        res.writeHead(302, { location: `http://127.0.0.1:${port}/internal` });
        res.end();
        return;
      }
      if (req.url === '/internal') received.push({ host: 'internal', body: 'followed' });
      if (req.url === '/trickle') {
        // Status line at once, then one byte every 100ms, forever. Never idle long
        // enough to trip a socket idle timeout.
        res.writeHead(200);
        const drip = setInterval(() => res.write('.'), 100);
        res.on('close', () => clearInterval(drip));
        return;
      }
      let body = '';
      req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')));
      req.on('end', () => {
        received.push({ host: req.headers.host, body });
        res.writeHead(202, { 'content-type': 'text/plain' });
        res.end('accepted');
      });
    });
    // Unspecified address: dual-stack, so "localhost" works whether it resolves to
    // 127.0.0.1 or ::1 on the machine running the tests.
    await new Promise<void>((resolve) => server.listen(0, resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  beforeEach(() => {
    received.length = 0;
  });

  const client = (allowPrivateWebhookTargets: boolean) =>
    new PinnedHttpClient({
      allowPrivateWebhookTargets,
      webhookTimeoutMs: 2_000,
    } as unknown as AppConfigService);

  it('delivers to a hostname URL through the pinned lookup', async () => {
    const response = await client(true).send({
      url: `http://localhost:${port}/hook`,
      headers: { 'content-type': 'application/json' },
      body: '{"ok":true}',
    });

    expect(response.status).toBe(202);
    expect(response.body).toBe('accepted');
    expect(received).toEqual([{ host: `localhost:${port}`, body: '{"ok":true}' }]);
  });

  it('delivers to an IP literal URL', async () => {
    const response = await client(true).send({ url: `http://127.0.0.1:${port}/hook`, body: 'x' });
    expect(response.status).toBe(202);
  });

  it('refuses loopback before any byte is sent when private targets are not allowed', async () => {
    await expect(client(false).send({ url: `http://localhost:${port}/hook` })).rejects.toThrow(
      UnsafeUrlError,
    );
    await expect(
      client(false).send({ url: `http://[::ffff:7f00:1]:${port}/hook` }),
    ).rejects.toThrow(UnsafeUrlError);
    expect(received).toHaveLength(0);
  });

  it('rejects with a timeout when the receiver never answers', async () => {
    const started = Date.now();
    await expect(
      client(true).send({ url: `http://127.0.0.1:${port}/silent`, timeoutMs: 300 }),
    ).rejects.toThrow(/timed out after 300ms/);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('bounds the whole exchange, not just socket idleness', async () => {
    // The receiver keeps the socket busy, so only an overall deadline can stop it.
    const started = Date.now();
    const response = await client(true).send({
      url: `http://127.0.0.1:${port}/trickle`,
      timeoutMs: 400,
    });
    expect(response.status).toBe(200);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('never follows a redirect', async () => {
    const response = await client(true).send({ url: `http://127.0.0.1:${port}/redirect` });

    expect(response.status).toBe(302);
    expect(received).toHaveLength(0);
  });

  it('delivers over IPv6', async () => {
    const response = await client(true).send({ url: `http://[::1]:${port}/hook`, body: 'v6' });
    expect(response.status).toBe(202);
  });

  it('connects to the address it validated, without a second DNS lookup', async () => {
    // DNS rebinding: the attacker's name answers one address for the check and another
    // for the connection. Only one lookup may happen, and the socket must use its answer.
    const { promises: dns } = await import('node:dns');
    const lookup = jest
      .spyOn(dns, 'lookup')
      .mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }] as never)
      .mockResolvedValue([{ address: '10.9.9.9', family: 4 }] as never);

    try {
      const response = await client(true).send({ url: `http://rebind.example:${port}/hook` });
      expect(response.status).toBe(202);
      expect(lookup).toHaveBeenCalledTimes(1);
    } finally {
      lookup.mockRestore();
    }
  });

  it('refuses a hostname whose DNS answer is internal when private targets are not allowed', async () => {
    const { promises: dns } = await import('node:dns');
    const lookup = jest
      .spyOn(dns, 'lookup')
      .mockResolvedValue([{ address: '169.254.169.254', family: 4 }] as never);
    try {
      await expect(
        client(false).send({ url: `http://metadata-alias.example:${port}/latest` }),
      ).rejects.toThrow(/blocked address/);
      expect(received).toHaveLength(0);
    } finally {
      lookup.mockRestore();
    }
  });

  describe('pinnedLookup', () => {
    const call = (address: string, allowPrivate: boolean, options: { all?: boolean }) =>
      new Promise<{ error: Error | null; address: unknown; family?: number }>((resolve) =>
        pinnedLookup(address, allowPrivate)('attacker-controlled.example', options, (error, a, f) =>
          resolve({ error, address: a, family: f }),
        ),
      );

    it('answers with an array when Node asks for all addresses', async () => {
      const result = await call('93.184.216.34', false, { all: true });
      expect(result.error).toBeNull();
      expect(result.address).toEqual([{ address: '93.184.216.34', family: 4 }]);
    });

    it('answers with a single address otherwise', async () => {
      const result = await call('2606:4700:4700::1111', false, {});
      expect(result).toEqual({ error: null, address: '2606:4700:4700::1111', family: 6 });
    });

    it('ignores the hostname, so a second DNS answer cannot redirect the socket', async () => {
      // The hostname passed to lookup is attacker-controlled DNS; the answer must be the
      // address validated earlier, whatever that name would resolve to now.
      const result = await call('93.184.216.34', false, { all: true });
      expect(result.address).toEqual([{ address: '93.184.216.34', family: 4 }]);
    });

    it('refuses to dial a blocked address as a last line of defence', async () => {
      const result = await call('169.254.169.254', false, { all: true });
      expect(result.error).toBeInstanceOf(UnsafeUrlError);
    });
  });
});
