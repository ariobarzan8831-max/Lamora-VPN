import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import express, { type Request, type Response, type NextFunction } from 'express';
import { createServer as createViteServer } from 'vite';

export type VpnProtocol =
  | 'V2RAY_VLESS'
  | 'V2RAY_VMESS'
  | 'V2RAY_TROJAN'
  | 'V2RAY_SS'
  | 'OPENVPN';

export interface VpnServer {
  id: string;
  name: string;
  country: string;
  countryFlag: string;
  protocol: VpnProtocol;
  host: string;
  port: number;
  transport: string;
  tlsEnabled: boolean;
  sni: string;
  username: string;
  rawConfig: string;
  isEnabled: boolean;
  addedByAdmin: boolean;
  lastPingMs: number;
  isHealthy: boolean;
  lastTestedAt: number;
  createdAt: number;
}

const PORT = 3000;
const DATA_DIR = path.resolve(process.cwd(), 'data');
const SERVERS_FILE = path.join(DATA_DIR, 'servers.json');

const ADMIN_SALT = 'LamoraVpn_Ariobarzan_2026!';
const EXPECTED_ADMIN_DIGEST = Buffer.from(
  'de2fd2ee78fcdbc1e06b94e9df18d5e0d8d5941dc4310e196559d974b2da9a2d',
  'hex'
);
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const activeTokens = new Set<string>();

function verifyPasscode(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  const envPass = process.env.ADMIN_PASSCODE?.trim();
  if (envPass) {
    const a = Buffer.from(trimmed, 'utf8');
    const b = Buffer.from(envPass, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  const digest = crypto
    .createHash('sha256')
    .update(ADMIN_SALT + trimmed, 'utf8')
    .digest();
  return digest.length === EXPECTED_ADMIN_DIGEST.length &&
    crypto.timingSafeEqual(digest, EXPECTED_ADMIN_DIGEST);
}

function issueToken(): string {
  const nonce = crypto.randomBytes(24).toString('hex');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(nonce).digest('hex');
  const token = `${nonce}.${sig}`;
  activeTokens.add(token);
  return token;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token || !activeTokens.has(token)) {
    res.status(401).json({ error: 'دسترسی غیرمجاز · ابتدا با رمز مدیریت وارد شوید.' });
    return;
  }
  next();
}

function starterServers(): VpnServer[] {
  const now = Date.now();
  return [
    {
      id: 'lamora-de-vless',
      name: 'آلمان · فرانکفورت V2Ray',
      country: 'آلمان',
      countryFlag: '🇩🇪',
      protocol: 'V2RAY_VLESS',
      host: '1.1.1.1',
      port: 443,
      transport: 'ws',
      tlsEnabled: true,
      sni: 'cloudflare.com',
      username: '00000000-0000-0000-0000-000000000000',
      rawConfig:
        'vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?type=ws&security=tls#Germany-V2Ray',
      isEnabled: true,
      addedByAdmin: true,
      lastPingMs: -1,
      isHealthy: false,
      lastTestedAt: 0,
      createdAt: now,
    },
    {
      id: 'lamora-nl-vmess',
      name: 'هلند · آمستردام VMess',
      country: 'هلند',
      countryFlag: '🇳🇱',
      protocol: 'V2RAY_VMESS',
      host: '8.8.8.8',
      port: 443,
      transport: 'grpc',
      tlsEnabled: true,
      sni: 'dns.google',
      username: '',
      rawConfig: '',
      isEnabled: true,
      addedByAdmin: true,
      lastPingMs: -1,
      isHealthy: false,
      lastTestedAt: 0,
      createdAt: now - 1000,
    },
    {
      id: 'lamora-fi-ovpn',
      name: 'فنلاند · هلسینکی OpenVPN',
      country: 'فنلاند',
      countryFlag: '🇫🇮',
      protocol: 'OPENVPN',
      host: '9.9.9.9',
      port: 443,
      transport: 'tcp',
      tlsEnabled: true,
      sni: '',
      username: '',
      rawConfig: 'client\ndev tun\nproto tcp\nremote 9.9.9.9 443\ncipher AES-256-GCM',
      isEnabled: true,
      addedByAdmin: true,
      lastPingMs: -1,
      isHealthy: false,
      lastTestedAt: 0,
      createdAt: now - 2000,
    },
  ];
}

function readServers(): VpnServer[] {
  try {
    if (!fs.existsSync(SERVERS_FILE)) {
      const seed = starterServers();
      writeServers(seed);
      return seed;
    }
    const raw = fs.readFileSync(SERVERS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : starterServers();
  } catch {
    return starterServers();
  }
}

function writeServers(list: VpnServer[]): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  fs.writeFileSync(SERVERS_FILE, JSON.stringify(list, null, 2), 'utf8');
}

function isBlockedHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return (
    !h ||
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '::1' ||
    h === '0.0.0.0' ||
    h.startsWith('169.254.') ||
    h.startsWith('10.') ||
    h.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h)
  );
}

function probeTcpLatency(host: string, port: number, timeoutMs = 2400): Promise<{ pingMs: number; isHealthy: boolean }> {
  return new Promise((resolve) => {
    if (isBlockedHost(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
      resolve({ pingMs: -1, isHealthy: false });
      return;
    }
    const socket = new net.Socket();
    const start = process.hrtime.bigint();
    let settled = false;

    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (!ok) {
        resolve({ pingMs: -1, isHealthy: false });
      } else {
        const ms = Math.max(1, Math.round(Number(process.hrtime.bigint() - start) / 1_000_000));
        resolve({ pingMs: ms, isHealthy: true });
      }
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Public server list for all users
  app.get('/api/servers', (_req, res) => {
    const all = readServers();
    res.json({
      creator: 'آریوبرزن',
      servers: all.filter((s) => s.isEnabled),
    });
  });

  // Public Android-compatible JSON feed for cross-device sync
  app.get('/api/feed', (_req, res) => {
    const all = readServers();
    res.json(all.filter((s) => s.isEnabled));
  });

  // Real TCP latency probe across enabled servers + auto-pick best
  app.post('/api/servers/probe', async (req, res) => {
    const preference = typeof req.body?.preference === 'string' ? req.body.preference : 'AUTO';
    const all = readServers();
    const enabled = all.filter((s) => s.isEnabled);

    const probed = await Promise.all(
      enabled.map(async (server) => {
        const result = await probeTcpLatency(server.host, server.port);
        return {
          ...server,
          lastPingMs: result.pingMs,
          isHealthy: result.isHealthy,
          lastTestedAt: Date.now(),
        };
      })
    );

    const probedMap = new Map(probed.map((s) => [s.id, s]));
    const merged = all.map((s) => probedMap.get(s.id) ?? s);
    writeServers(merged);

    const candidates = probed.filter((s) => {
      if (preference === 'V2RAY_ONLY') return s.protocol !== 'OPENVPN';
      if (preference === 'OPENVPN_ONLY') return s.protocol === 'OPENVPN';
      return true;
    });

    const best =
      candidates
        .filter((s) => s.isHealthy && s.lastPingMs > 0)
        .sort((a, b) => a.lastPingMs - b.lastPingMs)[0] ?? candidates[0] ?? null;

    res.json({
      bestServerId: best?.id ?? null,
      servers: probed,
    });
  });

  // Admin passcode verification
  app.post('/api/admin/verify', (req, res) => {
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    if (!verifyPasscode(passcode)) {
      res.status(403).json({ ok: false, error: 'رمز عبور مدیریت اشتباه است.' });
      return;
    }
    res.json({ ok: true, token: issueToken() });
  });

  // Admin full server list (includes disabled servers)
  app.get('/api/admin/servers', requireAdmin, (_req, res) => {
    res.json({ servers: readServers() });
  });

  // Admin create/update server (shared immediately for all users)
  app.post('/api/admin/servers', requireAdmin, (req, res) => {
    const body = req.body ?? {};
    const name = String(body.name ?? '').trim().slice(0, 120);
    const host = String(body.host ?? '').trim().slice(0, 200);
    const port = Number(body.port ?? 443);
    const protocol = String(body.protocol ?? 'V2RAY_VLESS') as VpnProtocol;

    if (!name || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      res.status(400).json({ error: 'نام سرور، آدرس میزبان و پورت معتبر الزامی است.' });
      return;
    }

    const server: VpnServer = {
      id: typeof body.id === 'string' && body.id.trim() ? body.id.trim() : crypto.randomUUID(),
      name,
      country: String(body.country ?? 'بین‌المللی').slice(0, 60),
      countryFlag: String(body.countryFlag ?? '🌐').slice(0, 8),
      protocol,
      host,
      port,
      transport: String(body.transport ?? 'tcp').slice(0, 20),
      tlsEnabled: Boolean(body.tlsEnabled ?? true),
      sni: String(body.sni ?? '').slice(0, 160),
      username: String(body.username ?? '').slice(0, 160),
      rawConfig: String(body.rawConfig ?? '').slice(0, 16000),
      isEnabled: body.isEnabled !== false,
      addedByAdmin: true,
      lastPingMs: -1,
      isHealthy: false,
      lastTestedAt: 0,
      createdAt: Date.now(),
    };

    const current = readServers();
    const idx = current.findIndex((s) => s.id === server.id);
    if (idx >= 0) current[idx] = server;
    else current.unshift(server);
    writeServers(current);

    res.status(201).json({ server, servers: current });
  });

  // Admin toggle enable/disable
  app.patch('/api/admin/servers/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id);
    const current = readServers();
    const updated = current.map((s) =>
      s.id === id ? { ...s, isEnabled: typeof req.body?.isEnabled === 'boolean' ? req.body.isEnabled : !s.isEnabled } : s
    );
    writeServers(updated);
    res.json({ servers: updated });
  });

  // Admin delete server
  app.delete('/api/admin/servers/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id);
    const updated = readServers().filter((s) => s.id !== id);
    writeServers(updated);
    res.json({ servers: updated });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Lamora VPN server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
