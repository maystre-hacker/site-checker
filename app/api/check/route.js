import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';

export const runtime = 'nodejs';
export const maxDuration = 60;

// SSRF protection: block internal and reserved addresses
const v4 = new net.BlockList();
[['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],
 ['192.0.0.0',24],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]].forEach(([a,p]) => v4.addSubnet(a,p));
const global6 = new net.BlockList(); global6.addSubnet('2000::', 3, 'ipv6');
const bad6 = new net.BlockList();
[['2001::',32],['2001:db8::',32],['2002::',16]].forEach(([a,p]) => bad6.addSubnet(a,p,'ipv6'));
const safeIp = ip => net.isIPv4(ip) ? !v4.check(ip) : global6.check(ip,'ipv6') && !bad6.check(ip,'ipv6');

// Validate at connect time (prevents DNS rebinding)
function lookup(host, opts, cb) {
  dns.lookup(host, { all: true }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || list.some(a => !safeIp(a.address))) return cb(new Error('BLOCKED'));
    opts.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
  });
}

function request(url, wantBody) {
  return new Promise((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (!/^https?:$/.test(url.protocol) || url.port || url.username || (net.isIP(host) && !safeIp(host)))
      return reject(new Error('BLOCKED'));
    const start = Date.now();
    const req = (url.protocol === 'https:' ? https : http).get(url, {
      lookup, agent: false, rejectUnauthorized: false, signal: AbortSignal.timeout(8000),
      headers: { 'user-agent': 'SiteChecker/1.0', 'accept-encoding': 'identity' }
    }, res => {
      const s = res.socket;
      const c = s.getPeerCertificate?.();
      const out = { status: res.statusCode, ms: Date.now() - start, location: res.headers.location, body: '',
        type: res.headers['content-type'] || '', headers: res.headers,
        cert: c?.valid_to ? { valid: s.authorized, error: s.authorizationError?.toString(),
          issuer: c.issuer?.O || c.issuer?.CN, to: c.valid_to,
          days: Math.floor((new Date(c.valid_to) - Date.now()) / 864e5) } : null };
      if (!wantBody || !out.type.includes('text/html')) { resolve(out); return req.destroy(); }
      res.setEncoding('utf8');
      res.on('data', d => { out.body += d; if (out.body.length > 1e6) { resolve(out); req.destroy(); } });
      res.on('end', () => resolve(out));
      res.on('error', reject);
    });
    req.on('error', reject);
  });
}

async function follow(url, wantBody) {
  const hops = [];
  for (let i = 0; i < 6; i++) {
    const r = await request(url, wantBody);
    if (r.status >= 300 && r.status < 400 && r.location) {
      hops.push({ url: url.href, status: r.status });
      url = new URL(r.location, url);
    } else return { ...r, url, hops };
  }
  throw new Error('REDIRECTS');
}

// Basic rate limit (per server instance)
const hits = new Map();
function limited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter(t => now - t < 60000);
  list.push(now); hits.set(ip, list);
  if (hits.size > 5000) hits.clear();
  return list.length > 10;
}

export async function POST(req) {
  const fail = (error, status = 400) => Response.json({ error }, { status });
  if (limited(req.headers.get('x-forwarded-for') || 'local')) return fail('Too many checks. Wait a minute and try again.', 429);
  try {
    const { url: raw, links } = await req.json();
    const text = String(raw).trim().slice(0, 2000);
    const r = await follow(new URL(/^https?:\/\//i.test(text) ? text : 'https://' + text), true);
    const security = ['strict-transport-security','content-security-policy','x-content-type-options','x-frame-options','referrer-policy']
      .map(name => ({ name, present: Boolean(r.headers[name]) }));
    let checked = null;
    if (links) {
      const found = new Set();
      for (const m of r.body.matchAll(/<a\s[^>]*?href\s*=\s*["']([^"'#]+)/gi)) {
        try { const u = new URL(m[1].replace(/&amp;/g, '&'), r.url); if (/^https?:$/.test(u.protocol)) found.add(u.href); } catch {}
        if (found.size >= 30) break;
      }
      const queue = [...found]; checked = [];
      await Promise.all(Array.from({ length: 6 }, async () => {
        while (queue.length) {
          const href = queue.shift();
          try { const x = await follow(new URL(href)); checked.push({ href, status: x.status }); }
          catch { checked.push({ href, status: 0 }); }
        }
      }));
      checked.sort((a, b) => (b.status === 0 || b.status >= 400) - (a.status === 0 || a.status >= 400));
    }
    return Response.json({ url: r.url.href, status: r.status, ms: r.ms, hops: r.hops, cert: r.cert, security, links: checked });
  } catch (e) {
    return fail(e.message === 'BLOCKED' ? 'This address can’t be checked.' : 'Couldn’t reach the site. Check the address.');
  }
}
