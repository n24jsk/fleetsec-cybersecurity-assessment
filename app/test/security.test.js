'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.JWT_SECRET = 'Test_Only_Hardened_JWT_Secret_With_More_Than_32_Chars_2026!';
process.env.RATE_LIMIT_MAX_LOGIN = '5';
process.env.RATE_LIMIT_WINDOW_MS = '60000';

const { createApp } = require('../src/app');
const { resetDatabase } = require('../src/db');
const { createLogger } = require('../src/logger');

function request(server, method, path, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const addr = server.address();
    const payload = body === null ? null : (typeof body === 'string' ? body : JSON.stringify(body));
    const reqHeaders = { ...headers };
    if (payload && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (payload) {
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(
      { hostname: '127.0.0.1', port: addr.port, path, method, headers: reqHeaders },
      (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => {
          let json = null;
          try { json = JSON.parse(data); } catch { /* text response */ }
          resolve({ status: res.statusCode, headers: res.headers, text: data, json });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

let server;
let driver1Token;

test.before(async () => {
  resetDatabase();
  const app = await createApp();
  server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  const loginRes = await request(server, 'POST', '/api/v1/auth/login', {
    body: { username: 'driver1', password: 'DriverPass#2026!' }
  });
  assert.equal(loginRes.status, 200);
  driver1Token = loginRes.json.token;
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test('Health & OpenAPI spec endpoints respond 200 OK', async () => {
  const health = await request(server, 'GET', '/health');
  assert.equal(health.status, 200);
  assert.equal(health.json.status, 'ok');

  const spec = await request(server, 'GET', '/openapi.json');
  assert.equal(spec.status, 200);
  assert.equal(spec.json.openapi, '3.0.3');
});

test('V-01 SQL Injection: blocks SQLi payload and allows legitimate plate search', async () => {
  const sqli = encodeURIComponent("' OR '1'='1");
  const malicious = await request(server, 'GET', `/api/v1/vehicles/search?plate=${sqli}`, {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(malicious.status, 400);

  const legit = await request(server, 'GET', '/api/v1/vehicles/search?plate=FSL-101', {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(legit.status, 200);
  assert.equal(legit.json.count, 1);
  assert.equal(legit.json.vehicles[0].plate, 'FSL-101');
});

test('V-02 Broken Auth / JWT alg:none: rejects unsigned forged token and allows valid HS256 JWT', async () => {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: '3', username: 'admin', role: 'admin' })).toString('base64url');
  const forged = `${header}.${payload}.`;

  const malicious = await request(server, 'GET', '/api/v1/auth/me', {
    headers: { Authorization: `Bearer ${forged}` }
  });
  assert.equal(malicious.status, 401);

  const legit = await request(server, 'GET', '/api/v1/auth/me', {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(legit.status, 200);
  assert.equal(legit.json.username, 'driver1');
});

test('V-03 SSRF: blocks AWS IMDS 169.254.169.254 and allows approved HTTPS host', async () => {
  const malicious = await request(
    server,
    'GET',
    '/api/v1/integrations/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    { headers: { Authorization: `Bearer ${driver1Token}` } }
  );
  assert.equal(malicious.status, 400);

  const legit = await request(
    server,
    'GET',
    '/api/v1/integrations/fetch?url=https://api.fleetsec.local/v1/ping',
    { headers: { Authorization: `Bearer ${driver1Token}` } }
  );
  assert.equal(legit.status, 200);
  assert.equal(legit.json.status, 'validated');
});

test('V-04 XXE: blocks XML with DOCTYPE/ENTITY and ingests valid telemetry XML', async () => {
  const xxePayload = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><telemetry><plate>&xxe;</plate><lat>4.7</lat><lng>-74.0</lng><speed>50</speed></telemetry>`;
  const malicious = await request(server, 'POST', '/api/v1/telemetry/import-xml', {
    headers: { Authorization: `Bearer ${driver1Token}`, 'Content-Type': 'application/xml' },
    body: xxePayload
  });
  assert.equal(malicious.status, 400);

  const legitXml = `<telemetry><plate>FSL-101</plate><lat>4.711</lat><lng>-74.0721</lng><speed>55</speed></telemetry>`;
  const legit = await request(server, 'POST', '/api/v1/telemetry/import-xml', {
    headers: { Authorization: `Bearer ${driver1Token}`, 'Content-Type': 'application/xml' },
    body: legitXml
  });
  assert.equal(legit.status, 201);
  assert.equal(legit.json.status, 'ingested');
});

test('V-05 Mass Assignment: rejects role escalation field and allows full_name update', async () => {
  const malicious = await request(server, 'POST', '/api/v1/users/profile', {
    headers: { Authorization: `Bearer ${driver1Token}` },
    body: { full_name: 'Andres Hacker', role: 'admin' }
  });
  assert.equal(malicious.status, 400);

  const legit = await request(server, 'POST', '/api/v1/users/profile', {
    headers: { Authorization: `Bearer ${driver1Token}` },
    body: { full_name: 'Andres Gomez Updated' }
  });
  assert.equal(legit.status, 200);
  assert.equal(legit.json.profile.role, 'driver');
});

test('V-06 Path Traversal: blocks ../ traversal and serves legitimate compliance doc', async () => {
  const malicious = await request(server, 'GET', '/api/v1/documents/download?file=../../package.json', {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(malicious.status, 400);

  const legit = await request(server, 'GET', '/api/v1/documents/download?file=soat-policy.txt', {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(legit.status, 200);
  assert.match(legit.text, /FLEETSEC S\.A\.S\./);
});

test('V-08 PII Logging Sanitizer: redacts PII across DEBUG, INFO, WARN and ERROR levels', () => {
  const captured = [];
  const testLogger = createLogger((line) => captured.push(line));
  const sampleMeta = {
    email: 'andres.gomez@fleetsec.co',
    cedula: '1020456789',
    phone: '+57 3104567890',
    bank_account: '4567890123456789',
    note: 'Driver contact andres.gomez@fleetsec.co CC 1020456789'
  };

  testLogger.debug('debug msg andres.gomez@fleetsec.co', sampleMeta);
  testLogger.info('info msg +57 3104567890', sampleMeta);
  testLogger.warn('warn msg AKIAIOSFODNN7EXAMPLE', sampleMeta);
  testLogger.error('error msg 4567890123456789', sampleMeta);

  assert.equal(captured.length, 4);
  for (const line of captured) {
    assert.doesNotMatch(line, /andres\.gomez@fleetsec\.co/);
    assert.doesNotMatch(line, /1020456789/);
    assert.doesNotMatch(line, /3104567890/);
    assert.doesNotMatch(line, /4567890123456789/);
    assert.doesNotMatch(line, /AKIAIOSFODNN7EXAMPLE/);
  }
});

test('V-09 IDOR: blocks accessing another driver record and allows own record', async () => {
  const malicious = await request(server, 'GET', '/api/v1/drivers/2', {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(malicious.status, 403);

  const legit = await request(server, 'GET', '/api/v1/drivers/1', {
    headers: { Authorization: `Bearer ${driver1Token}` }
  });
  assert.equal(legit.status, 200);
  assert.equal(legit.json.driver.id, 1);
});

test('V-07 Missing Rate Limiting: throttles excessive login attempts with 429', async () => {
  let got429 = false;
  for (let i = 0; i < 6; i++) {
    const res = await request(server, 'POST', '/api/v1/auth/login', {
      body: { username: 'driver1', password: 'WrongPassword!' }
    });
    if (res.status === 429) {
      got429 = true;
      break;
    }
  }
  assert.equal(got429, true);
});

test('Bonus V-11: Security headers (Helmet) & strict CORS reject untrusted origin', async () => {
  const res = await request(server, 'GET', '/health', {
    headers: { Origin: 'https://evil-attacker.example' }
  });
  assert.equal(res.status, 403);
  assert.equal(res.headers['x-powered-by'], undefined);
  assert.ok(res.headers['content-security-policy']);
  assert.ok(res.headers['x-content-type-options']);
});

test('V-10 Hardcoded Credentials: rejects startup/auth when JWT_SECRET is missing or weak', () => {
  const { getJwtSecret } = require('../src/security');
  const original = process.env.JWT_SECRET;
  try {
    process.env.JWT_SECRET = 'short';
    assert.throws(() => getJwtSecret(), /at least 32 characters/);
    delete process.env.JWT_SECRET;
    assert.throws(() => getJwtSecret(), /must be set/);
  } finally {
    process.env.JWT_SECRET = original;
  }
  assert.equal(getJwtSecret(), original);
});

test('Bonus V-12: Error responses do not leak stack traces or internal file paths', async () => {
  const res = await request(server, 'GET', '/health', {
    headers: { Origin: 'https://untrusted.example' }
  });
  assert.equal(res.status, 403);
  assert.ok(res.json.correlationId);
  assert.doesNotMatch(res.text, /at\s+\w+\s+\(/);
  assert.doesNotMatch(res.text, /C:\\|\/usr\/src\/app/);
});
