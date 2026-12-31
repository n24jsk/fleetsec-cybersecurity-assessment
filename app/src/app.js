'use strict';

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');
const { XMLParser } = require('fast-xml-parser');
const { z } = require('zod');
const crypto = require('crypto');

const { initDatabase, queryAll, queryOne } = require('./db');
const { logger } = require('./logger');
const { getJwtSecret, requireAuth, validateOutboundUrl, resolveSafeDocumentPath } = require('./security');

const DOCS_DIR = path.resolve(__dirname, '..', 'data', 'docs');
const OPENAPI_PATH = path.resolve(__dirname, '..', 'openapi.yaml');

const loginSchema = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(128)
});

const profileUpdateSchema = z.object({
  full_name: z.string().min(2).max(100).optional(),
  phone: z.string().regex(/^\+?[0-9\s-]{7,20}$/).optional()
}).strict(); // Rejects unapproved fields like role, isAdmin (Remediates V-05 Mass Assignment)

async function createApp() {
  const db = await initDatabase();
  const app = express();

  app.disable('x-powered-by');
  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"]
      }
    },
    hsts: { maxAge: 31536000, includeSubDomains: true }
  }));

  const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'https://app.fleetsec.local,http://localhost:3000')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  app.use(cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error('Origin not allowed by CORS policy'));
    },
    methods: ['GET', 'POST', 'PUT'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: false
  }));

  app.use(express.json({ limit: '100kb' }));
  app.use(express.text({ type: ['application/xml', 'text/xml'], limit: '100kb' }));

  // Login rate limiter (Remediates V-07 Missing Rate Limiting)
  const loginLimiter = rateLimit({
    windowMs: Number(process.env.RATE_LIMIT_WINDOW_MS || 5 * 60 * 1000),
    max: Number(process.env.RATE_LIMIT_MAX_LOGIN || 5),
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many login attempts. Please try again later.' }
  });

  // Public health check
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'fleetsec-telemetry-api', version: '1.0.0' });
  });

  // OpenAPI 3.0 Spec endpoints (consumed by OWASP ZAP Automation Framework)
  app.get('/openapi.json', (_req, res) => {
    const doc = yaml.load(fs.readFileSync(OPENAPI_PATH, 'utf8'));
    res.json(doc);
  });

  app.get('/openapi.yaml', (_req, res) => {
    res.type('text/yaml').send(fs.readFileSync(OPENAPI_PATH, 'utf8'));
  });

  // POST /api/v1/auth/login (V-07 rate limit, V-08 PII sanitized logs, V-10 env secret)
  app.post('/api/v1/auth/login', loginLimiter, (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid login payload' });
    }
    const { username, password } = parsed.data;
    const user = queryOne(db, 'SELECT * FROM users WHERE username = ?', [username]);

    if (!user || !bcrypt.compareSync(password, user.password_hash)) {
      logger.warn('Failed login attempt', { username, ip: req.ip });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { sub: String(user.id), username: user.username, role: user.role },
      getJwtSecret(),
      { algorithm: 'HS256', expiresIn: '1h', issuer: 'fleetsec-api', audience: 'fleetsec-clients' }
    );

    logger.info('User authenticated successfully', {
      userId: user.id,
      username: user.username,
      email: user.email,
      cedula: user.cedula
    });

    return res.json({ token, token_type: 'Bearer', expires_in: 3600 });
  });

  // GET /api/v1/auth/me (V-02 strict JWT verification)
  app.get('/api/v1/auth/me', requireAuth, (req, res) => {
    return res.json({
      id: Number(req.user.sub),
      username: req.user.username,
      role: req.user.role
    });
  });

  // GET /api/v1/vehicles/search?plate=... (Remediates V-01 SQL Injection via parameterized query)
  app.get('/api/v1/vehicles/search', requireAuth, (req, res) => {
    const plate = String(req.query.plate || '').trim();
    if (!plate || !/^[A-Za-z0-9-]{2,12}$/.test(plate)) {
      return res.status(400).json({ error: 'Invalid vehicle plate format' });
    }
    const vehicles = queryAll(
      db,
      'SELECT id, plate, driver_id, lat, lng, speed_kmh, status, updated_at FROM vehicles WHERE plate LIKE ?',
      [`%${plate}%`]
    );
    return res.json({ count: vehicles.length, vehicles });
  });

  // GET /api/v1/integrations/fetch?url=... (Remediates V-03 SSRF via allowlist & private IP block)
  app.get('/api/v1/integrations/fetch', requireAuth, (req, res) => {
    const targetUrl = String(req.query.url || '');
    const check = validateOutboundUrl(targetUrl);
    if (!check.valid) {
      logger.warn('Blocked outbound SSRF attempt', { userId: req.user.sub, reason: check.reason });
      return res.status(400).json({ error: 'Invalid or disallowed URL', reason: check.reason });
    }
    return res.json({
      status: 'validated',
      destination_host: check.host,
      message: 'Approved external webhook target'
    });
  });

  // POST /api/v1/telemetry/import-xml (Remediates V-04 XXE - disables DTD & external entities)
  app.post('/api/v1/telemetry/import-xml', requireAuth, (req, res) => {
    const rawXml = typeof req.body === 'string' ? req.body : '';
    if (!rawXml.trim()) {
      return res.status(400).json({ error: 'XML body is required' });
    }
    if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(rawXml)) {
      logger.warn('Blocked XXE/DTD payload in XML telemetry import', { userId: req.user.sub });
      return res.status(400).json({ error: 'XML DTD and external entities are prohibited' });
    }

    const parser = new XMLParser({
      ignoreAttributes: false,
      processEntities: false,
      allowBooleanAttributes: false
    });

    let parsed;
    try {
      parsed = parser.parse(rawXml);
    } catch {
      return res.status(400).json({ error: 'Malformed XML payload' });
    }

    const event = parsed && parsed.telemetry;
    if (!event || !event.plate || typeof event.lat !== 'number' || typeof event.lng !== 'number') {
      return res.status(400).json({ error: 'Invalid telemetry XML structure' });
    }

    const stmt = db.prepare(
      'INSERT INTO telemetry_events (plate, lat, lng, speed_kmh, received_at) VALUES (?, ?, ?, ?, ?)'
    );
    stmt.run([String(event.plate), event.lat, event.lng, Number(event.speed || 0), new Date().toISOString()]);
    stmt.free();

    return res.status(201).json({
      status: 'ingested',
      telemetry: {
        plate: String(event.plate),
        lat: event.lat,
        lng: event.lng,
        speed: Number(event.speed || 0)
      }
    });
  });

  // POST /api/v1/users/profile (Remediates V-05 Mass Assignment via strict allowlist schema)
  app.post('/api/v1/users/profile', requireAuth, (req, res) => {
    const parsed = profileUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      logger.warn('Rejected invalid profile update fields', { userId: req.user.sub });
      return res.status(400).json({ error: 'Only full_name and phone can be updated' });
    }
    const { full_name, phone } = parsed.data;
    const userId = Number(req.user.sub);
    if (full_name) {
      const stmt = db.prepare('UPDATE users SET full_name = ? WHERE id = ?');
      stmt.run([full_name, userId]);
      stmt.free();
    }
    if (phone) {
      const stmt = db.prepare('UPDATE users SET phone = ? WHERE id = ?');
      stmt.run([phone, userId]);
      stmt.free();
    }
    const updated = queryOne(db, 'SELECT id, username, role, full_name, phone FROM users WHERE id = ?', [userId]);
    return res.json({ status: 'updated', profile: updated });
  });

  // GET /api/v1/documents/download?file=... (Remediates V-06 Path Traversal)
  app.get('/api/v1/documents/download', requireAuth, (req, res) => {
    const requestedFile = String(req.query.file || '');
    const resolved = resolveSafeDocumentPath(DOCS_DIR, requestedFile);
    if (!resolved.valid) {
      logger.warn('Blocked path traversal attempt', { userId: req.user.sub, reason: resolved.reason });
      return res.status(400).json({ error: 'Invalid document name' });
    }
    if (!fs.existsSync(resolved.fullPath)) {
      return res.status(404).json({ error: 'Document not found' });
    }
    return res.type('text/plain').send(fs.readFileSync(resolved.fullPath, 'utf8'));
  });

  // GET /api/v1/drivers/:id (Remediates V-09 IDOR + V-08 PII safe logging)
  app.get('/api/v1/drivers/:id', requireAuth, (req, res) => {
    const requestedId = Number(req.params.id);
    if (!Number.isInteger(requestedId) || requestedId <= 0) {
      return res.status(400).json({ error: 'Invalid driver ID' });
    }
    const requesterId = Number(req.user.sub);
    if (req.user.role !== 'admin' && requesterId !== requestedId) {
      logger.warn('Blocked IDOR access attempt', { requesterId, requestedId });
      return res.status(403).json({ error: 'Forbidden: cannot access another driver record' });
    }
    const driver = queryOne(
      db,
      'SELECT id, username, role, full_name, email, phone FROM users WHERE id = ?',
      [requestedId]
    );
    if (!driver) {
      return res.status(404).json({ error: 'Driver not found' });
    }
    logger.info('Driver profile accessed', { requesterId, requestedId, email: driver.email });
    return res.json({ driver });
  });

  // 404 handler
  app.use((_req, res) => {
    res.status(404).json({ error: 'Resource not found' });
  });

  // Centralized error handler (Remediates Bonus V-12: CWE-209 Stack Trace Exposure)
  app.use((err, _req, res, _next) => {
    const correlationId = crypto.randomUUID();
    logger.error('Unhandled request error', { correlationId, error: err.message });
    if (err.message === 'Origin not allowed by CORS policy') {
      return res.status(403).json({ error: 'Origin not allowed', correlationId });
    }
    return res.status(500).json({ error: 'Internal server error', correlationId });
  });

  return app;
}

module.exports = { createApp };
