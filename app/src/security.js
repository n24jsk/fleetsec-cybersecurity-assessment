'use strict';

const jwt = require('jsonwebtoken');
const net = require('net');
const path = require('path');
const { URL } = require('url');
const { logger } = require('./logger');

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error('JWT_SECRET environment variable must be set and at least 32 characters long');
  }
  return secret;
}

/**
 * Strict JWT authentication middleware (Remediates V-02: rejects alg:none and unsigned tokens)
 */
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    return res.status(401).json({ error: 'Missing bearer token' });
  }

  try {
    const decoded = jwt.verify(token, getJwtSecret(), {
      algorithms: ['HS256'],
      issuer: 'fleetsec-api',
      audience: 'fleetsec-clients'
    });
    req.user = decoded;
    return next();
  } catch (err) {
    logger.warn('Rejected invalid JWT token', { reason: err.name, ip: req.ip });
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/**
 * Checks whether an IPv4/IPv6 address is private, loopback, link-local (AWS metadata), or reserved.
 */
function isBlockedIp(ip) {
  if (!ip) return true;
  const lower = ip.toLowerCase();
  if (lower === 'localhost' || lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }
  if (net.isIPv4(lower)) {
    const parts = lower.split('.').map(Number);
    const [a, b] = parts;
    if (a === 127) return true; // Loopback
    if (a === 10) return true; // RFC1918
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 169 && b === 254) return true; // Link-local / AWS IMDS 169.254.169.254
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  }
  return false;
}

/**
 * Strict URL validator (Remediates V-03 SSRF)
 */
function validateOutboundUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: 'Malformed URL' };
  }

  if (parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Only HTTPS protocol is allowed' };
  }

  const host = parsed.hostname.toLowerCase();
  if (isBlockedIp(host) || net.isIP(host)) {
    return { valid: false, reason: 'Direct IP addresses and internal hosts are prohibited' };
  }

  const allowedHosts = (process.env.ALLOWED_WEBHOOK_HOSTS || 'api.fleetsec.local,hooks.fleetsec.local')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedHosts.includes(host)) {
    return { valid: false, reason: 'Destination host is not in the approved allowlist' };
  }

  return { valid: true, url: parsed.toString(), host };
}

/**
 * Safe file path resolver (Remediates V-06 Path Traversal)
 */
function resolveSafeDocumentPath(baseDir, requestedFile) {
  if (typeof requestedFile !== 'string' || !/^[a-zA-Z0-9._-]+$/.test(requestedFile)) {
    return { valid: false, reason: 'Invalid filename format' };
  }
  if (requestedFile.includes('..') || requestedFile.includes('/') || requestedFile.includes('\\')) {
    return { valid: false, reason: 'Path traversal sequence detected' };
  }
  const safeBase = path.resolve(baseDir);
  const candidate = path.resolve(safeBase, path.basename(requestedFile));
  if (!candidate.startsWith(safeBase + path.sep)) {
    return { valid: false, reason: 'Resolved path escapes allowed directory' };
  }
  return { valid: true, fullPath: candidate };
}

module.exports = {
  getJwtSecret,
  requireAuth,
  isBlockedIp,
  validateOutboundUrl,
  resolveSafeDocumentPath
};
