'use strict';

/**
 * PII Sanitizer Logger (Remediates V-08 / CWE-359 / Ley 1581 de 2012)
 * Redacts personal and sensitive data across ALL log levels (debug, info, warn, error).
 */

const SENSITIVE_KEYS = new Set([
  'password',
  'pass',
  'pwd',
  'secret',
  'token',
  'jwt',
  'authorization',
  'apikey',
  'api_key',
  'cedula',
  'national_id',
  'document_id',
  'email',
  'phone',
  'telefono',
  'celular',
  'bank_account',
  'cuenta_bancaria',
  'credit_card',
  'address',
  'direccion'
]);

const PATTERNS = [
  // Emails
  { regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, replacement: '[REDACTED_EMAIL]' },
  // JWT tokens
  { regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/g, replacement: '[REDACTED_JWT]' },
  // Colombian Cedula / long numeric IDs (8-12 digits)
  { regex: /\b(?:CC|cedula|doc)[:\s-]*\d{7,12}\b/gi, replacement: '[REDACTED_CEDULA]' },
  // Phone numbers (+57 / 10-digit)
  { regex: /(?:\+57[\s-]?)?\b3\d{2}[\s-]?\d{3}[\s-]?\d{4}\b/g, replacement: '[REDACTED_PHONE]' },
  // Bank account / card-like 12-19 digit numbers
  { regex: /\b\d{12,19}\b/g, replacement: '[REDACTED_ACCOUNT]' },
  // AWS Access Key IDs
  { regex: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' }
];

function sanitizeString(input) {
  let result = String(input);
  for (const { regex, replacement } of PATTERNS) {
    result = result.replace(regex, replacement);
  }
  return result;
}

function sanitizeValue(value, depth = 0) {
  if (depth > 8) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return sanitizeString(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (value instanceof Error) {
    return {
      name: value.name,
      message: sanitizeString(value.message)
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        clean[k] = '[REDACTED]';
      } else {
        clean[k] = sanitizeValue(v, depth + 1);
      }
    }
    return clean;
  }
  return '[UNSUPPORTED]';
}

function createLogger(sink = (line) => process.stdout.write(line + '\n')) {
  function emit(level, message, meta = {}) {
    const entry = {
      timestamp: new Date().toISOString(),
      level,
      service: 'fleetsec-telemetry-api',
      message: sanitizeString(message),
      meta: sanitizeValue(meta)
    };
    const serialized = JSON.stringify(entry);
    sink(serialized);
    return serialized;
  }

  return {
    debug: (msg, meta) => emit('DEBUG', msg, meta),
    info: (msg, meta) => emit('INFO', msg, meta),
    warn: (msg, meta) => emit('WARN', msg, meta),
    error: (msg, meta) => emit('ERROR', msg, meta),
    sanitizeValue,
    sanitizeString
  };
}

const logger = createLogger();

module.exports = { logger, createLogger, sanitizeValue, sanitizeString };
