/**
 * VerifyFix Targeted Dependency Stub Hook for Node.js (Phase E)
 *
 * Loaded via: `node --require /app/auto_mock_js.cjs /app/fixture.js`
 *
 * Safety guarantees:
 * - ONLY intercepts packages explicitly listed in VERIFYFIX_MOCK_ALLOWLIST.
 * - NEVER mocks security-sensitive packages (auth, crypto, jwt, DB drivers, sanitizers).
 * - Uses standard identity equality (never fakes `a === b` checks).
 * - Prints `[VERIFYFIX_MOCKED_MODULES] pkg1,pkg2` on exit for full transparency.
 */

'use strict';

const Module = require('node:module');

const SECURITY_SENSITIVE_PACKAGES = new Set([
  'jsonwebtoken',
  'jose',
  'bcrypt',
  'bcryptjs',
  'argon2',
  'crypto',
  'node:crypto',
  'helmet',
  'csurf',
  'csrf',
  'dompurify',
  'validator',
  'escape-html',
  'sanitize-html',
  'express',
  'fastify',
  'koa',
  'pg',
  'mysql',
  'mysql2',
  'mongoose',
  'mongodb',
  'sequelize',
  'prisma',
  '@prisma/client',
  'sqlite3',
  'better-sqlite3',
  'axios',
  'node-fetch',
]);

function getTopPackageName(specifier) {
  if (!specifier || specifier.startsWith('.') || specifier.startsWith('/')) {
    return null;
  }
  if (specifier.startsWith('node:')) {
    return specifier;
  }
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  return specifier.split('/')[0];
}

function isSecuritySensitive(pkgName) {
  if (!pkgName) return true;
  return SECURITY_SENSITIVE_PACKAGES.has(pkgName.toLowerCase());
}

const rawAllowlist = process.env.VERIFYFIX_MOCK_ALLOWLIST || '';
const allowlist = new Set(
  rawAllowlist
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

const mockedModules = new Set();
const VIRTUAL_PREFIX = '__verifyfix_mock__:';

function createStub(name) {
  const fn = function (..._args) {
    return createStub(`${name}()`);
  };
  return new Proxy(fn, {
    get(_target, prop) {
      if (prop === '__esModule') return true;
      if (prop === 'default') return createStub(`${name}.default`);
      if (prop === 'then') return undefined; // Avoid treating stubs as accidental thenables
      if (prop === Symbol.toPrimitive) return () => '';
      if (prop === Symbol.toStringTag) return `VerifyFixMock(${name})`;
      if (prop === 'toString') return () => `[VerifyFixMock:${name}]`;
      if (prop === 'valueOf') return () => undefined;
      return createStub(`${name}.${String(prop)}`);
    },
    construct(_target, _args) {
      return createStub(`new ${name}`);
    },
  });
}

const origLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
  try {
    return origLoad.call(this, request, parent, isMain);
  } catch (err) {
    const isNotFound = err && (err.code === 'MODULE_NOT_FOUND' || err.code === 'ERR_MODULE_NOT_FOUND');
    if (!isNotFound) throw err;

    const topPkg = getTopPackageName(request);
    if (!topPkg || !allowlist.has(topPkg) || isSecuritySensitive(topPkg)) {
      throw err;
    }

    mockedModules.add(topPkg);
    return createStub(VIRTUAL_PREFIX + topPkg);
  }
};

process.on('exit', () => {
  if (mockedModules.size > 0) {
    try {
      process.stdout.write(`[VERIFYFIX_MOCKED_MODULES] ${Array.from(mockedModules).sort().join(',')}\n`);
    } catch {
      // ignore stdout write error at exit
    }
  }
});
