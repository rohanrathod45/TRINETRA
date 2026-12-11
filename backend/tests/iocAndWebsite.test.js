import assert from 'node:assert/strict';
import test from 'node:test';
import { refangText, validateIoc } from '../src/services/iocExtractor.service.js';
import { normalizeTargetDomain } from '../src/services/websiteIntel.service.js';

test('refangText restores defanged URLs, domains, and IPs', () => {
  assert.equal(refangText('hxxps://evil[.]example[.]com/login'), 'https://evil.example.com/login');
  assert.equal(refangText('203[.]0[.]113[.]88'), '203.0.113.88');
});

test('validateIoc normalizes valid IOC types and rejects invalid ones', () => {
  const ip = validateIoc('198[.]51[.]100[.]42', 'ipv4');
  assert.equal(ip.valid, true);
  assert.equal(ip.normalizedValue, '198.51.100.42');

  const cve = validateIoc('cve-2024-3094', 'cve');
  assert.equal(cve.valid, true);

  const badIp = validateIoc('999.999.1.1', 'ipv4');
  assert.equal(badIp.valid, false);
});

test('normalizeTargetDomain strips protocol and rejects blank values', () => {
  assert.deepEqual(normalizeTargetDomain('HTTPS://Example.COM/path'), { target: 'example.com', isIp: false });
  assert.deepEqual(normalizeTargetDomain('8.8.8.8'), { target: '8.8.8.8', isIp: true });
  assert.throws(() => normalizeTargetDomain('   '), /Please enter a domain name/);
});

test('normalizeTargetDomain allows localhost with port only when allowLocal is true', () => {
  assert.throws(() => normalizeTargetDomain('http://localhost:6001'), /Invalid domain format/);
  const modeB = normalizeTargetDomain('http://localhost:6002', { allowLocal: true });
  assert.equal(modeB.target, 'localhost:6002');
  assert.equal(modeB.scheme, 'http');
  assert.equal(modeB.port, 6002);
  assert.equal(modeB.isLocal, true);
});
