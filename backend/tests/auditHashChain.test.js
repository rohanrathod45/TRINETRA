import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canonicalizeObject,
  computeBlockHash,
  computeDecisionSnapshot,
  computePayloadHash,
  sha256Hex,
} from '../src/services/audit.service.js';

test('canonicalizeObject sorts keys deterministically regardless of insertion order', () => {
  const a = { target: '198.51.100.1', riskScore: 88, nested: { b: 2, a: 1 } };
  const b = { nested: { a: 1, b: 2 }, riskScore: 88, target: '198.51.100.1' };
  assert.equal(JSON.stringify(canonicalizeObject(a)), JSON.stringify(canonicalizeObject(b)));
});

test('SHA-256 block hash links cleanly and detects source tampering', () => {
  const predDoc = {
    _id: '6b1100000000000000000001',
    target: '203.0.113.88',
    riskScore: 92,
    riskLevel: 'CRITICAL',
    confidence: 91,
    mlCategory: 'Scanning',
    modelVersion: 'trinetra-fusion-v1.0',
  };

  const originalHash = computePayloadHash(computeDecisionSnapshot('Prediction', predDoc));
  const blockHash1 = computeBlockHash({
    eventId: 'audit-prediction-6b1100000000000000000001',
    entityType: 'Prediction',
    decisionId: '6b1100000000000000000001',
    payloadHash: originalHash,
    previousHash: 'GENESIS',
    modelVersion: 'trinetra-fusion-v1.0',
  });

  assert.equal(blockHash1.length, 64);

  // Tamper riskScore silently from 92 -> 15
  const tamperedDoc = { ...predDoc, riskScore: 15, riskLevel: 'LOW' };
  const tamperedPayloadHash = computePayloadHash(computeDecisionSnapshot('Prediction', tamperedDoc));
  assert.notEqual(tamperedPayloadHash, originalHash);

  const alteredPrevBlock = computeBlockHash({
    eventId: 'audit-prediction-6b1100000000000000000001',
    entityType: 'Prediction',
    decisionId: '6b1100000000000000000001',
    payloadHash: originalHash,
    previousHash: sha256Hex('forged'),
    modelVersion: 'trinetra-fusion-v1.0',
  });
  assert.notEqual(alteredPrevBlock, blockHash1);
});
