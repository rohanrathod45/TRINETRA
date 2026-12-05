import assert from 'node:assert/strict';
import test from 'node:test';
import { computeFiveFactors, getRiskLevel } from '../src/services/fusion.service.js';

test('getRiskLevel maps prototype bands accurately', () => {
  assert.equal(getRiskLevel(0), 'LOW');
  assert.equal(getRiskLevel(30), 'LOW');
  assert.equal(getRiskLevel(31), 'MEDIUM');
  assert.equal(getRiskLevel(60), 'MEDIUM');
  assert.equal(getRiskLevel(61), 'HIGH');
  assert.equal(getRiskLevel(80), 'HIGH');
  assert.equal(getRiskLevel(81), 'CRITICAL');
  assert.equal(getRiskLevel(100), 'CRITICAL');
});

test('computeFiveFactors handles empty evidence cleanly with low confidence', () => {
  const result = computeFiveFactors({
    indicators: [],
    threats: [],
    networkEvents: [],
    intelEvents: [],
    campaigns: [],
  });

  assert.equal(result.riskScore, 0);
  assert.equal(result.riskLevel, 'LOW');
  assert.equal(result.confidence, 20);
  assert.equal(result.factors.length, 5);
  const weightSum = result.factors.reduce((sum, f) => sum + f.weight, 0);
  assert.ok(Math.abs(weightSum - 1.0) < 1e-6);
});

test('computeFiveFactors scores multi-modal critical signals in CRITICAL band', () => {
  const result = computeFiveFactors({
    indicators: [{ severity: 'critical', confidence: 95, sources: ['urlhaus', 'feodo-tracker'], isMalicious: true }],
    threats: [{ severity: 'critical', source: 'cisa-kev', category: 'c2' }],
    networkEvents: [{ anomalyScore: 0.92, isAnomaly: true, predictedLabel: 'DataExfiltration', classificationConfidence: 0.99 }],
    intelEvents: [{ mode: 'B' }],
    campaigns: [{ correlationScore: 92, correlationTypes: ['entity', 'multi-source', 'behavioral'] }],
  });

  assert.equal(result.riskLevel, 'CRITICAL');
  assert.ok(result.riskScore >= 81);
  assert.ok(result.confidence >= 85);
  assert.equal(result.mlCategory, 'DataExfiltration');
});
