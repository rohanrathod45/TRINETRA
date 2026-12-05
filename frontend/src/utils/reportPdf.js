import { jsPDF } from 'jspdf';

const addWrappedLine = (doc, text, yPos, maxWidth = 180, lineHeight = 6) => {
  const lines = doc.splitTextToSize(String(text || ''), maxWidth);
  for (const line of lines) {
    if (yPos > 275) {
      doc.addPage();
      yPos = 20;
    }
    doc.text(line, 15, yPos);
    yPos += lineHeight;
  }
  return yPos;
};

const createBaseDoc = (title, subtitle) => {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('TRINETRA – Cyber Threat Intelligence Report', 15, 20);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(11);
  doc.text(title, 15, 28);

  doc.setFontSize(9);
  doc.setTextColor(100);
  doc.text(subtitle, 15, 34);
  doc.setTextColor(20);

  return { doc, y: 44 };
};

export const exportOverviewReportPdf = (report) => {
  if (!report) return;
  const { doc, y: startY } = createBaseDoc(
    'Platform Overview Intelligence Report',
    `Generated: ${new Date(report.generatedAt).toLocaleString()} | Origin: ${report.dataOrigin}`
  );
  let y = startY;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  y = addWrappedLine(doc, '1. Executive Collection Summary', y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);

  const s = report.summary || {};
  y = addWrappedLine(
    doc,
    `Threats: ${s.totalThreats ?? 0}  |  Indicators: ${s.totalIndicators ?? 0}  |  Network Flows: ${s.totalNetworkEvents ?? 0}  |  Campaigns: ${s.totalCampaigns ?? 0}  |  Predictions: ${s.totalPredictions ?? 0}  |  Alerts: ${s.totalAlerts ?? 0}`,
    y
  );
  y += 4;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  y = addWrappedLine(doc, '2. Recent AI Fusion Risk Predictions', y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  for (const pred of (report.recentPredictions || []).slice(0, 8)) {
    y = addWrappedLine(
      doc,
      `- ${pred.target} | Risk: ${pred.riskScore}/100 (${pred.riskLevel}) | Conf: ${pred.confidence}% | Class: ${pred.mlCategory}`,
      y
    );
  }
  y += 4;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  y = addWrappedLine(doc, '3. Open High & Critical Alerts', y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  for (const al of (report.openCriticalAlerts || []).slice(0, 8)) {
    y = addWrappedLine(
      doc,
      `- [${String(al.severity).toUpperCase()}] ${al.title} (Target: ${al.target || 'N/A'}, Risk: ${al.riskScore}/100)`,
      y
    );
  }

  y += 6;
  doc.setFontSize(8.5);
  doc.setTextColor(110);
  addWrappedLine(
    doc,
    'Academic Prototype Notice: Generated from TRINETRA Mode A passive public sources & controlled Mode B telemetry.',
    y
  );

  doc.save(`trinetra-overview-report-${new Date().toISOString().slice(0, 10)}.pdf`);
};

export const exportTargetReportPdf = (report) => {
  if (!report) return;
  const { doc, y: startY } = createBaseDoc(
    `Target Assessment Report: ${report.target}`,
    `Generated: ${new Date(report.generatedAt).toLocaleString()} | Origin: ${report.dataOrigin}`
  );
  let y = startY;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  y = addWrappedLine(doc, '1. Target Telemetry & Intelligence Summary', y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  const s = report.summary || {};
  y = addWrappedLine(
    doc,
    `Indicators: ${s.indicatorCount ?? 0}  |  Threats: ${s.threatCount ?? 0}  |  Campaigns: ${s.campaignCount ?? 0}  |  Network Flows: ${s.networkEventCount ?? 0}  |  Alerts: ${s.alertCount ?? 0}`,
    y
  );
  y += 4;

  if (report.latestPrediction) {
    const p = report.latestPrediction;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    y = addWrappedLine(doc, '2. Latest AI Fusion Assessment', y);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    y = addWrappedLine(
      doc,
      `Risk Score: ${p.riskScore}/100 (${p.riskLevel}) | Confidence: ${p.confidence}% | Category: ${p.mlCategory} | Mode ${p.mode}`,
      y
    );
    for (const f of p.factors || []) {
      y = addWrappedLine(doc, `  * ${f.name} (+${f.contribution}): ${f.reason}`, y);
    }
    y += 4;
  }

  if ((report.mitreTechniques || []).length > 0) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    y = addWrappedLine(doc, '3. Mapped MITRE ATT&CK Techniques', y);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    y = addWrappedLine(doc, report.mitreTechniques.join(', '), y);
    y += 4;
  }

  if ((report.alerts || []).length > 0) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    y = addWrappedLine(doc, '4. Security Alerts', y);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    for (const al of report.alerts.slice(0, 8)) {
      y = addWrappedLine(
        doc,
        `- [${String(al.severity).toUpperCase()}] ${al.title} (Status: ${al.status})`,
        y
      );
    }
  }

  y += 6;
  doc.setFontSize(8.5);
  doc.setTextColor(110);
  addWrappedLine(
    doc,
    'Academic Prototype Notice: Prototype risk bands (0–30 LOW, 31–60 MEDIUM, 61–80 HIGH, 81–100 CRITICAL) are decision-support estimates only.',
    y
  );

  const safeSlug = String(report.target || 'target').replace(/[^a-zA-Z0-9._-]/g, '_');
  doc.save(`trinetra-target-${safeSlug}-${new Date().toISOString().slice(0, 10)}.pdf`);
};
