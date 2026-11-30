import { Activity } from 'lucide-react';
import ModulePlaceholder from '../components/common/ModulePlaceholder.jsx';

const NetworkAnalysisPage = () => (
  <ModulePlaceholder
    icon={Activity}
    title="AI-Based Network Anomaly Detection"
    subtitle="Evaluate network flow features using Isolation Forest and supervised threat classifiers via Python FastAPI."
    moduleBadge="Modules 10–11"
    safetyNote="Academic prototype scope: uses approved research datasets (CICIDS2017 / UNSW-NB15) and controlled Mode B demo telemetry, clearly separated from production packet capture."
    plannedCapabilities={[
      'Isolation Forest anomaly scoring on flow features',
      'Connection count, bytes sent/received & failed connection metrics',
      'Supervised threat classification (Benign, Malware, Scanning, C2, etc.)',
      'Honest evaluation metrics (Precision, Recall, F1, Confusion Matrix)',
    ]}
  />
);

export default NetworkAnalysisPage;
