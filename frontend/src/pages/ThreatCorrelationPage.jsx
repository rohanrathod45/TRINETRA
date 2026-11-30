import { Network } from 'lucide-react';
import ModulePlaceholder from '../components/common/ModulePlaceholder.jsx';

const ThreatCorrelationPage = () => (
  <ModulePlaceholder
    icon={Network}
    title="Threat Correlation Engine"
    subtitle="Link isolated IOCs, vulnerabilities, feeds, and network anomalies into unified, explainable threat incidents."
    moduleBadge="Module 12"
    plannedCapabilities={[
      'Entity correlation across shared IPs, domains, hashes & CVEs',
      'Temporal correlation across event time windows',
      'Behavioral correlation linking network anomalies to MITRE techniques',
      'Explainable relationship evidence showing why events were linked',
    ]}
  />
);

export default ThreatCorrelationPage;
