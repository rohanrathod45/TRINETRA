import { GitBranch } from 'lucide-react';
import ModulePlaceholder from '../components/common/ModulePlaceholder.jsx';

const ThreatGraphPage = () => (
  <ModulePlaceholder
    icon={GitBranch}
    title="Threat Intelligence Graph"
    subtitle="Interactive node-and-edge visualization mapping Threat Actors, Campaigns, Malware, IOCs, and Targets."
    moduleBadge="Module 14"
    plannedCapabilities={[
      'Interactive React Flow / Cytoscape relationship explorer',
      'Node inspection drawer showing supporting sources & timestamps',
      'Visual paths from Threat Actor → Campaign → IOC → Target',
      'Evidence-backed correlation edges',
    ]}
  />
);

export default ThreatGraphPage;
