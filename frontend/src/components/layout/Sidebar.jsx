import { NavLink } from 'react-router-dom';
import {
  Activity,
  Bell,
  Brain,
  FileText,
  GitBranch,
  Globe,
  LayoutDashboard,
  Network,
  SearchCode,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';

export const NAV_SECTIONS = [
  {
    label: 'Overview',
    items: [
      { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { to: '/website-intelligence', label: 'Website Intelligence', icon: Globe },
    ],
  },
  {
    label: 'Intelligence',
    items: [
      { to: '/threat-intelligence', label: 'Threat Intelligence', icon: ShieldAlert },
      { to: '/ioc-explorer', label: 'IOC Explorer', icon: SearchCode },
      { to: '/network-analysis', label: 'Network Analysis', icon: Activity },
    ],
  },
  {
    label: 'AI & Fusion',
    items: [
      { to: '/threat-correlation', label: 'Threat Correlation', icon: Network },
      { to: '/threat-graph', label: 'Threat Graph', icon: GitBranch },
      { to: '/predictions', label: 'Predictions', icon: Brain },
    ],
  },
  {
    label: 'Operations',
    items: [
      { to: '/alerts', label: 'Alerts', icon: Bell },
      { to: '/reports', label: 'Reports', icon: FileText },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

const Sidebar = ({ isOpen, onClose }) => {
  return (
    <>
      {/* Mobile overlay */}
      {isOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/70 backdrop-blur-xs lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800/90 bg-slate-950 transition-transform duration-200 lg:static lg:translate-x-0 ${
          isOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand Header */}
        <div className="flex h-16 items-center justify-between border-b border-slate-800/90 px-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <span className="block text-sm font-bold tracking-wider text-slate-50">TRINETRA</span>
              <span className="block text-[10px] font-medium uppercase tracking-widest text-cyan-400/90">
                AI Threat Fusion
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden cursor-pointer"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_SECTIONS.map((section) => (
            <div key={section.label}>
              <p className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                {section.label}
              </p>
              <div className="mt-1.5 space-y-1">
                {section.items.map(({ to, label, icon: Icon }) => (
                  <NavLink
                    key={to}
                    to={to}
                    onClick={onClose}
                    className={({ isActive }) =>
                      `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                        isActive
                          ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30'
                          : 'text-slate-400 hover:bg-slate-900 hover:text-slate-100 border border-transparent'
                      }`
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        {/* Prototype Scope Footer */}
        <div className="border-t border-slate-800/90 p-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
            <p className="text-[11px] font-semibold text-slate-300">Academic Prototype</p>
            <p className="mt-0.5 text-[11px] leading-snug text-slate-400">
              Authorized passive intel & controlled demo analysis only.
            </p>
          </div>
        </div>
      </aside>
    </>
  );
};

export default Sidebar;
