import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { LogOut, Menu, UserCircle2 } from 'lucide-react';
import { useAuth } from '../../context/AuthContext.jsx';
import { fetchHealth } from '../../services/core.service.js';
import { NAV_SECTIONS } from './Sidebar.jsx';

const ALL_NAV_ITEMS = NAV_SECTIONS.flatMap((section) => section.items);

const Navbar = ({ onOpenMenu }) => {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [backendState, setBackendState] = useState('checking');

  const currentNav = ALL_NAV_ITEMS.find((item) => item.to === location.pathname);
  const pageTitle = currentNav ? currentNav.label : 'TRINETRA Workspace';

  useEffect(() => {
    let active = true;

    const checkBackend = async () => {
      try {
        const res = await fetchHealth();
        if (active) {
          setBackendState(res.database === 'connected' ? 'connected' : 'degraded');
        }
      } catch {
        if (active) setBackendState('offline');
      }
    };

    checkBackend();
    return () => {
      active = false;
    };
  }, [location.pathname]);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const statusPill = {
    connected: { dot: 'bg-emerald-400', text: 'API & DB Online', cls: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' },
    degraded: { dot: 'bg-amber-400', text: 'DB Disconnected', cls: 'border-amber-500/30 bg-amber-500/10 text-amber-300' },
    offline: { dot: 'bg-rose-400', text: 'API Offline', cls: 'border-rose-500/30 bg-rose-500/10 text-rose-300' },
    checking: { dot: 'bg-slate-400', text: 'Checking API...', cls: 'border-slate-700 bg-slate-800 text-slate-300' },
  }[backendState];

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-800/90 bg-slate-950/90 px-4 backdrop-blur-md sm:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenMenu}
          className="rounded-lg border border-slate-800 p-2 text-slate-300 hover:bg-slate-900 lg:hidden cursor-pointer"
          aria-label="Open navigation menu"
        >
          <Menu className="h-5 w-5" />
        </button>
        <div>
          <h1 className="text-base font-semibold text-slate-100 sm:text-lg">{pageTitle}</h1>
        </div>
      </div>

      <div className="flex items-center gap-3">
        {/* Live Backend Health Pill */}
        <span className={`hidden sm:inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${statusPill.cls}`}>
          <span className={`h-2 w-2 rounded-full ${statusPill.dot}`} />
          {statusPill.text}
        </span>

        {/* Logged-in User Info */}
        <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-1.5">
          <UserCircle2 className="h-4 w-4 text-cyan-400" />
          <div className="hidden md:block leading-tight">
            <p className="text-xs font-medium text-slate-200">{user?.name || 'Analyst'}</p>
            <p className="text-[10px] uppercase tracking-wider text-cyan-400">{user?.role || 'analyst'}</p>
          </div>
        </div>

        {/* Logout */}
        <button
          type="button"
          onClick={handleLogout}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-200 transition-colors cursor-pointer"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Logout</span>
        </button>
      </div>
    </header>
  );
};

export default Navbar;
