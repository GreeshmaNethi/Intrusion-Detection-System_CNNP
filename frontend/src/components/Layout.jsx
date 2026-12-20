import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  BookOpenCheck,
  BrainCircuit,
  FileBarChart2,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/topology', label: 'Network Topology', icon: Network },
  { to: '/traffic', label: 'Traffic Analysis', icon: Activity },
  { to: '/detection', label: 'AI Threat Detection', icon: BrainCircuit },
  { to: '/intelligence', label: 'Threat Intelligence', icon: Radar },
  { to: '/alerts', label: 'Alerts Centre', icon: Bell },
  { to: '/mitigation', label: 'Mitigation Centre', icon: ShieldAlert },
  { to: '/packet-tracer', label: 'Packet Tracer Guide', icon: BookOpenCheck },
  { to: '/ml-lab', label: 'ML Model Lab', icon: FlaskConical },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const sidebarContent = (
    <div className="flex flex-col h-full">
      {/* Brand */}
      <div className="px-5 py-5 flex items-center justify-between border-b border-orchid/10">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-2xl bg-gradient-to-br from-coral via-orchid to-lagoon flex items-center justify-center shadow-glow">
            <ShieldCheck className="h-5 w-5 text-white" />
          </div>
          <div>
            <div className="font-extrabold text-base tracking-tight aurora-gradient-text">
              NetSentinel AI
            </div>
            <div className="text-[11px] font-medium text-ink-muted dark:text-[#b9abc9]">
              SDN Threat Defense
            </div>
          </div>
        </div>
        <button
          onClick={() => setSidebarOpen(false)}
          className="lg:hidden p-1.5 rounded-lg hover:bg-orchid/10 text-ink-muted"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-150 ${
                  isActive
                    ? 'bg-gradient-to-r from-[#FF8066]/18 via-[#9275F5]/18 to-[#32CDB5]/14 text-ink dark:text-white shadow-soft border border-orchid/25'
                    : 'text-ink-muted dark:text-[#c0b4d1] hover:bg-white/60 dark:hover:bg-white/5 hover:text-ink dark:hover:text-white border border-transparent'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-orchid' : ''}`} />
                  <span className="truncate">{item.label}</span>
                </>
              )}
            </NavLink>
          );
        })}
      </nav>

      {/* Sidebar footer */}
      <div className="p-4 border-t border-orchid/10 space-y-3">
        <div className="rounded-xl p-3 bg-gradient-to-br from-[#DFF8F3]/80 via-[#FFF9F2] to-[#EEE9FE]/80 dark:from-[#32CDB5]/15 dark:via-[#251d36] dark:to-[#9275F5]/15 border border-lagoon/25">
          <div className="flex items-center gap-2 text-xs font-bold text-[#178271] dark:text-[#74E5D2]">
            <span className="h-2 w-2 rounded-full bg-lagoon animate-pulse" />
            OpenFlow Simulation Active
          </div>
          <p className="mt-1 text-[11px] text-ink-muted dark:text-[#b9abc9]">
            Neon Tropics + Aurora Edition
          </p>
        </div>

        <button
          onClick={handleLogout}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl text-xs font-semibold text-[#D14228] bg-[#FFE6E0]/70 hover:bg-[#FFE6E0] dark:bg-[#FF8066]/15 dark:text-[#FF9D8A] transition-colors"
        >
          <LogOut className="h-4 w-4" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:fixed lg:inset-y-0 z-30 bg-white/75 dark:bg-[#221a33]/85 backdrop-blur-xl border-r border-orchid/15">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-ink/35 backdrop-blur-sm"
            onClick={() => setSidebarOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] bg-ivory-light dark:bg-[#221a33] shadow-2xl h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col lg:pl-64 min-w-0">
        {/* Topbar */}
        <header className="sticky top-0 z-20 h-16 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 bg-white/70 dark:bg-[#221a33]/80 backdrop-blur-xl border-b border-orchid/12">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 rounded-xl bg-white/70 dark:bg-white/10 text-ink dark:text-white border border-orchid/15"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-full bg-jade/30 dark:bg-jade/15 text-[11px] font-semibold text-[#236B50] dark:text-[#A8E6CF]">
              <span className="h-1.5 w-1.5 rounded-full bg-lagoon" />
              AI IDS Engine Ready
            </div>
          </div>

          <div className="flex items-center gap-2.5 sm:gap-3">
            <button
              onClick={toggleTheme}
              className="p-2 rounded-xl border border-orchid/15 bg-white/80 dark:bg-white/10 text-ink dark:text-[#FFE099] hover:border-orchid/40 transition-all"
              title={theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme'}
              aria-label="Toggle theme"
            >
              {theme === 'light' ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
            </button>

            <NavLink
              to="/alerts"
              className="p-2 rounded-xl border border-orchid/15 bg-white/80 dark:bg-white/10 text-ink dark:text-white hover:border-coral/50 transition-all"
              title="Open Alerts Centre"
            >
              <Bell className="h-4 w-4 text-coral-deep dark:text-coral" />
            </NavLink>

            <div className="flex items-center gap-2.5 pl-2 border-l border-orchid/15">
              <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-orchid to-coral text-white font-bold text-xs flex items-center justify-center shadow-soft">
                {(user?.full_name || 'NS')
                  .split(' ')
                  .map((p) => p[0])
                  .slice(0, 2)
                  .join('')
                  .toUpperCase()}
              </div>
              <div className="hidden md:block leading-tight">
                <div className="text-xs font-bold text-ink dark:text-[#f9f2ec]">
                  {user?.full_name || 'Security Analyst'}
                </div>
                <div className="text-[11px] text-ink-muted dark:text-[#b9abc9] capitalize">
                  {(user?.role || 'analyst').replace('_', ' ')}
                </div>
              </div>
            </div>
          </div>
        </header>

        {/* Page Container */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
