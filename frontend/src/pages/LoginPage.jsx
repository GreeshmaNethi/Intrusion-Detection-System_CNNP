import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  BrainCircuit,
  Lock,
  Mail,
  ShieldCheck,
  Sparkles,
  User,
  Building2,
  ArrowRight,
  Loader2,
  Sun,
  Moon,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { getApiError } from '../api/client';

export default function LoginPage() {
  const [mode, setMode] = useState('login');
  const [fullName, setFullName] = useState('');
  const [organization, setOrganization] = useState('NetSentinel Campus Lab');
  const [email, setEmail] = useState('analyst@netsentinel.ai');
  const [password, setPassword] = useState('NetSentinel@2026');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const { login, register } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const validate = () => {
    if (!email.includes('@')) return 'Please enter a valid email address.';
    if (password.length < 6) return 'Password must be at least 6 characters.';
    if (mode === 'register' && fullName.trim().length < 2) {
      return 'Please enter your full name (at least 2 characters).';
    }
    return '';
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const validationError = validate();
    if (validationError) {
      setError(validationError);
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(email.trim(), password);
      } else {
        await register({
          full_name: fullName.trim(),
          email: email.trim(),
          password,
          organization: organization.trim(),
        });
      }
      navigate('/dashboard');
    } catch (err) {
      setError(getApiError(err, 'Authentication failed. Check your credentials.'));
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = () => {
    setMode('login');
    setEmail('analyst@netsentinel.ai');
    setPassword('NetSentinel@2026');
    setError('');
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 sm:p-8 relative">
      <button
        onClick={toggleTheme}
        className="fixed top-5 right-5 p-2.5 rounded-xl aurora-card hover:border-orchid/40"
        title="Toggle Theme"
      >
        {theme === 'light' ? <Moon className="h-4 w-4 text-ink" /> : <Sun className="h-4 w-4 text-mango" />}
      </button>

      <div className="w-full max-w-5xl grid lg:grid-cols-12 gap-6 items-stretch">
        {/* Left Hero Showcase */}
        <div className="lg:col-span-6 aurora-card p-7 sm:p-10 flex flex-col justify-between relative overflow-hidden bg-gradient-to-br from-white/90 via-[#FFF4E8]/90 to-[#DFF8F3]/75 dark:from-[#2b2140] dark:via-[#231b35] dark:to-[#1d3035]">
          <div className="pointer-events-none absolute -top-20 -right-16 h-60 w-60 rounded-full bg-coral/25 blur-3xl" />
          <div className="pointer-events-none absolute -bottom-20 -left-16 h-60 w-60 rounded-full bg-lagoon/25 blur-3xl" />

          <div className="relative">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-orchid/15 text-orchid-deep dark:text-[#d2c5ff] text-xs font-bold mb-6">
              <Sparkles className="h-3.5 w-3.5" />
              Neon Tropics + Aurora Edition
            </div>

            <div className="flex items-center gap-3.5 mb-5">
              <div className="h-12 w-12 rounded-2xl bg-gradient-to-br from-coral via-orchid to-lagoon flex items-center justify-center shadow-glow">
                <ShieldCheck className="h-6 w-6 text-white" />
              </div>
              <div>
                <h1 className="text-2xl sm:text-3xl font-extrabold aurora-gradient-text">
                  NetSentinel AI
                </h1>
                <p className="text-xs font-medium text-ink-muted dark:text-[#c0b4d1]">
                  Software-Defined Network Defense Platform
                </p>
              </div>
            </div>

            <h2 className="text-xl sm:text-2xl font-bold leading-snug text-ink dark:text-[#f9f2ec]">
              AI-Driven Intrusion Detection &amp; Automated Threat Mitigation in SDN
            </h2>
            <p className="mt-3 text-sm text-ink-muted dark:text-[#c0b4d1] leading-relaxed">
              Monitor OpenFlow topologies, analyze live network flow records, detect multi-class
              cyber attacks with Scikit-learn, and automate mitigation policies from one unified workspace.
            </p>
          </div>

          <div className="relative mt-8 grid sm:grid-cols-2 gap-3">
            <div className="rounded-2xl p-4 bg-white/75 dark:bg-white/5 border border-lagoon/25">
              <BrainCircuit className="h-5 w-5 text-lagoon-deep mb-2" />
              <div className="text-sm font-bold text-ink dark:text-white">Scikit-learn ML Core</div>
              <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-0.5">
                Train Random Forest, Extra Trees &amp; Decision Trees live.
              </p>
            </div>
            <div className="rounded-2xl p-4 bg-white/75 dark:bg-white/5 border border-coral/25">
              <Activity className="h-5 w-5 text-coral-deep mb-2" />
              <div className="text-sm font-bold text-ink dark:text-white">Simulated SDN Control</div>
              <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-0.5">
                Visual topology builder &amp; automated OpenFlow rule ledger.
              </p>
            </div>
          </div>
        </div>

        {/* Right Auth Card */}
        <div className="lg:col-span-6 aurora-card p-7 sm:p-10 flex flex-col justify-center">
          <div className="flex items-center p-1 rounded-2xl bg-ivory-warm/70 dark:bg-white/5 border border-orchid/15 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`flex-1 py-2.5 text-sm font-bold rounded-xl transition-all ${
                mode === 'login'
                  ? 'bg-white dark:bg-orchid/30 text-ink dark:text-white shadow-soft'
                  : 'text-ink-muted dark:text-[#b9abc9]'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
                if (email === 'analyst@netsentinel.ai') setEmail('');
                if (password === 'NetSentinel@2026') setPassword('');
              }}
              className={`flex-1 py-2.5 text-sm font-bold rounded-xl transition-all ${
                mode === 'register'
                  ? 'bg-white dark:bg-orchid/30 text-ink dark:text-white shadow-soft'
                  : 'text-ink-muted dark:text-[#b9abc9]'
              }`}
            >
              Create Account
            </button>
          </div>

          <h3 className="text-xl font-extrabold text-ink dark:text-[#f9f2ec]">
            {mode === 'login' ? 'Welcome back, Analyst' : 'Register your Analyst Account'}
          </h3>
          <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-1 mb-5">
            {mode === 'login'
              ? 'Sign in with JWT-authenticated credentials to access the SOC console.'
              : 'Create a persistent PostgreSQL-backed account for your SDN research lab.'}
          </p>

          {error && (
            <div className="mb-4 rounded-xl border border-coral/50 bg-coral-soft/80 dark:bg-coral/15 px-3.5 py-2.5 text-xs font-semibold text-[#C83D24] dark:text-[#FF9E8A]">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <>
                <div>
                  <label className="block text-xs font-semibold text-ink dark:text-[#e5d9f5] mb-1.5">
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
                    <input
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="e.g. Rohan Sharma"
                      className="aurora-input pl-10"
                      required
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-ink dark:text-[#e5d9f5] mb-1.5">
                    Organization / Lab
                  </label>
                  <div className="relative">
                    <Building2 className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
                    <input
                      type="text"
                      value={organization}
                      onChange={(e) => setOrganization(e.target.value)}
                      placeholder="e.g. Computer Networks Lab"
                      className="aurora-input pl-10"
                    />
                  </div>
                </div>
              </>
            )}

            <div>
              <label className="block text-xs font-semibold text-ink dark:text-[#e5d9f5] mb-1.5">
                Email Address
              </label>
              <div className="relative">
                <Mail className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@netsentinel.ai"
                  className="aurora-input pl-10"
                  required
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-ink dark:text-[#e5d9f5] mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="aurora-input pl-10"
                  required
                />
              </div>
            </div>

            <button type="submit" disabled={submitting} className="aurora-btn-primary w-full py-3 mt-1">
              {submitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {mode === 'login' ? 'Authenticating...' : 'Creating account...'}
                </>
              ) : (
                <>
                  {mode === 'login' ? 'Sign In to NetSentinel AI' : 'Create Account & Launch'}
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>

          {mode === 'login' && (
            <div className="mt-5 rounded-xl bg-ivory-warm/70 dark:bg-white/5 border border-mango/40 px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs">
              <div>
                <div className="font-bold text-ink dark:text-[#f9f2ec]">Demo Analyst Credentials</div>
                <div className="font-mono text-[11px] text-ink-muted dark:text-[#c0b4d1]">
                  analyst@netsentinel.ai / NetSentinel@2026
                </div>
              </div>
              <button type="button" onClick={fillDemo} className="aurora-btn-ghost text-[11px] py-1 px-2.5 shrink-0">
                Use Demo
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
