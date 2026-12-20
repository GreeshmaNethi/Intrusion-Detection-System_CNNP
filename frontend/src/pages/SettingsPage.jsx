import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Database,
  FileSpreadsheet,
  FlaskConical,
  Info,
  KeyRound,
  Moon,
  Save,
  Server,
  Sun,
  User,
} from 'lucide-react';
import api, { getApiError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { ErrorState, LoadingState, SectionHeader } from '../components/UIPrimitives';

export default function SettingsPage() {
  const [settingsData, setSettingsData] = useState(null);
  const [systemInfo, setSystemInfo] = useState(null);
  const [profileForm, setProfileForm] = useState({ full_name: '', organization: '' });
  const [pwdForm, setPwdForm] = useState({ current_password: '', new_password: '' });

  const [loading, setLoading] = useState(true);
  const [savingSection, setSavingSection] = useState('');
  const [savedNotice, setSavedNotice] = useState('');
  const [error, setError] = useState('');

  const { updateUser } = useAuth();
  const { theme, setTheme } = useTheme();

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/api/settings');
      setSettingsData(res.data.settings || {});
      setSystemInfo(res.data.system || null);
      if (res.data.system?.profile) {
        setProfileForm({
          full_name: res.data.system.profile.full_name || '',
          organization: res.data.system.profile.organization || '',
        });
      }
    } catch (err) {
      setError(getApiError(err, 'Failed to load settings.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  const updateLocal = (section, key, value) => {
    setSettingsData((prev) => ({
      ...prev,
      [section]: { ...(prev?.[section] || {}), [key]: value },
    }));
  };

  const saveSection = async (section) => {
    setSavingSection(section);
    setSavedNotice('');
    setError('');
    try {
      await api.put(`/api/settings/${section}`, { values: settingsData[section] || {} });
      setSavedNotice(`Saved ${section.replace('_', ' ')} settings.`);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setSavingSection('');
    }
  };

  const handleProfileSave = async (e) => {
    e.preventDefault();
    setSavingSection('profile');
    setSavedNotice('');
    setError('');
    try {
      const res = await api.put('/api/auth/profile', profileForm);
      updateUser(res.data);
      setSavedNotice('User profile updated.');
    } catch (err) {
      setError(getApiError(err, 'Profile update failed.'));
    } finally {
      setSavingSection('');
    }
  };

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setSavingSection('password');
    setSavedNotice('');
    setError('');
    try {
      await api.put('/api/auth/password', pwdForm);
      setPwdForm({ current_password: '', new_password: '' });
      setSavedNotice('Password changed successfully.');
    } catch (err) {
      setError(getApiError(err, 'Password change failed.'));
    } finally {
      setSavingSection('');
    }
  };

  if (loading && !settingsData) return <LoadingState label="Loading system configuration..." />;
  if (error && !settingsData) return <ErrorState message={error} onRetry={loadSettings} />;

  const ctrl = settingsData?.controller || {};
  const notif = settingsData?.notifications || {};
  const modelCfg = settingsData?.model_config || {};
  const dsCfg = settingsData?.dataset_config || {};

  return (
    <div>
      <SectionHeader
        title="Settings"
        description="Manage your user profile, theme preference, notification rules, ML model defaults, dataset guardrails, and application info."
      />

      {savedNotice && (
        <div className="mb-5 rounded-xl bg-lagoon-soft border border-lagoon/40 px-4 py-2.5 text-xs font-semibold text-[#178271] flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4" />
          {savedNotice}
        </div>
      )}

      {error && (
        <div className="mb-5 rounded-xl bg-coral-soft border border-coral/40 px-4 py-2.5 text-xs font-semibold text-[#C83D24]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* User Profile & Password */}
        <div className="aurora-card p-6 space-y-5">
          <form onSubmit={handleProfileSave} className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-bold text-ink dark:text-white flex items-center gap-2">
                <User className="h-4 w-4 text-orchid" /> User Profile
              </h2>
              <button type="submit" disabled={savingSection === 'profile'} className="aurora-btn-primary text-xs py-1.5 px-3">
                <Save className="h-3.5 w-3.5" /> Save Profile
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="font-semibold block mb-1">Full Name</label>
                <input className="aurora-input" value={profileForm.full_name} onChange={(e) => setProfileForm({ ...profileForm, full_name: e.target.value })} required />
              </div>
              <div>
                <label className="font-semibold block mb-1">Organization / Lab</label>
                <input className="aurora-input" value={profileForm.organization} onChange={(e) => setProfileForm({ ...profileForm, organization: e.target.value })} required />
              </div>
            </div>
            <div className="text-[11px] font-mono text-ink-muted">
              Account Email: {systemInfo?.profile?.email} · Role: {systemInfo?.profile?.role}
            </div>
          </form>

          <form onSubmit={handlePasswordChange} className="pt-4 border-t border-orchid/10 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-ink dark:text-white flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-coral-deep" /> Change Password
              </h3>
              <button type="submit" disabled={savingSection === 'password'} className="aurora-btn-ghost text-xs py-1 px-3">
                Update Password
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input type="password" className="aurora-input" placeholder="Current password" value={pwdForm.current_password} onChange={(e) => setPwdForm({ ...pwdForm, current_password: e.target.value })} required />
              <input type="password" className="aurora-input" placeholder="New password (min 6 chars)" value={pwdForm.new_password} onChange={(e) => setPwdForm({ ...pwdForm, new_password: e.target.value })} minLength={6} required />
            </div>
          </form>
        </div>

        {/* Appearance */}
        <div className="aurora-card p-6 space-y-4">
          <h2 className="text-base font-bold text-ink dark:text-white">
            Theme Preference · Neon Tropics + Aurora
          </h2>
          <p className="text-xs text-ink-muted dark:text-[#c0b4d1]">
            Warm Ivory light theme is enabled by default. Switch to optional Aurora Dark anytime.
          </p>
          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setTheme('light')}
              className={`rounded-2xl p-4 border text-left transition-all ${
                theme === 'light'
                  ? 'border-orchid ring-2 ring-orchid/30 bg-[#FFF4E8]'
                  : 'border-orchid/15 bg-white/60 dark:bg-white/5'
              }`}
            >
              <Sun className="h-5 w-5 text-mango-deep mb-2" />
              <div className="text-xs font-bold text-ink">Warm Ivory (Default)</div>
            </button>
            <button
              type="button"
              onClick={() => setTheme('dark')}
              className={`rounded-2xl p-4 border text-left transition-all ${
                theme === 'dark'
                  ? 'border-orchid ring-2 ring-orchid/40 bg-[#251d36]'
                  : 'border-orchid/15 bg-white/60 dark:bg-white/5'
              }`}
            >
              <Moon className="h-5 w-5 text-orchid mb-2" />
              <div className="text-xs font-bold text-ink dark:text-white">Aurora Dark</div>
            </button>
          </div>
          <div className="flex items-center gap-2 pt-1">
            {['#FF8066', '#32CDB5', '#9275F5', '#FFD36E', '#A8E6CF', '#FFF4E8'].map((hex) => (
              <span key={hex} title={hex} className="h-7 w-7 rounded-full border border-black/10 shadow-sm" style={{ backgroundColor: hex }} />
            ))}
          </div>
        </div>

        {/* Model Configuration */}
        <div className="aurora-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-ink dark:text-white flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-orchid" /> Model Configuration
            </h2>
            <button onClick={() => saveSection('model_config')} disabled={savingSection === 'model_config'} className="aurora-btn-primary text-xs py-1.5 px-3">
              <Save className="h-3.5 w-3.5" /> Save
            </button>
          </div>
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="font-semibold block mb-1">Default Algorithm</label>
                <select className="aurora-input" value={modelCfg.default_algorithm || 'random_forest'} onChange={(e) => updateLocal('model_config', 'default_algorithm', e.target.value)}>
                  <option value="random_forest">Random Forest</option>
                  <option value="decision_tree">Decision Tree</option>
                  <option value="logistic_regression">Logistic Regression</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Default Missing Strategy</label>
                <select className="aurora-input" value={modelCfg.default_missing_strategy || 'median'} onChange={(e) => updateLocal('model_config', 'default_missing_strategy', e.target.value)}>
                  <option value="median">Median</option>
                  <option value="mean">Mean</option>
                  <option value="most_frequent">Most Frequent</option>
                </select>
              </div>
            </div>
            <div>
              <label className="font-semibold block mb-1">Default Test Split: {Math.round((modelCfg.default_test_split ?? 0.25) * 100)}%</label>
              <input type="range" min="0.15" max="0.35" step="0.05" value={modelCfg.default_test_split ?? 0.25} onChange={(e) => updateLocal('model_config', 'default_test_split', Number(e.target.value))} className="w-full accent-orchid" />
            </div>
          </div>
        </div>

        {/* Dataset Settings */}
        <div className="aurora-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-ink dark:text-white flex items-center gap-2">
              <FileSpreadsheet className="h-4 w-4 text-lagoon-deep" /> Dataset Settings
            </h2>
            <button onClick={() => saveSection('dataset_config')} disabled={savingSection === 'dataset_config'} className="aurora-btn-primary text-xs py-1.5 px-3">
              <Save className="h-3.5 w-3.5" /> Save
            </button>
          </div>
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="font-semibold block mb-1">Max Upload Size (MB)</label>
                <input type="number" className="aurora-input" value={dsCfg.max_upload_mb ?? 100} onChange={(e) => updateLocal('dataset_config', 'max_upload_mb', Number(e.target.value))} min="1" max="500" />
              </div>
              <div>
                <label className="font-semibold block mb-1">Max Training Rows</label>
                <input type="number" className="aurora-input" value={dsCfg.max_training_rows ?? 50000} onChange={(e) => updateLocal('dataset_config', 'max_training_rows', Number(e.target.value))} min="500" max="100000" />
              </div>
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={Boolean(dsCfg.auto_remove_duplicates)} onChange={(e) => updateLocal('dataset_config', 'auto_remove_duplicates', e.target.checked)} className="accent-lagoon h-4 w-4" />
              <span>Recommend duplicate removal on uploaded CSV datasets</span>
            </label>
          </div>
        </div>

        {/* Notifications + Simulation Controller */}
        <div className="aurora-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-ink dark:text-white flex items-center gap-2">
              <Server className="h-4 w-4 text-coral-deep" /> Notifications &amp; Simulation
            </h2>
            <button onClick={() => saveSection('notifications')} disabled={savingSection === 'notifications'} className="aurora-btn-primary text-xs py-1.5 px-3">
              <Save className="h-3.5 w-3.5" /> Save
            </button>
          </div>
          <div className="space-y-3 text-xs">
            <div>
              <label className="font-semibold block mb-1">Alert Digest Recipient</label>
              <input className="aurora-input" value={notif.email_recipient || ''} onChange={(e) => updateLocal('notifications', 'email_recipient', e.target.value)} />
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={Boolean(notif.critical_alerts)} onChange={(e) => updateLocal('notifications', 'critical_alerts', e.target.checked)} className="accent-lagoon h-4 w-4" />
              <span>Flag Critical &amp; High severity predictions immediately</span>
            </label>
            <div className="text-[11px] text-ink-muted">
              Simulated Controller: <code className="font-mono">{ctrl.controller_url || 'http://10.0.0.1:8080'}</code> ({ctrl.protocol || 'OpenFlow 1.3'})
            </div>
          </div>
        </div>

        {/* Application Information */}
        <div className="aurora-card p-6 space-y-3">
          <h2 className="text-base font-bold text-ink dark:text-white flex items-center gap-2">
            <Info className="h-4 w-4 text-orchid" /> Application Information
          </h2>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
              <div className="text-ink-muted">Application</div>
              <div className="font-bold mt-0.5">{systemInfo?.app_name} v{systemInfo?.app_version}</div>
            </div>
            <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
              <div className="text-ink-muted">Environment</div>
              <div className="font-mono font-bold mt-0.5 capitalize">{systemInfo?.environment}</div>
            </div>
            <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
              <div className="text-ink-muted">Database Engine</div>
              <div className="font-mono font-bold mt-0.5 flex items-center gap-1.5">
                <Database className="h-3.5 w-3.5 text-lagoon-deep" />
                {systemInfo?.db_engine === 'postgresql' ? 'PostgreSQL' : 'SQLite Fallback'}
              </div>
            </div>
            <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
              <div className="text-ink-muted">Active ML Model</div>
              <div className="font-bold mt-0.5 truncate">{systemInfo?.active_model?.name} ({systemInfo?.active_model?.version})</div>
            </div>
          </div>
          <p className="text-[11px] text-ink-muted leading-relaxed">
            NetSentinel AI combines a Scikit-learn intrusion detection pipeline with a simulated SDN topology &amp; Cisco IOS ACL generator for educational Packet Tracer demonstration.
          </p>
        </div>
      </div>
    </div>
  );
}
