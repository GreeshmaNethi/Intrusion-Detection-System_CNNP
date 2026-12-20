import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Download,
  Pause,
  Play,
  Plus,
  ShieldAlert,
  TerminalSquare,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import api, { getApiError } from '../api/client';
import {
  DemoBanner,
  EmptyState,
  ErrorState,
  LoadingState,
  SectionHeader,
  StatCard,
  StatusBadge,
} from '../components/UIPrimitives';

const EMPTY_RULE = {
  rule_name: '',
  action: 'DROP',
  target_ip: '',
  target_port: '',
  protocol: 'ANY',
  switch_name: 'OF-SW-CORE-01',
  priority: 850,
  reason: '',
};

export default function MitigationPage() {
  const [searchParams] = useSearchParams();
  const initialAlertId = searchParams.get('alertId');

  const [tab, setTab] = useState('acl'); // acl | openflow
  const [rules, setRules] = useState([]);
  const [stats, setStats] = useState(null);
  const [notice, setNotice] = useState('');
  const [alerts, setAlerts] = useState([]);
  const [aclHistory, setAclHistory] = useState([]);

  // Cisco IOS ACL generator form
  const [aclForm, setAclForm] = useState({
    alert_id: initialAlertId || '',
    src_ip: '',
    dst_ip: '',
    dst_port: '',
    protocol: 'ip',
    attack_category: 'DDoS',
    acl_number: 101,
    scope: 'src_to_any',
    router_interface: '',
    acl_direction: '',
    add_log: true,
  });
  const [generated, setGenerated] = useState(null);
  const [generating, setGenerating] = useState(false);
  const [copied, setCopied] = useState(false);

  // Outcome modal
  const [outcomeTarget, setOutcomeTarget] = useState(null);
  const [outcomeStatus, setOutcomeStatus] = useState('manually_applied');
  const [outcomeNotes, setOutcomeNotes] = useState('');

  // OpenFlow modal
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_RULE);
  const [formErr, setFormErr] = useState('');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [toast, setToast] = useState('');

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [rulesRes, histRes, alertsRes] = await Promise.all([
        api.get('/api/mitigation/rules'),
        api.get('/api/mitigation/acl/history'),
        api.get('/api/alerts'),
      ]);
      setRules(rulesRes.data.rules || []);
      setStats(rulesRes.data.stats || null);
      setNotice(rulesRes.data.simulation_notice || '');
      setAclHistory(histRes.data.history || []);
      const alertList = alertsRes.data.alerts || [];
      setAlerts(alertList);

      if (initialAlertId) {
        const match = alertList.find((a) => String(a.id) === String(initialAlertId));
        if (match) {
          setAclForm((prev) => ({
            ...prev,
            alert_id: String(match.id),
            src_ip: match.src_ip,
            dst_ip: match.dst_ip,
            dst_port: match.dst_port ? String(match.dst_port) : '',
            protocol: match.protocol || 'ip',
            attack_category: match.attack_category,
          }));
        }
      }
    } catch (err) {
      setError(getApiError(err, 'Failed to fetch mitigation centre data.'));
    } finally {
      setLoading(false);
    }
  }, [initialAlertId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const selectAlertForAcl = (alertIdStr) => {
    const match = alerts.find((a) => String(a.id) === alertIdStr);
    if (match) {
      setAclForm((prev) => ({
        ...prev,
        alert_id: alertIdStr,
        src_ip: match.src_ip,
        dst_ip: match.dst_ip,
        dst_port: match.dst_port ? String(match.dst_port) : '',
        protocol: match.protocol || 'ip',
        attack_category: match.attack_category,
      }));
    } else {
      setAclForm((prev) => ({ ...prev, alert_id: '' }));
    }
  };

  const handleGenerateAcl = async (e) => {
    e.preventDefault();
    if (!aclForm.src_ip.trim()) {
      setError('Select an alert or enter a suspicious source IPv4 address.');
      return;
    }
    setGenerating(true);
    setError('');
    try {
      const payload = {
        alert_id: aclForm.alert_id ? Number(aclForm.alert_id) : null,
        attack_category: aclForm.attack_category,
        src_ip: aclForm.src_ip.trim(),
        dst_ip: aclForm.dst_ip.trim() || null,
        dst_port: aclForm.dst_port ? Number(aclForm.dst_port) : null,
        protocol: aclForm.protocol || 'ip',
        acl_number: Number(aclForm.acl_number),
        scope: aclForm.scope,
        router_interface: aclForm.router_interface.trim() || null,
        acl_direction: aclForm.acl_direction || null,
        add_log: aclForm.add_log,
        save_to_history: true,
      };
      const res = await api.post('/api/mitigation/acl/generate', payload);
      setGenerated(res.data);
      setToast(`Generated Cisco IOS ACL ${res.data.acl_number} for ${res.data.src_ip}. Review carefully before manual Packet Tracer testing.`);
      loadAll();
    } catch (err) {
      setError(getApiError(err, 'Failed to generate Cisco IOS ACL.'));
    } finally {
      setGenerating(false);
    }
  };

  const copyConfig = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError('Clipboard copy failed — please select and copy the text manually.');
    }
  };

  const downloadAclTxt = async (actionId) => {
    try {
      const res = await api.get(`/api/mitigation/acl/${actionId}/download`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `netsentinel_cisco_acl_${actionId}.txt`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(getApiError(err, 'Download failed.'));
    }
  };

  const saveOutcome = async () => {
    if (!outcomeTarget) return;
    try {
      await api.patch(`/api/mitigation/acl/${outcomeTarget.id}/status`, {
        status: outcomeStatus,
        outcome_notes: outcomeNotes,
      });
      setOutcomeTarget(null);
      setOutcomeNotes('');
      setToast('Updated mitigation status and recorded outcome.');
      window.dispatchEvent(new Event('netsentinel:data-updated'));
      loadAll();
    } catch (err) {
      setError(getApiError(err));
    }
  };

  const deleteAclAction = async (id) => {
    await api.delete(`/api/mitigation/acl/${id}`);
    loadAll();
  };

  // OpenFlow rules CRUD (preserved)
  const handleCreateRule = async (e) => {
    e.preventDefault();
    setFormErr('');
    try {
      await api.post('/api/mitigation/rules', {
        ...form,
        target_port: form.target_port ? Number(form.target_port) : null,
        priority: Number(form.priority),
      });
      setModalOpen(false);
      setForm(EMPTY_RULE);
      loadAll();
    } catch (err) {
      setFormErr(getApiError(err, 'Could not create OpenFlow policy.'));
    }
  };

  const toggleRule = async (rule) => {
    const next = rule.status === 'active' ? 'paused' : 'active';
    await api.patch(`/api/mitigation/rules/${rule.id}`, { status: next });
    loadAll();
  };

  const deleteRule = async (id) => {
    await api.delete(`/api/mitigation/rules/${id}`);
    loadAll();
  };

  if (loading && !stats) return <LoadingState label="Loading Mitigation Centre..." />;

  return (
    <div>
      <SectionHeader
        title="Mitigation Centre"
        badge="Manual Control & Safety First"
        description="Generate Cisco IOS ACL rules from real detected alert IPs for Cisco Packet Tracer testing, track manual outcomes, and manage simulated OpenFlow policies."
        actions={
          tab === 'openflow' && (
            <button onClick={() => setModalOpen(true)} className="aurora-btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              New Simulated Rule
            </button>
          )
        }
      />

      <DemoBanner message={notice || 'Safety Notice: NetSentinel AI NEVER modifies real network devices automatically. Generated ACLs require manual operator review and Packet Tracer testing.'} />

      {toast && (
        <div className="mb-4 rounded-xl bg-lagoon-soft/90 border border-lagoon/40 px-4 py-2.5 text-xs font-semibold text-[#178271] flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast('')} className="underline ml-3">Dismiss</button>
        </div>
      )}

      {stats && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          <StatCard title="ACLs Generated" value={stats.acl_generated} subtitle="Saved in mitigation history" icon={TerminalSquare} accent="orchid" />
          <StatCard title="Manually Applied" value={stats.acl_manually_applied} subtitle="Operator confirmed" icon={CheckCircle2} accent="lagoon" />
          <StatCard title="Simulated OpenFlow Rules" value={stats.active} subtitle={`${stats.total} total policies`} icon={Play} accent="mango" />
          <StatCard title="AI-Flagged Entries" value={stats.auto_triggered} subtitle="Awaiting manual review" icon={Zap} accent="coral" />
        </div>
      )}

      {/* Tabs */}
      <div className="mb-5 flex flex-wrap gap-2">
        <button
          onClick={() => setTab('acl')}
          className={`px-4 py-2.5 rounded-xl text-xs font-bold inline-flex items-center gap-2 transition-all ${
            tab === 'acl'
              ? 'bg-gradient-to-r from-coral to-orchid text-white shadow-glow'
              : 'aurora-card text-ink-muted dark:text-[#c0b4d1]'
          }`}
        >
          <TerminalSquare className="h-4 w-4" />
          Cisco IOS ACL Generator &amp; History
        </button>
        <button
          onClick={() => setTab('openflow')}
          className={`px-4 py-2.5 rounded-xl text-xs font-bold inline-flex items-center gap-2 transition-all ${
            tab === 'openflow'
              ? 'bg-gradient-to-r from-coral to-orchid text-white shadow-glow'
              : 'aurora-card text-ink-muted dark:text-[#c0b4d1]'
          }`}
        >
          <ShieldAlert className="h-4 w-4" />
          Simulated OpenFlow Policies
        </button>
      </div>

      {error && <ErrorState message={error} onRetry={() => setError('')} />}

      {/* ============ TAB 1: CISCO IOS ACL GENERATOR ============ */}
      {tab === 'acl' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* ACL Form */}
            <div className="lg:col-span-6 aurora-card p-6">
              <h2 className="text-base font-bold text-ink dark:text-white mb-1 flex items-center gap-2">
                <TerminalSquare className="h-5 w-5 text-orchid" />
                Generate Cisco IOS Extended ACL
              </h2>
              <p className="text-xs text-ink-muted mb-4">
                Uses the actual source/destination IP from the selected alert. Please confirm the router interface and direction before applying in Packet Tracer.
              </p>

              <form onSubmit={handleGenerateAcl} className="space-y-3.5 text-xs">
                <div>
                  <label className="font-semibold block mb-1">Load From Detected Alert (Recommended)</label>
                  <select className="aurora-input" value={aclForm.alert_id} onChange={(e) => selectAlertForAcl(e.target.value)}>
                    <option value="">-- Select Alert (or enter IPs manually below) --</option>
                    {alerts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.alert_code} · {a.attack_category} ({a.src_ip} → {a.dst_ip})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="font-semibold block mb-1">Suspicious Source IP *</label>
                    <input
                      className="aurora-input font-mono"
                      value={aclForm.src_ip}
                      onChange={(e) => setAclForm({ ...aclForm, src_ip: e.target.value })}
                      placeholder="Select alert or enter IPv4"
                      required
                    />
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Affected Destination IP</label>
                    <input
                      className="aurora-input font-mono"
                      value={aclForm.dst_ip}
                      onChange={(e) => setAclForm({ ...aclForm, dst_ip: e.target.value })}
                      placeholder="Optional for host-to-host rule"
                    />
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Protocol</label>
                    <select className="aurora-input" value={aclForm.protocol} onChange={(e) => setAclForm({ ...aclForm, protocol: e.target.value })}>
                      <option value="ip">IP (All)</option>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                      <option value="icmp">ICMP</option>
                    </select>
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Dest Port (optional)</label>
                    <input
                      type="number"
                      className="aurora-input font-mono"
                      value={aclForm.dst_port}
                      onChange={(e) => setAclForm({ ...aclForm, dst_port: e.target.value })}
                      placeholder="e.g. 80 or 22"
                    />
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">ACL Number (100–199)</label>
                    <input
                      type="number"
                      min="100"
                      max="199"
                      className="aurora-input font-mono"
                      value={aclForm.acl_number}
                      onChange={(e) => setAclForm({ ...aclForm, acl_number: e.target.value })}
                    />
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Rule Scope</label>
                    <select className="aurora-input" value={aclForm.scope} onChange={(e) => setAclForm({ ...aclForm, scope: e.target.value })}>
                      <option value="src_to_any">Deny source IP → any</option>
                      <option value="src_to_dst">Deny source IP → dest IP</option>
                      <option value="src_to_dst_port">Deny source IP → dest IP:port</option>
                    </select>
                  </div>
                </div>

                {/* Operator confirmation fields (never assumed!) */}
                <div className="rounded-xl p-3.5 bg-mango-soft/60 dark:bg-mango/10 border border-mango/50 space-y-2.5">
                  <div className="font-bold text-[#7C570A] dark:text-[#FFE099]">
                    Operator Confirmation — Interface &amp; Direction (Optional Preview)
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="font-semibold block mb-1">Router Interface</label>
                      <input
                        className="aurora-input font-mono"
                        value={aclForm.router_interface}
                        onChange={(e) => setAclForm({ ...aclForm, router_interface: e.target.value })}
                        placeholder="e.g. GigabitEthernet0/0"
                      />
                    </div>
                    <div>
                      <label className="font-semibold block mb-1">ACL Direction</label>
                      <select
                        className="aurora-input"
                        value={aclForm.acl_direction}
                        onChange={(e) => setAclForm({ ...aclForm, acl_direction: e.target.value })}
                      >
                        <option value="">-- Confirm direction --</option>
                        <option value="in">Inbound (in)</option>
                        <option value="out">Outbound (out)</option>
                      </select>
                    </div>
                  </div>
                </div>

                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={aclForm.add_log} onChange={(e) => setAclForm({ ...aclForm, add_log: e.target.checked })} className="accent-orchid h-4 w-4" />
                  Append <code className="font-mono">log</code> keyword to track denied packet matches
                </label>

                <button type="submit" disabled={generating} className="aurora-btn-primary w-full py-3">
                  <TerminalSquare className="h-4 w-4" />
                  {generating ? 'Generating...' : 'Generate Cisco IOS ACL Preview'}
                </button>
              </form>
            </div>

            {/* Preview + Packet Tracer Testing Instructions */}
            <div className="lg:col-span-6 aurora-card p-6 flex flex-col gap-4">
              {!generated ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-12 gap-3">
                  <TerminalSquare className="h-10 w-10 text-orchid" />
                  <h3 className="text-lg font-extrabold text-ink dark:text-white">ACL Configuration Preview</h3>
                  <p className="text-xs text-ink-muted max-w-sm">
                    Select a detected alert on the left and click Generate to preview Cisco IOS commands, rollback instructions, and Packet Tracer verification steps.
                  </p>
                </div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="text-xs font-bold text-orchid">{generated.alert_code || 'Manual Entry'} · {generated.attack_category}</div>
                      <h3 className="text-base font-extrabold text-ink dark:text-white">
                        ACL {generated.acl_number} Configuration
                      </h3>
                    </div>
                    <div className="flex gap-2">
                      <button onClick={() => copyConfig(generated.full_config_text)} className="aurora-btn-ghost text-xs py-1.5 px-3">
                        {copied ? <ClipboardCheck className="h-3.5 w-3.5 text-lagoon-deep" /> : <Copy className="h-3.5 w-3.5" />}
                        {copied ? 'Copied!' : 'Copy'}
                      </button>
                      {generated.history_record?.id && (
                        <button onClick={() => downloadAclTxt(generated.history_record.id)} className="aurora-btn-mint text-xs py-1.5 px-3">
                          <Download className="h-3.5 w-3.5" />
                          Download .txt
                        </button>
                      )}
                    </div>
                  </div>

                  <pre className="rounded-2xl bg-[#2A2338] text-[#A8E6CF] font-mono text-xs p-4 overflow-x-auto leading-relaxed">
                    {generated.full_config_text}
                  </pre>

                  <div className="rounded-xl p-3 bg-orchid-soft/55 dark:bg-orchid/15 text-xs">
                    <div className="font-bold text-ink dark:text-white mb-0.5">Recommended Response</div>
                    <p className="text-ink-muted dark:text-[#d5c9e6]">{generated.recommended_response}</p>
                  </div>

                  <div className="text-xs space-y-1.5">
                    <div className="font-bold text-ink dark:text-white">Cisco Packet Tracer Before &amp; After Testing Steps</div>
                    <ul className="space-y-1 text-ink-muted dark:text-[#c0b4d1] leading-relaxed">
                      {generated.testing_guide.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  </div>

                  {generated.history_record && (
                    <button
                      onClick={() => {
                        setOutcomeTarget(generated.history_record);
                        setOutcomeStatus('manually_applied');
                        setOutcomeNotes('');
                      }}
                      className="aurora-btn-ghost text-xs w-full"
                    >
                      <CheckCircle2 className="h-4 w-4 text-orchid" />
                      Mark as Manually Applied / Record Outcome
                    </button>
                  )}
                </>
              )}
            </div>
          </div>

          {/* Mitigation History */}
          <div className="aurora-card overflow-hidden">
            <div className="px-5 py-4 border-b border-orchid/10">
              <h2 className="text-base font-bold text-ink dark:text-white">Cisco IOS Mitigation History</h2>
              <p className="text-xs text-ink-muted">Tracks generated configurations, manual operator confirmations, and Packet Tracer test outcomes.</p>
            </div>
            {aclHistory.length === 0 ? (
              <div className="p-8 text-center text-xs text-ink-muted">No ACL configurations generated yet.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-[11px] uppercase text-ink-muted bg-ivory-light/70 dark:bg-white/5">
                      <th className="px-5 py-3">Alert / Category</th>
                      <th className="px-3 py-3">Source → Dest</th>
                      <th className="px-3 py-3">ACL / Interface</th>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Outcome Notes</th>
                      <th className="px-5 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-orchid/10">
                    {aclHistory.map((h) => (
                      <tr key={h.id} className="hover:bg-ivory-light/50 dark:hover:bg-white/5">
                        <td className="px-5 py-3">
                          <div className="font-mono font-bold text-orchid">{h.alert_code || 'Manual'}</div>
                          <div className="font-semibold">{h.attack_category}</div>
                        </td>
                        <td className="px-3 py-3 font-mono">{h.src_ip} → {h.dst_ip || 'any'}</td>
                        <td className="px-3 py-3 font-mono">
                          ACL {h.acl_number}
                          <div className="text-[10px] text-ink-muted">{h.router_interface || 'unconfirmed'} {h.acl_direction || ''}</div>
                        </td>
                        <td className="px-3 py-3"><StatusBadge value={h.status} /></td>
                        <td className="px-3 py-3 max-w-xs text-ink-muted">{h.outcome_notes || 'Pending Packet Tracer test'}</td>
                        <td className="px-5 py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={() => {
                                setOutcomeTarget(h);
                                setOutcomeStatus(h.status === 'generated' ? 'manually_applied' : 'verified');
                                setOutcomeNotes(h.outcome_notes || '');
                              }}
                              className="aurora-btn-ghost text-[11px] py-1 px-2"
                            >
                              Update Outcome
                            </button>
                            <button onClick={() => downloadAclTxt(h.id)} className="p-1.5 rounded-lg hover:bg-lagoon-soft" title="Download .txt">
                              <Download className="h-3.5 w-3.5 text-lagoon-deep" />
                            </button>
                            <button onClick={() => deleteAclAction(h.id)} className="p-1.5 rounded-lg text-[#D14228] hover:bg-coral-soft" title="Delete">
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ============ TAB 2: SIMULATED OPENFLOW RULES (PRESERVED) ============ */}
      {tab === 'openflow' && (
        rules.length === 0 ? (
          <EmptyState title="No simulated OpenFlow rules yet" message="Create a simulated rule or review alerts." />
        ) : (
          <div className="aurora-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-[11px] uppercase tracking-wider text-ink-muted bg-ivory-light/70 dark:bg-white/5">
                    <th className="px-5 py-3">Rule</th>
                    <th className="px-3 py-3">Action</th>
                    <th className="px-3 py-3">Target</th>
                    <th className="px-3 py-3">Switch</th>
                    <th className="px-3 py-3">Priority</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-5 py-3 text-right">Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-orchid/10">
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td className="px-5 py-3">
                        <div className="font-bold text-xs text-ink dark:text-white">{r.rule_name}</div>
                        <div className="text-[11px] text-ink-muted">{r.reason}</div>
                      </td>
                      <td className="px-3 py-3"><StatusBadge value={r.action} /></td>
                      <td className="px-3 py-3 font-mono text-xs">{r.target_ip}{r.target_port ? `:${r.target_port}` : ''}</td>
                      <td className="px-3 py-3 font-mono text-xs">{r.switch_name}</td>
                      <td className="px-3 py-3 font-mono text-xs font-bold">{r.priority}</td>
                      <td className="px-3 py-3"><StatusBadge value={r.status} /></td>
                      <td className="px-5 py-3 text-right">
                        <div className="inline-flex gap-1.5">
                          <button onClick={() => toggleRule(r)} className="p-1.5 rounded-lg border border-orchid/15">
                            {r.status === 'active' ? <Pause className="h-3.5 w-3.5 text-mango-deep" /> : <Play className="h-3.5 w-3.5 text-lagoon-deep" />}
                          </button>
                          <button onClick={() => deleteRule(r.id)} className="p-1.5 rounded-lg text-[#D14228] hover:bg-coral-soft">
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )
      )}

      {/* Outcome Modal */}
      {outcomeTarget && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-md p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-extrabold text-ink dark:text-white">Record Mitigation Outcome</h3>
              <button onClick={() => setOutcomeTarget(null)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>
            <div className="text-xs text-ink-muted">
              Only mark as <strong>Manually Applied</strong> or <strong>Verified</strong> after you actually applied and tested ACL {outcomeTarget.acl_number} in Cisco Packet Tracer or your lab router.
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="font-semibold block mb-1">Status</label>
                <select className="aurora-input" value={outcomeStatus} onChange={(e) => setOutcomeStatus(e.target.value)}>
                  <option value="generated">Generated (Not Applied)</option>
                  <option value="manually_applied">Manually Applied</option>
                  <option value="verified">Verified in Testing</option>
                  <option value="rolled_back">Rolled Back</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Outcome / Testing Notes</label>
                <textarea
                  rows={3}
                  className="aurora-input"
                  value={outcomeNotes}
                  onChange={(e) => setOutcomeNotes(e.target.value)}
                  placeholder="e.g. Ping from 185.220.101.45 succeeded before ACL and timed out after applying ACL 101 inbound on G0/0."
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button onClick={() => setOutcomeTarget(null)} className="aurora-btn-ghost text-xs">Cancel</button>
              <button onClick={saveOutcome} className="aurora-btn-primary text-xs">Save Outcome</button>
            </div>
          </div>
        </div>
      )}

      {/* OpenFlow Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-lg p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-extrabold">Create Simulated Policy</h3>
              <button onClick={() => setModalOpen(false)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>
            {formErr && <div className="mb-3 rounded-xl bg-coral-soft px-3 py-2 text-xs font-semibold text-[#C83D24]">{formErr}</div>}
            <form onSubmit={handleCreateRule} className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="sm:col-span-2">
                <label className="font-semibold block mb-1">Rule Name *</label>
                <input className="aurora-input" value={form.rule_name} onChange={(e) => setForm({ ...form, rule_name: e.target.value })} required />
              </div>
              <div>
                <label className="font-semibold block mb-1">Action</label>
                <select className="aurora-input" value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })}>
                  <option value="DROP">DROP</option>
                  <option value="RATE_LIMIT">RATE_LIMIT</option>
                  <option value="QUARANTINE">QUARANTINE</option>
                  <option value="REDIRECT">REDIRECT</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Target IP *</label>
                <input className="aurora-input font-mono" value={form.target_ip} onChange={(e) => setForm({ ...form, target_ip: e.target.value })} required />
              </div>
              <div className="sm:col-span-2 flex justify-end gap-2 mt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="aurora-btn-ghost text-xs">Cancel</button>
                <button type="submit" className="aurora-btn-primary text-xs">Save Simulated Rule</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
