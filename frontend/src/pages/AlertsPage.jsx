import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Download,
  Eye,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  TerminalSquare,
  X,
  XCircle,
} from 'lucide-react';
import api, { getApiError } from '../api/client';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  SectionHeader,
  StatusBadge,
} from '../components/UIPrimitives';

export default function AlertsPage() {
  const [alerts, setAlerts] = useState([]);
  const [counts, setCounts] = useState(null);
  const [categories, setCategories] = useState([]);
  const [severity, setSeverity] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [catFilter, setCatFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [toast, setToast] = useState('');

  // Alert details drawer/modal
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [notesDraft, setNotesDraft] = useState('');
  const [statusDraft, setStatusDraft] = useState('new');
  const [savingDetail, setSavingDetail] = useState(false);

  // Severity Rules modal
  const [rulesOpen, setRulesOpen] = useState(false);
  const [sevRules, setSevRules] = useState(null);
  const [savingRules, setSavingRules] = useState(false);

  const navigate = useNavigate();

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = {};
      if (severity !== 'all') params.severity = severity;
      if (statusFilter !== 'all') params.status = statusFilter;
      if (catFilter !== 'all') params.attack_category = catFilter;
      if (search.trim()) params.search = search.trim();
      const res = await api.get('/api/alerts', { params });
      setAlerts(res.data.alerts || []);
      setCounts(res.data.counts || null);
      setCategories(res.data.categories || []);
    } catch (err) {
      setError(getApiError(err, 'Failed to fetch security alerts.'));
    } finally {
      setLoading(false);
    }
  }, [severity, statusFilter, catFilter, search]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const openDetails = (alert) => {
    setSelectedAlert(alert);
    setNotesDraft(alert.investigation_notes || '');
    setStatusDraft(alert.normalized_status || alert.status || 'new');
  };

  const saveAlertDetail = async () => {
    if (!selectedAlert) return;
    setSavingDetail(true);
    try {
      const res = await api.patch(`/api/alerts/${selectedAlert.id}`, {
        status: statusDraft,
        investigation_notes: notesDraft,
      });
      setSelectedAlert(res.data);
      setToast(`Updated ${res.data.alert_code} (${res.data.normalized_status.replace('_', ' ')}).`);
      window.dispatchEvent(new Event('netsentinel:data-updated'));
      loadAlerts();
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setSavingDetail(false);
    }
  };

  const quickStatus = async (id, nextStatus, label) => {
    try {
      await api.patch(`/api/alerts/${id}`, { status: nextStatus });
      setToast(`Alert updated to ${label}.`);
      window.dispatchEvent(new Event('netsentinel:data-updated'));
      loadAlerts();
    } catch (err) {
      setError(getApiError(err));
    }
  };

  const handleExportCsv = async () => {
    try {
      const params = {};
      if (severity !== 'all') params.severity = severity;
      if (statusFilter !== 'all') params.status = statusFilter;
      const res = await api.get('/api/alerts/export/csv', { params, responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', 'netsentinel_alerts_export.csv');
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(getApiError(err, 'Failed to export alerts CSV.'));
    }
  };

  const openSeverityRules = async () => {
    try {
      const res = await api.get('/api/alerts/severity-rules');
      setSevRules(res.data);
      setRulesOpen(true);
    } catch (err) {
      setError(getApiError(err, 'Failed to load severity rules.'));
    }
  };

  const saveSeverityRules = async () => {
    if (!sevRules) return;
    setSavingRules(true);
    try {
      await api.put('/api/alerts/severity-rules', {
        escalation_confidence_threshold: Number(sevRules.escalation_confidence_threshold),
        category_severity: sevRules.category_severity,
      });
      setRulesOpen(false);
      setToast('Configurable severity rules saved. New alerts will use the updated thresholds.');
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setSavingRules(false);
    }
  };

  return (
    <div>
      <SectionHeader
        title="Alerts Centre"
        badge="Configurable Severity"
        description="Search, triage, investigate, annotate, export alerts, and generate Cisco IOS ACL mitigation rules from real alert IPs."
        actions={
          <>
            <button onClick={openSeverityRules} className="aurora-btn-ghost text-xs">
              <Settings2 className="h-3.5 w-3.5 text-orchid" />
              Severity Rules
            </button>
            <button onClick={handleExportCsv} className="aurora-btn-mint text-xs">
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </button>
            <button onClick={loadAlerts} className="aurora-btn-ghost text-xs">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </>
        }
      />

      <div className="mb-4 rounded-2xl border border-mango/50 bg-mango-soft/65 dark:bg-mango/10 px-4 py-2.5 text-xs text-[#7C570A] dark:text-[#FFE099]">
        <strong>Assessment Notice:</strong> Severity ratings are configurable application heuristics based on attack category and model probability — not a guaranteed measure of real-world impact.
      </div>

      {toast && (
        <div className="mb-4 rounded-xl bg-lagoon-soft/90 border border-lagoon/40 px-4 py-2.5 text-xs font-semibold text-[#178271] flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast('')} className="underline ml-3">Dismiss</button>
        </div>
      )}

      {counts && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-5">
          {[
            { label: 'Total', val: counts.total, filter: 'all' },
            { label: 'Critical', val: counts.critical, filter: 'critical' },
            { label: 'High', val: counts.high, filter: 'high' },
            { label: 'Medium', val: counts.medium, filter: 'medium' },
            { label: 'Low', val: counts.low, filter: 'low' },
          ].map((c) => (
            <button
              key={c.label}
              onClick={() => setSeverity(c.filter)}
              className={`aurora-card px-4 py-3 text-left transition-all ${
                severity === c.filter ? 'ring-2 ring-orchid/50' : ''
              }`}
            >
              <div className="text-[11px] font-bold uppercase text-ink-muted dark:text-[#b9abc9]">{c.label}</div>
              <div className="text-2xl font-extrabold text-ink dark:text-white mt-0.5">{c.val}</div>
            </button>
          ))}
        </div>
      )}

      {/* Search & Filters */}
      <div className="aurora-card p-4 mb-5 flex flex-col lg:flex-row gap-3 items-stretch lg:items-center">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search alert ID, source IP, destination IP, or category..."
            className="aurora-input pl-10"
          />
        </div>
        <select value={catFilter} onChange={(e) => setCatFilter(e.target.value)} className="aurora-input lg:w-52">
          <option value="all">All Attack Categories</option>
          {categories.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <div className="flex flex-wrap gap-1.5">
          {[
            { id: 'all', label: 'All' },
            { id: 'new', label: 'New' },
            { id: 'investigating', label: 'Investigating' },
            { id: 'resolved', label: 'Resolved' },
            { id: 'false_positive', label: 'False Positive' },
          ].map((s) => (
            <button
              key={s.id}
              onClick={() => setStatusFilter(s.id)}
              className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition-all ${
                statusFilter === s.id
                  ? 'bg-gradient-to-r from-coral to-orchid text-white shadow-soft'
                  : 'bg-white/70 dark:bg-white/5 text-ink-muted border border-orchid/15'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={loadAlerts} />}

      {loading && alerts.length === 0 ? (
        <LoadingState label="Loading alerts..." />
      ) : alerts.length === 0 ? (
        <EmptyState title="No alerts match these filters" message="Try clearing your search or status filter." />
      ) : (
        <div className="space-y-3">
          {alerts.map((a) => (
            <div key={a.id} className="aurora-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 mb-1.5">
                  <span className="font-mono text-[11px] font-bold text-orchid">{a.alert_code}</span>
                  <StatusBadge value={a.severity} />
                  <StatusBadge value={a.normalized_status || a.status} />
                  <span className="text-[11px] font-mono text-ink-muted">
                    {new Date(a.timestamp).toLocaleString()}
                  </span>
                  {a.is_demo && (
                    <span className="px-2 py-0.5 rounded-md bg-mango-soft text-[#9A6B0A] text-[10px] font-bold">
                      Demo
                    </span>
                  )}
                </div>
                <h3 className="text-base font-bold text-ink dark:text-white">{a.title}</h3>
                <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-1">{a.description}</p>
                <div className="flex flex-wrap items-center gap-4 mt-2.5 text-[11px] font-mono text-ink-muted dark:text-[#b9abc9]">
                  <span>{a.src_ip}{a.src_port ? `:${a.src_port}` : ''} → {a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}</span>
                  {a.protocol && <span>Proto: {a.protocol}</span>}
                  <span>Category: {a.attack_category}</span>
                  <span>Conf: {a.probability_supported && a.confidence != null ? `${(a.confidence * 100).toFixed(0)}%` : 'N/A'}</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button onClick={() => openDetails(a)} className="aurora-btn-ghost text-xs py-1.5 px-3">
                  <Eye className="h-3.5 w-3.5 text-orchid" />
                  Details &amp; Notes
                </button>
                <button
                  onClick={() => navigate(`/mitigation?alertId=${a.id}`)}
                  className="aurora-btn-primary text-xs py-1.5 px-3"
                >
                  <TerminalSquare className="h-3.5 w-3.5" />
                  Generate ACL
                </button>
                {a.normalized_status !== 'resolved' && a.status !== 'resolved' && (
                  <button
                    onClick={() => quickStatus(a.id, 'resolved', 'Resolved')}
                    className="aurora-btn-mint text-xs py-1.5 px-2.5"
                    title="Mark Resolved"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                  </button>
                )}
                {a.status !== 'false_positive' && (
                  <button
                    onClick={() => quickStatus(a.id, 'false_positive', 'False Positive')}
                    className="p-2 rounded-xl border border-slate-300/70 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10"
                    title="Mark False Positive"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Alert Details & Investigation Notes Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-xl p-6 max-h-[90vh] overflow-y-auto space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="font-mono text-xs font-bold text-orchid">{selectedAlert.alert_code}</div>
                <h3 className="text-lg font-extrabold text-ink dark:text-white">{selectedAlert.title}</h3>
              </div>
              <button onClick={() => setSelectedAlert(null)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>

            <div className="flex flex-wrap gap-2">
              <StatusBadge value={selectedAlert.severity} />
              <StatusBadge value={selectedAlert.normalized_status || selectedAlert.status} />
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                <div className="text-ink-muted">Source IP / Port</div>
                <div className="font-mono font-bold mt-0.5">{selectedAlert.src_ip}{selectedAlert.src_port ? `:${selectedAlert.src_port}` : ''}</div>
              </div>
              <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                <div className="text-ink-muted">Destination IP / Port</div>
                <div className="font-mono font-bold mt-0.5">{selectedAlert.dst_ip}{selectedAlert.dst_port ? `:${selectedAlert.dst_port}` : ''}</div>
              </div>
              <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                <div className="text-ink-muted">Protocol / Category</div>
                <div className="font-semibold mt-0.5">{selectedAlert.protocol || 'N/A'} · {selectedAlert.attack_category}</div>
              </div>
              <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                <div className="text-ink-muted">Model Confidence</div>
                <div className="font-mono font-bold mt-0.5">
                  {selectedAlert.probability_supported && selectedAlert.confidence != null
                    ? `${(selectedAlert.confidence * 100).toFixed(1)}%`
                    : 'Not supported'}
                </div>
              </div>
            </div>

            <div className="rounded-xl p-3 bg-orchid-soft/50 dark:bg-orchid/15 text-xs">
              <div className="font-bold text-ink dark:text-white mb-0.5">Recommended Response</div>
              <p className="text-ink-muted dark:text-[#d5c9e6]">{selectedAlert.recommended_action}</p>
            </div>

            <div className="text-xs space-y-3">
              <div>
                <label className="font-semibold block mb-1">Alert Status</label>
                <select className="aurora-input" value={statusDraft} onChange={(e) => setStatusDraft(e.target.value)}>
                  <option value="new">New</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Investigation Notes</label>
                <textarea
                  rows={4}
                  className="aurora-input"
                  value={notesDraft}
                  onChange={(e) => setNotesDraft(e.target.value)}
                  placeholder="Document packet inspection observations, Packet Tracer verification results, or false-positive reasoning..."
                />
              </div>
            </div>

            <div className="flex flex-wrap justify-between gap-2 pt-2 border-t border-orchid/10">
              <button
                type="button"
                onClick={() => navigate(`/mitigation?alertId=${selectedAlert.id}`)}
                className="aurora-btn-ghost text-xs"
              >
                <ShieldAlert className="h-3.5 w-3.5 text-coral-deep" />
                Open in Mitigation Centre
              </button>
              <div className="flex gap-2">
                <button type="button" onClick={() => setSelectedAlert(null)} className="aurora-btn-ghost text-xs">Close</button>
                <button type="button" onClick={saveAlertDetail} disabled={savingDetail} className="aurora-btn-primary text-xs">
                  {savingDetail ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Configurable Severity Rules Modal */}
      {rulesOpen && sevRules && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-lg p-6 max-h-[88vh] overflow-y-auto space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-lg font-extrabold text-ink dark:text-white">Configurable Severity Rules</h3>
                <p className="text-[11px] text-ink-muted mt-0.5">{sevRules.description}</p>
              </div>
              <button onClick={() => setRulesOpen(false)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>

            <div className="text-xs">
              <label className="font-semibold block mb-1">
                Confidence Escalation Threshold: {Math.round(sevRules.escalation_confidence_threshold * 100)}%
              </label>
              <input
                type="range"
                min="0.5"
                max="0.99"
                step="0.01"
                value={sevRules.escalation_confidence_threshold}
                onChange={(e) => setSevRules({ ...sevRules, escalation_confidence_threshold: Number(e.target.value) })}
                className="w-full accent-orchid"
              />
            </div>

            <div className="space-y-2 max-h-64 overflow-y-auto pr-1 text-xs">
              {Object.entries(sevRules.category_severity).map(([cat, sev]) => (
                <div key={cat} className="flex items-center justify-between gap-3 p-2 rounded-xl bg-ivory-light/80 dark:bg-white/5">
                  <span className="font-semibold">{cat}</span>
                  <select
                    className="aurora-input py-1 px-2 text-xs w-32"
                    value={sev}
                    onChange={(e) =>
                      setSevRules({
                        ...sevRules,
                        category_severity: { ...sevRules.category_severity, [cat]: e.target.value },
                      })
                    }
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
              ))}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-orchid/10">
              <button onClick={() => setRulesOpen(false)} className="aurora-btn-ghost text-xs">Cancel</button>
              <button onClick={saveSeverityRules} disabled={savingRules} className="aurora-btn-primary text-xs">
                {savingRules ? 'Saving...' : 'Save Severity Rules'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
