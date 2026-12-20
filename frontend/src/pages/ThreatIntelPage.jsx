import { useCallback, useEffect, useState } from 'react';
import { BarChart3, Plus, Radar, RefreshCw, Search, ShieldBan, Trash2, X } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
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

const COLORS = ['#FF8066', '#9275F5', '#32CDB5', '#FFD36E', '#A8E6CF', '#E85A3F', '#6E4EE0', '#1CA590'];
const SEV_COLORS = {
  critical: '#FF8066',
  high: '#FF9E5E',
  medium: '#FFD36E',
  low: '#32CDB5',
};

const EMPTY_IOC = {
  indicator_value: '',
  indicator_type: 'ip',
  threat_type: 'DDoS',
  severity: 'high',
  confidence: 0.9,
  source: 'Manual Analyst Entry',
  description: '',
  tags: '',
};

export default function ThreatIntelPage() {
  const [tab, setTab] = useState('analytics'); // analytics | iocs

  // Analytics state
  const [analytics, setAnalytics] = useState(null);
  const [filters, setFilters] = useState({
    date_from: '',
    date_to: '',
    attack_type: 'all',
    severity: 'all',
    src_ip: '',
    dst_ip: '',
  });
  const [analyticsLoading, setAnalyticsLoading] = useState(true);

  // IOC state (preserved from Prompt 1)
  const [items, setItems] = useState([]);
  const [hasDemo, setHasDemo] = useState(false);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_IOC);
  const [formErr, setFormErr] = useState('');

  const loadAnalytics = useCallback(async () => {
    setAnalyticsLoading(true);
    setError('');
    try {
      const params = {};
      if (filters.date_from) params.date_from = `${filters.date_from}T00:00:00Z`;
      if (filters.date_to) params.date_to = `${filters.date_to}T23:59:59Z`;
      if (filters.attack_type !== 'all') params.attack_type = filters.attack_type;
      if (filters.severity !== 'all') params.severity = filters.severity;
      if (filters.src_ip.trim()) params.src_ip = filters.src_ip.trim();
      if (filters.dst_ip.trim()) params.dst_ip = filters.dst_ip.trim();
      const res = await api.get('/api/intelligence/analytics', { params });
      setAnalytics(res.data);
    } catch (err) {
      setError(getApiError(err, 'Failed to load threat monitoring analytics.'));
    } finally {
      setAnalyticsLoading(false);
    }
  }, [filters]);

  const loadIndicators = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = {};
      if (sevFilter !== 'all') params.severity = sevFilter;
      if (search.trim()) params.search = search.trim();
      const res = await api.get('/api/intelligence', { params });
      setItems(res.data.indicators || []);
      setHasDemo(Boolean(res.data.contains_demo_data));
    } catch (err) {
      setError(getApiError(err, 'Failed to fetch threat intelligence indicators.'));
    } finally {
      setLoading(false);
    }
  }, [sevFilter, search]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  useEffect(() => {
    if (tab === 'iocs') loadIndicators();
  }, [tab, loadIndicators]);

  const resetFilters = () =>
    setFilters({ date_from: '', date_to: '', attack_type: 'all', severity: 'all', src_ip: '', dst_ip: '' });

  const handleCreate = async (e) => {
    e.preventDefault();
    setFormErr('');
    try {
      await api.post('/api/intelligence', { ...form, confidence: Number(form.confidence) });
      setModalOpen(false);
      setForm(EMPTY_IOC);
      loadIndicators();
    } catch (err) {
      setFormErr(getApiError(err, 'Could not add indicator.'));
    }
  };

  const toggleStatus = async (ioc) => {
    const next = ioc.status === 'blocked' ? 'monitoring' : 'blocked';
    await api.patch(`/api/intelligence/${ioc.id}`, { status: next });
    loadIndicators();
  };

  const handleDelete = async (id) => {
    await api.delete(`/api/intelligence/${id}`);
    loadIndicators();
  };

  return (
    <div>
      <SectionHeader
        title="Threat Intelligence"
        badge="Monitoring & Analytics"
        description="Explore attack category distributions, source/destination IP telemetry, protocol & port targeting, detection trends, and IOC feeds."
        actions={
          tab === 'iocs' ? (
            <button onClick={() => setModalOpen(true)} className="aurora-btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Indicator (IOC)
            </button>
          ) : (
            <button onClick={loadAnalytics} className="aurora-btn-ghost text-xs">
              <RefreshCw className={`h-3.5 w-3.5 ${analyticsLoading ? 'animate-spin' : ''}`} />
              Refresh Analytics
            </button>
          )
        }
      />

      {/* Tabs */}
      <div className="mb-5 flex flex-wrap gap-2">
        <button
          onClick={() => setTab('analytics')}
          className={`px-4 py-2.5 rounded-xl text-xs font-bold inline-flex items-center gap-2 transition-all ${
            tab === 'analytics'
              ? 'bg-gradient-to-r from-coral to-orchid text-white shadow-glow'
              : 'aurora-card text-ink-muted dark:text-[#c0b4d1]'
          }`}
        >
          <BarChart3 className="h-4 w-4" />
          Threat Analytics &amp; Trends
        </button>
        <button
          onClick={() => setTab('iocs')}
          className={`px-4 py-2.5 rounded-xl text-xs font-bold inline-flex items-center gap-2 transition-all ${
            tab === 'iocs'
              ? 'bg-gradient-to-r from-coral to-orchid text-white shadow-glow'
              : 'aurora-card text-ink-muted dark:text-[#c0b4d1]'
          }`}
        >
          <Radar className="h-4 w-4" />
          IOC Watchlist
        </button>
      </div>

      {error && <ErrorState message={error} onRetry={tab === 'analytics' ? loadAnalytics : loadIndicators} />}

      {/* ============ TAB 1: ANALYTICS ============ */}
      {tab === 'analytics' && (
        <div className="space-y-5">
          {analytics?.contains_demo_data && (
            <DemoBanner message="Aggregates alerts, live ML predictions, and clearly labelled SDN demo traffic stored in the database." />
          )}

          {/* Multi-filter Bar */}
          <div className="aurora-card p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 text-xs items-end">
            <div>
              <label className="font-semibold block mb-1">From Date</label>
              <input
                type="date"
                className="aurora-input py-2"
                value={filters.date_from}
                onChange={(e) => setFilters({ ...filters, date_from: e.target.value })}
              />
            </div>
            <div>
              <label className="font-semibold block mb-1">To Date</label>
              <input
                type="date"
                className="aurora-input py-2"
                value={filters.date_to}
                onChange={(e) => setFilters({ ...filters, date_to: e.target.value })}
              />
            </div>
            <div>
              <label className="font-semibold block mb-1">Attack Type</label>
              <select
                className="aurora-input py-2"
                value={filters.attack_type}
                onChange={(e) => setFilters({ ...filters, attack_type: e.target.value })}
              >
                <option value="all">All Categories</option>
                {(analytics?.available_categories || []).map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="font-semibold block mb-1">Severity</label>
              <select
                className="aurora-input py-2"
                value={filters.severity}
                onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div>
              <label className="font-semibold block mb-1">Source IP</label>
              <input
                className="aurora-input py-2 font-mono"
                placeholder="e.g. 185.220"
                value={filters.src_ip}
                onChange={(e) => setFilters({ ...filters, src_ip: e.target.value })}
              />
            </div>
            <div className="flex gap-2">
              <div className="flex-1">
                <label className="font-semibold block mb-1">Dest IP</label>
                <input
                  className="aurora-input py-2 font-mono"
                  placeholder="10.0.30"
                  value={filters.dst_ip}
                  onChange={(e) => setFilters({ ...filters, dst_ip: e.target.value })}
                />
              </div>
              <button onClick={resetFilters} className="aurora-btn-ghost py-2 px-2.5 text-[11px]" title="Clear filters">
                Clear
              </button>
            </div>
          </div>

          {analyticsLoading && !analytics ? (
            <LoadingState label="Computing threat monitoring analytics..." />
          ) : analytics && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <StatCard title="Filtered Threat Events" value={analytics.total_events} subtitle="Alerts + malicious flows/preds" icon={BarChart3} accent="orchid" />
                <StatCard title="Unique Attack Types" value={analytics.unique_attack_types} subtitle="Active detected categories" icon={Radar} accent="coral" />
                <StatCard title="Unique Source IPs" value={analytics.unique_src_ips} subtitle="Distinct suspicious origins" icon={Search} accent="mango" />
                <StatCard title="Unique Target IPs" value={analytics.unique_dst_ips} subtitle="Impacted destinations" icon={ShieldBan} accent="lagoon" />
              </div>

              {/* Row 1: Detection Trends + Severity Distribution */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                <div className="lg:col-span-8 aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-1">Detection Trends Over Time</h3>
                  <p className="text-xs text-ink-muted mb-3">Volume of flagged malicious events across recent intervals</p>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={analytics.detection_trends}>
                        <defs>
                          <linearGradient id="trendGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#9275F5" stopOpacity={0.5} />
                            <stop offset="95%" stopColor="#9275F5" stopOpacity={0.05} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                        <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#6C627C' }} />
                        <YAxis tick={{ fontSize: 11, fill: '#6C627C' }} />
                        <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                        <Area type="monotone" dataKey="detections" stroke="#9275F5" strokeWidth={2.5} fill="url(#trendGrad)" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="lg:col-span-4 aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-1">Threat Severity Distribution</h3>
                  <p className="text-xs text-ink-muted mb-3">Application-assessed risk levels</p>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={analytics.severity_distribution} dataKey="count" nameKey="severity" innerRadius={50} outerRadius={80} paddingAngle={4}>
                          {analytics.severity_distribution.map((s) => (
                            <Cell key={s.key} fill={SEV_COLORS[s.key] || '#9275F5'} />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                        <Legend wrapperStyle={{ fontSize: 11 }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Row 2: Attack Categories + Protocol + Ports */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                <div className="lg:col-span-5 aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-1">Attack Category Distribution</h3>
                  <p className="text-xs text-ink-muted mb-3">Most frequently detected attack types</p>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={analytics.attack_distribution} layout="vertical" margin={{ left: 10, right: 16 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                        <XAxis type="number" tick={{ fontSize: 11, fill: '#6C627C' }} />
                        <YAxis dataKey="category" type="category" width={110} tick={{ fontSize: 10, fill: '#6C627C' }} />
                        <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                        <Bar dataKey="count" radius={[0, 8, 8, 0]}>
                          {analytics.attack_distribution.map((a, idx) => (
                            <Cell key={a.category} fill={COLORS[idx % COLORS.length]} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="lg:col-span-3 aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-1">Protocol Distribution</h3>
                  <p className="text-xs text-ink-muted mb-3">Flagged traffic protocols</p>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={analytics.protocol_distribution}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                        <XAxis dataKey="protocol" tick={{ fontSize: 10, fill: '#6C627C' }} />
                        <YAxis tick={{ fontSize: 10, fill: '#6C627C' }} />
                        <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                        <Bar dataKey="count" fill="#32CDB5" radius={[8, 8, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="lg:col-span-4 aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-1">Frequently Targeted Ports</h3>
                  <p className="text-xs text-ink-muted mb-3">Destination ports seen in alerts/flows</p>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={analytics.targeted_ports}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                        <XAxis dataKey="port" tick={{ fontSize: 10, fill: '#6C627C' }} />
                        <YAxis tick={{ fontSize: 10, fill: '#6C627C' }} />
                        <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                        <Bar dataKey="count" fill="#FFD36E" radius={[8, 8, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Row 3: Source IP & Destination IP Stats */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <div className="aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-3">Top Suspicious Source IPs</h3>
                  <div className="space-y-2.5">
                    {analytics.source_ip_stats.map((s) => {
                      const max = Math.max(...analytics.source_ip_stats.map((x) => x.count), 1);
                      return (
                        <div key={s.ip}>
                          <div className="flex justify-between text-xs mb-1">
                            <span className="font-mono font-semibold">{s.ip}</span>
                            <span className="font-bold text-coral-deep">{s.count} events</span>
                          </div>
                          <div className="h-2 rounded-full bg-coral/15 overflow-hidden">
                            <div className="h-full rounded-full bg-gradient-to-r from-coral to-mango" style={{ width: `${(s.count / max) * 100}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="aurora-card p-5">
                  <h3 className="text-base font-bold text-ink dark:text-white mb-3">Most Targeted Destination IPs</h3>
                  <div className="space-y-2.5">
                    {analytics.destination_ip_stats.map((d) => {
                      const max = Math.max(...analytics.destination_ip_stats.map((x) => x.count), 1);
                      return (
                        <div key={d.ip}>
                          <div className="flex justify-between text-xs mb-1">
                            <span className="font-mono font-semibold">{d.ip}</span>
                            <span className="font-bold text-orchid">{d.count} events</span>
                          </div>
                          <div className="h-2 rounded-full bg-orchid/15 overflow-hidden">
                            <div className="h-full rounded-full bg-gradient-to-r from-orchid to-lagoon" style={{ width: `${(d.count / max) * 100}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* ============ TAB 2: IOC WATCHLIST (PRESERVED) ============ */}
      {tab === 'iocs' && (
        <div>
          {hasDemo && (
            <DemoBanner message="Seeded IOC feeds are clearly simulated entries for educational cybersecurity demonstration." />
          )}

          <div className="aurora-card p-4 mb-5 flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
              <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search IP, domain, hash, or tag..." className="aurora-input pl-10" />
            </div>
            <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="aurora-input sm:w-48">
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          {loading && items.length === 0 ? (
            <LoadingState label="Loading threat intelligence feed..." />
          ) : items.length === 0 ? (
            <EmptyState title="No indicators found" message="Add a new IOC or adjust your filters." />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {items.map((ioc) => (
                <div key={ioc.id} className="aurora-card p-5 flex flex-col justify-between gap-4">
                  <div>
                    <div className="flex items-start justify-between gap-2 mb-2">
                      <span className="px-2 py-0.5 rounded-md bg-orchid-soft dark:bg-orchid/20 text-orchid-deep font-mono text-[10px] font-bold uppercase">
                        {ioc.indicator_type}
                      </span>
                      <StatusBadge value={ioc.severity} />
                    </div>
                    <div className="font-mono text-sm font-bold text-ink dark:text-white break-all">{ioc.indicator_value}</div>
                    <div className="text-xs font-semibold text-orchid mt-1">{ioc.threat_type}</div>
                    <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-2 leading-relaxed">{ioc.description}</p>
                    {ioc.tags && (
                      <div className="flex flex-wrap gap-1.5 mt-3">
                        {ioc.tags.split(',').map((t) => (
                          <span key={t} className="px-2 py-0.5 rounded-full bg-ivory-warm/80 dark:bg-white/10 text-[10px] font-semibold">
                            #{t.trim()}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="pt-3 border-t border-orchid/10 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusBadge value={ioc.status} />
                      <span className="font-mono text-[11px] font-semibold">{(ioc.confidence * 100).toFixed(0)}%</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button onClick={() => toggleStatus(ioc)} className="aurora-btn-ghost text-[11px] py-1 px-2.5">
                        <ShieldBan className="h-3.5 w-3.5 text-coral-deep" />
                        {ioc.status === 'blocked' ? 'Unblock' : 'Block'}
                      </button>
                      <button onClick={() => handleDelete(ioc.id)} className="p-1.5 rounded-lg text-[#D14228] hover:bg-[#FFE6E0]">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {modalOpen && (
            <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="aurora-card w-full max-w-lg p-6">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-extrabold text-ink dark:text-white">Add Threat Indicator</h3>
                  <button onClick={() => setModalOpen(false)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
                </div>
                {formErr && <div className="mb-3 rounded-xl bg-coral-soft px-3 py-2 text-xs font-semibold text-[#C83D24]">{formErr}</div>}
                <form onSubmit={handleCreate} className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div className="sm:col-span-2">
                    <label className="font-semibold block mb-1">Indicator Value *</label>
                    <input className="aurora-input font-mono" value={form.indicator_value} onChange={(e) => setForm({ ...form, indicator_value: e.target.value })} required />
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Type</label>
                    <select className="aurora-input" value={form.indicator_type} onChange={(e) => setForm({ ...form, indicator_type: e.target.value })}>
                      <option value="ip">IP Address</option>
                      <option value="domain">Domain</option>
                      <option value="cidr">CIDR Range</option>
                      <option value="hash">File Hash</option>
                    </select>
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Severity</label>
                    <select className="aurora-input" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Threat Type *</label>
                    <input className="aurora-input" value={form.threat_type} onChange={(e) => setForm({ ...form, threat_type: e.target.value })} required />
                  </div>
                  <div>
                    <label className="font-semibold block mb-1">Confidence</label>
                    <input type="number" step="0.05" min="0.1" max="1" className="aurora-input" value={form.confidence} onChange={(e) => setForm({ ...form, confidence: e.target.value })} />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="font-semibold block mb-1">Description *</label>
                    <textarea rows={2} className="aurora-input" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} required />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="font-semibold block mb-1">Tags</label>
                    <input className="aurora-input" value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} />
                  </div>
                  <div className="sm:col-span-2 flex justify-end gap-2 mt-2">
                    <button type="button" onClick={() => setModalOpen(false)} className="aurora-btn-ghost text-xs">Cancel</button>
                    <button type="submit" className="aurora-btn-primary text-xs">Save Indicator</button>
                  </div>
                </form>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
