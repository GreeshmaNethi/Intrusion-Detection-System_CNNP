import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Cpu,
  HeartPulse,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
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
  ErrorState,
  LoadingState,
  SectionHeader,
  StatCard,
  StatusBadge,
} from '../components/UIPrimitives';

const PALETTE = ['#FF8066', '#9275F5', '#FFD36E', '#32CDB5', '#A8E6CF'];

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/api/dashboard/summary');
      setData(res.data);
    } catch (err) {
      setError(getApiError(err, 'Failed to fetch dashboard summary.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
    const handleRefresh = () => loadDashboard();
    window.addEventListener('netsentinel:data-updated', handleRefresh);
    window.addEventListener('focus', handleRefresh);
    const timer = setInterval(loadDashboard, 30000);
    return () => {
      window.removeEventListener('netsentinel:data-updated', handleRefresh);
      window.removeEventListener('focus', handleRefresh);
      clearInterval(timer);
    };
  }, [loadDashboard]);

  if (loading && !data) return <LoadingState label="Aggregating SDN telemetry and alert metrics..." />;
  if (error && !data) return <ErrorState message={error} onRetry={loadDashboard} />;

  const { kpis, alerts, traffic_classification, attack_distribution, activity_timeline, recent_events, network_health, active_model, meta } = data;

  return (
    <div>
      <SectionHeader
        title="Security Operations Dashboard"
        badge={active_model?.algorithm ? `${active_model.algorithm.replace('_', ' ')} · ${(active_model.accuracy * 100).toFixed(1)}%` : undefined}
        description="Real-time overview of SDN flow analysis, intrusion detections, alert severity, and network health."
        actions={
          <>
            <button onClick={loadDashboard} className="aurora-btn-ghost text-xs">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <Link to="/detection" className="aurora-btn-primary text-xs">
              Analyze Live Flow
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </>
        }
      />

      {meta?.contains_demo_data && (
        <DemoBanner
          message="Dashboard combines live database records with clearly labelled initial SDN demo data for demonstration."
          dbEngine={meta.db_engine}
        />
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        <StatCard
          title="Total Traffic Analyzed"
          value={kpis.total_traffic.toLocaleString()}
          subtitle={`${kpis.active_mitigations} active OpenFlow rules`}
          icon={Activity}
          accent="orchid"
        />
        <StatCard
          title="Normal Traffic"
          value={kpis.normal_traffic.toLocaleString()}
          subtitle="Verified benign flows"
          icon={ShieldCheck}
          accent="lagoon"
          badge={`${(100 - kpis.threat_percentage).toFixed(1)}%`}
        />
        <StatCard
          title="Malicious Traffic"
          value={kpis.malicious_traffic.toLocaleString()}
          subtitle="Flagged by AI IDS engine"
          icon={ShieldAlert}
          accent="coral"
        />
        <StatCard
          title="Threat Detection Rate"
          value={`${kpis.threat_percentage.toFixed(1)}%`}
          subtitle={`${alerts.open} open alerts awaiting triage`}
          icon={AlertTriangle}
          accent="mango"
        />
      </div>

      {/* Alert Severity Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-6">
        {[
          { label: 'Critical Alerts', count: alerts.critical, tone: 'border-[#FF8066]/40 bg-[#FFE6E0]/60 dark:bg-[#FF8066]/12 text-[#D14228] dark:text-[#FF9D8A]' },
          { label: 'High Alerts', count: alerts.high, tone: 'border-[#FF9E5E]/40 bg-[#FFF0E0]/60 dark:bg-[#FF9E5E]/12 text-[#C25A12] dark:text-[#FFB884]' },
          { label: 'Medium Alerts', count: alerts.medium, tone: 'border-[#FFD36E]/55 bg-[#FFF5DA]/70 dark:bg-[#FFD36E]/12 text-[#9A6B0A] dark:text-[#FFE099]' },
          { label: 'Low Alerts', count: alerts.low, tone: 'border-[#A8E6CF]/60 bg-[#E6F9F2]/70 dark:bg-[#A8E6CF]/12 text-[#267A5B] dark:text-[#A8E6CF]' },
        ].map((item) => (
          <Link
            key={item.label}
            to="/alerts"
            className={`rounded-2xl border px-4 py-3.5 flex items-center justify-between transition-transform hover:-translate-y-0.5 ${item.tone}`}
          >
            <span className="text-xs font-bold">{item.label}</span>
            <span className="text-2xl font-extrabold">{item.count}</span>
          </Link>
        ))}
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 mb-6">
        {/* Detection Activity Over Time */}
        <div className="lg:col-span-8 aurora-card p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-bold text-ink dark:text-[#f9f2ec]">
                Detection Activity Over Time
              </h2>
              <p className="text-xs text-ink-muted dark:text-[#c0b4d1]">
                24-hour flow classification grouped in 2-hour windows
              </p>
            </div>
          </div>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activity_timeline} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradNormal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#32CDB5" stopOpacity={0.5} />
                    <stop offset="95%" stopColor="#32CDB5" stopOpacity={0.04} />
                  </linearGradient>
                  <linearGradient id="gradMalicious" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#FF8066" stopOpacity={0.55} />
                    <stop offset="95%" stopColor="#FF8066" stopOpacity={0.06} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#6C627C' }} />
                <YAxis tick={{ fontSize: 11, fill: '#6C627C' }} />
                <Tooltip
                  contentStyle={{
                    borderRadius: 14,
                    border: '1px solid rgba(146,117,245,0.2)',
                    background: 'rgba(255,255,255,0.96)',
                    fontSize: 12,
                  }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area
                  type="monotone"
                  dataKey="normal"
                  name="Normal Flows"
                  stroke="#32CDB5"
                  strokeWidth={2.5}
                  fill="url(#gradNormal)"
                />
                <Area
                  type="monotone"
                  dataKey="malicious"
                  name="Malicious Flows"
                  stroke="#FF8066"
                  strokeWidth={2.5}
                  fill="url(#gradMalicious)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Traffic Classification Donut */}
        <div className="lg:col-span-4 aurora-card p-5 flex flex-col">
          <h2 className="text-base font-bold text-ink dark:text-[#f9f2ec]">
            Traffic Classification
          </h2>
          <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-3">
            Benign vs malicious SDN flow ratio
          </p>
          <div className="h-60 flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={traffic_classification}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={58}
                  outerRadius={86}
                  paddingAngle={4}
                >
                  <Cell fill="#32CDB5" />
                  <Cell fill="#FF8066" />
                </Pie>
                <Tooltip
                  contentStyle={{
                    borderRadius: 14,
                    border: '1px solid rgba(146,117,245,0.2)',
                    fontSize: 12,
                  }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Secondary Row: Attack Categories + Network Health */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 mb-6">
        <div className="lg:col-span-7 aurora-card p-5">
          <h2 className="text-base font-bold text-ink dark:text-[#f9f2ec]">
            Attack Category Distribution
          </h2>
          <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-4">
            Breakdown of detected intrusion signatures across the SDN fabric
          </p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={attack_distribution} margin={{ top: 5, right: 12, left: -12, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                <XAxis dataKey="category" tick={{ fontSize: 11, fill: '#6C627C' }} />
                <YAxis tick={{ fontSize: 11, fill: '#6C627C' }} />
                <Tooltip
                  contentStyle={{
                    borderRadius: 14,
                    border: '1px solid rgba(146,117,245,0.2)',
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="Detected Flows" radius={[10, 10, 0, 0]}>
                  {attack_distribution.map((entry, idx) => (
                    <Cell key={entry.category} fill={PALETTE[idx % PALETTE.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Network Health Overview */}
        <div className="lg:col-span-5 aurora-card p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <div>
                <h2 className="text-base font-bold text-ink dark:text-[#f9f2ec]">
                  Network Health Overview
                </h2>
                <p className="text-xs text-ink-muted dark:text-[#c0b4d1]">
                  Simulated OpenFlow device posture
                </p>
              </div>
              <div className="h-11 w-11 rounded-2xl bg-lagoon/15 text-lagoon-deep flex items-center justify-center">
                <HeartPulse className="h-5 w-5" />
              </div>
            </div>

            <div className="flex items-end gap-3 mb-3">
              <span className="text-4xl font-extrabold aurora-gradient-text">
                {network_health.health_score}%
              </span>
              <span className="text-xs font-semibold text-ink-muted dark:text-[#c0b4d1] mb-1.5">
                Fabric Stability Score
              </span>
            </div>

            <div className="h-2.5 w-full rounded-full bg-orchid/12 overflow-hidden mb-5">
              <div
                className="h-full rounded-full bg-gradient-to-r from-lagoon via-jade to-orchid transition-all duration-500"
                style={{ width: `${Math.min(100, network_health.health_score)}%` }}
              />
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl p-3 bg-lagoon-soft/60 dark:bg-lagoon/15 border border-lagoon/25">
                <div className="text-ink-muted dark:text-[#b9abc9] font-medium">Online Devices</div>
                <div className="text-lg font-extrabold text-[#178271] dark:text-[#74E5D2]">
                  {network_health.online} / {network_health.total_devices}
                </div>
              </div>
              <div className="rounded-xl p-3 bg-mango-soft/70 dark:bg-mango/15 border border-mango/40">
                <div className="text-ink-muted dark:text-[#b9abc9] font-medium">Warning / Quarantined</div>
                <div className="text-lg font-extrabold text-[#A4720C] dark:text-[#FFE099]">
                  {network_health.warning + network_health.quarantined}
                </div>
              </div>
              <div className="rounded-xl p-3 bg-orchid-soft/60 dark:bg-orchid/15 border border-orchid/25 flex items-center gap-2.5">
                <Cpu className="h-4 w-4 text-orchid-deep shrink-0" />
                <div>
                  <div className="text-ink-muted dark:text-[#b9abc9] font-medium">Avg CPU</div>
                  <div className="font-extrabold text-ink dark:text-white">{network_health.avg_cpu}%</div>
                </div>
              </div>
              <div className="rounded-xl p-3 bg-coral-soft/60 dark:bg-coral/15 border border-coral/25 flex items-center gap-2.5">
                <Wifi className="h-4 w-4 text-coral-deep shrink-0" />
                <div>
                  <div className="text-ink-muted dark:text-[#b9abc9] font-medium">Throughput</div>
                  <div className="font-extrabold text-ink dark:text-white">
                    {(network_health.total_throughput_mbps / 1000).toFixed(2)} Gbps
                  </div>
                </div>
              </div>
            </div>
          </div>

          <Link to="/topology" className="aurora-btn-ghost text-xs mt-4 w-full">
            Open Interactive Topology Map
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      {/* Recent Security Events */}
      <div className="aurora-card overflow-hidden">
        <div className="px-5 py-4 flex items-center justify-between border-b border-orchid/10">
          <div>
            <h2 className="text-base font-bold text-ink dark:text-[#f9f2ec]">
              Recent Security Events
            </h2>
            <p className="text-xs text-ink-muted dark:text-[#c0b4d1]">
              Latest intrusions and anomalies logged by NetSentinel AI
            </p>
          </div>
          <Link to="/alerts" className="text-xs font-bold text-orchid hover:underline">
            View all alerts →
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-[11px] uppercase tracking-wider text-ink-muted dark:text-[#b9abc9] bg-ivory-light/70 dark:bg-white/5">
                <th className="px-5 py-3">Event</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Source → Target</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-orchid/10">
              {recent_events.map((ev) => (
                <tr key={ev.id} className="hover:bg-ivory-light/50 dark:hover:bg-white/5 transition-colors">
                  <td className="px-5 py-3">
                    <div className="font-semibold text-ink dark:text-[#f9f2ec] flex items-center gap-2">
                      {ev.alert_code && (
                        <span className="font-mono text-[10px] font-bold text-orchid">{ev.alert_code}</span>
                      )}
                      <span>{ev.title}</span>
                    </div>
                    <div className="text-[11px] text-ink-muted dark:text-[#b9abc9]">{ev.affected_device}</div>
                  </td>
                  <td className="px-4 py-3 text-xs font-medium">{ev.attack_category}</td>
                  <td className="px-4 py-3 font-mono text-xs text-ink-muted dark:text-[#c0b4d1]">
                    {ev.src_ip} → {ev.dst_ip}
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={ev.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={ev.status} />
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-xs font-semibold">
                    {ev.confidence != null ? `${(ev.confidence * 100).toFixed(0)}%` : 'N/A'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
