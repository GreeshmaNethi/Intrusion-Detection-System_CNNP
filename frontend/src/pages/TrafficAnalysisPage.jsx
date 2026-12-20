import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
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
  StatusBadge,
} from '../components/UIPrimitives';

const PROTO_COLORS = ['#9275F5', '#32CDB5', '#FF8066', '#FFD36E', '#A8E6CF', '#6E4EE0'];

export default function TrafficAnalysisPage() {
  const [records, setRecords] = useState([]);
  const [stats, setStats] = useState(null);
  const [hasDemo, setHasDemo] = useState(false);
  const [labelFilter, setLabelFilter] = useState('ALL');
  const [protoFilter, setProtoFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadTraffic = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { limit: 150 };
      if (labelFilter !== 'ALL') params.label = labelFilter;
      if (protoFilter !== 'ALL') params.protocol = protoFilter;
      if (search.trim()) params.search = search.trim();
      const res = await api.get('/api/traffic', { params });
      setRecords(res.data.records || []);
      setStats(res.data.stats || null);
      setHasDemo(Boolean(res.data.contains_demo_data));
    } catch (err) {
      setError(getApiError(err, 'Failed to fetch SDN flow records.'));
    } finally {
      setLoading(false);
    }
  }, [labelFilter, protoFilter, search]);

  useEffect(() => {
    loadTraffic();
  }, [loadTraffic]);

  return (
    <div>
      <SectionHeader
        title="Traffic Analysis"
        description="Inspect captured SDN flow telemetry, protocol distributions, top source hosts, and ML classifications."
        actions={
          <button onClick={loadTraffic} className="aurora-btn-ghost text-xs">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Flows
          </button>
        }
      />

      {hasDemo && (
        <DemoBanner message="Includes clearly labelled synthetic SDN demo flows alongside any flows you submit in AI Threat Detection." />
      )}

      {error && <ErrorState message={error} onRetry={loadTraffic} />}

      {stats && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 mb-6">
          <div className="lg:col-span-7 aurora-card p-5">
            <h2 className="text-base font-bold text-ink dark:text-white mb-1">
              Protocol Distribution
            </h2>
            <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-4">
              {stats.total} total flow records · Avg packet size {stats.avg_packet_size} B
            </p>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.protocol_distribution} margin={{ top: 5, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                  <XAxis dataKey="protocol" tick={{ fontSize: 11, fill: '#6C627C' }} />
                  <YAxis tick={{ fontSize: 11, fill: '#6C627C' }} />
                  <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                  <Bar dataKey="count" name="Flows" radius={[8, 8, 0, 0]}>
                    {stats.protocol_distribution.map((p, idx) => (
                      <Cell key={p.protocol} fill={PROTO_COLORS[idx % PROTO_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="lg:col-span-5 aurora-card p-5">
            <h2 className="text-base font-bold text-ink dark:text-white mb-1">
              Top Source Hosts
            </h2>
            <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-4">
              Most active talkers by recorded flow count
            </p>
            <div className="space-y-3">
              {stats.top_sources.map((src) => {
                const maxFlows = Math.max(...stats.top_sources.map((s) => s.flows), 1);
                const pct = Math.round((src.flows / maxFlows) * 100);
                return (
                  <div key={src.ip}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="font-mono font-semibold text-ink dark:text-white">{src.ip}</span>
                      <span className="font-bold text-orchid">{src.flows} flows</span>
                    </div>
                    <div className="h-2 rounded-full bg-orchid/12 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-lagoon via-orchid to-coral"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="aurora-card p-4 mb-5 flex flex-col md:flex-row gap-3 items-stretch md:items-center">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-ink-soft absolute left-3.5 top-3" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by IP, attack category, or OpenFlow switch..."
            className="aurora-input pl-10"
          />
        </div>
        <div className="flex gap-2.5 flex-wrap">
          <select
            value={labelFilter}
            onChange={(e) => setLabelFilter(e.target.value)}
            className="aurora-input w-auto"
          >
            <option value="ALL">All Classifications</option>
            <option value="Normal">Normal Only</option>
            <option value="Malicious">Malicious Only</option>
          </select>
          <select
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="aurora-input w-auto"
          >
            <option value="ALL">All Protocols</option>
            {['TCP', 'UDP', 'ICMP', 'HTTP', 'DNS', 'TLS'].map((p) => (
              <option key={p} value={p}>{p}</option>
            ))}
          </select>
        </div>
      </div>

      {loading && records.length === 0 ? (
        <LoadingState label="Loading flow records..." />
      ) : records.length === 0 ? (
        <EmptyState title="No matching flow records" message="Adjust your search or protocol filters to see SDN flows." />
      ) : (
        <div className="aurora-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[11px] uppercase tracking-wider text-ink-muted dark:text-[#b9abc9] bg-ivory-light/70 dark:bg-white/5">
                  <th className="px-4 py-3">Source → Destination</th>
                  <th className="px-3 py-3">Proto</th>
                  <th className="px-3 py-3">Packets / Bytes</th>
                  <th className="px-3 py-3">Rate (pps)</th>
                  <th className="px-3 py-3">Switch</th>
                  <th className="px-3 py-3">Category</th>
                  <th className="px-3 py-3">Label</th>
                  <th className="px-4 py-3 text-right">Conf.</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-orchid/10">
                {records.map((r) => (
                  <tr key={r.id} className="hover:bg-ivory-light/50 dark:hover:bg-white/5 transition-colors">
                    <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">
                      <span className="font-semibold text-ink dark:text-white">{r.src_ip}:{r.src_port}</span>
                      <span className="text-ink-soft mx-1.5">→</span>
                      <span className="text-ink-muted dark:text-[#c0b4d1]">{r.dst_ip}:{r.dst_port}</span>
                    </td>
                    <td className="px-3 py-3 font-mono text-xs font-semibold">{r.protocol}</td>
                    <td className="px-3 py-3 text-xs">
                      <span className="font-semibold">{r.packet_count.toLocaleString()}</span>
                      <span className="text-ink-muted dark:text-[#b9abc9]"> / {(r.byte_count / 1024).toFixed(1)} KB</span>
                    </td>
                    <td className="px-3 py-3 font-mono text-xs">{r.flow_rate_pps.toFixed(1)}</td>
                    <td className="px-3 py-3 font-mono text-[11px] text-ink-muted dark:text-[#c0b4d1]">{r.switch_id}</td>
                    <td className="px-3 py-3 text-xs font-medium">{r.attack_category}</td>
                    <td className="px-3 py-3"><StatusBadge value={r.label} /></td>
                    <td className="px-4 py-3 text-right font-mono text-xs font-semibold">
                      {(r.confidence * 100).toFixed(0)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
