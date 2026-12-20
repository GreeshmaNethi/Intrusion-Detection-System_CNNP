import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  FileUp,
  History,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  XCircle,
  Zap,
} from 'lucide-react';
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
  EmptyState,
  LoadingState,
  SectionHeader,
  StatCard,
  StatusBadge,
} from '../components/UIPrimitives';

const INITIAL_FLOW = {
  src_ip: '185.220.101.45',
  dst_ip: '10.0.30.10',
  src_port: 48120,
  dst_port: 80,
  protocol: 'TCP',
  packet_count: 9800,
  byte_count: 764000,
  duration_sec: 1.4,
  flag_syn_count: 3200,
  switch_id: 'OF-SW-DMZ-03',
  auto_mitigate: false,
};

export default function DetectionPage() {
  const [tab, setTab] = useState('single'); // single | batch | history
  const [form, setForm] = useState(INITIAL_FLOW);
  const [presets, setPresets] = useState([]);
  const [result, setResult] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  // Batch CSV Prediction
  const [batchResult, setBatchResult] = useState(null);
  const [batchLoading, setBatchLoading] = useState(false);
  const [batchMaxRows, setBatchMaxRows] = useState(500);

  // History
  const [historyData, setHistoryData] = useState(null);
  const [histFilter, setHistFilter] = useState('all');
  const [histLoading, setHistLoading] = useState(false);

  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get('/api/detection/presets')
      .then((res) => setPresets(res.data.presets || []))
      .catch(() => {});
  }, []);

  const loadHistory = useCallback(async () => {
    setHistLoading(true);
    try {
      const res = await api.get('/api/detection/history', {
        params: { filter_label: histFilter, limit: 150 },
      });
      setHistoryData(res.data);
    } catch (err) {
      setError(getApiError(err, 'Failed to load prediction history.'));
    } finally {
      setHistLoading(false);
    }
  }, [histFilter]);

  useEffect(() => {
    if (tab === 'history') loadHistory();
  }, [tab, loadHistory]);

  const applyPreset = (p) => {
    setForm((prev) => ({
      ...prev,
      src_ip: p.src_ip,
      dst_ip: p.dst_ip,
      src_port: p.src_port,
      dst_port: p.dst_port,
      protocol: p.protocol,
      packet_count: p.packet_count,
      byte_count: p.byte_count,
      duration_sec: p.duration_sec,
      flag_syn_count: p.flag_syn_count,
    }));
    setResult(null);
    setError('');
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      const res = await api.post('/api/detection/analyze', {
        ...form,
        src_port: Number(form.src_port),
        dst_port: Number(form.dst_port),
        packet_count: Number(form.packet_count),
        byte_count: Number(form.byte_count),
        duration_sec: Number(form.duration_sec),
        flag_syn_count: Number(form.flag_syn_count),
      });
      setResult(res.data);
      window.dispatchEvent(new Event('netsentinel:data-updated'));
    } catch (err) {
      setError(getApiError(err, 'Failed to analyze flow record.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleBatchCsv = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBatchLoading(true);
    setError('');
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('max_rows', String(batchMaxRows));
      const res = await api.post('/api/detection/predict-csv', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setBatchResult(res.data);
      window.dispatchEvent(new Event('netsentinel:data-updated'));
    } catch (err) {
      setError(getApiError(err, 'Batch CSV prediction failed.'));
    } finally {
      setBatchLoading(false);
      e.target.value = '';
    }
  };

  const handleVerify = async (predId, status) => {
    try {
      await api.patch(`/api/detection/history/${predId}/verify`, {
        verification_status: status,
      });
      loadHistory();
    } catch (err) {
      setError(getApiError(err));
    }
  };

  const probData = result?.class_probabilities
    ? Object.entries(result.class_probabilities)
        .map(([name, prob]) => ({ name, pct: Number((prob * 100).toFixed(1)) }))
        .sort((a, b) => b.pct - a.pct)
    : [];

  return (
    <div>
      <SectionHeader
        title="AI Threat Detection"
        badge="Saved Pipeline Inference"
        description="Run single-flow or batch CSV intrusion predictions through the saved Scikit-learn pipeline and review stored prediction history."
      />

      {/* Transparency banner distinguishing predictions vs verified attacks */}
      <div className="mb-5 rounded-2xl border border-orchid/30 bg-orchid-soft/60 dark:bg-orchid/15 px-4 py-2.5 flex items-center gap-2.5 text-xs text-ink dark:text-[#e9e0ff]">
        <AlertTriangle className="h-4 w-4 text-orchid-deep shrink-0" />
        <span>
          <strong>Model Predictions ≠ Verified Attacks:</strong> Classifications below are automated ML estimates using the active saved pipeline. Analysts can confirm or dismiss entries in Prediction History.
        </span>
      </div>

      {/* Tabs */}
      <div className="mb-5 flex flex-wrap gap-2">
        {[
          { id: 'single', label: 'Single Flow Analyzer', icon: BrainCircuit },
          { id: 'batch', label: 'Batch CSV Prediction', icon: FileUp },
          { id: 'history', label: 'Prediction History', icon: History },
        ].map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`px-4 py-2.5 rounded-xl text-xs font-bold inline-flex items-center gap-2 transition-all ${
                tab === item.id
                  ? 'bg-gradient-to-r from-coral to-orchid text-white shadow-glow'
                  : 'aurora-card text-ink-muted dark:text-[#c0b4d1] hover:text-ink dark:hover:text-white'
              }`}
            >
              <Icon className="h-4 w-4" />
              {item.label}
            </button>
          );
        })}
      </div>

      {error && (
        <div className="mb-4 rounded-xl bg-coral-soft border border-coral/40 px-4 py-2.5 text-xs font-semibold text-[#C83D24]">
          {error}
        </div>
      )}

      {/* ============ TAB 1: SINGLE FLOW ============ */}
      {tab === 'single' && (
        <>
          {presets.length > 0 && (
            <div className="mb-5 flex flex-wrap gap-2">
              <span className="text-xs font-bold text-ink-muted dark:text-[#b9abc9] self-center mr-1">
                Sample Presets:
              </span>
              {presets.map((p) => (
                <button
                  key={p.name}
                  type="button"
                  onClick={() => applyPreset(p)}
                  className="aurora-btn-ghost text-xs py-1.5 px-3"
                >
                  <Sparkles className="h-3 w-3 text-orchid" />
                  {p.name}
                </button>
              ))}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-6 aurora-card p-6">
              <h2 className="text-base font-bold text-ink dark:text-white mb-4 flex items-center gap-2">
                <BrainCircuit className="h-5 w-5 text-orchid" />
                SDN Flow Feature Vector
              </h2>

              <form onSubmit={handleAnalyze} className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-xs">
                <div>
                  <label className="font-semibold block mb-1">Source IP</label>
                  <input className="aurora-input font-mono" value={form.src_ip} onChange={(e) => setForm({ ...form, src_ip: e.target.value })} required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Destination IP</label>
                  <input className="aurora-input font-mono" value={form.dst_ip} onChange={(e) => setForm({ ...form, dst_ip: e.target.value })} required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Source Port</label>
                  <input type="number" className="aurora-input font-mono" value={form.src_port} onChange={(e) => setForm({ ...form, src_port: e.target.value })} min="1" max="65535" required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Destination Port</label>
                  <input type="number" className="aurora-input font-mono" value={form.dst_port} onChange={(e) => setForm({ ...form, dst_port: e.target.value })} min="1" max="65535" required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Protocol</label>
                  <select className="aurora-input" value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value })}>
                    {['TCP', 'UDP', 'ICMP', 'HTTP', 'DNS', 'TLS'].map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                </div>
                <div>
                  <label className="font-semibold block mb-1">OpenFlow Switch</label>
                  <select className="aurora-input font-mono" value={form.switch_id} onChange={(e) => setForm({ ...form, switch_id: e.target.value })}>
                    <option value="OF-SW-CORE-01">OF-SW-CORE-01</option>
                    <option value="OF-SW-ACCESS-02">OF-SW-ACCESS-02</option>
                    <option value="OF-SW-DMZ-03">OF-SW-DMZ-03</option>
                  </select>
                </div>
                <div>
                  <label className="font-semibold block mb-1">Packet Count</label>
                  <input type="number" className="aurora-input" value={form.packet_count} onChange={(e) => setForm({ ...form, packet_count: e.target.value })} min="1" required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Byte Count</label>
                  <input type="number" className="aurora-input" value={form.byte_count} onChange={(e) => setForm({ ...form, byte_count: e.target.value })} min="1" required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Duration (sec)</label>
                  <input type="number" step="0.1" className="aurora-input" value={form.duration_sec} onChange={(e) => setForm({ ...form, duration_sec: e.target.value })} min="0.05" required />
                </div>
                <div>
                  <label className="font-semibold block mb-1">TCP SYN Flag Count</label>
                  <input type="number" className="aurora-input" value={form.flag_syn_count} onChange={(e) => setForm({ ...form, flag_syn_count: e.target.value })} min="0" required />
                </div>

                <label className="sm:col-span-2 flex items-center gap-2.5 p-3 rounded-xl bg-orchid-soft/60 dark:bg-orchid/15 border border-orchid/25 cursor-pointer">
                  <input type="checkbox" checked={form.auto_mitigate} onChange={(e) => setForm({ ...form, auto_mitigate: e.target.checked })} className="accent-orchid h-4 w-4" />
                  <span className="font-semibold text-ink dark:text-white">Auto-deploy simulated OpenFlow mitigation rule if malicious</span>
                </label>

                <div className="sm:col-span-2 pt-1">
                  <button type="submit" disabled={submitting} className="aurora-btn-primary w-full py-3">
                    {submitting ? <><Loader2 className="h-4 w-4 animate-spin" /> Running Saved Pipeline...</> : <><Zap className="h-4 w-4" /> Classify Flow with AI Engine</>}
                  </button>
                </div>
              </form>
            </div>

            <div className="lg:col-span-6 aurora-card p-6 flex flex-col">
              {!result ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-12 gap-3">
                  <div className="h-16 w-16 rounded-3xl bg-gradient-to-br from-coral/20 via-orchid/20 to-lagoon/20 flex items-center justify-center">
                    <BrainCircuit className="h-8 w-8 text-orchid" />
                  </div>
                  <h3 className="text-lg font-extrabold text-ink dark:text-white">Ready for Live Classification</h3>
                  <p className="text-xs text-ink-muted dark:text-[#c0b4d1] max-w-sm">
                    Predictions are saved into PostgreSQL Prediction History automatically using the exact preprocessing pipeline from training.
                  </p>
                </div>
              ) : (
                <div className="space-y-5">
                  <div className={`rounded-2xl p-5 border flex items-start justify-between gap-3 ${
                    result.is_malicious
                      ? 'bg-[#FFE6E0]/75 dark:bg-[#FF8066]/15 border-[#FF8066]/45'
                      : 'bg-[#DFF8F3]/75 dark:bg-[#32CDB5]/15 border-[#32CDB5]/45'
                  }`}>
                    <div className="flex items-start gap-3">
                      {result.is_malicious ? <ShieldAlert className="h-7 w-7 text-[#D14228] shrink-0 mt-0.5" /> : <ShieldCheck className="h-7 w-7 text-[#178271] shrink-0 mt-0.5" />}
                      <div>
                        <div className="text-[11px] font-bold uppercase tracking-wider text-ink-muted">
                          Unverified ML Prediction · {result.model_algorithm.replace('_', ' ')}
                        </div>
                        <h3 className="text-2xl font-extrabold text-ink dark:text-white mt-0.5">
                          {result.attack_category}
                        </h3>
                        <p className="text-xs text-ink-muted dark:text-[#d5c9e6] mt-1">{result.recommended_action}</p>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <StatusBadge value={result.severity} />
                      <div className="text-xl font-extrabold mt-2 font-mono text-ink dark:text-white">
                        {result.probability_supported && result.confidence != null
                          ? `${(result.confidence * 100).toFixed(1)}%`
                          : 'N/A'}
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-3 gap-3 text-xs">
                    <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                      <div className="text-ink-muted">Flow Rate</div>
                      <div className="font-mono font-bold text-sm mt-0.5">{result.flow_rate_pps} pps</div>
                    </div>
                    <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                      <div className="text-ink-muted">Avg Packet</div>
                      <div className="font-mono font-bold text-sm mt-0.5">{result.avg_packet_size} B</div>
                    </div>
                    <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                      <div className="text-ink-muted">History ID</div>
                      <div className="font-mono font-bold text-sm mt-0.5">#{result.prediction_id}</div>
                    </div>
                  </div>

                  {result.alert_id && (
                    <div className="rounded-xl p-3 bg-coral-soft/70 dark:bg-coral/15 border border-coral/35 text-xs flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#C83D24] dark:text-[#FF9E8A]">
                        Auto-generated Alert <strong className="font-mono">{result.alert_code}</strong> in Alerts Centre
                      </span>
                      <div className="flex gap-2">
                        <Link to="/alerts" className="underline font-bold text-orchid-deep">View Alerts</Link>
                        <Link to={`/mitigation?alertId=${result.alert_id}`} className="underline font-bold text-coral-deep">Generate ACL</Link>
                      </div>
                    </div>
                  )}

                  {probData.length > 0 && (
                    <div>
                      <h4 className="text-xs font-bold uppercase tracking-wider text-ink-muted mb-2">
                        Model Class Probabilities (%)
                      </h4>
                      <div className="h-52">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart data={probData} layout="vertical" margin={{ left: 10, right: 16 }}>
                            <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                            <XAxis type="number" domain={[0, 100]} tick={{ fontSize: 11, fill: '#6C627C' }} />
                            <YAxis dataKey="name" type="category" width={95} tick={{ fontSize: 11, fill: '#6C627C' }} />
                            <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                            <Bar dataKey="pct" name="Probability %" radius={[0, 8, 8, 0]}>
                              {probData.map((entry) => (
                                <Cell key={entry.name} fill={entry.name === 'Benign' ? '#32CDB5' : entry.name === result.attack_category ? '#FF8066' : '#9275F5'} />
                              ))}
                            </Bar>
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {/* ============ TAB 2: BATCH CSV PREDICTION ============ */}
      {tab === 'batch' && (
        <div className="space-y-5">
          <div className="aurora-card p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-extrabold text-ink dark:text-white">
                Batch Prediction via CSV Upload
              </h2>
              <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-1">
                Applies the saved preprocessing + estimator pipeline to uploaded traffic records and saves every prediction to database history.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <select
                className="aurora-input py-2 text-xs w-auto"
                value={batchMaxRows}
                onChange={(e) => setBatchMaxRows(Number(e.target.value))}
              >
                <option value={100}>Max 100 rows</option>
                <option value={500}>Max 500 rows</option>
                <option value={1000}>Max 1,000 rows</option>
                <option value={2000}>Max 2,000 rows</option>
              </select>
              <label className="aurora-btn-primary text-xs cursor-pointer">
                {batchLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
                {batchLoading ? 'Scoring CSV...' : 'Upload CSV & Predict'}
                <input type="file" accept=".csv" onChange={handleBatchCsv} className="hidden" disabled={batchLoading} />
              </label>
            </div>
          </div>

          {batchResult && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <StatCard title="Records Analysed" value={batchResult.total_records.toLocaleString()} subtitle={batchResult.source_name} icon={FileUp} accent="orchid" />
                <StatCard title="Predicted Normal" value={batchResult.normal_count.toLocaleString()} subtitle="Benign traffic estimate" icon={ShieldCheck} accent="lagoon" />
                <StatCard title="Predicted Malicious" value={batchResult.malicious_count.toLocaleString()} subtitle="Unverified ML flags" icon={ShieldAlert} accent="coral" />
              </div>

              <div className="aurora-card overflow-hidden">
                <div className="px-5 py-3.5 border-b border-orchid/10 text-xs font-bold text-ink dark:text-white">
                  Batch Prediction Results (Batch #{batchResult.batch_id} · Model: {batchResult.model_name})
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-left text-[11px] uppercase text-ink-muted bg-ivory-light/70 dark:bg-white/5">
                        <th className="px-4 py-2.5">Source → Dest IP</th>
                        <th className="px-3 py-2.5">Proto / Ports</th>
                        <th className="px-3 py-2.5">Prediction</th>
                        <th className="px-3 py-2.5">Attack Category</th>
                        <th className="px-3 py-2.5">Probability</th>
                        <th className="px-4 py-2.5">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-orchid/10">
                      {batchResult.predictions.map((p) => (
                        <tr key={p.id}>
                          <td className="px-4 py-2.5 font-mono">{p.src_ip || '—'} → {p.dst_ip || '—'}</td>
                          <td className="px-3 py-2.5 font-mono">{p.protocol || '—'} ({p.src_port ?? '—'}/{p.dst_port ?? '—'})</td>
                          <td className="px-3 py-2.5"><StatusBadge value={p.predicted_label} /></td>
                          <td className="px-3 py-2.5 font-semibold">{p.attack_category}</td>
                          <td className="px-3 py-2.5 font-mono">
                            {p.probability_supported && p.confidence != null ? `${(p.confidence * 100).toFixed(1)}%` : 'N/A'}
                          </td>
                          <td className="px-4 py-2.5">
                            <span className="px-2 py-0.5 rounded-full bg-orchid-soft text-orchid-deep text-[10px] font-bold">
                              Unverified
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* ============ TAB 3: PREDICTION HISTORY ============ */}
      {tab === 'history' && (
        <div className="space-y-5">
          {historyData?.summary && (
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatCard title="Total Records Analysed" value={historyData.summary.total_analyzed} subtitle="Stored in database" icon={History} accent="orchid" />
              <StatCard title="Predicted Normal" value={historyData.summary.normal_count} subtitle="Benign classification" icon={ShieldCheck} accent="lagoon" />
              <StatCard title="Predicted Malicious" value={historyData.summary.malicious_count} subtitle={`${historyData.summary.unverified} unverified`} icon={ShieldAlert} accent="coral" />
              <StatCard title="Verified Attacks" value={historyData.summary.verified_attacks} subtitle={`${historyData.summary.false_positives} false positives`} icon={CheckCircle2} accent="mango" />
            </div>
          )}

          <div className="aurora-card p-3.5 flex flex-wrap gap-2 items-center">
            <span className="text-xs font-bold text-ink-muted mr-1">Filter:</span>
            {['all', 'Normal', 'Malicious'].map((f) => (
              <button
                key={f}
                onClick={() => setHistFilter(f)}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold ${
                  histFilter === f
                    ? 'bg-gradient-to-r from-coral to-orchid text-white'
                    : 'bg-white/70 dark:bg-white/5 border border-orchid/15 text-ink-muted'
                }`}
              >
                {f}
              </button>
            ))}
          </div>

          {histLoading ? (
            <LoadingState label="Loading prediction history..." />
          ) : !historyData?.records?.length ? (
            <EmptyState title="No prediction history yet" message="Run a single flow prediction or upload a CSV in Batch Prediction to populate history." />
          ) : (
            <div className="aurora-card overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-[11px] uppercase text-ink-muted bg-ivory-light/70 dark:bg-white/5">
                      <th className="px-4 py-3">Timestamp</th>
                      <th className="px-3 py-3">Source → Dest</th>
                      <th className="px-3 py-3">Proto / Port</th>
                      <th className="px-3 py-3">Category</th>
                      <th className="px-3 py-3">Prob.</th>
                      <th className="px-3 py-3">Verification</th>
                      <th className="px-4 py-3 text-right">Analyst Triage</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-orchid/10">
                    {historyData.records.map((r) => (
                      <tr key={r.id} className="hover:bg-ivory-light/40 dark:hover:bg-white/5">
                        <td className="px-4 py-2.5 font-mono text-[11px] whitespace-nowrap">
                          {new Date(r.created_at).toLocaleString()}
                        </td>
                        <td className="px-3 py-2.5 font-mono">{r.src_ip || '—'} → {r.dst_ip || '—'}</td>
                        <td className="px-3 py-2.5 font-mono">{r.protocol || '—'}:{r.dst_port ?? '—'}</td>
                        <td className="px-3 py-2.5">
                          <div className="flex items-center gap-1.5">
                            <StatusBadge value={r.predicted_label} />
                            <span className="font-semibold">{r.attack_category}</span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5 font-mono">
                          {r.probability_supported && r.confidence != null ? `${(r.confidence * 100).toFixed(1)}%` : 'N/A'}
                        </td>
                        <td className="px-3 py-2.5">
                          <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            r.verification_status === 'verified_attack'
                              ? 'bg-coral-soft text-[#C83D24]'
                              : r.verification_status === 'false_positive'
                              ? 'bg-jade-soft text-[#267A5B]'
                              : 'bg-orchid-soft text-orchid-deep'
                          }`}>
                            {r.verification_status.replace('_', ' ')}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          <button
                            onClick={() => handleVerify(r.id, 'verified_attack')}
                            className="p-1.5 rounded-lg text-[#C83D24] hover:bg-coral-soft mr-1"
                            title="Confirm Verified Attack"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => handleVerify(r.id, 'false_positive')}
                            className="p-1.5 rounded-lg text-[#267A5B] hover:bg-jade-soft"
                            title="Mark False Positive"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
