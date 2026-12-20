import { useCallback, useEffect, useState } from 'react';
import { Download, FileBarChart2, FileText, Plus, Trash2 } from 'lucide-react';
import api, { getApiError } from '../api/client';
import { EmptyState, ErrorState, LoadingState, SectionHeader } from '../components/UIPrimitives';

export default function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [title, setTitle] = useState('');
  const [reportType, setReportType] = useState('executive_summary');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [attackCategory, setAttackCategory] = useState('all');

  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');

  const loadReports = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/api/reports');
      setReports(res.data.reports || []);
    } catch (err) {
      setError(getApiError(err, 'Failed to fetch reports.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (title.trim().length < 4) {
      setError('Report title must be at least 4 characters.');
      return;
    }
    setGenerating(true);
    setError('');
    try {
      await api.post('/api/reports/generate', {
        title: title.trim(),
        report_type: reportType,
        date_from: dateFrom || null,
        date_to: dateTo || null,
        attack_category: attackCategory !== 'all' ? attackCategory : null,
      });
      setTitle('');
      loadReports();
    } catch (err) {
      setError(getApiError(err, 'Failed to generate report.'));
    } finally {
      setGenerating(false);
    }
  };

  const downloadBlob = async (url, filename) => {
    try {
      const res = await api.get(url, { responseType: 'blob' });
      const objUrl = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = objUrl;
      link.setAttribute('download', filename);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(objUrl);
    } catch (err) {
      setError(getApiError(err, `Failed to download ${filename}.`));
    }
  };

  const handleLivePdf = () => {
    const qs = new URLSearchParams();
    if (dateFrom) qs.set('date_from', dateFrom);
    if (dateTo) qs.set('date_to', dateTo);
    if (attackCategory !== 'all') qs.set('attack_category', attackCategory);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    downloadBlob(`/api/reports/export/live-pdf${suffix}`, 'netsentinel_live_report.pdf');
  };

  const handleDelete = async (id) => {
    await api.delete(`/api/reports/${id}`);
    loadReports();
  };

  return (
    <div>
      <SectionHeader
        title="Reports"
        badge="PDF & CSV Exports"
        description="Generate audit reports backed by live database detections, active ML evaluation metrics, alert logs, and Cisco ACL mitigation history."
        actions={
          <>
            <button onClick={handleLivePdf} className="aurora-btn-primary text-xs">
              <FileText className="h-3.5 w-3.5" />
              Export Live PDF
            </button>
            <button
              onClick={() => downloadBlob('/api/reports/export/traffic-csv', 'netsentinel_traffic_report.csv')}
              className="aurora-btn-mint text-xs"
            >
              <Download className="h-3.5 w-3.5" />
              Export Traffic CSV
            </button>
          </>
        }
      />

      {error && <ErrorState message={error} onRetry={loadReports} />}

      {/* Generator Form with Date Range & Attack Filter */}
      <div className="aurora-card p-5 mb-6">
        <h2 className="text-base font-bold text-ink dark:text-white mb-3 flex items-center gap-2">
          <FileBarChart2 className="h-5 w-5 text-orchid" />
          Generate Filtered Report Snapshot
        </h2>
        <form onSubmit={handleGenerate} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-3 text-xs items-end">
          <div className="lg:col-span-4">
            <label className="font-semibold block mb-1">Report Title *</label>
            <input
              className="aurora-input"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Final Year Demo Audit Report"
              required
            />
          </div>
          <div className="lg:col-span-2">
            <label className="font-semibold block mb-1">Report Type</label>
            <select className="aurora-input" value={reportType} onChange={(e) => setReportType(e.target.value)}>
              <option value="executive_summary">Executive Summary</option>
              <option value="incident_digest">Incident Digest</option>
              <option value="ml_performance">ML Performance</option>
              <option value="sdn_mitigation">Mitigation Audit</option>
            </select>
          </div>
          <div className="lg:col-span-2">
            <label className="font-semibold block mb-1">From Date</label>
            <input type="date" className="aurora-input" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} />
          </div>
          <div className="lg:col-span-2">
            <label className="font-semibold block mb-1">To Date</label>
            <input type="date" className="aurora-input" value={dateTo} onChange={(e) => setDateTo(e.target.value)} />
          </div>
          <div className="lg:col-span-2">
            <label className="font-semibold block mb-1">Category Filter</label>
            <select className="aurora-input" value={attackCategory} onChange={(e) => setAttackCategory(e.target.value)}>
              <option value="all">All Categories</option>
              <option value="DDoS">DDoS</option>
              <option value="DoS">DoS</option>
              <option value="Port Scan">Port Scanning</option>
              <option value="Brute Force">Brute Force</option>
              <option value="Botnet">Botnet</option>
              <option value="Web">Web Attacks</option>
            </select>
          </div>
          <div className="sm:col-span-2 lg:col-span-12 flex justify-end">
            <button type="submit" disabled={generating} className="aurora-btn-primary text-xs px-5 py-2.5">
              <Plus className="h-3.5 w-3.5" />
              {generating ? 'Generating...' : 'Generate & Save Report'}
            </button>
          </div>
        </form>
      </div>

      {loading && reports.length === 0 ? (
        <LoadingState label="Loading saved reports..." />
      ) : reports.length === 0 ? (
        <EmptyState title="No reports generated yet" message="Create your first report snapshot above or click Export Live PDF." />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {reports.map((r) => (
            <div key={r.id} className="aurora-card p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-start justify-between gap-2 mb-2">
                  <span className="px-2.5 py-0.5 rounded-full bg-orchid-soft dark:bg-orchid/20 text-orchid-deep dark:text-[#d0c3ff] text-[10px] font-bold uppercase">
                    {r.report_type.replace('_', ' ')}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => downloadBlob(`/api/reports/${r.id}/pdf`, `netsentinel_report_${r.id}.pdf`)}
                      className="aurora-btn-ghost text-[11px] py-1 px-2.5"
                    >
                      <FileText className="h-3.5 w-3.5 text-coral-deep" />
                      PDF
                    </button>
                    <button
                      onClick={() => handleDelete(r.id)}
                      className="p-1.5 rounded-lg text-[#D14228] hover:bg-[#FFE6E0]"
                      title="Delete report"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                <h3 className="text-base font-extrabold text-ink dark:text-white">{r.title}</h3>
                <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-2 leading-relaxed">{r.summary_text}</p>
                {r.filters && (r.filters.date_from || r.filters.date_to || (r.filters.attack_category && r.filters.attack_category !== 'All')) && (
                  <div className="mt-2 text-[11px] font-mono text-orchid">
                    Scope: {r.filters.date_from || 'Start'} → {r.filters.date_to || 'Now'} | Category: {r.filters.attack_category || 'All'}
                  </div>
                )}
              </div>
              <div className="pt-3 border-t border-orchid/10 grid grid-cols-4 gap-2 text-center text-xs">
                <div className="rounded-lg bg-ivory-light/80 dark:bg-white/5 p-2">
                  <div className="text-[10px] text-ink-muted">Records</div>
                  <div className="font-bold">{r.metrics?.total_flows ?? 0}</div>
                </div>
                <div className="rounded-lg bg-ivory-light/80 dark:bg-white/5 p-2">
                  <div className="text-[10px] text-ink-muted">Malicious</div>
                  <div className="font-bold text-coral-deep">{r.metrics?.malicious_flows ?? 0}</div>
                </div>
                <div className="rounded-lg bg-ivory-light/80 dark:bg-white/5 p-2">
                  <div className="text-[10px] text-ink-muted">Alerts</div>
                  <div className="font-bold">{r.metrics?.total_alerts ?? r.metrics?.open_alerts ?? 0}</div>
                </div>
                <div className="rounded-lg bg-ivory-light/80 dark:bg-white/5 p-2">
                  <div className="text-[10px] text-ink-muted">ML Acc.</div>
                  <div className="font-bold">{((r.metrics?.model_accuracy ?? 0) * 100).toFixed(1)}%</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
