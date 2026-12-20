import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Database,
  FileSpreadsheet,
  FlaskConical,
  Layers,
  Loader2,
  Play,
  Sliders,
  Sparkles,
  Trash2,
  Upload,
  Wand2,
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
  DemoBanner,
  EmptyState,
  ErrorState,
  LoadingState,
  SectionHeader,
  StatCard,
} from '../components/UIPrimitives';

const FEAT_COLORS = ['#9275F5', '#32CDB5', '#FF8066', '#FFD36E', '#A8E6CF', '#6E4EE0', '#E85A3F', '#1CA590'];
const ATTACK_CATEGORIES = [
  'Normal Traffic',
  'DDoS',
  'DoS',
  'Port Scanning',
  'Brute Force',
  'Botnet',
  'Infiltration',
  'Web Attacks',
  'Other malicious traffic',
];

export default function MLLabPage() {
  const [tab, setTab] = useState('evaluation'); // evaluation | datasets | train
  const [models, setModels] = useState([]);
  const [active, setActive] = useState(null);
  const [datasets, setDatasets] = useState([]);
  const [selectedDsId, setSelectedDsId] = useState(null);
  const [dsProfile, setDsProfile] = useState(null);

  // Dataset mapping draft state
  const [targetColDraft, setTargetColDraft] = useState('');
  const [selectedFeaturesDraft, setSelectedFeaturesDraft] = useState([]);
  const [labelMapDraft, setLabelMapDraft] = useState({});
  const [cleanStrategy, setCleanStrategy] = useState('median');

  // Training configuration state (Random Forest default)
  const [trainSource, setTrainSource] = useState('sample'); // sample | dataset
  const [trainDatasetId, setTrainDatasetId] = useState('');
  const [algorithm, setAlgorithm] = useState('random_forest');
  const [modelName, setModelName] = useState('');
  const [sampleSize, setSampleSize] = useState(1200);
  const [testSize, setTestSize] = useState(0.25);
  const [missingStrategy, setMissingStrategy] = useState('median');
  const [dropDuplicates, setDropDuplicates] = useState(true);
  const [handleInfinite, setHandleInfinite] = useState(true);
  const [binaryOnly, setBinaryOnly] = useState(false);

  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadModels = useCallback(async () => {
    const res = await api.get('/api/ml-lab/models');
    setModels(res.data.models || []);
    setActive(res.data.active_model || null);
  }, []);

  const loadDatasets = useCallback(async () => {
    const res = await api.get('/api/datasets');
    const list = res.data.datasets || [];
    setDatasets(list);
    return list;
  }, []);

  const inspectDataset = useCallback(async (id, overrideTarget = null) => {
    if (!id) return;
    const params = overrideTarget ? { target_column: overrideTarget } : {};
    const res = await api.get(`/api/datasets/${id}`, { params });
    const { dataset, profile } = res.data;
    setSelectedDsId(dataset.id);
    setDsProfile(profile);
    setTargetColDraft(overrideTarget || dataset.target_column || profile.target_column || '');
    setSelectedFeaturesDraft(
      dataset.selected_features?.length ? dataset.selected_features : profile.recommended_features || []
    );
    setLabelMapDraft({
      ...(profile.suggested_label_mapping || {}),
      ...(dataset.label_mapping || {}),
    });
  }, []);

  const bootstrap = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      await loadModels();
      const dsList = await loadDatasets();
      if (dsList.length > 0 && !selectedDsId) {
        await inspectDataset(dsList[0].id);
        setTrainDatasetId(String(dsList[0].id));
      }
    } catch (err) {
      setError(getApiError(err, 'Failed to load ML Model Lab.'));
    } finally {
      setLoading(false);
    }
  }, [loadModels, loadDatasets, inspectDataset, selectedDsId]);

  useEffect(() => {
    bootstrap();
  }, [bootstrap]);

  const handleUploadCsv = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError('');
    setNotice('');
    try {
      const formData = new FormData();
      formData.append('file', file);
      const res = await api.post('/api/datasets/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      await loadDatasets();
      await inspectDataset(res.data.dataset.id);
      setTrainDatasetId(String(res.data.dataset.id));
      setTrainSource('dataset');
      setNotice(`Uploaded '${res.data.dataset.original_filename}' (${res.data.dataset.row_count.toLocaleString()} rows, ${res.data.dataset.column_count} columns). Review mapping & clean before training.`);
    } catch (err) {
      setError(getApiError(err, 'CSV upload failed.'));
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  const handleGenerateSample = async () => {
    setUploading(true);
    setError('');
    setNotice('');
    try {
      const res = await api.post('/api/datasets/generate-sample?rows=1600');
      await loadDatasets();
      await inspectDataset(res.data.dataset.id);
      setTrainDatasetId(String(res.data.dataset.id));
      setTrainSource('dataset');
      setNotice('Created a clearly labelled CIC-IDS2017-style SAMPLE CSV dataset (with injected missing values & duplicates so you can test preprocessing!).');
    } catch (err) {
      setError(getApiError(err, 'Could not generate sample CSV.'));
    } finally {
      setUploading(false);
    }
  };

  const handleSaveMapping = async () => {
    if (!selectedDsId || !targetColDraft) {
      setError('Select a target label column first.');
      return;
    }
    setSavingConfig(true);
    setError('');
    setNotice('');
    try {
      const res = await api.put(`/api/datasets/${selectedDsId}/configure`, {
        target_column: targetColDraft,
        selected_features: selectedFeaturesDraft.filter((c) => c !== targetColDraft),
        label_mapping: labelMapDraft,
      });
      setDsProfile(res.data.profile);
      await loadDatasets();
      setNotice('Saved target column, feature selection, and attack label mapping.');
    } catch (err) {
      setError(getApiError(err, 'Failed to save dataset configuration.'));
    } finally {
      setSavingConfig(false);
    }
  };

  const handleCleanDataset = async () => {
    if (!selectedDsId) return;
    setCleaning(true);
    setError('');
    setNotice('');
    try {
      const res = await api.post(`/api/datasets/${selectedDsId}/clean`, {
        remove_duplicates: true,
        handle_infinite: true,
        missing_strategy: cleanStrategy,
      });
      const sum = res.data.cleaning_summary;
      setDsProfile(res.data.profile);
      await loadDatasets();
      setNotice(
        `Cleaned dataset: ${sum.duplicates_removed} duplicates removed, ${sum.infinite_replaced} infinite values replaced, ${sum.missing_handled} missing values handled (${sum.after_rows.toLocaleString()} clean rows remain).`
      );
    } catch (err) {
      setError(getApiError(err, 'Dataset cleaning failed.'));
    } finally {
      setCleaning(false);
    }
  };

  const handleDeleteDataset = async (id) => {
    try {
      await api.delete(`/api/datasets/${id}`);
      const list = await loadDatasets();
      if (selectedDsId === id) {
        setSelectedDsId(null);
        setDsProfile(null);
        if (list.length > 0) inspectDataset(list[0].id);
      }
      setNotice('Dataset deleted.');
    } catch (err) {
      setError(getApiError(err));
    }
  };

  const toggleFeature = (col) => {
    setSelectedFeaturesDraft((prev) =>
      prev.includes(col) ? prev.filter((f) => f !== col) : [...prev, col]
    );
  };

  const handleTrain = async (e) => {
    e.preventDefault();
    setTraining(true);
    setError('');
    setNotice('');
    try {
      const payload = {
        algorithm,
        model_name: modelName.trim() || undefined,
        test_size: Number(testSize),
        missing_strategy: missingStrategy,
        drop_duplicates: dropDuplicates,
        handle_infinite: handleInfinite,
        binary_only: binaryOnly,
      };
      if (trainSource === 'dataset') {
        if (!trainDatasetId) {
          setError('Select or upload a CSV dataset first.');
          setTraining(false);
          return;
        }
        payload.dataset_id = Number(trainDatasetId);
        if (Number(trainDatasetId) === selectedDsId && targetColDraft) {
          payload.target_column = targetColDraft;
          payload.selected_features = selectedFeaturesDraft.filter((f) => f !== targetColDraft);
          payload.label_mapping = labelMapDraft;
        }
      } else {
        payload.sample_size = Number(sampleSize);
      }

      const res = await api.post('/api/ml-lab/train', payload);
      setModelName('');
      await loadModels();
      setNotice(
        `Trained ${res.data.model_name} (${res.data.version}) — Test Accuracy: ${(res.data.accuracy * 100).toFixed(2)}%, F1: ${(res.data.f1_score * 100).toFixed(2)}%. Full preprocessing pipeline saved.`
      );
      setTab('evaluation');
    } catch (err) {
      setError(getApiError(err, 'Training run failed.'));
    } finally {
      setTraining(false);
    }
  };

  const handleActivate = async (id) => {
    setError('');
    try {
      const res = await api.post(`/api/ml-lab/models/${id}/activate`);
      await loadModels();
      setNotice(`Loaded and activated saved model '${res.data.model_name} (${res.data.version})'.`);
    } catch (err) {
      setError(getApiError(err, 'Could not load model artifact.'));
    }
  };

  const handleDeleteModel = async (id) => {
    try {
      await api.delete(`/api/ml-lab/models/${id}`);
      await loadModels();
    } catch (err) {
      setError(getApiError(err));
    }
  };

  if (loading && !active && datasets.length === 0) {
    return <LoadingState label="Initializing ML Model Lab & Dataset Studio..." />;
  }

  const cm = active?.confusion_matrix || { tn: 0, fp: 0, fn: 0, tp: 0 };
  const multiCm = active?.multiclass_confusion_matrix;
  const reportRows = active?.classification_report || [];
  const prep = active?.preprocessing_summary;
  const selectedDs = datasets.find((d) => d.id === selectedDsId) || null;

  return (
    <div>
      <SectionHeader
        title="ML Model Lab"
        badge="Scikit-learn Pipeline Studio"
        description="Upload CIC-IDS2017 or custom CSV datasets, preprocess without target leakage, train Random Forest / Decision Tree / Logistic Regression, and inspect real test-set metrics."
      />

      {/* Workbench Tabs */}
      <div className="mb-5 flex flex-wrap gap-2">
        {[
          { id: 'evaluation', label: 'Model Evaluation & Registry', icon: FlaskConical },
          { id: 'datasets', label: `Dataset Management (${datasets.length})`, icon: Database },
          { id: 'train', label: 'Train / Retrain Model', icon: Sliders },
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

      {notice && (
        <div className="mb-4 rounded-xl bg-lagoon-soft/90 border border-lagoon/40 px-4 py-2.5 text-xs font-semibold text-[#178271] flex items-center justify-between gap-2">
          <span>{notice}</span>
          <button onClick={() => setNotice('')} className="underline shrink-0">Dismiss</button>
        </div>
      )}

      {error && (
        <div className="mb-4">
          <ErrorState message={error} onRetry={() => setError('')} />
        </div>
      )}

      {/* ============ TAB 1: EVALUATION & REGISTRY ============ */}
      {tab === 'evaluation' && active && (
        <>
          <DemoBanner
            message={
              active.data_source === 'uploaded_dataset'
                ? `Active model metrics were evaluated on the held-out test split of uploaded dataset: ${active.dataset_name}.`
                : `Active model metrics were evaluated on a synthetic sample dataset (${active.dataset_name}). Upload a real CIC-IDS2017 CSV in Dataset Management to train on real traffic.`
            }
          />

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
            <StatCard title="Test Accuracy" value={`${(active.accuracy * 100).toFixed(2)}%`} subtitle={active.model_name} icon={Sparkles} accent="orchid" />
            <StatCard title="Precision" value={`${(active.precision_score * 100).toFixed(2)}%`} subtitle="Predicted attack accuracy" icon={CheckCircle2} accent="lagoon" />
            <StatCard title="Recall" value={`${(active.recall_score * 100).toFixed(2)}%`} subtitle="Actual attack detection rate" icon={FlaskConical} accent="mango" />
            <StatCard title="F1 Score" value={`${(active.f1_score * 100).toFixed(2)}%`} subtitle={`FPR: ${(active.false_positive_rate * 100).toFixed(2)}%`} icon={Layers} accent="coral" />
          </div>

          {prep && (
            <div className="aurora-card p-4 mb-5 flex flex-wrap gap-2 items-center text-[11px]">
              <span className="font-bold text-ink dark:text-white mr-1">Saved Pipeline Steps:</span>
              <span className="px-2.5 py-1 rounded-full bg-orchid-soft text-orchid-deep font-semibold">
                Missing: {prep.missing_strategy}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-lagoon-soft text-[#178271] font-semibold">
                Scaling: {prep.scaling_applied ? 'StandardScaler ON' : 'Not required'}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-mango-soft text-[#9A6B0A] font-semibold">
                Split: {Math.round((1 - prep.test_size) * 100)}/{Math.round(prep.test_size * 100)} Stratified
              </span>
              <span className="px-2.5 py-1 rounded-full bg-jade-soft text-[#267A5B] font-semibold">
                Duplicates Removed: {prep.duplicates_removed}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-coral-soft text-[#C83D24] font-semibold">
                Inf Replaced: {prep.infinite_replaced}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-white/80 dark:bg-white/10 font-semibold">
                {prep.numeric_features} num · {prep.categorical_features} cat features
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 mb-6">
            {/* Binary + Multiclass Confusion Matrix */}
            <div className="lg:col-span-5 aurora-card p-5 space-y-5">
              <div>
                <h2 className="text-base font-bold text-ink dark:text-white mb-1">
                  Binary Confusion Matrix
                </h2>
                <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-3">
                  Held-out test set ({active.version}) — Normal vs Malicious
                </p>
                <div className="grid grid-cols-2 gap-2.5 text-center text-xs">
                  <div className="rounded-xl p-3 bg-lagoon-soft/80 dark:bg-lagoon/15 border border-lagoon/30">
                    <div className="text-[10px] font-bold text-[#178271]">TRUE NEGATIVE</div>
                    <div className="text-2xl font-extrabold text-ink dark:text-white mt-0.5">{cm.tn}</div>
                  </div>
                  <div className="rounded-xl p-3 bg-mango-soft/80 dark:bg-mango/15 border border-mango/40">
                    <div className="text-[10px] font-bold text-[#9A6B0A]">FALSE POSITIVE</div>
                    <div className="text-2xl font-extrabold text-ink dark:text-white mt-0.5">{cm.fp}</div>
                  </div>
                  <div className="rounded-xl p-3 bg-coral-soft/80 dark:bg-coral/15 border border-coral/35">
                    <div className="text-[10px] font-bold text-[#C83D24]">FALSE NEGATIVE</div>
                    <div className="text-2xl font-extrabold text-ink dark:text-white mt-0.5">{cm.fn}</div>
                  </div>
                  <div className="rounded-xl p-3 bg-orchid-soft/80 dark:bg-orchid/20 border border-orchid/35">
                    <div className="text-[10px] font-bold text-orchid-deep">TRUE POSITIVE</div>
                    <div className="text-2xl font-extrabold text-ink dark:text-white mt-0.5">{cm.tp}</div>
                  </div>
                </div>
              </div>

              {multiCm && multiCm.labels?.length > 1 && (
                <div className="pt-4 border-t border-orchid/10">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-ink-muted dark:text-[#b9abc9] mb-2">
                    Multiclass Confusion Matrix (Rows = Actual, Cols = Predicted)
                  </h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-[10px] font-mono text-center border-collapse">
                      <thead>
                        <tr>
                          <th className="p-1 text-left"></th>
                          {multiCm.labels.map((lbl) => (
                            <th key={lbl} className="p-1 font-bold text-ink-muted truncate max-w-[60px]" title={lbl}>
                              {lbl.slice(0, 7)}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {multiCm.matrix.map((row, rIdx) => (
                          <tr key={multiCm.labels[rIdx]}>
                            <td className="p-1 text-left font-bold text-ink dark:text-white whitespace-nowrap pr-2">
                              {multiCm.labels[rIdx]}
                            </td>
                            {row.map((val, cIdx) => {
                              const isDiag = rIdx === cIdx;
                              return (
                                <td
                                  key={cIdx}
                                  className={`p-1.5 rounded border border-white/60 font-bold ${
                                    isDiag
                                      ? val > 0
                                        ? 'bg-lagoon/35 text-ink dark:text-white'
                                        : 'bg-ivory-light text-ink-soft'
                                      : val > 0
                                      ? 'bg-coral/30 text-[#C83D24]'
                                      : 'bg-ivory-light/50 dark:bg-white/5 text-ink-soft'
                                  }`}
                                >
                                  {val}
                                </td>
                              );
                            })}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>

            {/* Feature Importance */}
            <div className="lg:col-span-7 aurora-card p-5">
              <h2 className="text-base font-bold text-ink dark:text-white mb-1">
                Feature Importance Ranking
              </h2>
              <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-4">
                Top contributing network flow features inside {active.model_name}
              </p>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={active.feature_importance || []}
                    layout="vertical"
                    margin={{ top: 5, right: 20, left: 20, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(146,117,245,0.14)" />
                    <XAxis type="number" tick={{ fontSize: 11, fill: '#6C627C' }} />
                    <YAxis dataKey="feature" type="category" width={135} tick={{ fontSize: 10, fill: '#6C627C' }} />
                    <Tooltip contentStyle={{ borderRadius: 12, fontSize: 12 }} />
                    <Bar dataKey="importance" name="Importance" radius={[0, 8, 8, 0]}>
                      {(active.feature_importance || []).map((f, idx) => (
                        <Cell key={f.feature} fill={FEAT_COLORS[idx % FEAT_COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Per-Class Classification Report */}
          {reportRows.length > 0 && (
            <div className="aurora-card overflow-hidden mb-6">
              <div className="px-5 py-4 border-b border-orchid/10">
                <h2 className="text-base font-bold text-ink dark:text-white">
                  Per-Class Classification Report (Test Split)
                </h2>
                <p className="text-xs text-ink-muted dark:text-[#c0b4d1]">
                  Actual Scikit-learn metrics computed per attack category
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-[11px] uppercase tracking-wider text-ink-muted dark:text-[#b9abc9] bg-ivory-light/70 dark:bg-white/5">
                      <th className="px-5 py-3">Class / Category</th>
                      <th className="px-4 py-3 text-right">Precision</th>
                      <th className="px-4 py-3 text-right">Recall</th>
                      <th className="px-4 py-3 text-right">F1-Score</th>
                      <th className="px-5 py-3 text-right">Test Support</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-orchid/10">
                    {reportRows.map((row) => (
                      <tr key={row.class_name} className="hover:bg-ivory-light/50 dark:hover:bg-white/5">
                        <td className="px-5 py-2.5 font-bold text-xs text-ink dark:text-white">{row.class_name}</td>
                        <td className="px-4 py-2.5 text-right font-mono text-xs">{(row.precision * 100).toFixed(2)}%</td>
                        <td className="px-4 py-2.5 text-right font-mono text-xs">{(row.recall * 100).toFixed(2)}%</td>
                        <td className="px-4 py-2.5 text-right font-mono text-xs font-bold text-orchid">{(row.f1_score * 100).toFixed(2)}%</td>
                        <td className="px-5 py-2.5 text-right font-mono text-xs">{row.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Experiment Registry */}
          <div className="aurora-card overflow-hidden">
            <div className="px-5 py-4 border-b border-orchid/10">
              <h2 className="text-base font-bold text-ink dark:text-white">Saved Models &amp; Experiment Registry</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-[11px] uppercase tracking-wider text-ink-muted dark:text-[#b9abc9] bg-ivory-light/70 dark:bg-white/5">
                    <th className="px-5 py-3">Model</th>
                    <th className="px-3 py-3">Data Source</th>
                    <th className="px-3 py-3">Algorithm</th>
                    <th className="px-3 py-3">Accuracy</th>
                    <th className="px-3 py-3">F1</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-orchid/10">
                  {models.map((m) => (
                    <tr key={m.id} className="hover:bg-ivory-light/50 dark:hover:bg-white/5">
                      <td className="px-5 py-3">
                        <div className="font-bold text-xs text-ink dark:text-white">
                          {m.model_name} <span className="font-mono text-orchid">{m.version}</span>
                        </div>
                        <div className="text-[11px] text-ink-muted dark:text-[#b9abc9]">{m.dataset_name}</div>
                      </td>
                      <td className="px-3 py-3">
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          m.data_source === 'uploaded_dataset'
                            ? 'bg-lagoon-soft text-[#178271]'
                            : 'bg-mango-soft text-[#9A6B0A]'
                        }`}>
                          {m.data_source === 'uploaded_dataset' ? 'Uploaded CSV' : 'Sample Data'}
                        </span>
                      </td>
                      <td className="px-3 py-3 text-xs capitalize">{m.algorithm.replace('_', ' ')}</td>
                      <td className="px-3 py-3 font-mono text-xs font-bold">{(m.accuracy * 100).toFixed(2)}%</td>
                      <td className="px-3 py-3 font-mono text-xs">{(m.f1_score * 100).toFixed(2)}%</td>
                      <td className="px-5 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          {m.is_active ? (
                            <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-lagoon-soft text-[#178271] text-[11px] font-bold">
                              <CheckCircle2 className="h-3.5 w-3.5" /> Active
                            </span>
                          ) : (
                            <>
                              <button onClick={() => handleActivate(m.id)} className="aurora-btn-ghost text-[11px] py-1 px-2.5">
                                Load &amp; Activate
                              </button>
                              <button onClick={() => handleDeleteModel(m.id)} className="p-1.5 rounded-lg text-[#D14228] hover:bg-[#FFE6E0]">
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* ============ TAB 2: DATASET MANAGEMENT ============ */}
      {tab === 'datasets' && (
        <div className="space-y-5">
          {/* Upload Bar */}
          <div className="aurora-card p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-4 bg-gradient-to-r from-white/90 via-[#FFF9F2] to-[#DFF8F3]/60 dark:from-[#2b2140] dark:via-[#251d36] dark:to-[#1d3035]">
            <div>
              <h2 className="text-base font-extrabold text-ink dark:text-white flex items-center gap-2">
                <FileSpreadsheet className="h-5 w-5 text-lagoon-deep" />
                Upload Network Traffic Dataset (CSV)
              </h2>
              <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-1">
                Supports CIC-IDS2017 and custom network CSV files with flexible column names (up to 100 MB, chunked scanning).
              </p>
            </div>
            <div className="flex flex-wrap gap-2.5">
              <button onClick={handleGenerateSample} disabled={uploading} className="aurora-btn-ghost text-xs">
                <Sparkles className="h-3.5 w-3.5 text-orchid" />
                Generate Sample CIC-IDS2017 CSV
              </button>
              <label className="aurora-btn-primary text-xs cursor-pointer">
                {uploading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
                {uploading ? 'Processing...' : 'Upload CSV File'}
                <input type="file" accept=".csv" onChange={handleUploadCsv} className="hidden" disabled={uploading} />
              </label>
            </div>
          </div>

          {datasets.length === 0 ? (
            <EmptyState
              title="No datasets uploaded yet"
              message="Upload a CIC-IDS2017 CSV file or click 'Generate Sample CIC-IDS2017 CSV' to test cleaning, column mapping, and model training."
            />
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
              {/* Dataset List */}
              <div className="xl:col-span-4 space-y-2.5">
                {datasets.map((ds) => (
                  <div
                    key={ds.id}
                    onClick={() => inspectDataset(ds.id)}
                    className={`aurora-card p-4 cursor-pointer transition-all ${
                      selectedDsId === ds.id ? 'ring-2 ring-orchid/50' : ''
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-bold text-xs text-ink dark:text-white truncate">
                          {ds.original_filename}
                        </div>
                        <div className="text-[11px] font-mono text-ink-muted dark:text-[#b9abc9] mt-0.5">
                          {ds.row_count.toLocaleString()} rows · {ds.column_count} cols · {(ds.file_size_bytes / 1024).toFixed(1)} KB
                        </div>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteDataset(ds.id);
                        }}
                        className="p-1 rounded-lg text-[#D14228] hover:bg-[#FFE6E0]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <div className="flex flex-wrap gap-1.5 mt-2.5">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                        ds.is_sample ? 'bg-mango-soft text-[#9A6B0A]' : 'bg-lagoon-soft text-[#178271]'
                      }`}>
                        {ds.is_sample ? 'Sample CSV' : 'Uploaded CSV'}
                      </span>
                      {ds.is_cleaned && (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-jade-soft text-[#267A5B]">
                          Cleaned
                        </span>
                      )}
                      {ds.total_missing > 0 && (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-coral-soft text-[#C83D24]">
                          {ds.total_missing} missing
                        </span>
                      )}
                      {ds.duplicate_rows_count > 0 && (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-orchid-soft text-orchid-deep">
                          {ds.duplicate_rows_count} dups
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Inspector */}
              <div className="xl:col-span-8 space-y-5">
                {dsProfile && selectedDs && (
                  <>
                    {/* Quality & Cleaning Card */}
                    <div className="aurora-card p-5 space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <h3 className="text-base font-extrabold text-ink dark:text-white">
                            {selectedDs.original_filename}
                          </h3>
                          <p className="text-xs text-ink-muted dark:text-[#c0b4d1]">
                            Data quality summary &amp; preprocessing controls
                          </p>
                        </div>
                        <div className="flex items-center gap-2">
                          <select
                            className="aurora-input py-1.5 text-xs w-auto"
                            value={cleanStrategy}
                            onChange={(e) => setCleanStrategy(e.target.value)}
                          >
                            <option value="median">Impute Median</option>
                            <option value="mean">Impute Mean</option>
                            <option value="zero">Fill Zero</option>
                            <option value="drop">Drop Missing Rows</option>
                          </select>
                          <button onClick={handleCleanDataset} disabled={cleaning} className="aurora-btn-mint text-xs py-2 px-3">
                            {cleaning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Wand2 className="h-3.5 w-3.5" />}
                            Clean Dataset
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                        <div className="rounded-xl p-3 bg-orchid-soft/60 dark:bg-orchid/15">
                          <div className="text-ink-muted">Missing Values</div>
                          <div className="text-lg font-extrabold text-ink dark:text-white">{dsProfile.total_missing}</div>
                        </div>
                        <div className="rounded-xl p-3 bg-coral-soft/60 dark:bg-coral/15">
                          <div className="text-ink-muted">Infinite Values</div>
                          <div className="text-lg font-extrabold text-ink dark:text-white">{dsProfile.inf_values_count}</div>
                        </div>
                        <div className="rounded-xl p-3 bg-mango-soft/60 dark:bg-mango/15">
                          <div className="text-ink-muted">Duplicate Rows</div>
                          <div className="text-lg font-extrabold text-ink dark:text-white">{dsProfile.duplicate_rows_count}</div>
                        </div>
                        <div className="rounded-xl p-3 bg-lagoon-soft/60 dark:bg-lagoon/15">
                          <div className="text-ink-muted">Normal / Malicious</div>
                          <div className="text-sm font-extrabold text-ink dark:text-white mt-0.5">
                            {dsProfile.normal_count} / {dsProfile.malicious_count}
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Target Column, Feature Selection & Label Mapping */}
                    <div className="aurora-card p-5 space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-sm font-bold text-ink dark:text-white">
                          Column Mapping, Target Label &amp; Attack Categories
                        </h3>
                        <button onClick={handleSaveMapping} disabled={savingConfig} className="aurora-btn-primary text-xs py-1.5 px-3">
                          {savingConfig ? 'Saving...' : 'Save Mapping'}
                        </button>
                      </div>

                      <div className="grid sm:grid-cols-2 gap-3 text-xs">
                        <div>
                          <label className="font-semibold block mb-1">Target Label Column</label>
                          <select
                            className="aurora-input"
                            value={targetColDraft}
                            onChange={(e) => {
                              setTargetColDraft(e.target.value);
                              inspectDataset(selectedDsId, e.target.value);
                            }}
                          >
                            <option value="">-- Select Target Column --</option>
                            {dsProfile.columns.map((c) => (
                              <option key={c} value={c}>{c}</option>
                            ))}
                          </select>
                        </div>
                        <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5 text-[11px]">
                          <div className="font-bold text-ink dark:text-white mb-1">Auto-Detected Metadata Columns</div>
                          <div className="font-mono text-ink-muted dark:text-[#c0b4d1]">
                            IPs: {dsProfile.suggested_mapping?.src_ip || 'none'} / {dsProfile.suggested_mapping?.dst_ip || 'none'} · Proto: {dsProfile.suggested_mapping?.protocol || 'none'}
                          </div>
                        </div>
                      </div>

                      {/* Feature selection pills */}
                      <div>
                        <div className="text-xs font-semibold mb-2">
                          Feature Columns ({selectedFeaturesDraft.length} selected — target excluded automatically to prevent leakage)
                        </div>
                        <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto p-2 rounded-xl bg-ivory-light/60 dark:bg-white/5 border border-orchid/10">
                          {dsProfile.columns
                            .filter((c) => c !== targetColDraft)
                            .map((col) => {
                              const checked = selectedFeaturesDraft.includes(col);
                              return (
                                <button
                                  key={col}
                                  type="button"
                                  onClick={() => toggleFeature(col)}
                                  className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition-all border ${
                                    checked
                                      ? 'bg-orchid/15 text-orchid-deep border-orchid/40 dark:text-[#d8ccff]'
                                      : 'bg-white/70 dark:bg-white/5 text-ink-muted border-transparent'
                                  }`}
                                >
                                  {checked ? '✓ ' : ''}{col}
                                </button>
                              );
                            })}
                        </div>
                      </div>

                      {/* Attack label mapping */}
                      {dsProfile.label_distribution?.length > 0 && (
                        <div>
                          <div className="text-xs font-semibold mb-2">Map Raw Labels → Categories</div>
                          <div className="grid sm:grid-cols-2 gap-2 max-h-48 overflow-y-auto">
                            {dsProfile.label_distribution.map((item) => (
                              <div key={item.label} className="flex items-center justify-between gap-2 p-2 rounded-xl bg-ivory-light/80 dark:bg-white/5 text-xs">
                                <div className="min-w-0">
                                  <div className="font-mono font-bold truncate">{item.label}</div>
                                  <div className="text-[10px] text-ink-muted">{item.count.toLocaleString()} rows</div>
                                </div>
                                <select
                                  className="aurora-input py-1 px-2 text-[11px] w-36"
                                  value={labelMapDraft[item.label] || item.suggested_category}
                                  onChange={(e) =>
                                    setLabelMapDraft((prev) => ({ ...prev, [item.label]: e.target.value }))
                                  }
                                >
                                  {ATTACK_CATEGORIES.map((cat) => (
                                    <option key={cat} value={cat}>{cat}</option>
                                  ))}
                                </select>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Preview Table */}
                    <div className="aurora-card overflow-hidden">
                      <div className="px-5 py-3 border-b border-orchid/10 text-xs font-bold text-ink dark:text-white">
                        Record Preview (first {Math.min(10, dsProfile.preview_rows?.length || 0)} rows)
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-[11px] font-mono">
                          <thead>
                            <tr className="bg-ivory-light/70 dark:bg-white/5 text-left">
                              {dsProfile.columns.slice(0, 9).map((c) => (
                                <th key={c} className="px-3 py-2 whitespace-nowrap font-bold">{c}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-orchid/10">
                            {(dsProfile.preview_rows || []).slice(0, 10).map((row, idx) => (
                              <tr key={idx}>
                                {dsProfile.columns.slice(0, 9).map((c) => (
                                  <td key={c} className="px-3 py-1.5 whitespace-nowrap text-ink-muted dark:text-[#c0b4d1]">
                                    {String(row[c] ?? '').slice(0, 24)}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============ TAB 3: TRAIN / RETRAIN MODEL ============ */}
      {tab === 'train' && (
        <div className="max-w-3xl aurora-card p-6 space-y-5">
          <div>
            <h2 className="text-lg font-extrabold text-ink dark:text-white">
              Train or Retrain Intrusion Detection Pipeline
            </h2>
            <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mt-1">
              Builds a leak-free Scikit-learn Pipeline (imputation, one-hot encoding, optional scaling + estimator), evaluates on a held-out test split, and saves the artifact.
            </p>
          </div>

          <form onSubmit={handleTrain} className="space-y-4 text-xs">
            <div className="grid sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setTrainSource('dataset')}
                className={`p-4 rounded-2xl border text-left transition-all ${
                  trainSource === 'dataset'
                    ? 'border-orchid ring-2 ring-orchid/30 bg-orchid-soft/40'
                    : 'border-orchid/15 bg-white/60 dark:bg-white/5'
                }`}
              >
                <Database className="h-5 w-5 text-orchid mb-1.5" />
                <div className="font-bold text-ink dark:text-white">Train on Uploaded CSV Dataset</div>
                <div className="text-[11px] text-ink-muted mt-0.5">Use CIC-IDS2017 or custom uploaded dataset</div>
              </button>
              <button
                type="button"
                onClick={() => setTrainSource('sample')}
                className={`p-4 rounded-2xl border text-left transition-all ${
                  trainSource === 'sample'
                    ? 'border-lagoon ring-2 ring-lagoon/30 bg-lagoon-soft/40'
                    : 'border-orchid/15 bg-white/60 dark:bg-white/5'
                }`}
              >
                <Sparkles className="h-5 w-5 text-lagoon-deep mb-1.5" />
                <div className="font-bold text-ink dark:text-white">Train on Synthetic Sample Data</div>
                <div className="text-[11px] text-ink-muted mt-0.5">Fast baseline using built-in SDN simulator</div>
              </button>
            </div>

            {trainSource === 'dataset' ? (
              <div>
                <label className="font-semibold block mb-1">Select Dataset</label>
                <select
                  className="aurora-input"
                  value={trainDatasetId}
                  onChange={(e) => {
                    setTrainDatasetId(e.target.value);
                    inspectDataset(Number(e.target.value));
                  }}
                  required
                >
                  <option value="">-- Choose a dataset --</option>
                  {datasets.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.original_filename} ({d.row_count.toLocaleString()} rows) {d.is_sample ? '[Sample]' : ''}
                    </option>
                  ))}
                </select>
                {datasets.length === 0 && (
                  <p className="text-[11px] text-coral-deep mt-1">
                    No datasets found yet — switch to the Dataset Management tab to upload or generate a sample CSV.
                  </p>
                )}
              </div>
            ) : (
              <div>
                <label className="font-semibold block mb-1">Synthetic Sample Size: {sampleSize} flows</label>
                <input
                  type="range"
                  min="400"
                  max="3000"
                  step="200"
                  value={sampleSize}
                  onChange={(e) => setSampleSize(Number(e.target.value))}
                  className="w-full accent-lagoon"
                />
              </div>
            )}

            <div className="grid sm:grid-cols-2 gap-3.5">
              <div>
                <label className="font-semibold block mb-1">ML Algorithm (Random Forest default)</label>
                <select className="aurora-input" value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>
                  <option value="random_forest">Random Forest (Default)</option>
                  <option value="decision_tree">Decision Tree</option>
                  <option value="logistic_regression">Logistic Regression (Auto-Scaled)</option>
                  <option value="extra_trees">Extra Trees</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Model Run Name (optional)</label>
                <input
                  className="aurora-input"
                  value={modelName}
                  onChange={(e) => setModelName(e.target.value)}
                  placeholder="e.g. CIC-IDS2017 RF v2"
                />
              </div>
              <div>
                <label className="font-semibold block mb-1">Test Split Ratio: {Math.round(testSize * 100)}%</label>
                <input
                  type="range"
                  min="0.15"
                  max="0.35"
                  step="0.05"
                  value={testSize}
                  onChange={(e) => setTestSize(Number(e.target.value))}
                  className="w-full accent-orchid"
                />
              </div>
              <div>
                <label className="font-semibold block mb-1">Missing Value Strategy</label>
                <select className="aurora-input" value={missingStrategy} onChange={(e) => setMissingStrategy(e.target.value)}>
                  <option value="median">Median Imputation</option>
                  <option value="mean">Mean Imputation</option>
                  <option value="most_frequent">Most Frequent</option>
                  <option value="drop">Drop Rows with Missing</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-4 pt-1">
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={dropDuplicates} onChange={(e) => setDropDuplicates(e.target.checked)} className="accent-orchid h-4 w-4" />
                Remove duplicates before split
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={handleInfinite} onChange={(e) => setHandleInfinite(e.target.checked)} className="accent-orchid h-4 w-4" />
                Replace ±Inf with NaN &amp; impute
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={binaryOnly} onChange={(e) => setBinaryOnly(e.target.checked)} className="accent-orchid h-4 w-4" />
                Binary only (Normal vs Malicious)
              </label>
            </div>

            <button type="submit" disabled={training} className="aurora-btn-primary w-full py-3">
              {training ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Fitting Pipeline &amp; Evaluating on Test Split...
                </>
              ) : (
                <>
                  <Play className="h-4 w-4" />
                  Start Training &amp; Save Pipeline
                </>
              )}
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
