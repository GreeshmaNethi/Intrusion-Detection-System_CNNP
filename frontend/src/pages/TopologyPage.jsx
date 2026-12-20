import { useCallback, useEffect, useState } from 'react';
import {
  Cpu,
  Edit3,
  FolderPlus,
  Laptop,
  Link2,
  Plus,
  Router,
  Search,
  Server,
  Trash2,
  Waypoints,
  X,
} from 'lucide-react';
import api, { getApiError } from '../api/client';
import {
  DemoBanner,
  ErrorState,
  LoadingState,
  SectionHeader,
  StatusBadge,
} from '../components/UIPrimitives';

const DEVICE_META = {
  controller: { label: 'SDN Controller', color: '#9275F5', bg: '#EEE9FE', Icon: Cpu },
  router: { label: 'Router', color: '#FF8066', bg: '#FFE6E0', Icon: Router },
  switch: { label: 'Switch', color: '#32CDB5', bg: '#DFF8F3', Icon: Waypoints },
  server: { label: 'Server', color: '#D99B1E', bg: '#FFF5DA', Icon: Server },
  host: { label: 'PC / End Device', color: '#3CA47E', bg: '#E6F9F2', Icon: Laptop },
};

const EMPTY_FORM = {
  name: '',
  device_type: 'host',
  ip_address: '10.0.20.',
  mac_address: '',
  status: 'online',
  location: 'Lab Wing C',
  pos_x: 420,
  pos_y: 350,
  cpu_usage: 20,
  throughput_mbps: 150,
  description: '',
};

export default function TopologyPage() {
  const [topologies, setTopologies] = useState([]);
  const [activeTopo, setActiveTopo] = useState(null);
  const [selectedTopoId, setSelectedTopoId] = useState('');
  const [devices, setDevices] = useState([]);
  const [links, setLinks] = useState([]);
  const [selectedId, setSelectedId] = useState(null);

  // Search & filtering
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');
  const [toast, setToast] = useState('');

  // Device modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);

  // Link modal state
  const [linkModalOpen, setLinkModalOpen] = useState(false);
  const [linkForm, setLinkForm] = useState({
    source_device_id: '',
    target_device_id: '',
    bandwidth_mbps: 1000,
    latency_ms: 1.2,
    status: 'active',
    link_type: 'fiber',
  });

  // New / Save Topology modal
  const [topoModalOpen, setTopoModalOpen] = useState(false);
  const [topoForm, setTopoForm] = useState({ name: '', description: '', clone: true });

  const loadTopology = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = {};
      if (selectedTopoId) params.topology_id = Number(selectedTopoId);
      if (typeFilter !== 'all') params.device_type = typeFilter;
      if (statusFilter !== 'all') params.status_filter = statusFilter;
      if (search.trim()) params.search = search.trim();
      const res = await api.get('/api/topology', { params });
      setDevices(res.data.devices || []);
      setLinks(res.data.links || []);
      setTopologies(res.data.topologies || []);
      setActiveTopo(res.data.active_topology || null);
      if (!selectedTopoId && res.data.active_topology?.id) {
        setSelectedTopoId(String(res.data.active_topology.id));
      }
    } catch (err) {
      setError(getApiError(err, 'Failed to load network topology.'));
    } finally {
      setLoading(false);
    }
  }, [selectedTopoId, typeFilter, statusFilter, search]);

  useEffect(() => {
    loadTopology();
  }, [loadTopology]);

  const selectedDevice = devices.find((d) => d.id === selectedId) || null;
  const deviceById = Object.fromEntries(devices.map((d) => [d.id, d]));

  const handleCreateTopology = async (e) => {
    e.preventDefault();
    try {
      const res = await api.post('/api/topology/topologies', {
        name: topoForm.name.trim(),
        description: topoForm.description.trim(),
        clone_from_topology_id: topoForm.clone && activeTopo ? activeTopo.id : null,
      });
      setTopoModalOpen(false);
      setTopoForm({ name: '', description: '', clone: true });
      setSelectedTopoId(String(res.data.id));
      setSelectedId(null);
      setToast(`Created & saved topology '${res.data.name}'.`);
    } catch (err) {
      setError(getApiError(err, 'Failed to save new topology.'));
    }
  };

  const handleDeleteTopology = async () => {
    if (!activeTopo || activeTopo.is_demo) return;
    try {
      await api.delete(`/api/topology/topologies/${activeTopo.id}`);
      setSelectedTopoId('');
      setSelectedId(null);
      setToast(`Deleted topology '${activeTopo.name}'.`);
    } catch (err) {
      setError(getApiError(err, 'Could not delete topology.'));
    }
  };

  const openAddModal = () => {
    setEditingId(null);
    setForm({
      ...EMPTY_FORM,
      pos_x: Math.round(140 + Math.random() * 640),
      pos_y: Math.round(130 + Math.random() * 340),
    });
    setModalOpen(true);
    setFeedback('');
  };

  const openEditModal = (device) => {
    setEditingId(device.id);
    setForm({
      name: device.name,
      device_type: device.device_type,
      ip_address: device.ip_address,
      mac_address: device.mac_address || '',
      status: device.status,
      location: device.location,
      pos_x: device.pos_x,
      pos_y: device.pos_y,
      cpu_usage: device.cpu_usage,
      throughput_mbps: device.throughput_mbps,
      description: device.description || '',
    });
    setModalOpen(true);
    setFeedback('');
  };

  const handleSaveDevice = async (e) => {
    e.preventDefault();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(form.ip_address.trim())) {
      setFeedback('Please enter a valid IPv4 address (e.g. 10.0.20.115).');
      return;
    }
    setSaving(true);
    setFeedback('');
    try {
      const payload = {
        ...form,
        topology_id: activeTopo?.id || null,
        pos_x: Number(form.pos_x),
        pos_y: Number(form.pos_y),
        cpu_usage: Number(form.cpu_usage),
        throughput_mbps: Number(form.throughput_mbps),
      };
      if (editingId) {
        await api.put(`/api/topology/devices/${editingId}`, payload);
      } else {
        await api.post('/api/topology/devices', payload);
      }
      setModalOpen(false);
      await loadTopology();
    } catch (err) {
      setFeedback(getApiError(err, 'Failed to save simulated device.'));
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteDevice = async (deviceId) => {
    try {
      await api.delete(`/api/topology/devices/${deviceId}`);
      if (selectedId === deviceId) setSelectedId(null);
      await loadTopology();
    } catch (err) {
      setError(getApiError(err, 'Failed to remove device.'));
    }
  };

  const handleCreateLink = async (e) => {
    e.preventDefault();
    try {
      await api.post('/api/topology/links', {
        topology_id: activeTopo?.id || null,
        source_device_id: Number(linkForm.source_device_id),
        target_device_id: Number(linkForm.target_device_id),
        bandwidth_mbps: Number(linkForm.bandwidth_mbps),
        latency_ms: Number(linkForm.latency_ms),
        status: linkForm.status,
        link_type: linkForm.link_type,
      });
      setLinkModalOpen(false);
      await loadTopology();
    } catch (err) {
      setFeedback(getApiError(err, 'Could not add connection.'));
    }
  };

  const statusColor = (st) => {
    if (st === 'online' || st === 'active') return '#32CDB5';
    if (st === 'warning' || st === 'congested') return '#FFD36E';
    if (st === 'quarantined' || st === 'blocked') return '#FF8066';
    return '#948BA2';
  };

  if (loading && !activeTopo && devices.length === 0) {
    return <LoadingState label="Loading simulated network topology..." />;
  }

  return (
    <div>
      <SectionHeader
        title="Network Topology"
        badge="Simulated / Visual Network"
        description="Build, save, search, and filter simulated network topologies containing routers, switches, PCs, and servers."
        actions={
          <>
            <button onClick={() => setTopoModalOpen(true)} className="aurora-btn-ghost text-xs">
              <FolderPlus className="h-3.5 w-3.5 text-orchid" />
              New / Save Topology
            </button>
            <button
              onClick={() => {
                setLinkForm({
                  source_device_id: devices[0]?.id || '',
                  target_device_id: devices[1]?.id || '',
                  bandwidth_mbps: 1000,
                  latency_ms: 1.2,
                  status: 'active',
                  link_type: 'fiber',
                });
                setLinkModalOpen(true);
              }}
              disabled={devices.length < 2}
              className="aurora-btn-ghost text-xs"
            >
              <Link2 className="h-3.5 w-3.5" />
              Add Connection
            </button>
            <button onClick={openAddModal} className="aurora-btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Device
            </button>
          </>
        }
      />

      <DemoBanner message="Simulated / Visual Network: This topology is stored in the database for planning and demonstration and is NOT connected to a live hardware network source." />

      {toast && (
        <div className="mb-4 rounded-xl bg-lagoon-soft/90 border border-lagoon/40 px-4 py-2.5 text-xs font-semibold text-[#178271] flex items-center justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast('')} className="underline ml-3">Dismiss</button>
        </div>
      )}

      {error && <ErrorState message={error} onRetry={loadTopology} />}

      {/* Topology Switcher + Search + Filter Bar */}
      <div className="aurora-card p-4 mb-5 grid grid-cols-1 md:grid-cols-12 gap-3 text-xs items-center">
        <div className="md:col-span-4 flex items-center gap-2">
          <select
            className="aurora-input py-2"
            value={selectedTopoId}
            onChange={(e) => {
              setSelectedTopoId(e.target.value);
              setSelectedId(null);
            }}
          >
            {topologies.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.device_count} devices) {t.is_demo ? '[Demo]' : ''}
              </option>
            ))}
          </select>
          {activeTopo && !activeTopo.is_demo && (
            <button
              onClick={handleDeleteTopology}
              className="p-2 rounded-xl text-[#D14228] hover:bg-coral-soft shrink-0"
              title="Delete saved topology"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          )}
        </div>

        <div className="md:col-span-4 relative">
          <Search className="h-4 w-4 text-ink-soft absolute left-3.5 top-2.5" />
          <input
            className="aurora-input py-2 pl-10"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search device name, IP, or location..."
          />
        </div>

        <div className="md:col-span-2">
          <select className="aurora-input py-2" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
            <option value="all">All Types</option>
            <option value="router">Routers</option>
            <option value="switch">Switches</option>
            <option value="host">PCs / End Devices</option>
            <option value="server">Servers</option>
            <option value="controller">Controllers</option>
          </select>
        </div>

        <div className="md:col-span-2">
          <select className="aurora-input py-2" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="all">All Statuses</option>
            <option value="online">Online</option>
            <option value="warning">Warning</option>
            <option value="quarantined">Quarantined</option>
            <option value="offline">Offline</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* SVG Topology Canvas */}
        <div className="xl:col-span-8 aurora-card p-4 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-2 border-b border-orchid/10 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              {Object.entries(DEVICE_META).map(([key, meta]) => (
                <span key={key} className="inline-flex items-center gap-1.5 font-medium text-ink-muted dark:text-[#c0b4d1]">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: meta.color }} />
                  {meta.label}
                </span>
              ))}
            </div>
            <span className="font-mono text-[11px] text-ink-muted dark:text-[#b9abc9]">
              {devices.length} visible nodes · {links.length} connections
            </span>
          </div>

          <div className="w-full overflow-x-auto">
            <svg
              viewBox="0 0 920 540"
              className="w-full min-w-[660px] h-[470px] rounded-2xl bg-gradient-to-br from-[#FFF9F2] via-white/80 to-[#E6F9F2]/60 dark:from-[#1f182e] dark:via-[#241c35] dark:to-[#1b2930] border border-orchid/10"
            >
              <defs>
                <pattern id="topoGrid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <circle cx="2" cy="2" r="1.2" fill="rgba(146,117,245,0.16)" />
                </pattern>
              </defs>
              <rect width="920" height="540" fill="url(#topoGrid)" />

              {links.map((link) => {
                const src = deviceById[link.source_device_id];
                const dst = deviceById[link.target_device_id];
                if (!src || !dst) return null;
                const stroke = statusColor(link.status);
                const dashed = link.link_type === 'control' || link.status === 'blocked';
                return (
                  <g key={link.id}>
                    <line
                      x1={src.pos_x}
                      y1={src.pos_y}
                      x2={dst.pos_x}
                      y2={dst.pos_y}
                      stroke={stroke}
                      strokeWidth={link.status === 'blocked' ? 3 : 2.2}
                      strokeDasharray={dashed ? '6 5' : undefined}
                      strokeOpacity={0.78}
                    />
                  </g>
                );
              })}

              {devices.map((device) => {
                const meta = DEVICE_META[device.device_type] || DEVICE_META.host;
                const isSelected = device.id === selectedId;
                return (
                  <g
                    key={device.id}
                    transform={`translate(${device.pos_x}, ${device.pos_y})`}
                    className="cursor-pointer"
                    onClick={() => setSelectedId(device.id)}
                  >
                    {isSelected && (
                      <circle r="34" fill="none" stroke={meta.color} strokeWidth="3" strokeOpacity="0.45" />
                    )}
                    <rect
                      x="-26"
                      y="-24"
                      width="52"
                      height="48"
                      rx="14"
                      fill="#FFFFFF"
                      stroke={isSelected ? meta.color : 'rgba(146,117,245,0.28)'}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                    />
                    <circle cx="0" cy="0" r="14" fill={meta.bg} />
                    <text
                      x="0"
                      y="5"
                      textAnchor="middle"
                      fill={meta.color}
                      fontSize="11"
                      fontWeight="800"
                      fontFamily="Plus Jakarta Sans, sans-serif"
                    >
                      {device.device_type === 'controller'
                        ? 'SDN'
                        : device.device_type === 'router'
                        ? 'RTR'
                        : device.device_type === 'switch'
                        ? 'SW'
                        : device.device_type === 'server'
                        ? 'SRV'
                        : 'PC'}
                    </text>
                    <circle cx="19" cy="-17" r="5.5" fill={statusColor(device.status)} stroke="#fff" strokeWidth="1.5" />
                    <text y="38" textAnchor="middle" fill="#2A2338" fontSize="11" fontWeight="700" fontFamily="Plus Jakarta Sans, sans-serif">
                      {device.name}
                    </text>
                    <text y="51" textAnchor="middle" fill="#6C627C" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      {device.ip_address}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Side Inspector Panel */}
        <div className="xl:col-span-4 aurora-card p-5 flex flex-col">
          {selectedDevice ? (
            <>
              <div className="flex items-start justify-between gap-2 pb-4 border-b border-orchid/10">
                <div>
                  <span className="text-[11px] font-bold uppercase tracking-wider text-orchid">
                    {(DEVICE_META[selectedDevice.device_type] || DEVICE_META.host).label}
                  </span>
                  <h3 className="text-lg font-extrabold text-ink dark:text-[#f9f2ec] mt-0.5">
                    {selectedDevice.name}
                  </h3>
                  <div className="mt-1.5"><StatusBadge value={selectedDevice.status} /></div>
                </div>
                <button onClick={() => setSelectedId(null)} className="p-1.5 rounded-lg hover:bg-orchid/10 text-ink-muted">
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="py-4 space-y-3 text-xs flex-1">
                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                    <div className="text-ink-muted">IP Address</div>
                    <div className="font-mono font-bold text-ink dark:text-white mt-0.5">{selectedDevice.ip_address}</div>
                  </div>
                  <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                    <div className="text-ink-muted">MAC Address</div>
                    <div className="font-mono font-semibold text-ink dark:text-white mt-0.5 truncate">{selectedDevice.mac_address || 'N/A'}</div>
                  </div>
                  <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                    <div className="text-ink-muted">CPU Load</div>
                    <div className="font-bold text-ink dark:text-white mt-0.5">{selectedDevice.cpu_usage}%</div>
                  </div>
                  <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                    <div className="text-ink-muted">Throughput</div>
                    <div className="font-bold text-ink dark:text-white mt-0.5">{selectedDevice.throughput_mbps} Mbps</div>
                  </div>
                </div>

                <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                  <div className="text-ink-muted">Location</div>
                  <div className="font-semibold text-ink dark:text-white mt-0.5">{selectedDevice.location}</div>
                </div>

                {selectedDevice.description && (
                  <div className="rounded-xl p-3 bg-ivory-light/80 dark:bg-white/5">
                    <div className="text-ink-muted">Notes</div>
                    <div className="text-ink dark:text-[#e5d9f5] mt-0.5 leading-relaxed">{selectedDevice.description}</div>
                  </div>
                )}
              </div>

              <div className="flex gap-2 pt-3 border-t border-orchid/10">
                <button onClick={() => openEditModal(selectedDevice)} className="aurora-btn-mint text-xs flex-1">
                  <Edit3 className="h-3.5 w-3.5" /> Edit Device
                </button>
                <button onClick={() => handleDeleteDevice(selectedDevice.id)} className="px-3 py-2 rounded-xl text-xs font-semibold bg-[#FFE6E0] text-[#D14228] hover:bg-[#FFD4CA] inline-flex items-center gap-1.5">
                  <Trash2 className="h-3.5 w-3.5" /> Remove
                </button>
              </div>
            </>
          ) : (
            <div className="flex-1 flex flex-col justify-between">
              <div>
                <h3 className="text-base font-bold text-ink dark:text-[#f9f2ec] mb-1">
                  Simulated Devices ({devices.length})
                </h3>
                <p className="text-xs text-ink-muted dark:text-[#c0b4d1] mb-4">
                  Click any node on the canvas or list below to inspect, edit, or delete it.
                </p>
                <div className="space-y-2 max-h-[380px] overflow-y-auto pr-1">
                  {devices.map((d) => {
                    const meta = DEVICE_META[d.device_type] || DEVICE_META.host;
                    const Icon = meta.Icon;
                    return (
                      <button
                        key={d.id}
                        onClick={() => setSelectedId(d.id)}
                        className="w-full text-left rounded-xl p-2.5 border border-orchid/12 hover:border-orchid/40 bg-white/60 dark:bg-white/5 flex items-center justify-between gap-2 transition-all"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div className="h-8 w-8 rounded-lg flex items-center justify-center shrink-0" style={{ backgroundColor: meta.bg, color: meta.color }}>
                            <Icon className="h-4 w-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="text-xs font-bold truncate text-ink dark:text-white">{d.name}</div>
                            <div className="font-mono text-[10px] text-ink-muted">{d.ip_address}</div>
                          </div>
                        </div>
                        <StatusBadge value={d.status} />
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Add / Edit Device Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-lg p-6 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-extrabold text-ink dark:text-white">
                {editingId ? 'Edit Simulated Device' : 'Add Simulated Device'}
              </h3>
              <button onClick={() => setModalOpen(false)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>
            {feedback && <div className="mb-3 rounded-xl bg-coral-soft px-3 py-2 text-xs font-semibold text-[#C83D24]">{feedback}</div>}
            <form onSubmit={handleSaveDevice} className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-xs">
              <div>
                <label className="font-semibold block mb-1">Device Name *</label>
                <input className="aurora-input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. PC-Student-09" required />
              </div>
              <div>
                <label className="font-semibold block mb-1">Device Type</label>
                <select className="aurora-input" value={form.device_type} onChange={(e) => setForm({ ...form, device_type: e.target.value })}>
                  <option value="router">Router</option>
                  <option value="switch">Switch</option>
                  <option value="host">PC / End Device</option>
                  <option value="server">Server</option>
                  <option value="controller">SDN Controller</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">IPv4 Address *</label>
                <input className="aurora-input font-mono" value={form.ip_address} onChange={(e) => setForm({ ...form, ip_address: e.target.value })} required />
              </div>
              <div>
                <label className="font-semibold block mb-1">Status</label>
                <select className="aurora-input" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
                  <option value="online">Online</option>
                  <option value="warning">Warning</option>
                  <option value="quarantined">Quarantined</option>
                  <option value="offline">Offline</option>
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Location</label>
                <input className="aurora-input" value={form.location} onChange={(e) => setForm({ ...form, location: e.target.value })} />
              </div>
              <div>
                <label className="font-semibold block mb-1">MAC Address</label>
                <input className="aurora-input font-mono" value={form.mac_address} onChange={(e) => setForm({ ...form, mac_address: e.target.value })} />
              </div>
              <div>
                <label className="font-semibold block mb-1">Canvas X (20–900)</label>
                <input type="number" className="aurora-input" value={form.pos_x} onChange={(e) => setForm({ ...form, pos_x: e.target.value })} min="40" max="880" />
              </div>
              <div>
                <label className="font-semibold block mb-1">Canvas Y (20–520)</label>
                <input type="number" className="aurora-input" value={form.pos_y} onChange={(e) => setForm({ ...form, pos_y: e.target.value })} min="40" max="480" />
              </div>
              <div className="sm:col-span-2">
                <label className="font-semibold block mb-1">Description</label>
                <input className="aurora-input" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
              </div>
              <div className="sm:col-span-2 flex justify-end gap-2 mt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="aurora-btn-ghost text-xs">Cancel</button>
                <button type="submit" disabled={saving} className="aurora-btn-primary text-xs">{saving ? 'Saving...' : editingId ? 'Save Changes' : 'Add Device'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Link Modal */}
      {linkModalOpen && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-md p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-extrabold text-ink dark:text-white">Connect Simulated Devices</h3>
              <button onClick={() => setLinkModalOpen(false)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>
            <form onSubmit={handleCreateLink} className="space-y-3.5 text-xs">
              <div>
                <label className="font-semibold block mb-1">Source Device</label>
                <select className="aurora-input" value={linkForm.source_device_id} onChange={(e) => setLinkForm({ ...linkForm, source_device_id: e.target.value })}>
                  {devices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>)}
                </select>
              </div>
              <div>
                <label className="font-semibold block mb-1">Target Device</label>
                <select className="aurora-input" value={linkForm.target_device_id} onChange={(e) => setLinkForm({ ...linkForm, target_device_id: e.target.value })}>
                  {devices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>)}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="font-semibold block mb-1">Bandwidth (Mbps)</label>
                  <input type="number" className="aurora-input" value={linkForm.bandwidth_mbps} onChange={(e) => setLinkForm({ ...linkForm, bandwidth_mbps: e.target.value })} />
                </div>
                <div>
                  <label className="font-semibold block mb-1">Link Status</label>
                  <select className="aurora-input" value={linkForm.status} onChange={(e) => setLinkForm({ ...linkForm, status: e.target.value })}>
                    <option value="active">Active</option>
                    <option value="congested">Congested</option>
                    <option value="blocked">Blocked</option>
                  </select>
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setLinkModalOpen(false)} className="aurora-btn-ghost text-xs">Cancel</button>
                <button type="submit" className="aurora-btn-primary text-xs">Create Connection</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create & Save Topology Modal */}
      {topoModalOpen && (
        <div className="fixed inset-0 z-50 bg-ink/40 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="aurora-card w-full max-w-md p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-extrabold text-ink dark:text-white">Create &amp; Save Topology</h3>
              <button onClick={() => setTopoModalOpen(false)} className="p-1.5 rounded-lg hover:bg-orchid/10"><X className="h-4 w-4" /></button>
            </div>
            <form onSubmit={handleCreateTopology} className="space-y-3.5 text-xs">
              <div>
                <label className="font-semibold block mb-1">Topology Name *</label>
                <input
                  className="aurora-input"
                  value={topoForm.name}
                  onChange={(e) => setTopoForm({ ...topoForm, name: e.target.value })}
                  placeholder="e.g. Packet Tracer Campus Lab v2"
                  required
                />
              </div>
              <div>
                <label className="font-semibold block mb-1">Description</label>
                <textarea
                  rows={2}
                  className="aurora-input"
                  value={topoForm.description}
                  onChange={(e) => setTopoForm({ ...topoForm, description: e.target.value })}
                  placeholder="Notes about subnets or router interfaces"
                />
              </div>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={topoForm.clone}
                  onChange={(e) => setTopoForm({ ...topoForm, clone: e.target.checked })}
                  className="accent-orchid h-4 w-4"
                />
                <span>Clone devices &amp; links from current topology</span>
              </label>
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setTopoModalOpen(false)} className="aurora-btn-ghost text-xs">Cancel</button>
                <button type="submit" className="aurora-btn-primary text-xs">Save Topology</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
