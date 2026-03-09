import React, { useEffect, useMemo, useState } from 'react';
import './index.css';

const DEFAULT_API_BASE = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8080').replace(/\/+$/, '');
const DEFAULT_API_KEY = import.meta.env.VITE_DEFAULT_API_KEY || '';
const NAV_ITEMS = [
  { key: 'overview', label: 'Overview', subtitle: 'Executive risk posture and alerts' },
  { key: 'inventory', label: 'API Inventory', subtitle: 'All discovered endpoints and actions' },
  { key: 'discovery', label: 'Discovery Scans', subtitle: 'Run scans and review scan history' },
  { key: 'remediation', label: 'Remediation Hub', subtitle: 'Prioritized risky APIs and fixes' },
  { key: 'settings', label: 'Settings', subtitle: 'Backend connection and controls' },
];

const formatTime = (isoString) => {
  const d = isoString ? new Date(isoString) : new Date();
  return d.toLocaleString();
};

const normalizeApiUrl = (value) => {
  const trimmed = value.trim();
  if (!trimmed) throw new Error('API URL cannot be empty');
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  const parsed = new URL(withScheme);
  return parsed.toString().replace(/\/+$/, '');
};

const downloadTextFile = (filename, body) => {
  const blob = new Blob([body], { type: 'text/csv;charset=utf-8;' });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = href;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(href);
};

const Toast = ({ message, type, onClose }) => {
  useEffect(() => {
    const timer = setTimeout(onClose, 3000);
    return () => clearTimeout(timer);
  }, [onClose]);

  return (
    <div className={`toast toast-${type} animate`}>
      {message}
    </div>
  );
};

const RiskHeatmap = ({ inventory }) => (
  <div className="risk-heatmap">
    <h3>Risk Distribution Matrix</h3>
    <div className="heatmap-grid">
      {['Critical', 'High', 'Medium', 'Low'].map((level) => {
        const count = inventory.filter((a) => {
          if (level === 'Critical') return a.score < 30;
          if (level === 'High') return a.score >= 30 && a.score < 60;
          if (level === 'Medium') return a.score >= 60 && a.score < 85;
          return a.score >= 85;
        }).length;
        return (
          <div key={level} className={`heatmap-cell ${level.toLowerCase()}`}>
            <div className="cell-label">{level}</div>
            <div className="cell-value">{count}</div>
          </div>
        );
      })}
    </div>
  </div>
);

const LiveFeed = ({ events, onClear }) => (
  <div className="live-feed">
    <div className="panel-title-row">
      <h3>Security Events Feed</h3>
      <button type="button" className="ghost-btn" onClick={onClear}>Clear Feed</button>
    </div>
    {events.map((ev) => (
      <div key={ev.id} className="feed-item">
        <span className={`event-tag ${ev.type.toLowerCase()}`}>{ev.type}</span>
        <span className="event-msg">{ev.msg}</span>
        <span className="event-time">{ev.time}</span>
      </div>
    ))}
    {events.length === 0 && <div className="empty-state">No events yet. Run a scan to populate feed.</div>}
  </div>
);

const ApiLogsModal = ({ logsState, onClose }) => {
  if (!logsState) return null;

  return (
    <div className="modal-overlay" role="dialog" aria-modal="true">
      <div className="modal-card">
        <div className="panel-title-row">
          <h3>Endpoint Logs: {logsState.path}</h3>
          <button type="button" className="ghost-btn" onClick={onClose}>Close</button>
        </div>
        {logsState.loading && <div className="empty-state">Loading logs...</div>}
        {logsState.error && <div className="empty-state error">{logsState.error}</div>}
        {!logsState.loading && !logsState.error && logsState.logs.length === 0 && (
          <div className="empty-state">No logs found for this endpoint.</div>
        )}
        {!logsState.loading && !logsState.error && logsState.logs.length > 0 && (
          <div className="logs-scroll">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Method</th>
                  <th>Status</th>
                  <th>Latency</th>
                  <th>Source IP</th>
                </tr>
              </thead>
              <tbody>
                {logsState.logs.map((log, idx) => (
                  <tr key={`${log.timestamp}-${idx}`}>
                    <td>{log.timestamp || '-'}</td>
                    <td>{log.method || '-'}</td>
                    <td>{log.status_code || '-'}</td>
                    <td>{log.response_ms ? `${log.response_ms}ms` : '-'}</td>
                    <td>{log.source_ip || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

const App = () => {
  const [activeView, setActiveView] = useState('overview');
  const [inventory, setInventory] = useState([]);
  const [scanHistory, setScanHistory] = useState([]);
  const [scanDetails, setScanDetails] = useState([]);
  const [loadingInventory, setLoadingInventory] = useState(true);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [runningScan, setRunningScan] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [toast, setToast] = useState(null);
  const [logsModal, setLogsModal] = useState(null);
  const [apiBaseUrl, setApiBaseUrl] = useState(() => {
    const saved = localStorage.getItem('aegis_api_base_url');
    return saved || DEFAULT_API_BASE;
  });
  const [apiKey, setApiKey] = useState(() => localStorage.getItem('aegis_api_key') || DEFAULT_API_KEY);
  const [settingsApiUrl, setSettingsApiUrl] = useState(apiBaseUrl);
  const [settingsApiKey, setSettingsApiKey] = useState(apiKey);
  const [authStatus, setAuthStatus] = useState({
    auth_enabled: false,
    role: 'unknown',
    actor: 'unknown',
    authenticated: false,
  });
  const [testingConnection, setTestingConnection] = useState(false);
  const [events, setEvents] = useState([
    {
      id: Date.now(),
      type: 'INFO',
      msg: 'System initialized. Ready for scan.',
      time: formatTime(),
    },
  ]);

  const selectedNav = NAV_ITEMS.find((item) => item.key === activeView) || NAV_ITEMS[0];

  const statusCounts = useMemo(() => ({
    total: inventory.length,
    zombieOrOrphaned: inventory.filter((a) => ['zombie', 'orphaned'].includes(a.status)).length,
    shadow: inventory.filter((a) => a.status === 'shadow').length,
    deprecated: inventory.filter((a) => a.status === 'deprecated').length,
  }), [inventory]);

  const detailByPath = useMemo(
    () => Object.fromEntries(scanDetails.map((d) => [d.path, d])),
    [scanDetails],
  );

  const highRiskApis = useMemo(
    () => inventory.filter((a) => a.score < 60 || ['zombie', 'shadow', 'orphaned'].includes(a.status)),
    [inventory],
  );

  const showToast = (message, type = 'success') => setToast({ message, type });

  const addEvent = (type, msg) => {
    setEvents((prev) => [
      { id: Date.now() + Math.floor(Math.random() * 1000), type, msg, time: formatTime() },
      ...prev,
    ].slice(0, 20));
  };

  const buildAuthHeaders = (apiKeyOverride = null) => {
    const rawKey = apiKeyOverride === null ? apiKey : apiKeyOverride;
    const key = (rawKey || '').trim();
    if (!key) return {};
    return { 'X-API-Key': key };
  };

  const requestJson = async (path, options = {}, baseUrlOverride = null, apiKeyOverride = null) => {
    const base = (baseUrlOverride || apiBaseUrl).replace(/\/+$/, '');
    const response = await fetch(`${base}${path}`, {
      ...options,
      headers: {
        ...buildAuthHeaders(apiKeyOverride),
        ...(options.headers || {}),
      },
    });
    const raw = await response.text();
    let payload = {};
    if (raw) {
      try {
        payload = JSON.parse(raw);
      } catch {
        payload = { message: raw };
      }
    }

    if (!response.ok) {
      throw new Error(payload.detail || payload.message || `Request failed (${response.status})`);
    }
    return payload;
  };

  const fetchInventory = async (showLoader = false) => {
    if (showLoader) setLoadingInventory(true);
    try {
      const data = await requestJson('/inventory');
      setInventory(Array.isArray(data) ? data : []);
    } catch (e) {
      showToast(`Inventory fetch failed: ${e.message}`, 'error');
    } finally {
      if (showLoader) setLoadingInventory(false);
    }
  };

  const fetchScanHistory = async (showLoader = false) => {
    if (showLoader) setLoadingHistory(true);
    try {
      const data = await requestJson('/scan-history');
      setScanHistory(Array.isArray(data) ? data : []);
    } catch {
      setScanHistory([]);
    } finally {
      if (showLoader) setLoadingHistory(false);
    }
  };

  const fetchScanDetails = async () => {
    try {
      const data = await requestJson('/scan-details');
      setScanDetails(Array.isArray(data) ? data : []);
    } catch {
      setScanDetails([]);
    }
  };

  const fetchAuthStatus = async (showError = false) => {
    try {
      const data = await requestJson('/auth/status');
      setAuthStatus({
        auth_enabled: Boolean(data.auth_enabled),
        role: data.role || 'unknown',
        actor: data.actor || 'unknown',
        authenticated: Boolean(data.authenticated),
      });
    } catch (e) {
      setAuthStatus({
        auth_enabled: true,
        role: 'unknown',
        actor: 'unknown',
        authenticated: false,
      });
      if (showError) showToast(`Auth status check failed: ${e.message}`, 'error');
    }
  };

  const refreshAll = async (showLoader = false) => {
    setRefreshing(true);
    try {
      await Promise.all([
        fetchInventory(showLoader),
        fetchScanHistory(showLoader),
        fetchScanDetails(),
        fetchAuthStatus(false),
      ]);
      addEvent('INFO', 'Inventory and scan data refreshed.');
    } finally {
      setRefreshing(false);
    }
  };

  const triggerScan = async () => {
    setRunningScan(true);
    try {
      const data = await requestJson('/scan', { method: 'POST' });
      showToast(data.message || 'Scan completed');
      const parts = data.breakdown
        ? `A:${data.breakdown.active || 0} Z:${data.breakdown.zombie || 0} S:${data.breakdown.shadow || 0} O:${data.breakdown.orphaned || 0}`
        : `${data.count || 0} endpoints`;
      addEvent('DISCOVERY', `Global scan completed (${parts}).`);
      await refreshAll(true);
      setActiveView('discovery');
    } catch (e) {
      showToast(`Scan failed: ${e.message}`, 'error');
      addEvent('ALERT', `Scan failed: ${e.message}`);
    } finally {
      setRunningScan(false);
    }
  };

  const decommissionApi = async (id, path) => {
    const proceed = window.confirm(`Decommission ${path}?`);
    if (!proceed) return;

    try {
      const data = await requestJson(`/decommission/${id}`, { method: 'POST' });
      showToast(data.message || 'Decommissioned');
      addEvent('ALERT', `API ${path} has been decommissioned.`);
      await fetchInventory();
      await fetchScanDetails();
    } catch (e) {
      showToast(`Decommissioning failed: ${e.message}`, 'error');
      addEvent('ALERT', `Decommission failed for ${path}.`);
    }
  };

  const viewLogs = async (path) => {
    setLogsModal({ path, loading: true, error: null, logs: [] });
    try {
      const encodedPath = encodeURIComponent(path);
      const data = await requestJson(`/api-logs?path=${encodedPath}`);
      setLogsModal({ path, loading: false, error: null, logs: data.logs || [] });
    } catch (e) {
      setLogsModal({ path, loading: false, error: e.message, logs: [] });
    }
  };

  const exportInventory = () => {
    const headers = ['id', 'method', 'path', 'status', 'score', 'grade', 'owner', 'discovered_at', 'last_active'];
    const rows = inventory.map((row) => headers.map((h) => JSON.stringify(row[h] ?? '')).join(','));
    const csv = [headers.join(','), ...rows].join('\n');
    downloadTextFile(`aegis_inventory_${new Date().toISOString().slice(0, 10)}.csv`, csv);
    showToast('Inventory exported as CSV');
  };

  const testConnection = async () => {
    setTestingConnection(true);
    try {
      const candidate = normalizeApiUrl(settingsApiUrl);
      const result = await requestJson('/auth/status', {}, candidate, settingsApiKey);
      const role = result.role || 'unknown';
      const authMode = result.auth_enabled ? 'enabled' : 'disabled';
      showToast(`Connection successful (${authMode}, role: ${role})`, 'success');
    } catch (e) {
      showToast(`Connection test failed: ${e.message}`, 'error');
    } finally {
      setTestingConnection(false);
    }
  };

  const saveSettings = async () => {
    try {
      const normalized = normalizeApiUrl(settingsApiUrl);
      const normalizedApiKey = settingsApiKey.trim();
      setApiBaseUrl(normalized);
      setApiKey(normalizedApiKey);
      localStorage.setItem('aegis_api_base_url', normalized);
      if (normalizedApiKey) {
        localStorage.setItem('aegis_api_key', normalizedApiKey);
      } else {
        localStorage.removeItem('aegis_api_key');
      }
      showToast('Settings saved. Refreshing data...');
    } catch (e) {
      showToast(`Invalid API URL: ${e.message}`, 'error');
    }
  };

  const resetSettings = () => {
    setSettingsApiUrl(DEFAULT_API_BASE);
    setSettingsApiKey('');
    setApiBaseUrl(DEFAULT_API_BASE);
    setApiKey('');
    localStorage.setItem('aegis_api_base_url', DEFAULT_API_BASE);
    localStorage.removeItem('aegis_api_key');
    showToast('Reset to default backend URL.');
  };

  useEffect(() => {
    setSettingsApiUrl(apiBaseUrl);
  }, [apiBaseUrl]);

  useEffect(() => {
    setSettingsApiKey(apiKey);
  }, [apiKey]);

  useEffect(() => {
    refreshAll(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apiBaseUrl, apiKey]);

  const renderInventoryTable = (rows) => (
    <div className="inventory-container">
      <table>
        <thead>
          <tr>
            <th>Endpoint</th>
            <th>Status</th>
            <th>Risk Score</th>
            <th>Owner</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((api) => (
            <tr key={api.id}>
              <td className="path-cell">
                <span className="method-tag">{api.method}</span>
                {api.path}
              </td>
              <td><span className={`badge badge-${api.status}`}>{api.status}</span></td>
              <td className="score-cell" style={{ color: api.score > 80 ? '#059669' : api.score > 50 ? '#D97706' : '#DC2626' }}>
                {api.score}%
              </td>
              <td>{api.owner || 'Unknown'}</td>
              <td>
                <div className="inline-actions">
                  <button type="button" className="ghost-btn compact" onClick={() => viewLogs(api.path)}>View Logs</button>
                  {api.status !== 'deprecated' ? (
                    <button type="button" className="decommission-btn" onClick={() => decommissionApi(api.id, api.path)}>Decommission</button>
                  ) : (
                    <span className="muted-label">Decommissioned</span>
                  )}
                </div>
              </td>
            </tr>
          ))}
          {rows.length === 0 && !loadingInventory && (
            <tr>
              <td colSpan="5" style={{ textAlign: 'center', padding: '2rem' }}>
                No endpoints available. Run a scan to begin.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );

  return (
    <div className="app-container">
      {toast && <Toast message={toast.message} type={toast.type} onClose={() => setToast(null)} />}
      <ApiLogsModal logsState={logsModal} onClose={() => setLogsModal(null)} />

      <nav className="sidebar">
        <div className="logo">AEGIS<span>API</span></div>
        {NAV_ITEMS.map((item) => (
          <button
            key={item.key}
            type="button"
            className={`nav-item ${item.key === activeView ? 'active' : ''}`}
            onClick={() => setActiveView(item.key)}
          >
            {item.label}
          </button>
        ))}
      </nav>

      <main className="main-content">
        <header>
          <div className="header-title">
            <h1>Aegis-API Console</h1>
            <p>{selectedNav.subtitle}</p>
          </div>
          <div className="header-actions">
            <button type="button" className="secondary-btn" onClick={() => refreshAll(true)} disabled={refreshing || runningScan}>
              {refreshing ? 'Refreshing...' : 'Refresh Data'}
            </button>
            <button type="button" className="primary-btn" onClick={triggerScan} disabled={runningScan}>
              {runningScan ? 'Scanning...' : 'Trigger Global Scan'}
            </button>
          </div>
        </header>

        {activeView === 'overview' && (
          <>
            <section className="dashboard-top">
              <div className="stats-grid animate">
                <div className="stat-card blue">
                  <div className="stat-label">Total Endpoints</div>
                  <div className="stat-value">{statusCounts.total}</div>
                </div>
                <div className="stat-card orange">
                  <div className="stat-label">Zombie/Orphaned</div>
                  <div className="stat-value">{statusCounts.zombieOrOrphaned}</div>
                </div>
                <div className="stat-card red">
                  <div className="stat-label">Shadow Risk</div>
                  <div className="stat-value">{statusCounts.shadow}</div>
                </div>
                <div className="stat-card purple">
                  <div className="stat-label">Deprecated</div>
                  <div className="stat-value">{statusCounts.deprecated}</div>
                </div>
              </div>
              <RiskHeatmap inventory={inventory} />
            </section>
            <div className="content-grid animate">
              <section>
                <div className="section-header">
                  <h2>Top Risk Endpoints</h2>
                </div>
                {renderInventoryTable(highRiskApis.slice(0, 8))}
              </section>
              <LiveFeed events={events} onClear={() => setEvents([])} />
            </div>
          </>
        )}

        {activeView === 'inventory' && (
          <section className="view-shell animate">
            <div className="panel-title-row">
              <h2>Complete API Inventory</h2>
              <div className="inline-actions">
                <button type="button" className="secondary-btn" onClick={exportInventory} disabled={inventory.length === 0}>Export CSV</button>
                <button type="button" className="secondary-btn" onClick={() => fetchInventory(true)} disabled={loadingInventory}>Refresh Inventory</button>
              </div>
            </div>
            {loadingInventory ? <div className="empty-state">Loading inventory...</div> : renderInventoryTable(inventory)}
          </section>
        )}

        {activeView === 'discovery' && (
          <section className="view-shell animate">
            <div className="panel-title-row">
              <h2>Discovery Scan History</h2>
              <div className="inline-actions">
                <button type="button" className="secondary-btn" onClick={() => fetchScanHistory(true)} disabled={loadingHistory}>Refresh History</button>
                <button type="button" className="primary-btn" onClick={triggerScan} disabled={runningScan}>
                  {runningScan ? 'Scanning...' : 'Run Scan Now'}
                </button>
              </div>
            </div>
            {loadingHistory && <div className="empty-state">Loading scan history...</div>}
            {!loadingHistory && scanHistory.length === 0 && (
              <div className="empty-state">No scan history yet. Run your first scan.</div>
            )}
            {!loadingHistory && scanHistory.length > 0 && (
              <div className="inventory-container">
                <table>
                  <thead>
                    <tr>
                      <th>Scan ID</th>
                      <th>Timestamp</th>
                      <th>Endpoints</th>
                      <th>Breakdown</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanHistory.map((scan) => (
                      <tr key={scan.scan_id}>
                        <td className="path-cell">{scan.scan_id}</td>
                        <td>{formatTime(scan.timestamp)}</td>
                        <td>{scan.count}</td>
                        <td>
                          A:{scan.breakdown?.active ?? 0}
                          {'  '}Z:{scan.breakdown?.zombie ?? 0}
                          {'  '}S:{scan.breakdown?.shadow ?? 0}
                          {'  '}O:{scan.breakdown?.orphaned ?? 0}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {activeView === 'remediation' && (
          <section className="view-shell animate">
            <div className="panel-title-row">
              <h2>Remediation Hub</h2>
              <button type="button" className="secondary-btn" onClick={fetchScanDetails}>Refresh Findings</button>
            </div>
            {highRiskApis.length === 0 && <div className="empty-state">No high-risk endpoints detected right now.</div>}
            {highRiskApis.length > 0 && (
              <div className="inventory-container">
                <table>
                  <thead>
                    <tr>
                      <th>Endpoint</th>
                      <th>Status</th>
                      <th>Risk</th>
                      <th>Evidence</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {highRiskApis.map((api) => {
                      const detail = detailByPath[api.path];
                      return (
                        <tr key={api.id}>
                          <td className="path-cell"><span className="method-tag">{api.method}</span>{api.path}</td>
                          <td><span className={`badge badge-${api.status}`}>{api.status}</span></td>
                          <td className="score-cell">{api.score}% ({api.grade})</td>
                          <td>{detail?.reason || 'No evidence available yet. Run scan-details refresh.'}</td>
                          <td>
                            <div className="inline-actions">
                              <button type="button" className="ghost-btn compact" onClick={() => viewLogs(api.path)}>View Logs</button>
                              {api.status !== 'deprecated' && (
                                <button type="button" className="decommission-btn" onClick={() => decommissionApi(api.id, api.path)}>
                                  Decommission
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {activeView === 'settings' && (
          <section className="view-shell animate">
            <div className="panel-title-row">
              <h2>Connection Settings</h2>
            </div>
            <div className="settings-card">
              <label htmlFor="apiBaseUrl">Backend API Base URL</label>
              <input
                id="apiBaseUrl"
                type="text"
                value={settingsApiUrl}
                onChange={(e) => setSettingsApiUrl(e.target.value)}
                placeholder="http://localhost:8080"
              />
              <label htmlFor="apiKey">API Key (for secured mode)</label>
              <input
                id="apiKey"
                type="password"
                value={settingsApiKey}
                onChange={(e) => setSettingsApiKey(e.target.value)}
                placeholder="Enter X-API-Key value"
              />
              <div className="inline-actions">
                <button type="button" className="secondary-btn" onClick={testConnection} disabled={testingConnection}>
                  {testingConnection ? 'Testing...' : 'Test Connection'}
                </button>
                <button type="button" className="primary-btn" onClick={saveSettings}>Save</button>
                <button type="button" className="ghost-btn" onClick={resetSettings}>Reset Default</button>
              </div>
              <div className="settings-note">Current active backend: <strong>{apiBaseUrl}</strong></div>
              <div className="settings-note">Auth mode: <strong>{authStatus.auth_enabled ? 'Enabled' : 'Disabled (dev mode)'}</strong></div>
              <div className="settings-note">Current role: <strong>{authStatus.role}</strong> | Actor: <strong>{authStatus.actor}</strong></div>
              {authStatus.auth_enabled && !apiKey && (
                <div className="empty-state error">Auth is enabled on backend. Add a valid API key to run scan/decommission actions.</div>
              )}
            </div>
          </section>
        )}
      </main>
    </div>
  );
};

export default App;
