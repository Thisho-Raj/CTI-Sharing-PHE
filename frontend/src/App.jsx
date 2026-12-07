import { useEffect, useState } from 'react';
import axios from 'axios';
import './App.css';

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';

const SEVERITIES = [
    { id: 'high', label: 'High', icon: '▲' },
    { id: 'medium', label: 'Medium', icon: '◆' },
    { id: 'low', label: 'Low', icon: '●' },
];

// Match the server-side form of an address (see organization/hashing.py)
function canonicalIp(ip) {
    if (!ip.includes(':')) return ip;
    try {
        return new URL(`http://[${ip}]`).hostname.slice(1, -1);
    } catch {
        return ip;
    }
}

async function hashIps(ips, secret) {
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const entries = await Promise.all(ips.map(async (ip) => {
        const digest = await crypto.subtle.sign('HMAC', key, encoder.encode(canonicalIp(ip)));
        const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
        return [hex, ip];
    }));
    return Object.fromEntries(entries);
}

function SeverityBadge({ severity }) {
    const known = SEVERITIES.find((s) => s.id === severity);
    return (
        <span className={`badge badge-${severity}`}>
            <span className="badge-icon" aria-hidden="true">{known?.icon || '?'}</span>
            {known?.label || 'Unknown'}
        </span>
    );
}

function Tile({ label, value, icon, tone }) {
    return (
        <div className="tile">
            <div className="tile-label">
                {icon && <span className={`tone-${tone}`} aria-hidden="true">{icon}</span>}
                {label}
            </div>
            <div className="tile-value">{value.toLocaleString()}</div>
        </div>
    );
}

function App() {
    const [keyInput, setKeyInput] = useState('');
    const [viewerKey, setViewerKey] = useState('');
    const [data, setData] = useState(null);
    const [error, setError] = useState(null);
    const [updatedAt, setUpdatedAt] = useState(null);
    const [secret, setSecret] = useState('');
    const [knownIps, setKnownIps] = useState('');
    const [names, setNames] = useState({});
    const [showLookup, setShowLookup] = useState(false);
    const [query, setQuery] = useState('');
    const [filter, setFilter] = useState('all');
    const [copied, setCopied] = useState(null);

    useEffect(() => {
        if (!viewerKey) return undefined;
        let active = true;
        const fetchData = async () => {
            try {
                const response = await axios.get(`${API_URL}/results`, {
                    headers: { 'X-API-Key': viewerKey },
                    timeout: 10000,
                });
                if (!active) return;
                setData(response.data);
                setUpdatedAt(new Date());
                setError(null);
            } catch (err) {
                if (!active) return;
                if (err.response?.status === 401) {
                    setData(null);
                    setViewerKey('');
                    setError('The viewer key was rejected. Check it and try again.');
                } else {
                    setError('Cannot reach the server. Is it running?');
                }
            }
        };

        fetchData();
        const interval = setInterval(fetchData, 5000);
        return () => {
            active = false;
            clearInterval(interval);
        };
    }, [viewerKey]);

    // IP matching happens only in the browser: the secret is never sent anywhere.
    useEffect(() => {
        let active = true;
        const ips = knownIps.split(/[\s,]+/).filter(Boolean);
        const lookup = secret && ips.length && window.crypto?.subtle
            ? hashIps(ips, secret.trim())
            : Promise.resolve({});
        lookup.then((result) => active && setNames(result));
        return () => {
            active = false;
        };
    }, [secret, knownIps]);

    const connect = (event) => {
        event.preventDefault();
        setError(null);
        setViewerKey(keyInput.trim());
    };

    const disconnect = () => {
        setViewerKey('');
        setKeyInput('');
        setData(null);
        setError(null);
        setSecret('');
        setKnownIps('');
        setShowLookup(false);
    };

    const copy = async (hash) => {
        await navigator.clipboard?.writeText(hash);
        setCopied(hash);
        setTimeout(() => setCopied(null), 1500);
    };

    const rows = data
        ? Object.entries(data.results).map(([hash, count]) => ({
            hash, count, ...data.threats[hash], name: names[hash],
        }))
        : [];
    const maxCount = Math.max(1, ...rows.map((row) => row.count));
    const needle = query.trim().toLowerCase();
    const visible = rows.filter((row) =>
        (filter === 'all' || row.severity === filter) &&
        (!needle || row.hash.includes(needle) || row.name?.toLowerCase().includes(needle)));
    const countOf = (severity) => rows.filter((row) => row.severity === severity).length;
    const identified = rows.filter((row) => row.name).length;

    return (
        <div className="app">
            <header className="topbar">
                <div className="brand">
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Zm-1.2 14-3.5-3.5 1.4-1.4 2.1 2.1 4.5-4.5 1.4 1.4-5.9 5.9Z" />
                    </svg>
                    <div>
                        <h1>CTI Aggregation Dashboard</h1>
                        <p>Privacy-preserving threat intelligence</p>
                    </div>
                </div>
                {data && (
                    <div className="status">
                        <span className={`dot ${error ? 'dot-off' : 'dot-on'}`} aria-hidden="true" />
                        <span>
                            {error ? 'Offline' : 'Live'}
                            {updatedAt && ` · updated ${updatedAt.toLocaleTimeString()}`}
                        </span>
                        <button type="button" className="button" onClick={disconnect}>Disconnect</button>
                    </div>
                )}
            </header>

            <main>
                {error && <div className="notice notice-error" role="alert">{error}{data && ' Showing the last data received.'}</div>}

                {!data && (
                    <form className="card connect" onSubmit={connect}>
                        <h2>Connect to the server</h2>
                        <p className="muted">
                            Enter the viewer key (<code>viewer_api_key</code> in <code>keys/server_secrets.json</code>).
                        </p>
                        <label htmlFor="viewer-key">Viewer API key</label>
                        <input id="viewer-key" type="password" value={keyInput} autoComplete="off"
                            onChange={(e) => setKeyInput(e.target.value)} />
                        <button type="submit" className="button button-primary" disabled={!keyInput.trim()}>
                            {viewerKey && !error ? 'Connecting…' : 'Connect'}
                        </button>
                    </form>
                )}

                {data && (
                    <>
                        <section className="tiles" aria-label="Summary">
                            <Tile label="Indicators" value={rows.length} />
                            {SEVERITIES.map((s) => (
                                <Tile key={s.id} label={`${s.label} severity`} value={countOf(s.id)}
                                    icon={s.icon} tone={s.id} />
                            ))}
                            <Tile label="Total sightings" value={rows.reduce((sum, row) => sum + row.count, 0)} />
                        </section>

                        {data.pending_contributors > 0 && (
                            <div className="notice">
                                <span>
                                    New batch waiting: {data.pending_contributors} of {data.min_contributors} organizations
                                    have contributed.
                                </span>
                                <progress value={data.pending_contributors} max={data.min_contributors} />
                            </div>
                        )}

                        <section className="card">
                            <div className="toolbar">
                                <input type="search" placeholder="Search IP or hash" aria-label="Search IP or hash"
                                    value={query} onChange={(e) => setQuery(e.target.value)} />
                                <div className="segmented" role="group" aria-label="Filter by severity">
                                    {[{ id: 'all', label: 'All' }, ...SEVERITIES].map((s) => (
                                        <button key={s.id} type="button" aria-pressed={filter === s.id}
                                            onClick={() => setFilter(s.id)}>
                                            {s.label}
                                        </button>
                                    ))}
                                </div>
                                <button type="button" className="button" aria-expanded={showLookup}
                                    onClick={() => setShowLookup(!showLookup)}>
                                    Identify IPs{identified > 0 && ` (${identified})`}
                                </button>
                            </div>

                            {showLookup && (
                                <div className="lookup">
                                    <p className="muted">
                                        Matching happens in your browser. Neither field is sent to the server.
                                    </p>
                                    <label htmlFor="secret">Sharing secret</label>
                                    <input id="secret" type="password" value={secret} autoComplete="off"
                                        onChange={(e) => setSecret(e.target.value)} />
                                    <label htmlFor="ips">IP addresses to look for</label>
                                    <textarea id="ips" rows="3" placeholder="One per line, or separated by spaces"
                                        value={knownIps} onChange={(e) => setKnownIps(e.target.value)} />
                                </div>
                            )}

                            <div className="table-wrap">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>Indicator</th>
                                            <th>Severity</th>
                                            <th className="number">Organizations</th>
                                            <th>Total sightings</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {visible.map((row) => (
                                            <tr key={row.hash}>
                                                <td>
                                                    <button type="button" className="indicator" title="Copy full hash"
                                                        onClick={() => copy(row.hash)}>
                                                        {row.name && <strong>{row.name}</strong>}
                                                        <code>{copied === row.hash ? 'Copied' : `${row.hash.slice(0, 16)}…`}</code>
                                                    </button>
                                                </td>
                                                <td><SeverityBadge severity={row.severity} /></td>
                                                <td className="number">{row.organizations || '—'}</td>
                                                <td>
                                                    <div className="meter">
                                                        <div className="meter-track">
                                                            <div className="meter-fill" style={{ width: `${(row.count / maxCount) * 100}%` }} />
                                                        </div>
                                                        <span>{row.count.toLocaleString()}</span>
                                                    </div>
                                                </td>
                                            </tr>
                                        ))}
                                        {visible.length === 0 && (
                                            <tr>
                                                <td colSpan="4" className="empty">
                                                    {rows.length === 0
                                                        ? 'No threat data released yet.'
                                                        : 'No indicators match your search or filter.'}
                                                </td>
                                            </tr>
                                        )}
                                    </tbody>
                                </table>
                            </div>
                        </section>
                    </>
                )}
            </main>
        </div>
    );
}

export default App;
