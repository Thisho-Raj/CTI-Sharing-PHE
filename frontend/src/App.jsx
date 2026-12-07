import { useEffect, useState } from 'react';
import axios from 'axios';
import './App.css';

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';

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

function App() {
    const [keyInput, setKeyInput] = useState('');
    const [viewerKey, setViewerKey] = useState('');
    const [data, setData] = useState(null);
    const [error, setError] = useState(null);
    const [secret, setSecret] = useState('');
    const [knownIps, setKnownIps] = useState('');
    const [names, setNames] = useState({});

    useEffect(() => {
        if (!viewerKey) return undefined;
        let active = true;
        const fetchData = async () => {
            try {
                const response = await axios.get(`${API_URL}/results`, {
                    headers: { 'X-API-Key': viewerKey },
                });
                if (!active) return;
                setData(response.data);
                setError(null);
            } catch (err) {
                if (!active) return;
                if (err.response?.status === 401) {
                    setData(null);
                    setError('The viewer key was rejected.');
                } else {
                    setError('Failed to fetch data from the server. Is the server running?');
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
        setData(null);
        setError(null);
        setViewerKey(keyInput.trim());
    };

    const rows = data ? Object.entries(data.results) : [];

    return (
        <div className="container">
            <header>
                <h1>CTI Aggregation Dashboard</h1>
                <p>Live view of aggregated cyber threat intelligence.</p>
            </header>

            <main>
                <form className="controls" onSubmit={connect}>
                    <label>
                        Viewer API key
                        <input type="password" value={keyInput}
                            onChange={(e) => setKeyInput(e.target.value)} />
                    </label>
                    <button type="submit">Connect</button>
                </form>

                <details className="controls">
                    <summary>Identify known IP addresses (optional)</summary>
                    <label>
                        Sharing secret
                        <input type="password" value={secret}
                            onChange={(e) => setSecret(e.target.value)} />
                    </label>
                    <label>
                        IP addresses to look for
                        <textarea rows="3" value={knownIps}
                            onChange={(e) => setKnownIps(e.target.value)} />
                    </label>
                </details>

                {viewerKey && !data && !error && <div className="loading">Loading...</div>}
                {error && <div className="error-banner">{error}</div>}

                {data && (
                    <div className="results-table">
                        <h2>Aggregated Threat Data</h2>
                        {data.pending_contributors > 0 && (
                            <p>
                                New batch: {data.pending_contributors} of {data.min_contributors} organizations
                                have contributed. Waiting for more before releasing it.
                            </p>
                        )}
                        <table>
                            <thead>
                                <tr>
                                    <th>Indicator of Compromise (IoC)</th>
                                    <th>Total Sightings</th>
                                    <th>Organizations</th>
                                    <th>Severity</th>
                                </tr>
                            </thead>
                            <tbody>
                                {rows.length > 0 ? (
                                    rows.map(([ioc, count]) => (
                                        <tr key={ioc}>
                                            <td title={ioc}>{names[ioc] || `${ioc.slice(0, 16)}…`}</td>
                                            <td>{count}</td>
                                            <td>{data.threats[ioc].organizations || '—'}</td>
                                            <td>
                                                <span className={`severity severity-${data.threats[ioc].severity}`}>
                                                    {data.threats[ioc].severity}
                                                </span>
                                            </td>
                                        </tr>
                                    ))
                                ) : (
                                    <tr>
                                        <td colSpan="4">No threat data released yet.</td>
                                    </tr>
                                )}
                            </tbody>
                        </table>
                    </div>
                )}
            </main>

            <footer>
                <p>Privacy-Preserving CTI Sharing Platform</p>
            </footer>
        </div>
    );
}

export default App;
