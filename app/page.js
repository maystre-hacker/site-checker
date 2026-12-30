'use client';
import { useEffect, useState } from 'react';

const Row = ({ label, value, tone = 'value' }) => (
  <div className="row"><span>{label}</span><span className={tone}>{value}</span></div>
);

export default function Page() {
  const [url, setUrl] = useState('');
  const [links, setLinks] = useState(true);
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState([]);
  useEffect(() => { try { setHistory(JSON.parse(localStorage.getItem('history')) || []); } catch {} }, []);

  async function check(target = url) {
    if (!target.trim() || busy) return;
    setUrl(target); setBusy(true); setData(null);
    try {
      const res = await fetch('/api/check', { method: 'POST', body: JSON.stringify({ url: target, links }) });
      const json = await res.json();
      setData(json);
      if (!json.error) {
        const next = [target, ...history.filter(h => h !== target)].slice(0, 5);
        setHistory(next);
        try { localStorage.setItem('history', JSON.stringify(next)); } catch {}
      }
    } catch { setData({ error: 'The check failed. Try again.' }); }
    setBusy(false);
  }

  function download() {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    a.download = 'report.json'; a.click();
  }

  const c = data?.cert;
  return (
    <main>
      <h1>Site Checker</h1>
      <p>See if a site is up, its certificate is valid and its links work.</p>
      <div className="search">
        <input value={url} onChange={e => setUrl(e.target.value)} onKeyDown={e => e.key === 'Enter' && check()} placeholder="example.com" aria-label="Website address" inputMode="url" autoCapitalize="none" />
        <button className="main" onClick={() => check()} disabled={busy}>{busy ? 'Checking…' : 'Check'}</button>
      </div>
      <label className="row">Check the first 30 links
        <input type="checkbox" className="switch" checked={links} onChange={e => setLinks(e.target.checked)} />
      </label>
      <div className="chips">{history.map(h => <button key={h} onClick={() => check(h)}>{h}</button>)}</div>

      <div aria-live="polite">
      {data?.error && <div className="group"><div className="row bad">{data.error}</div></div>}
      {data && !data.error && <>
        <h2>Status</h2>
        <div className="group">
          <Row label={data.status < 400 ? 'Site is up' : 'Site returned an error'} value={data.status} tone={data.status < 400 ? 'ok' : 'bad'} />
          <Row label="Response time" value={data.ms + ' ms'} />
          {data.hops.map(h => <Row key={h.url} label={h.url} value={'Redirect ' + h.status} />)}
        </div>
        <h2>Certificate</h2>
        <div className="group">
          {c ? <>
            <Row label="State" value={!c.valid ? 'Invalid' : c.days > 14 ? 'Valid' : 'Expires soon'} tone={c.valid && c.days > 14 ? 'ok' : 'bad'} />
            <Row label="Days left" value={c.days} />
            <Row label="Expires" value={new Date(c.to).toLocaleDateString('en-GB', { dateStyle: 'medium' })} />
            <Row label="Issuer" value={c.issuer} />
            {c.error && <Row label="Problem" value={c.error} tone="bad" />}
          </> : <Row label="This site doesn’t use HTTPS" tone="bad" />}
        </div>
        <h2>Security headers</h2>
        <div className="group">{data.security.map(s => <Row key={s.name} label={s.name} value={s.present ? 'Set' : 'Missing'} tone={s.present ? 'ok' : 'bad'} />)}</div>
        {data.links && <>
          <h2>Links ({data.links.length})</h2>
          <div className="group">
            {data.links.length === 0 && <Row label="No links found on this page" />}
            {data.links.map(l => <Row key={l.href} label={l.href} value={l.status || 'Unreachable'} tone={l.status && l.status < 400 ? 'ok' : 'bad'} />)}
          </div>
        </>}
        <h2><button onClick={download}>Download report</button></h2>
      </>}
      </div>
    </main>
  );
}
