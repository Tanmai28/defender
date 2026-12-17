// Telemetry: what the SOC really receives from the company infrastructure, and whether every sensor is still reporting.
import { useEffect, useState } from 'react'
import { api } from './store.js'

const STATE = { reporting: 'done', silent: 'failed', 'never seen': '' } // colors from the existing status styles
const seconds = (s) => (s === null ? 'never' : s < 2 ? 'just now' : `${s.toLocaleString('en-US')} s ago`)
const COMPONENTS = ['gateway', 'gateway_admin', 'portal', 'records', 'decoys', 'host_sensor', 'shipper', 'soc', 'wazuh']

function useEvery(ms, load, deps) {
  useEffect(() => {
    let current = true
    const run = () => load().then((r) => current && r, () => {})
    run()
    const timer = setInterval(run, ms)
    return () => { current = false; clearInterval(timer) }
  }, deps) // eslint-disable-line react-hooks/exhaustive-deps
}

function Sensors({ overview }) {
  return (
    <section className="card">
      <div className="card-head"><h2>Sensors</h2><span className="note">Silent: no heartbeat for over 45 seconds. Stopped: still alive, but it sent nothing for ten minutes although it always does. Both are blind spots.</span></div>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Sensors">
        <table>
          <thead><tr><th>Sensor</th><th>State</th><th>Last heartbeat</th><th>Last event</th><th>Last 10 minutes</th><th>Usually</th><th>Events</th></tr></thead>
          <tbody>
            {overview.sensors.map((s) => (
              <tr key={s.component}>
                <td>{s.title}</td>
                <td><span className={`status ${STATE[s.state]}`}><i />{s.state}</span>{s.volume?.stopped && <> <span className="chip bad">stopped sending</span></>}</td>
                <td>{seconds(s.last_heartbeat_s)}</td>
                <td>{seconds(s.last_seen_s)}</td>
                <td>{s.volume ? s.volume.last.toLocaleString('en-US') : '–'}</td>
                <td>{s.volume?.typical != null ? s.volume.typical.toLocaleString('en-US') : 'not known yet'}</td>
                <td>{s.events.toLocaleString('en-US')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="note">
        {overview.total.toLocaleString('en-US')} events stored. Last delivery from the shipper: {seconds(overview.last_delivery_s)}.
        {overview.rejected ? ` ${overview.rejected.toLocaleString('en-US')} events were refused as invalid.` : ''}
      </p>
    </section>
  )
}

function Kinds({ overview }) {
  return (
    <section className="card">
      <div className="card-head"><h2>What happened in the last {overview.minutes} minutes</h2></div>
      {overview.kinds.length ? (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Event kinds">
          <table>
            <thead><tr><th>From</th><th>Kind</th><th>Events</th></tr></thead>
            <tbody>{overview.kinds.map((k) => <tr key={k.component + k.kind}><td>{k.component}</td><td>{k.kind}</td><td>{k.count.toLocaleString('en-US')}</td></tr>)}</tbody>
          </table>
        </div>
      ) : <p className="note">Nothing yet.</p>}
    </section>
  )
}

/** The open-source SIEM (Wazuh) as a source of signals. Shows only what the adapter really read; says so when there is no Wazuh. */
function Siem({ siem }) {
  if (!siem) return null
  const levels = ['critical', 'high', 'medium', 'low']
  return (
    <section className="card">
      <div className="card-head"><h2>Open-source SIEM: Wazuh</h2>
        <span className={`status ${siem.exists ? 'done' : ''}`}><i />{siem.exists ? 'Connected' : 'Not connected'}</span></div>
      {siem.exists ? (
        <>
          <p>A Wazuh manager reads the infrastructure's logs and raises alerts with its own rules. The SOC reads its alert file and stores each
            alert of level {siem.min_level} or more as a signal from a second, independent sensor: rules DET-024 to DET-031 turn them into alerts,
            and an attack that both see counts for more.</p>
          <ul className="list">
            <li><b>Alerts taken:</b> {siem.alerts.toLocaleString('en-US')}{siem.skipped ? `, ${siem.skipped.toLocaleString('en-US')} below level ${siem.min_level} or not valid` : ''}</li>
            <li><b>By Wazuh's own rating:</b> {levels.filter((l) => siem.by_severity[l]).map((l) => `${siem.by_severity[l].toLocaleString('en-US')} ${l}`).join(', ') || 'none yet'}</li>
            <li><b>Last alert:</b> {siem.last ? `${siem.last.slice(0, 19).replace('T', ' ')} UTC` : 'none yet'}; the file last changed {siem.file_changed_s ?? '?'} s ago</li>
          </ul>
          {siem.rules.length > 0 && (
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Wazuh rules that fired">
              <table>
                <thead><tr><th>Wazuh rule</th><th>Level</th><th>What it says</th><th>Alerts</th><th>Last (UTC)</th></tr></thead>
                <tbody>{siem.rules.map((r) => <tr key={r.rule}><td>{r.rule}</td><td>{r.level}</td><td>{r.description}</td><td>{r.count.toLocaleString('en-US')}</td><td>{(r.last ?? '').slice(11, 19)}</td></tr>)}</tbody>
              </table>
            </div>
          )}
        </>
      ) : (
        <p>No Wazuh alert file was found, so nothing from a SIEM is shown or counted. Start the manager with the files in
          {' '}<code>infra/wazuh</code> (Docker), or set <code>WAZUH_ALERTS_FILE</code> in <code>.env</code> to an existing manager's <code>alerts.json</code>. The SOC's own sensors
          and rules work without it.</p>
      )}
      <p className="note">Looking for <span className="mono">{siem.file}</span>{siem.running ? '' : '. The reader is not running.'}{siem.errors ? ` ${siem.errors} rounds failed and were tried again.` : ''}</p>
    </section>
  )
}

function Events() {
  const [query, setQuery] = useState('')
  const [component, setComponent] = useState('')
  const [page, setPage] = useState(0)
  const [found, setFound] = useState(null)
  const [error, setError] = useState('')
  useEvery(2000, () => api(`telemetry/events?q=${encodeURIComponent(query)}&component=${component}&page=${page}`)
    .then((r) => { setFound(r); setError('') }, (e) => setError(e.message)), [query, component, page])
  const pages = found ? Math.max(1, Math.ceil(found.total / found.page_size)) : 1
  return (
    <section className="card">
      <div className="card-head"><h2>Events</h2><span className="note">Newest first, refreshed every 2 seconds. Text in events can be written by an attacker.</span></div>
      <div className="controls">
        <label className="option">Search<input value={query} placeholder="An address, a user name or a path" onChange={(e) => { setQuery(e.target.value); setPage(0) }} /></label>
        <label className="option">From
          <select value={component} onChange={(e) => { setComponent(e.target.value); setPage(0) }}>
            <option value="">Everything</option>
            {COMPONENTS.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
      </div>
      {error && <p role="alert">{error}</p>}
      {found && (
        <>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Events">
            <table>
              <thead><tr><th>Time (UTC)</th><th>From</th><th>Kind</th><th>Client</th><th>User</th><th>Path</th><th>Status</th><th>Details</th></tr></thead>
              <tbody>
                {found.events.map((e) => (
                  <tr key={e.id}>
                    <td>{e.time.slice(11, 23)}</td><td>{e.component}</td><td>{e.kind}</td><td>{e.client_address}</td><td>{e.username}</td>
                    <td>{e.path}</td><td>{e.status ?? ''}</td>
                    <td><details><summary>Show</summary><pre>{JSON.stringify(e.data, null, 1)}</pre></details></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="controls">
            <button className="quiet" disabled={!page} onClick={() => setPage(page - 1)}>Newer</button>
            <button className="quiet" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Older</button>
            <span className="note" role="status">{found.total ? `Page ${page + 1} of ${pages}, ${found.total.toLocaleString('en-US')} events` : 'Nothing matches.'}</span>
          </div>
        </>
      )}
    </section>
  )
}

function Watch() {
  const [r, setR] = useState(null)
  useEvery(5000, () => api('readiness').then(setR, () => {}), [])
  if (!r?.enabled) return null
  const f = r.flood
  const changes = r.assets?.changes ?? []
  return (
    <div className="cols">
      <section className="card">
        <div className="card-head"><h2>Alert flood guard</h2><small>{f.flooding ? 'flooding now' : 'calm'}</small></div>
        <div className="flood">
          <span className="clock-track"><i className={f.flooding ? 'bad' : f.per_minute >= f.flood_at / 2 ? 'warn' : 'good'} style={{ width: `${Math.min(100, 100 * f.per_minute / f.flood_at)}%` }} /></span>
          <small>{f.per_minute} alerts in the last minute; {f.flood_at} or more is a flood (DET-106). During one, only critical attacks get an AI case.</small>
        </div>
      </section>
      <section className="card">
        <div className="card-head"><h2>Asset discovery</h2><a className="text-link" href="#/readiness">Readiness</a></div>
        <p className="note">Ports, Portal accounts and sensors, swept every {r.assets?.every_seconds} seconds from the operating system's own list; nothing is sent to any port.</p>
        <p>{Object.entries(r.assets?.counts ?? {}).map(([k, c]) => `${c.total} ${k}s`).join(' · ')}</p>
        {changes.length > 0 && <p className="note">Latest change: {changes[0].name} {changes[0].change} at {changes[0].time.slice(11, 19)} UTC.</p>}
      </section>
    </div>
  )
}

export function Telemetry() {
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  useEvery(3000, () => api('telemetry').then((r) => { setOverview(r); setError('') }, (e) => setError(e.message)), [])
  return (
    <>
      <header className="page-head">
        <h1>Security Observability</h1>
        <p>Real events from the company infrastructure on this computer: the gateway, the Customer Portal, the Records/Payments API, the decoy ports
          and the host sensor. A shipper sends each log to the SOC with a token, and the SOC stores every event once.</p>
      </header>
      {error && <p role="alert">{error}</p>}
      {overview && !overview.enabled && <section className="card"><p>Telemetry is off. Start the SOC with its infrastructure: <code>python run.py</code></p></section>}
      {overview?.enabled && (
        <>
          <Sensors overview={overview} />
          <Watch />
          <Siem siem={overview.siem} />
          <Kinds overview={overview} />
          <Events />
        </>
      )}
    </>
  )
}
