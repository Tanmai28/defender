// The live pulse of the real SOC: a threat strip on every page, and the command center on the Overview.
// Everything shown comes from /api/pulse, which reads the SOC's own database. Event content is untrusted and is shown as text only.
import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'

let latest = null
const listeners = new Set()
let timer = null
const poll = () => api('pulse').then((p) => { latest = p; listeners.forEach((tell) => tell()) }, () => {})
const subscribe = (tell) => {
  listeners.add(tell)
  if (!timer) { poll(); timer = setInterval(poll, 2000) }
  return () => {
    listeners.delete(tell)
    if (!listeners.size) { clearInterval(timer); timer = null }
  }
}
export const usePulse = () => useSyncExternalStore(subscribe, () => latest)

const LEVELS = { calm: 'Calm', low: 'Low', medium: 'Elevated', high: 'High', critical: 'Critical' }
const clock = (t) => (t ? t.slice(11, 19) : '')

/** A number that counts up to its new value instead of jumping. */
function Count({ value }) {
  const [shown, setShown] = useState(value ?? 0)
  const from = useRef(value ?? 0)
  useEffect(() => {
    if (value == null) return
    const start = performance.now()
    const begin = from.current
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches || begin === value) { setShown(value); from.current = value; return }
    let frame
    const step = (now) => {
      const k = Math.min(1, (now - start) / 600)
      setShown(Math.round(begin + (value - begin) * (1 - (1 - k) ** 3)))
      if (k < 1) frame = requestAnimationFrame(step)
      else from.current = value
    }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [value])
  return <>{value == null ? '–' : shown.toLocaleString('en-US')}</>
}

export function ThreatStrip() {
  const p = usePulse()
  if (!p) return <div className="strip" aria-hidden="true" />
  if (!p.enabled) return <div className="strip"><span className="strip-note">Real SOC off: start it with <code>python run.py</code></span></div>
  const healthy = p.sensors.filter((s) => s.state === 'reporting').length
  const cells = [
    ['Events', p.events], ['Per minute', p.last_minute], ['Alerts', p.alerts], ['Active campaigns', p.campaigns?.length],
    ['Blocked', p.blocked], ['Waiting for you', p.waiting],
  ]
  return (
    <div className={`strip threat-${p.threat}`} role="status" aria-label="Live status of the real SOC">
      <span className="threat"><i />Threat <b>{LEVELS[p.threat]}</b></span>
      {cells.map(([k, v]) => <span key={k} className={`cell${k === 'Waiting for you' && v ? ' ask' : ''}`}><small>{k}</small><b><Count value={v} /></b></span>)}
      <span className={`cell ${healthy === p.sensors.length ? '' : 'ask'}`}><small>Sensors</small><b>{healthy}/{p.sensors.length}</b></span>
      <span className={`cell plan ${p.plan_approved ? 'on' : 'off'}`}><small>Response plan</small><b>{p.plan_approved ? 'Armed' : 'Not approved'}</b></span>
    </div>
  )
}

/** A dot per recent alert, placed by its id so it stays put between updates. */
const spot = (id) => {
  let h = 0
  for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0
  const angle = (h % 360) * Math.PI / 180
  const r = 22 + (h >> 9) % 62
  return { x: 100 + r * Math.cos(angle), y: 100 + r * Math.sin(angle) }
}

function Radar({ alerts }) {
  return (
    <div className="radar" aria-hidden="true">
      <svg viewBox="0 0 200 200">
        {[30, 60, 90].map((r) => <circle key={r} cx="100" cy="100" r={r} className="ring" />)}
        <path d="M100 10V190M10 100H190" className="ring" />
        {alerts.map((a) => { const { x, y } = spot(a.id); return <circle key={a.id} cx={x} cy={y} r="4.5" className={`blip ${a.severity}`} /> })}
      </svg>
      <div className="sweep" />
    </div>
  )
}

function Stream({ events }) {
  const seen = useRef(new Set())
  const fresh = events.filter((e) => !seen.current.has(e.id)).map((e) => e.id)
  useEffect(() => { events.forEach((e) => seen.current.add(e.id)) })
  return (
    <ol className="stream" aria-label="Latest events">
      {events.map((e) => (
        <li key={e.id} className={`${fresh.includes(e.id) && seen.current.size ? 'fresh' : ''} ${e.status >= 400 ? 'denied' : ''}`}>
          <time>{clock(e.time)}</time><span className="src">{e.component}</span><span className="kind">{e.kind}</span>
          <span className="who">{e.client_address}{e.username ? ` · ${e.username}` : ''}</span>
          <span className="path">{e.path}</span><span className="code">{e.status ?? ''}</span>
        </li>
      ))}
    </ol>
  )
}

export function Command() {
  const p = usePulse()
  if (!p) return <section className="card command"><p role="status">Connecting to the SOC...</p></section>
  if (!p.enabled) return null
  return (
    <section className="command">
      <div className="card radar-card">
        <div className="card-head"><h2><Icon name="detect" />Threat radar</h2><small>one dot per recent alert</small></div>
        <Radar alerts={p.latest_alerts ?? []} />
        <ul className="radar-legend">
          {(p.campaigns ?? []).map((c) => (
            <li key={c.id}><a href="#/detection" className={`sev ${c.severity}`}>{c.id}</a> <small>{c.stages.join(' › ')}</small></li>
          ))}
          {!p.campaigns?.length && <li><small>No active campaign.</small></li>}
        </ul>
      </div>
      <div className="card stream-card">
        <div className="card-head"><h2><Icon name="monitor" />Live event stream</h2><small>from the gateway, the applications and the sensors</small></div>
        <Stream events={p.recent ?? []} />
      </div>
      <div className="card">
        <div className="card-head"><h2><Icon name="bell" />Latest alerts</h2><a className="text-link" href="#/detection">Detection</a></div>
        <ol className="mini">
          {(p.latest_alerts ?? []).map((a) => <li key={a.id} className={`sev-line ${a.severity}`}><b>{a.name}</b><small>{a.id} · {a.rule} · {clock(a.last_time)}</small></li>)}
          {!p.latest_alerts?.length && <li><small>None yet.</small></li>}
        </ol>
      </div>
      <div className="card">
        <div className="card-head"><h2><Icon name="protect" />Defense actions</h2><a className="text-link" href="#/response">Response</a></div>
        <ol className="mini">
          {(p.actions ?? []).map((a) => (
            <li key={a.number} className={`act ${a.outcome}`}><b>{a.action} <span className="mono">{a.target}</span></b>
              <small>{clock(a.time)} · {a.actor} · {a.outcome}{a.approved_by && a.outcome === 'done' ? ` (approved by ${a.approved_by})` : ''}</small></li>
          ))}
          {!p.actions?.length && <li><small>No action yet.</small></li>}
        </ol>
      </div>
    </section>
  )
}
