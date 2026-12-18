// The live pulse of the SOC: one small request every second that feeds the strip on every page and the Command Center.
// Everything shown comes from /api/pulse, which reads the SOC's own database. Event content is untrusted and is shown as text only.
import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'

let latest = null
const listeners = new Set()
let timer = null
let asking = false
const poll = () => {
  if (asking || document.hidden) return
  asking = true
  api('pulse').then((p) => { latest = p; listeners.forEach((tell) => tell()) }, () => {}).finally(() => { asking = false })
}
const subscribe = (tell) => {
  listeners.add(tell)
  if (!timer) { poll(); timer = setInterval(poll, 1000) }
  return () => {
    listeners.delete(tell)
    if (!listeners.size) { clearInterval(timer); timer = null }
  }
}
export const usePulse = () => useSyncExternalStore(subscribe, () => latest)

export const LEVELS = { calm: 'Calm', low: 'Low', medium: 'Elevated', high: 'High', critical: 'Critical' }

/** A number that counts up to its new value instead of jumping. */
export function Count({ value }) {
  const [shown, setShown] = useState(value ?? 0)
  const from = useRef(value ?? 0)
  useEffect(() => {
    if (value == null) return undefined
    const start = performance.now()
    const begin = from.current
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches || begin === value) { setShown(value); from.current = value; return undefined }
    let frame
    const step = (now) => {
      const k = Math.max(0, Math.min(1, (now - start) / 600)) // a frame can carry a time from before the effect ran
      setShown(Math.round(begin + (value - begin) * (1 - (1 - k) ** 3)))
      if (k < 1) frame = requestAnimationFrame(step)
      else from.current = value
    }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [value])
  return <>{value == null ? '–' : shown.toLocaleString('en-US')}</>
}

// Practice data on a person's click: the practice customers and attackers start only when this button is pressed (soc_app/practice.py).
export function PracticeSwitch() {
  const p = usePulse()
  const [message, setMessage] = useState('')
  const s = p?.practice
  if (!s?.available) return null
  const send = (what) => {
    if (what === 'start' && !window.confirm('Start the practice data? 20 practice customers and the practice attackers begin sending requests through the gateway, and the SOC defends against them. Their events are practice, not real.')) return
    setMessage(what === 'start' ? 'Starting...' : 'Stopping...')
    api(`practice/${what}`, {}).then(() => setMessage(what === 'start' ? 'Practice data is flowing in.' : 'Practice data stopped. What came in stays; Start from scratch removes it.'), (e) => setMessage(e.message))
  }
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="power" />Practice data</h2>
        <small>{s.running ? `running since ${new Date(s.since * 1000).toLocaleTimeString()}: ${s.parts.join(' and ')}` : 'off: nothing synthetic is generated'}</small></div>
      <p>Off by default: the SOC shows only real data. Turn it on for the practice customers and attackers; turn it off to end them.</p>
      <div className="controls">
        <label className="option"><input type="checkbox" checked={s.running} onChange={(e) => send(e.target.checked ? 'start' : 'stop')} />
          Practice (synthetic) data {s.running ? 'on' : 'off'}</label>
        {message && <small role="status">{message}</small>}
      </div>
    </section>
  )
}

export function ThreatStrip() {
  const p = usePulse()
  if (!p) return <div className="strip" aria-hidden="true" />
  if (!p.enabled) return <div className="strip"><span className="strip-note">The SOC has no infrastructure to watch: start it with <code>python run.py</code></span></div>
  const healthy = p.sensors.filter((s) => s.state === 'reporting').length
  const asks = (p.waiting ?? 0) + (p.checks_waiting ?? 0)
  const v = p.verdicts ?? {}
  const cells = [
    [p.shown_app ? `Events of ${p.shown_app}` : p.real_only ? 'Application events' : 'Events', p.events, ''], ['Per minute', p.last_minute, ''], ['Real attacks', v.real ?? 0, v.real ? 'hot' : ''], ['Not clear', v.unsure ?? 0, ''],
    ['False alarms', v.false_alarm ?? 0, ''], ['Campaigns', p.campaigns?.length, ''], ['Blocked', p.blocked, ''], ['Waiting for you', asks, asks ? 'ask' : ''],
  ]
  return (
    <div className={`strip threat-${p.threat}`} role="status" aria-label="Live status of the SOC">
      <span className="threat"><i />Threat <b>{LEVELS[p.threat]}</b></span>
      {cells.map(([k, value, tone]) => <span key={k} className={`cell ${tone}`}><small>{k}</small><b><Count value={value} /></b></span>)}
      <span className={`cell ${healthy === p.sensors.length ? '' : 'ask'}`}><small>Sensors</small><b>{healthy}/{p.sensors.length}</b></span>
      {p.round && <a href="#/evaluation" className="cell hot"><small>Round running</small><b>{p.round.id}</b></a>}
      <a href="#/response" className={`cell plan ${p.kill_switch ? 'off' : p.plan_approved ? 'on' : 'off'}`}>
        <small>Automatic response</small><b>{p.kill_switch ? 'Stopped by you' : p.plan_approved ? 'Armed' : 'Plan not approved'}</b>
      </a>
    </div>
  )
}
