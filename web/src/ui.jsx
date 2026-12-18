// Pieces every page shares: live loading, small formatters, status chips, and the charts.
// Everything shown comes from the SOC's own API. Text from events is untrusted and is only ever shown as text.
import { useEffect, useRef, useState } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'

/** Load `path` now and every `ms`. Returns [data, error, reload]. */
export function useLive(path, ms = 3000, deps = []) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const load = useRef(() => {})
  useEffect(() => {
    let current = true
    let busy = false  // a page polled every second never piles up questions: the next waits for the answer to the last
    load.current = () => {
      busy = true
      return api(path).then((r) => { if (current) { setData(r); setError('') } }, (e) => current && setError(e.message)).finally(() => { busy = false })
    }
    load.current()
    const timer = setInterval(() => { if (!busy && !document.hidden) load.current() }, ms)
    return () => { current = false; clearInterval(timer) }
  }, [path, ms, ...deps]) // eslint-disable-line react-hooks/exhaustive-deps
  return [data, error, () => load.current()]
}

export const clock = (t) => (t ? String(t).slice(11, 19) : '')
export const day = (t) => (t ? `${String(t).slice(5, 10)} ${String(t).slice(11, 16)}` : '')
export const num = (n) => (n == null ? '–' : Number(n).toLocaleString('en-US'))
export const pct = (n, digits = 0) => (n == null ? '–' : `${Number(n).toFixed(digits)}%`)
export function span(seconds) {
  if (seconds == null) return '–'
  const s = Math.abs(seconds)
  if (s < 1) return `${Math.round(s * 1000)} ms`
  if (s < 90) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`
  if (s < 5400) return `${Math.round(s / 60)} min`
  return `${(s / 3600).toFixed(1)} h`
}
export const words = (s) => String(s ?? '').replace(/_/g, ' ')

export const Off = ({ what }) => (
  <section className="card"><p>{what} needs the infrastructure. Start the SOC with: <code>python run.py</code></p></section>
)
export const Empty = ({ children }) => <p className="note empty">{children}</p>

export const Sev = ({ value }) => <span className={`chip sev-${value}`}>{value}</span>
const VERDICT = { real: ['Real attack', 'bad', 'attack'], unsure: ['Not clear yet', 'warn', 'detect'], false_alarm: ['False alarm', 'good', 'check'] }
export const Verdict = ({ value, score }) => {
  const [label, tone, icon] = VERDICT[value] ?? ['Not judged', '', 'detect']
  return <span className={`chip verdict ${tone}`}><Icon name={icon} size={13} />{label}{score != null && <b>{score}</b>}</span>
}
export const Dot = ({ state }) => <span className={`dot ${state}`} aria-hidden="true" />

/** A row of headline figures. `items` is [[label, value, note, tone]]. */
export const Stats = ({ items }) => (
  <dl className="stats">
    {items.filter(Boolean).map(([label, value, note, tone]) => (
      <div key={label} className={tone ?? ''}><dt>{label}</dt><dd>{value}</dd>{note && <small>{note}</small>}</div>
    ))}
  </dl>
)

/** Horizontal bars for magnitudes: one hue, the value written beside each bar. `rows` is [{label, value, note, tone}]. */
export function Rows({ rows, max, unit = '', format = num }) {
  const top = max ?? Math.max(1, ...rows.map((r) => r.value))
  return (
    <ul className="rows">
      {rows.map((r) => (
        <li key={r.label} title={r.note}>
          <span className="rows-label">{r.label}{r.sub && <small>{r.sub}</small>}</span>
          <span className="rows-track"><i className={r.tone ?? ''} style={{ width: `${Math.max(r.value ? 1.5 : 0, 100 * r.value / top)}%` }} /></span>
          <b>{format(r.value)}{unit}</b>
        </li>
      ))}
    </ul>
  )
}

/** The drawn width of a chart in pixels, so that text in it is never stretched. */
function useWidth() {
  const ref = useRef(null)
  const [width, setWidth] = useState(640)
  useEffect(() => {
    if (!ref.current) return undefined
    const see = new ResizeObserver(([e]) => setWidth(Math.max(280, Math.round(e.contentRect.width))))
    see.observe(ref.current)
    return () => see.disconnect()
  }, [])
  return [ref, width]
}

/** Change over time, one series: a 2px line over a faint area, with a crosshair that names the value under the pointer. */
export function Line({ points, label, height = 130 }) {
  const [at, setAt] = useState(null)
  const [box, w] = useWidth()
  const h = height
  const pad = { l: 40, r: 10, t: 10, b: 20 }
  const top = Math.max(1, ...points.map((p) => p.value))
  const gap = (w - pad.l - pad.r) / Math.max(1, points.length - 1)
  const x = (i) => pad.l + i * gap
  const y = (v) => h - pad.b - v * (h - pad.t - pad.b) / top
  const path = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`).join('')
  const move = (e) => {
    const r = box.current.getBoundingClientRect()
    setAt(Math.max(0, Math.min(points.length - 1, Math.round((e.clientX - r.left - pad.l) / gap))))
  }
  const shown = at != null && points[at]
  return (
    <div className="chart" ref={box} onMouseMove={points.length ? move : undefined} onMouseLeave={() => setAt(null)}>
      {points.length ? (
        <svg viewBox={`0 0 ${w} ${h}`} width={w} height={h} role="img" aria-label={label}>
          {[0, 0.5, 1].map((k) => <line key={k} x1={pad.l} x2={w - pad.r} y1={y(top * k)} y2={y(top * k)} className="grid" />)}
          {[0, 0.5, 1].map((k) => <text key={k} x={pad.l - 6} y={y(top * k) + 4} textAnchor="end">{num(Math.round(top * k))}</text>)}
          <path d={`${path}L${x(points.length - 1)} ${h - pad.b}L${x(0)} ${h - pad.b}Z`} className="viz-area" />
          <path d={path} className="viz-line" />
          {shown && <line x1={x(at)} x2={x(at)} y1={pad.t} y2={h - pad.b} className="cross" />}
          {shown && <circle cx={x(at)} cy={y(points[at].value)} r="4" className="viz-dot" />}
          <text x={pad.l} y={h - 4}>{points[0].time}</text><text x={w - pad.r} y={h - 4} textAnchor="end">{points.at(-1).time}</text>
        </svg>
      ) : <Empty>No data yet.</Empty>}
      {shown && <div className="tooltip" style={{ left: Math.min(w - 150, x(at) + 10), top: 6 }}><b>{points[at].time}</b><span>{label}: {num(points[at].value)}</span></div>}
    </div>
  )
}

/** Change over time, a few parts of a whole: stacked columns with a 2px gap between parts, a legend, and the values on hover.
 *  `series` is [{key, label, slot}] in a fixed order; `rows` is [{time, [key]: n}]. */
export function Columns({ rows, series, label, height = 180 }) {
  const [at, setAt] = useState(null)
  const [box, w] = useWidth()
  const h = height
  const pad = { l: 44, r: 8, t: 8, b: 22 }
  const top = Math.max(1, ...rows.map((r) => series.reduce((sum, s) => sum + (r[s.key] ?? 0), 0)))
  const step = (w - pad.l - pad.r) / Math.max(1, rows.length)
  const bar = Math.max(2, Math.min(22, step - 2))
  const scale = (v) => v * (h - pad.t - pad.b) / top
  const every = Math.max(1, Math.ceil(rows.length * 52 / (w - pad.l - pad.r)))
  return (
    <div className="chart" ref={box}>
      <div className="legend">{series.map((s) => <span key={s.key}><i className={`viz-fill-${s.slot}`} />{s.label}</span>)}</div>
      <svg viewBox={`0 0 ${w} ${h}`} width={w} height={h} role="img" aria-label={label} onMouseLeave={() => setAt(null)}>
        {[0, 0.5, 1].map((k) => <line key={k} x1={pad.l} x2={w - pad.r} y1={h - pad.b - scale(top * k)} y2={h - pad.b - scale(top * k)} className="grid" />)}
        {[0, 0.5, 1].map((k) => <text key={k} x={pad.l - 6} y={h - pad.b - scale(top * k) + 4} textAnchor="end">{num(Math.round(top * k))}</text>)}
        {rows.map((r, i) => {
          let base = h - pad.b
          const x = pad.l + i * step + (step - bar) / 2
          return (
            <g key={r.minute ?? i} onMouseEnter={() => setAt(i)}>
              <rect x={pad.l + i * step} y={pad.t} width={step} height={h - pad.t - pad.b} className={`viz-hit${at === i ? ' on' : ''}`} />
              {series.map((s) => {
                const size = scale(r[s.key] ?? 0)
                if (!size) return null
                base -= size
                return <rect key={s.key} x={x} y={base} width={bar} height={Math.max(1, size - 2)} rx="1.5" className={`viz-fill-${s.slot}`} />
              })}
              {i % every === 0 && <text x={x + bar / 2} y={h - 6} textAnchor="middle">{r.time}</text>}
            </g>
          )
        })}
      </svg>
      {at != null && rows[at] && (
        <div className="tooltip" style={{ left: Math.min(w - 230, pad.l + at * step + step + 6), top: 34 }}>
          <b>{rows[at].time} UTC</b>
          {series.map((s) => <span key={s.key}><i className={`viz-fill-${s.slot}`} />{s.label}: {num(rows[at][s.key] ?? 0)}</span>)}
        </div>
      )}
    </div>
  )
}

/** A score from 0 to 100 as a thin meter. The number is always written beside it. */
export const Meter = ({ value, tone }) => (
  <span className="meter" title={`${value} of 100`}>
    <span><i className={tone ?? (value >= 70 ? 'bad' : value >= 36 ? 'warn' : 'good')} style={{ width: `${Math.max(2, Math.min(100, value))}%` }} /></span><b>{value}</b>
  </span>
)

/** One call to the API from a button: asks first when `question` is given, then tells the person what happened. */
export function useAct(reload) {
  const [message, setMessage] = useState('')
  const act = (path, body, question, done) => {
    if (question && !window.confirm(question)) return
    api(path, body).then((r) => { setMessage(typeof done === 'function' ? done(r) : done ?? 'Done.'); reload?.() }, (e) => setMessage(e.message))
  }
  return [message, act, setMessage]
}

/** Ask the SOC for a file and let the browser save it. A refusal is shown as a message, not saved as a file. */
export async function save(path, tell) {
  try {
    const reply = await fetch(`/api/${path}`, { credentials: 'same-origin' })
    if (!reply.ok) {
      const refused = await reply.json().catch(() => ({}))
      return tell(refused.error ?? `The SOC answered ${reply.status}.`)
    }
    const name = /filename="([^"]+)"/.exec(reply.headers.get('Content-Disposition') ?? '')?.[1] ?? 'download'
    const link = Object.assign(document.createElement('a'), { href: `/api/${path}`, download: name })
    document.body.append(link)
    link.click()
    link.remove()
    tell(`Saved ${name}.`)
  } catch (e) {
    tell(e.message)
  }
}

/** Whole minutes joined into at most `most` columns, so a long window stays readable. Sums every numeric field. */
export function bucket(rows, most = 90) {
  const size = Math.max(1, Math.ceil(rows.length / most))
  if (size === 1) return rows
  const out = []
  for (let i = 0; i < rows.length; i += size) {
    const part = rows.slice(i, i + size)
    const sum = { ...part[0] }
    for (const k of Object.keys(sum)) if (typeof sum[k] === 'number' && k !== 'minute') sum[k] = part.reduce((n, r) => n + (r[k] ?? 0), 0)
    out.push(sum)
  }
  return out
}

// --- A run of agents, as the Cases and Agents pages follow it ---

export function visits(events) {
  const list = []
  for (const e of events) {
    if (e.type === 'agent') list.push({ ...e, work: [] })
    else if (e.type === 'report' && list.length) list.at(-1).report = e
    else if (e.type === 'assign' && list.length) list.at(-1).assign = e
    else if (['step', 'specialist', 'tool', 'note', 'answer'].includes(e.type) && list.length) list.at(-1).work.push(e)
  }
  return list
}

export const Tool = ({ e }) => (
  <details className={`tool ${e.error || e.failed_check ? 'bad' : e.changes ? 'acts' : ''}`}>
    <summary><code>{e.tool}</code> {e.args[0]}{e.failed_check && ' (check failed)'}{e.changes && ' (changes a system)'}</summary>
    <pre>{e.result}</pre>
  </details>
)

export function Result({ run }) {
  const result = run.events.find((e) => e.type === 'result')
  const error = run.error ?? run.events.find((e) => e.type === 'error')?.text
  if (error) return <section className="card error" role="alert"><h3>This run failed</h3><p>{error}</p></section>
  if (!result) return null
  return (
    <section className="card result">
      <small className="source">Written by {result.source}</small>
      <h2>{result.headline}</h2>
      <div className="metrics">{Object.entries(result.figures).map(([label, value]) => <div key={label}><small>{label}</small><b className={value.length > 18 ? 'long' : undefined}>{value}</b></div>)}</div>
      <p className="advice">{result.advice}</p>
      {result.next_steps?.length > 0 && <ul>{result.next_steps.map((s) => <li key={s}>{s}</li>)}</ul>}
    </section>
  )
}

/** Follow one run from the server until it ends. Returns { status, events, name, kind, error }. */
export function useRunEvents(runId) {
  const [run, setRun] = useState({ status: 'running', events: [] })
  useEffect(() => {
    if (!runId) return undefined
    let current = true
    let events = []
    const load = async () => {
      while (current) {
        try {
          const r = await api(`runs/${runId}?after=${events.length}`)
          events = [...events, ...r.events]
          if (current) setRun({ status: r.status, events, name: r.name, kind: r.kind })
          if (!['running', 'waiting'].includes(r.status)) return
        } catch (e) {
          if (current) setRun((old) => ({ ...old, status: 'failed', error: e.message }))
          return
        }
        await new Promise((done) => setTimeout(done, 700))
      }
    }
    load()
    return () => { current = false }
  }, [runId])
  return run
}

/** The question a run is waiting on, with Yes and No. Only an explicit yes counts. */
export function Question({ runId, run }) {
  const open = run.status === 'waiting' && run.events.findLast((e) => e.type === 'approval' && !run.events.some((a) => a.type === 'answer' && a.id === e.id))
  if (!open) return null
  const say = (yes) => api(`runs/${runId}/answer`, { question: open.id, yes }).catch(() => {})
  return (
    <section className="gate" role="alertdialog" aria-label="A decision for you">
      <small>Waiting for your decision</small>
      <h3>{open.title}</h3>
      <p>{open.detail}</p>
      <div className="controls"><button className="yes" onClick={() => say(true)}>Yes</button><button className="no" onClick={() => say(false)}>No</button></div>
    </section>
  )
}
