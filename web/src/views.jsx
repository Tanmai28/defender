// Everything a run can show: charts, tables, the attack graph, a timeline, figures and a document.
import { useEffect, useRef, useState } from 'react'
import { Icon } from './icons.jsx'

const COLORS = ['var(--series-1)', 'var(--series-2)', 'var(--series-3)'] // checked for color blindness in both themes
const show = (v) => (typeof v === 'number' ? v.toLocaleString('en-US') : v)

function useWidth() {
  const ref = useRef(null)
  const [width, setWidth] = useState(0)
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)))
    observer.observe(ref.current)
    return () => observer.disconnect()
  }, [])
  return [ref, width]
}

function ticks(from, to) {
  const raw = (to - from) / 4 || 1
  const power = 10 ** Math.floor(Math.log10(raw))
  const step = [1, 2, 2.5, 5, 10].map((m) => m * power).find((s) => s >= raw && (s % 1 === 0 || to - from < 4))
  const list = [from]
  while (list.at(-1) < to) list.push(+(list.at(-1) + step).toFixed(6))
  return list
}

export function Line({ series, x, y, limit, mark, start = 0, height = 270, steady = false }) {
  const [ref, width] = useWidth()
  const [hover, setHover] = useState(null)
  const xs = [...new Set(series.flatMap((s) => s.points.map((p) => p[0])))]
  const numeric = xs.every((v) => typeof v === 'number')
  if (numeric) xs.sort((a, b) => a - b)
  const last = xs.at(-1), first = steady ? 0 : xs[0]
  const top = Math.max(...series.flatMap((s) => s.points.map((p) => p[1])), limit?.value ?? 0) || 1 // all zero still needs a scale
  const marks = ticks(start, top)
  const pad = { left: 58, right: 18, top: 24, bottom: 46 }
  const py = (v) => height - pad.bottom - ((v - start) / (marks.at(-1) - start)) * (height - pad.top - pad.bottom)
  const ends = series.map((s) => py(s.points.at(-1)[1])).sort((a, b) => a - b)
  const direct = !steady && series.length > 1 && width > 520 && series.every((s) => s.points.at(-1)[0] === last) && ends.every((e, i) => !i || e - ends[i - 1] > 18)
  if (direct) pad.right = 130
  const inner = Math.max(1, width - pad.left - pad.right)
  const px = (v) => pad.left + (numeric ? (v - first) / (last - first || 1) : xs.indexOf(v) / (xs.length - 1 || 1)) * inner
  const labels = numeric ? ticks(first, last).filter((v) => v <= last) : xs.filter((_, i) => i % Math.ceil(xs.length / Math.max(2, inner / 70)) === 0)
  const move = (e) => {
    const at = e.clientX - e.currentTarget.getBoundingClientRect().left
    setHover(xs.reduce((a, b) => (Math.abs(px(b) - at) < Math.abs(px(a) - at) ? b : a)))
  }
  return (
    <div ref={ref} className="chart">
      {series.length > 1 && !direct && (
        <div className="legend">
          {series.map((s, i) => (
            <span key={s.name}><svg width="22" height="8" aria-hidden="true"><line x1="0" x2="22" y1="4" y2="4" stroke={COLORS[i]} strokeWidth="2" strokeDasharray={s.dashed ? '5 4' : undefined} /></svg>{s.name}</span>
          ))}
        </div>
      )}
      {width > 0 && (
        <svg width={width} height={height} onPointerMove={move} onPointerLeave={() => setHover(null)} role="img" aria-label={`${y} by ${x}. The same figures are available as a table.`}>
          <text x={0} y={12} className="axis">{y}</text>
          {marks.map((t) => (
            <g key={t}>
              <line x1={pad.left} x2={width - pad.right} y1={py(t)} y2={py(t)} className="grid" />
              <text x={pad.left - 8} y={py(t) + 4} textAnchor="end" className="axis">{show(t)}</text>
            </g>
          ))}
          {labels.map((v) => <text key={v} x={px(v)} y={height - pad.bottom + 18} textAnchor="middle" className="axis">{show(v)}</text>)}
          <text x={pad.left + inner / 2} y={height - 6} textAnchor="middle" className="axis">{x}</text>
          {limit && (
            <g>
              <line x1={pad.left} x2={width - pad.right} y1={py(limit.value)} y2={py(limit.value)} className="limit" />
              <text x={pad.left + 6} y={py(limit.value) - 7} className="note-text">{limit.label}</text>
            </g>
          )}
          {mark && (
            <g>
              <line x1={px(mark.x)} x2={px(mark.x)} y1={pad.top} y2={height - pad.bottom} className="limit" />
              <text x={px(mark.x) + 7} y={height - pad.bottom - 8} className="note-text">{mark.label}</text>
            </g>
          )}
          {hover !== null && <line x1={px(hover)} x2={px(hover)} y1={pad.top} y2={height - pad.bottom} className="cross" />}
          {series.map((s, i) => {
            const [ex, ey] = s.points.at(-1)
            const at = s.points.find((p) => p[0] === hover)
            return (
              <g key={s.name}>
                <path d={s.points.map((p, j) => `${j ? 'L' : 'M'}${px(p[0])},${py(p[1])}`).join('')} fill="none" stroke={COLORS[i]} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" strokeDasharray={s.dashed ? '6 5' : undefined} />
                <circle cx={px(ex)} cy={py(ey)} r="4.5" fill={COLORS[i]} className="dot" />
                {direct && <text x={px(ex) + 10} y={py(ey) + 4} className="end-text">{s.name}</text>}
                {at && <circle cx={px(at[0])} cy={py(at[1])} r="5" fill={COLORS[i]} className="dot" />}
              </g>
            )
          })}
        </svg>
      )}
      {hover !== null && (
        <div className="tooltip" style={px(hover) > width / 2 ? { right: width - px(hover) + 12 } : { left: px(hover) + 12 }}>
          <b>{numeric ? `${x}: ${show(hover)}` : hover}</b>
          {series.map((s, i) => {
            const at = s.points.find((p) => p[0] === hover)
            return at && <span key={s.name}><i style={{ background: COLORS[i] }} />{s.name}: {show(at[1])}</span>
          })}
          {limit && <span>{limit.label}</span>}
        </div>
      )}
    </div>
  )
}

const amount = (v, unit) => (unit === '$' ? `$${show(v)}` : `${show(v)}${unit}`)

function Bars({ items, unit }) {
  const top = Math.max(...items.map((i) => i.value), 1)
  const ranked = items.some((i) => i.best)
  return (
    <div className="bars">
      {items.map((i) => (
        <div key={i.label} className="bar-row" title={`${i.label}: ${amount(i.value, unit)}${i.note ? ` (${i.note})` : ''}`}>
          <span className="bar-label">{i.label}{i.best && <em> Best</em>}{i.note && <small>{i.note}</small>}</span>
          <span className="bar-track">
            <span className="bar" style={{ width: `calc((100% - 92px) * ${i.value / top})`, background: ranked && !i.best ? 'var(--quiet)' : COLORS[0] }} />
            <span className="bar-value">{amount(i.value, unit)}</span>
          </span>
        </div>
      ))}
    </div>
  )
}

export function Table({ columns, rows, highlight }) {
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Table">
      <table>
        <thead><tr>{columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i} className={i === highlight ? 'best' : undefined}>{r.map((v, j) => <td key={j} className={String(v).length < 18 ? 'short' : undefined}>{show(v)}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}

function Graph({ nodes, edges }) {
  const at = Object.fromEntries(nodes.map((n) => [n.id, { x: 82 + n.col * 195, y: 40 + n.row * 74, ...n }]))
  const order = (e) => (e.hot ? 1 : 0)
  return (
    <div>
      <div className="legend">
        <span><svg width="22" height="8" aria-hidden="true"><line x1="0" x2="22" y1="4" y2="4" stroke={COLORS[1]} strokeWidth="3" /></svg>Most likely route</span>
        <span><svg width="22" height="8" aria-hidden="true"><line x1="0" x2="22" y1="4" y2="4" stroke="var(--quiet)" strokeWidth="1.5" /></svg>Possible route</span>
        {edges.some((e) => e.blocked) && <span><svg width="22" height="8" aria-hidden="true"><line x1="0" x2="22" y1="4" y2="4" stroke={COLORS[2]} strokeWidth="2" strokeDasharray="2 5" /></svg>Mostly blocked by a fix</span>}
        <span><Icon name="gem" size={14} />Most valuable</span>
      </div>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Attack routes">
        <svg viewBox="0 0 980 376" className="graph" role="img" aria-label="Routes from the internet to the most valuable systems">
          {[...edges].sort((a, b) => order(a) - order(b)).map((e) => {
            const a = at[e.from], b = at[e.to]
            const middle = (a.x + b.x) / 2, lane = 40 + (Math.floor((a.row + b.row) / 2) + 0.5) * 74
            const d = b.col - a.col > 1 // skips a column: pass between the systems there, not behind one
              ? `M${a.x + 72},${a.y} C${a.x + 100},${a.y} ${middle - 100},${lane} ${middle - 72},${lane} H${middle + 72} C${middle + 100},${lane} ${b.x - 100},${b.y} ${b.x - 72},${b.y}`
              : a.x === b.x // same column: go around the side
              ? `M${a.x + 72},${a.y} C${a.x + 108},${a.y} ${b.x + 108},${b.y} ${b.x + 72},${b.y}`
              : `M${a.x + 72},${a.y} C${a.x + 108},${a.y} ${b.x - 108},${b.y} ${b.x - 72},${b.y}`
            return <path key={`${e.from}-${e.to}`} d={d} fill="none" stroke={e.hot ? COLORS[1] : e.blocked ? COLORS[2] : 'var(--quiet)'} strokeWidth={e.hot ? 3 : e.blocked ? 2 : 1.2} strokeDasharray={e.blocked ? '2 5' : undefined} opacity={e.hot || e.blocked ? 1 : 0.7} />
          })}
          {nodes.map((n) => (
            <g key={n.id} transform={`translate(${at[n.id].x},${at[n.id].y})`}>
              <rect x="-72" y="-19" width="144" height="38" rx="10" className={n.jewel ? 'node jewel' : 'node'} />
              <text textAnchor="middle" y="4">{n.label}</text>
            </g>
          ))}
        </svg>
      </div>
    </div>
  )
}

const Timeline = ({ items }) => (
  <ol className="timeline">
    {items.map((i, n) => (
      <li key={n}>
        <time>{i.time}</time>
        <div><b>{i.title}</b>{i.tag && <code>{i.tag}</code>}<p>{i.detail}</p><small>{i.where}</small></div>
      </li>
    ))}
  </ol>
)

export const Metrics = ({ items }) => (
  <div className="metrics">{items.map((i) => <div key={i.label}><small>{i.label}</small><b>{show(i.value)}</b></div>)}</div>
)

function Document({ text, filename }) {
  const save = () => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown' }))
    Object.assign(document.createElement('a'), { href: url, download: filename }).click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <>
      <div className="document">
        {text.split('\n').filter(Boolean).map((line, i) =>
          line.startsWith('## ') ? <h4 key={i}>{line.slice(3)}</h4>
            : line.startsWith('# ') ? <h3 key={i}>{line.slice(2)}</h3>
              : line.startsWith('- ') ? <p key={i} className="item">• {line.slice(2)}</p> : <p key={i}>{line}</p>)}
      </div>
      <button className="quiet" onClick={save}>Download report</button>
    </>
  )
}

const VIEWS = { line: Line, bars: Bars, table: Table, graph: Graph, timeline: Timeline, metrics: Metrics, document: Document }

/** The same figures as a table, for people who can't use the chart. */
function asTable(e) {
  if (e.view === 'bars') return { columns: ['Name', 'Value', 'Note'], rows: e.items.map((i) => [i.label, amount(i.value, e.unit), i.note ?? '']) }
  if (e.view === 'graph') {
    const name = Object.fromEntries(e.nodes.map((n) => [n.id, n.label]))
    return { columns: ['From', 'To', 'Route'], rows: e.edges.map((g) => [name[g.from], name[g.to], g.hot ? 'Most likely' : g.blocked ? 'Mostly blocked' : 'Possible']) }
  }
  const xs = [...new Set(e.series.flatMap((s) => s.points.map((p) => p[0])))]
  return { columns: [e.x, ...e.series.map((s) => s.name)], rows: xs.map((x) => [x, ...e.series.map((s) => s.points.find((p) => p[0] === x)?.[1] ?? '')]) }
}

export function View({ event }) {
  const [table, setTable] = useState(false)
  const Part = VIEWS[event.view]
  const chart = ['line', 'bars', 'graph'].includes(event.view)
  return (
    <section className="card">
      <header className="card-head">
        <h3>{event.title}</h3>
        {chart && <button className="link" aria-pressed={table} onClick={() => setTable(!table)}>{table ? 'Show chart' : 'Show as table'}</button>}
      </header>
      {table ? <Table {...asTable(event)} /> : <Part {...event} />}
      {event.note && <p className="note">{event.note}</p>}
    </section>
  )
}
