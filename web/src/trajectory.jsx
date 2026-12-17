// Attack Trajectory: where each attack is on this infrastructure's attack graph, what it will most likely try next, which doors
// the SOC closed first, and everything that happened, in order. Worked out in code from stored alerts and actions; no AI.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { clock, day, Empty, num, Off, pct, Rows, save, Sev, span, Stats, useLive, Verdict, words } from './ui.jsx'

const W = 1190
const NW = 152
const NH = 68
const GAP = 16
const TOP = 50
const H = TOP + 3 * NH + 2 * GAP + 36

function layout(graph) {
  const col = Object.fromEntries(graph.stages.map((s, i) => [s, i]))
  const width = W / graph.stages.length
  const by = graph.stages.map(() => [])
  const long = (s) => graph.steps.some((x) => x.needs.includes(s.id) && col[x.stage] - col[s.stage] > 1)
  for (const s of graph.steps) by[col[s.stage]]?.push(s)
  const at = {}
  by.forEach((list, c) => {
    list.sort((a, b) => long(a) - long(b)) // a step whose arrow skips stages goes last, so the arrow has a free way down
    const offset = (3 - Math.min(3, list.length)) * (NH + GAP) / 2
    list.forEach((s, r) => { at[s.id] = { x: c * width + (width - NW) / 2, y: TOP + offset + r * (NH + GAP), c } })
  })
  return at
}

function way(a, b) {
  if (a.c === b.c) { // inside one stage: around the right side
    const x = a.x + NW
    return `M${x} ${a.y + NH / 2}C${x + 22} ${a.y + NH / 2} ${x + 22} ${b.y + NH / 2} ${x + 3} ${b.y + NH / 2}`
  }
  if (b.c - a.c > 1) { // skips stages: along the lane under the map
    const lane = H - 12
    const x1 = a.x + NW / 2
    const x2 = b.x + NW / 2
    return `M${x1} ${a.y + NH}V${lane - 8}Q${x1} ${lane} ${x1 + 8} ${lane}H${x2 - 8}Q${x2} ${lane} ${x2} ${lane - 8}V${b.y + NH + 3}`
  }
  const x1 = a.x + NW
  const y1 = a.y + NH / 2
  const x2 = b.x - 3
  const y2 = b.y + NH / 2
  const m = (x1 + x2) / 2
  return `M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`
}

const STATE = {
  seen: ['attack', 'Attacker was here'],
  next: ['predict', 'Predicted next'],
  closed: ['lock', 'Door closed'],
  open: ['next', 'Possible later'],
}

function PathMap({ graph, campaign, step, setStep }) {
  const at = layout(graph)
  const seen = Object.fromEntries((campaign?.seen ?? []).map((s) => [s.step, s]))
  const next = Object.fromEntries((campaign?.next ?? []).map((s) => [s.step, s]))
  const closed = Object.fromEntries((campaign?.closed_off ?? []).map((s) => [s.step, s]))
  const state = (s) => (seen[s.id] ? 'seen' : next[s.id] ? 'next' : closed[s.id] || !s.open ? 'closed' : 'open')
  const line = (s) => (seen[s.id] ? `Seen ${clock(seen[s.id].time)}` : next[s.id] ? `Next: ${pct(100 * next[s.id].probability)}`
    : closed[s.id] || !s.open ? 'Closed' : s.needs.length ? 'Needs an earlier step' : 'Possible')
  const width = W / graph.stages.length
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="The attack path map">
      <svg className="pathmap" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Every step an attacker can take here, by stage, with the steps this attack has taken">
        <defs>
          {['plain', 'taken', 'coming'].map((k) => (
            <marker key={k} id={`tip-${k}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
              <path d="M0 0L8 4L0 8z" className={`tip ${k}`} />
            </marker>
          ))}
        </defs>
        {graph.stages.map((s, i) => (
          <g key={s}>
            {i > 0 && <line x1={i * width} x2={i * width} y1={6} y2={H - 30} className="pm-lane" />}
            <foreignObject x={i * width + 4} y={4} width={width - 8} height={TOP - 10}><div className="pm-head">{i + 1}. {graph.stage_labels[s]}</div></foreignObject>
          </g>
        ))}
        {graph.steps.flatMap((s) => s.needs.map((n) => {
          const kind = seen[n] && seen[s.id] ? 'taken' : seen[n] && next[s.id] ? 'coming' : 'plain'
          return <path key={`${n}-${s.id}`} d={way(at[n], at[s.id])} className={`pm-way ${kind}`} markerEnd={`url(#tip-${kind})`} />
        }))}
        {graph.steps.map((s) => {
          const k = state(s)
          const p = at[s.id]
          return (
            <g key={s.id} className={`pm-node ${k}${step === s.id ? ' picked' : ''}`} onClick={() => setStep(step === s.id ? null : s.id)} tabIndex={0} role="button"
              aria-label={`${s.title}: ${line(s)}`} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setStep(step === s.id ? null : s.id) } }}>
              <rect x={p.x} y={p.y} width={NW} height={NH} rx="8" />
              <foreignObject x={p.x} y={p.y} width={NW} height={NH}>
                <div className="pm-body">
                  <b>{s.title}</b>
                  <small><Icon name={s.id === graph.target && k !== 'seen' ? 'gem' : STATE[k][0]} size={12} />{line(s)}</small>
                </div>
              </foreignObject>
            </g>
          )
        })}
      </svg>
      <div className="legend pm-legend">
        {Object.entries(STATE).map(([k, [icon, label]]) => <span key={k} className={`pm-key ${k}`}><Icon name={icon} size={13} />{label}</span>)}
        <span className="pm-key"><Icon name="gem" size={13} />What the attacker is after</span>
      </div>
    </div>
  )
}

function StepDetail({ graph, campaign, id }) {
  const s = graph.steps.find((x) => x.id === id)
  if (!s) return null
  const next = campaign?.next.find((x) => x.step === id)
  const seen = campaign?.seen.find((x) => x.step === id)
  const closed = campaign?.closed_off.find((x) => x.step === id)
  return (
    <div className="detail">
      <h3>{s.title}</h3>
      <dl className="pairs">
        <dt>Stage</dt><dd>{s.stage_label}</dd>
        <dt>Technique</dt><dd className="mono">{s.technique}</dd>
        <dt>Watched by</dt><dd className="mono">{s.rules.join(', ')}</dd>
        <dt>Needs first</dt><dd>{s.needs.length ? s.needs.map((n) => graph.steps.find((x) => x.id === n)?.title).join(' or ') : 'Nothing: possible from the start'}</dd>
        <dt>Weak point it uses</dt><dd className="mono">{s.weakness.length ? s.weakness.join(', ') : 'none'}{s.weakness.length > 0 && (s.open ? ' (open)' : ' (fixed)')}</dd>
        {seen && <><dt>In this attack</dt><dd>Seen at {clock(seen.time)} in {seen.alerts.length} alert(s): <span className="mono">{seen.alerts.slice(0, 4).join(', ')}</span></dd></>}
        {closed && <><dt>In this attack</dt><dd>{closed.why}</dd></>}
        {next && <><dt>Why it is expected</dt><dd>{next.basis}{next.usual_seconds != null && ` Usually ${span(next.usual_seconds)} after the step before.`}</dd></>}
        {next?.harden.length > 0 && <><dt>How the SOC closes it</dt><dd>{next.harden.map((h) => `${words(h.action)} ${h.what}`).join('; ')}</dd></>}
        {next?.impact && <><dt>Cost to the business</dt><dd>{next.impact}</dd></>}
      </dl>
    </div>
  )
}

const TYPES = { alert: ['attack', 'Detected'], action: ['protect', 'SOC acted'], prediction: ['predict', 'Predicted'], check: ['user', 'Owner asked'], agent: ['agents', 'Agent'] }

function Timeline({ campaign }) {
  const [data, error] = useLive(`trajectory/timeline?campaign=${campaign}`, 3000)
  const [show, setShow] = useState('all')
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p className="note">Loading...</p>
  const items = data.items.filter((i) => show === 'all' || i.type === show)
  return (
    <>
      <div className="tabs" role="tablist" aria-label="What to show">
        {['all', ...Object.keys(TYPES)].map((k) => (
          <button key={k} aria-current={show === k ? 'true' : undefined} onClick={() => setShow(k)}>
            {k === 'all' ? 'Everything' : TYPES[k][1]} ({k === 'all' ? data.items.length : data.items.filter((i) => i.type === k).length})
          </button>
        ))}
      </div>
      {items.length ? (
        <ol className="tl">
          {items.map((i, n) => (
            <li key={n} className={`tl-${i.type}`}>
              <time>{clock(i.time)}</time>
              <span className="tl-mark"><Icon name={TYPES[i.type][0]} size={14} /></span>
              <div>
                <b>{i.title}</b>{' '}
                {i.type === 'alert' && <><Sev value={i.severity} /> <Verdict value={i.verdict} score={i.confidence} /></>}
                {i.type === 'action' && <span className={`chip ${i.outcome === 'done' ? 'good' : i.outcome === 'held' ? 'warn' : ''}`}>{i.outcome}{i.approved_by ? `, approved by ${i.approved_by}` : ''}</span>}
                {i.type === 'prediction' && <span className={`chip ${i.outcome === 'came_true' ? 'good' : ''}`}>{pct(100 * i.probability)} · choice {i.rank} · {words(i.outcome)}</span>}
                {i.type === 'check' && <span className="chip">{i.outcome}</span>}
                {i.text && <p>{i.text}</p>}
                {i.type === 'action' && <small>by {i.actor}</small>}
                {i.hardening?.filter((h) => h.action).map((h, k) => <small key={k} className="tl-harden">Closed first: {words(h.action)} {h.what} ({h.outcome})</small>)}
              </div>
            </li>
          ))}
        </ol>
      ) : <Empty>Nothing of this kind in the campaign.</Empty>}
    </>
  )
}

export function Trajectory({ campaign: asked }) {
  const [data, error] = useLive(asked ? `trajectory?campaign=${asked}` : 'trajectory', 3000)
  const [step, setStep] = useState(null)
  const [saved, setSaved] = useState('')
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Attack Trajectory</h1></header><Off what="The attack trajectory" /></>
  const c = data.campaigns.find((x) => x.id === asked) ?? data.campaigns.find((x) => x.active) ?? data.campaigns[0]
  const a = data.accuracy
  const stopped = c?.senders.all_refused
  return (
    <>
      <header className="page-head">
        <h1><Icon name="route" size={26} />Attack Trajectory</h1>
        <p>This infrastructure's own attack graph: every step an attacker can take here, what each step needs, and which weak point it uses.
          For each campaign the SOC marks the steps it has seen, works out the most likely next step from what earlier campaigns did here,
          and closes that door before the attacker tries it. Each prediction is later checked against what really happened.</p>
      </header>
      <Stats items={[
        ['Campaigns followed', num(data.followed), `${num(data.moving)} moved in the last 30 minutes`],
        ['Predictions checked', num(a.checked), 'against the attacker\'s real next step'],
        ['First choice right', a.checked ? `${a.first_choice_right}/${a.checked}` : '–', a.checked ? pct(100 * a.first_choice_right / a.checked) : 'no attack has moved on yet'],
        ['In the top three', a.checked ? `${a.in_top_three}/${a.checked}` : '–', a.checked ? pct(100 * a.in_top_three / a.checked) : ''],
        ['Warning time', span(a.median_lead_seconds), 'median, from the prediction to the attacker\'s request'],
        ['Learned from', num(data.learned_from.campaigns), `campaigns, ${num(data.learned_from.transitions)} step-to-step moves`],
      ]} />
      {data.campaigns.length > 0 && (
        <nav className="picker" aria-label="Campaign">
          {data.campaigns.map((x) => (
            <a key={x.id} href={`#/trajectory/${x.id}`} aria-current={x.id === c?.id ? 'true' : undefined}>
              <b className="mono">{x.id}</b><Sev value={x.severity} /><small>{x.senders.all_refused ? 'blocked' : x.active ? 'active' : words(x.status)} · {x.seen.length} steps</small>
            </a>
          ))}
        </nav>
      )}
      <section className="card">
        <div className="card-head">
          <h2>{c ? <>Path of <span className="mono">{c.id}</span></> : 'The attack graph'}</h2>
          <small>{c ? `${day(c.first_time)} to ${clock(c.last_time)} UTC · ${c.subjects.filter((s) => !s.startsWith('id:')).map((s) => s.split(':').slice(1).join(':')).join(', ')}` : 'no campaign yet: the doors as they stand now'}</small>
        </div>
        <PathMap graph={data.graph} campaign={c} step={step} setStep={setStep} />
        {stopped && <p><span className="chip good"><Icon name="lock" size={13} />Stopped at the gateway</span> Every address of this attack is refused now: {c.senders.refused.slice(0, 6).join(', ')}.</p>}
        {c?.others.length > 0 && (
          <div className="detail">
            <h3>Also seen, but no step of this map</h3>
            <p className="note">These say how the sender behaves, not which step it took. Nothing is predicted from them.</p>
            <ul className="reasons">{c.others.map((o) => <li key={o.id}><b>{o.rule} {o.name}</b> <Sev value={o.severity} /> {clock(o.first_time)}{o.hits > 1 ? `, ${num(o.hits)} times` : ''}</li>)}</ul>
          </div>
        )}
        {step ? <StepDetail graph={data.graph} campaign={c} id={step} /> : <p className="note">Choose a step to see what it needs, what watches it and how it is closed.</p>}
        {c && (
          <div className="controls">
            <button className="quiet" onClick={() => save(`export/report?campaign=${c.id}`, setSaved)}>Incident report (draft)</button>
            <button className="quiet" onClick={() => save(`export/stix?campaign=${c.id}`, setSaved)}>Indicators as STIX 2.1</button>
            {saved && <span role="status" className="note">{saved}</span>}
          </div>
        )}
      </section>
      {c && (
        <div className="cols">
          <section className="card">
            <div className="card-head"><h2><Icon name="predict" />{stopped ? 'What would come next from another address' : 'What comes next'}</h2><small>closed in advance from {pct(100 * data.harden_from)}</small></div>
            {c.next.length ? (
              <>
                <Rows rows={c.next.map((n) => ({ label: n.title, sub: n.stage_label, value: Math.round(100 * n.probability), note: n.basis }))} max={100} unit="%" />
                <ul className="reasons">
                  {c.next.slice(0, 3).map((n) => (
                    <li key={n.step}><b>{n.title}.</b> {n.basis}
                      {n.harden.length > 0 && <> To close it: {n.harden.map((h) => `${words(h.action)} ${h.what}`).join('; ')}.</>}
                      {n.impact && <> <i>Cost to the business: {n.impact}</i></>}</li>
                  ))}
                </ul>
              </>
            ) : <Empty>{c.status === 'closed' ? 'The case is closed.' : c.seen.length ? 'No step is open to this attacker now.' : 'No step of the map was seen yet, so nothing is predicted.'}</Empty>}
          </section>
          <section className="card">
            <div className="card-head"><h2><Icon name="lock" />Doors closed to this attacker</h2></div>
            {c.senders.refused.length > 0 && <p><b>The gateway itself.</b> It refuses {c.senders.refused.slice(0, 6).join(', ')}{c.senders.free.length > 0 && `. Still let in: ${c.senders.free.slice(0, 6).join(', ')}`}.</p>}
            {c.closed_off.length
              ? <ul className="reasons">{c.closed_off.map((x) => <li key={x.step}><b>{x.title}.</b> {x.why}</li>)}</ul>
              : c.senders.refused.length === 0 && <Empty>No door is closed yet. The SOC closes a door when the Verifier rates the campaign as a real attack.</Empty>}
          </section>
        </div>
      )}
      <section className="card">
        <div className="card-head"><h2>Stopped at a closed door</h2><small>what the campaign's own addresses ran into after each door closed</small></div>
        {data.prevented.length ? (
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Stopped at a closed door">
            <table>
              <thead><tr><th>Campaign</th><th>Predicted step</th><th>Likelihood</th><th>Closed</th><th>At (UTC)</th><th>Attempts stopped since</th><th>Did the attacker try it?</th></tr></thead>
              <tbody>
                {data.prevented.map((x, i) => (
                  <tr key={i}>
                    <td className="short">{x.campaign}</td><td>{x.step}</td><td>{pct(100 * x.probability)}</td><td className="short">{x.closed}</td><td className="short">{clock(x.time)}</td>
                    <td><b>{num(x.attempts_stopped)}</b> {x.what}</td><td>{words(x.came)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>Nothing yet. A row appears here when the SOC closes a predicted step and the infrastructure then refuses attempts at it.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>Routes through the map, by goal</h2><small>{data.routes.filter((r) => r.open).length} of {data.routes.length} open now</small></div>
        <ul className="routes">
          {data.routes.map((r, i) => (
            <li key={i} className={r.open ? 'open' : 'shut'}>
              <span className={`chip ${r.open ? 'bad' : 'good'}`}><Icon name={r.open ? 'attack' : 'lock'} size={13} />{r.open ? 'Open' : 'Closed'}</span>
              <b>{r.goal}</b>
              <ol>{r.steps.map((s) => <li key={s.id} className={s.closed ? 'closed' : ''}>{s.title}</li>)}</ol>
              {!r.open && <small>closed at: {r.closed_at}</small>}
            </li>
          ))}
        </ul>
      </section>
      {c && (
        <>
          <section className="card">
            <div className="card-head"><h2>Everything that happened in <span className="mono">{c.id}</span></h2>
              <a className="text-link" href="#/cases">Let the agents work this campaign</a></div>
            <Timeline key={c.id} campaign={c.id} />
          </section>
          <section className="card">
            <div className="card-head"><h2>Every prediction, and how it turned out</h2></div>
            {c.predictions.length ? (
              <div className="table-wrap" tabIndex={0} role="region" aria-label="Predictions">
                <table>
                  <thead><tr><th>Time (UTC)</th><th>Predicted step</th><th>Likelihood</th><th>Choice</th><th>Outcome</th><th>Closed in advance</th></tr></thead>
                  <tbody>
                    {c.predictions.map((p) => (
                      <tr key={p.number}>
                        <td className="short">{clock(p.time)}</td><td>{p.title}</td><td>{pct(100 * p.probability)}</td><td>{p.rank}</td>
                        <td><span className={`chip ${p.status === 'came_true' ? 'good' : ''}`}>{words(p.status)}</span></td>
                        <td>{p.hardening.filter((h) => h.action).map((h) => `${words(h.action)} ${h.what}: ${h.outcome}`).join('; ') || '–'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <Empty>No prediction yet for this campaign.</Empty>}
          </section>
        </>
      )}
    </>
  )
}
