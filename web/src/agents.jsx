// Agents: the team as a map (who works in which phase, who may hand to whom, and who really did), the Supervisor's list of what the
// team is missing, the factory's agents that fill each gap, and the record of every step. Read from the charter and the SOC's database.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'
import { clock, day, Dot, Empty, num, Question, Stats, useAct, useLive, useRunEvents, words } from './ui.jsx'

const W = 1190
const NW = 172
const NH = 50
const GAP = 12
const TOP = 214 // where the six phases begin; the Supervisor, the factory and the Orchestrator sit above

const STATE = { standby: 'On standby', working: 'Working now', 'on the case': 'On the case' }

function Node({ x, y, w = NW, h = NH, title, note, icon, state = 'standby', tone = '', picked, onPick }) {
  return (
    <g className={`am-node ${tone} ${state !== 'standby' ? 'busy' : ''}${picked ? ' picked' : ''}`} onClick={onPick} tabIndex={0} role="button" aria-label={`${title}: ${STATE[state] ?? state}`}
      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onPick() } }}>
      <rect x={x} y={y} width={w} height={h} rx="8" />
      <foreignObject x={x} y={y} width={w} height={h}>
        <div className="am-body">
          <b><Icon name={icon} size={14} />{title}</b>
          <small><Dot state={state === 'standby' ? 'standby' : 'working'} />{note}</small>
        </div>
      </foreignObject>
    </g>
  )
}

function link(a, b, shift = 0) {
  if (a.c === b.c) { // inside one phase: around the right side
    const x = a.x + NW
    return `M${x} ${a.y + NH / 2}C${x + 26} ${a.y + NH / 2} ${x + 26} ${b.y + NH / 2} ${x + 3} ${b.y + NH / 2}`
  }
  const forward = b.c > a.c
  const x1 = forward ? a.x + NW : a.x
  const x2 = forward ? b.x - 3 : b.x + NW + 3
  const y1 = a.y + NH / 2 + (forward ? -7 : 7) + shift
  const y2 = b.y + NH / 2 + (forward ? -7 : 7) + shift
  const m = (x1 + x2) / 2
  return `M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`
}

function AgentMap({ data, picked, setPicked }) {
  const col = Object.fromEntries(data.phases.map((p, i) => [p.id, i]))
  const width = W / data.phases.length
  const by = data.phases.map(() => [])
  for (const a of data.agents) by[col[a.phase]]?.push(a)
  const rows = Math.max(2, ...by.map((l) => l.length))
  const H = TOP + 30 + rows * (NH + GAP) + 10
  const at = {}
  by.forEach((list, c) => list.forEach((a, r) => { at[a.title] = { x: c * width + (width - NW) / 2, y: TOP + 30 + r * (NH + GAP), c } }))
  const real = data.handovers.filter((h) => at[h.source] && at[h.target])
  const done = new Set(real.map((h) => `${h.source}>${h.target}`))
  const top = Math.max(1, ...real.map((h) => h.count))
  const makers = [data.supervisor, ...data.factory]
  const mw = 168
  const mgap = (W - 40 - makers.length * mw) / (makers.length - 1)
  const mx = (i) => 20 + i * (mw + mgap)
  const note = (x) => (x.now.state !== 'standby' ? x.now.text || STATE[x.now.state] : x.record ? `${num(x.record.steps)} steps so far` : 'On standby')
  const near = (title) => picked && (picked === title)
  const created = data.agents.filter((a) => a.created)
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="The agent map">
      <svg className="agentmap" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Every agent by phase, with the handovers that are allowed and the ones that happened">
        <defs>
          {['plain', 'real', 'make'].map((k) => (
            <marker key={k} id={`am-tip-${k}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
              <path d="M0 0L8 4L0 8z" className={`tip ${k}`} />
            </marker>
          ))}
        </defs>

        <text x={20} y={18} className="am-band">Agents that create agents</text>
        {makers.map((m, i) => (
          <g key={m.title}>
            {i > 0 && i < makers.length - 1 && <path d={`M${mx(i - 1) + mw} ${30 + NH / 2}H${mx(i) - 3}`} className="am-way make" markerEnd="url(#am-tip-make)" />}
            <Node x={mx(i)} y={30} w={mw} title={m.title} note={note(m)} icon={i ? 'factory' : 'eye'} state={m.now.state} tone="maker" picked={near(m.title)} onPick={() => setPicked(m.title)} />
          </g>
        ))}
        {makers.length > 2 && <path d={`M${mx(0) + mw / 2} ${30 + NH}V${30 + NH + 14}H${mx(makers.length - 1) + mw / 2}V${30 + NH + 3}`} className="am-way make" markerEnd="url(#am-tip-make)" />}
        {created.map((a) => (
          <path key={a.name} d={`M${mx(Math.min(3, makers.length - 1)) + mw / 2} ${30 + NH + 14}C${mx(3) + mw / 2} ${TOP - 30} ${at[a.title].x + NW / 2} ${TOP - 60} ${at[a.title].x + NW / 2} ${at[a.title].y - 3}`}
            className="am-way make dashed" markerEnd="url(#am-tip-make)" />
        ))}

        <text x={20} y={132} className="am-band">The agent that assigns the work</text>
        <Node x={20} y={142} w={W - 40} h={44} title={data.orchestrator.title} icon="orchestrate" state={data.orchestrator.now.state} tone="lead"
          note={data.orchestrator.now.state !== 'standby' ? data.orchestrator.now.text : 'Reads each report and gives the case to the next agent. It has no tools and cannot block, approve or close.'}
          picked={near(data.orchestrator.title)} onPick={() => setPicked(data.orchestrator.title)} />

        {data.phases.map((p, i) => (
          <g key={p.id}>
            {i > 0 && <line x1={i * width} x2={i * width} y1={TOP} y2={H - 6} className="pm-lane" />}
            <text x={i * width + width / 2} y={TOP + 16} textAnchor="middle" className="pm-stage">{i + 1}. {p.title}</text>
          </g>
        ))}
        {data.agents.flatMap((a) => a.hands_to.filter((t) => at[t] && !done.has(`${a.title}>${t}`)).map((t) => (
          <path key={`${a.title}>${t}`} d={link(at[a.title], at[t])} markerEnd="url(#am-tip-plain)"
            className={`am-way plain${picked ? (picked === a.title || picked === t ? ' on' : ' off') : ''}`} />
        )))}
        {real.map((h) => {
          const a = at[h.source]
          const b = at[h.target]
          const mid = a.c === b.c ? [a.x + NW + 24, (a.y + b.y) / 2 + NH / 2] : [(a.x + b.x + NW) / 2, (a.y + b.y) / 2 + NH / 2 + (b.c > a.c ? -7 : 7)]
          return (
            <g key={`${h.source}>${h.target}`} className={picked ? (picked === h.source || picked === h.target ? 'on' : 'off') : ''}>
              <path d={link(a, b)} className="am-way real" style={{ strokeWidth: 1.5 + 3 * h.count / top }} markerEnd="url(#am-tip-real)" />
              <circle cx={mid[0]} cy={mid[1]} r="10" className="am-count" /><text x={mid[0]} y={mid[1] + 4} textAnchor="middle" className="am-count-text">{h.count}</text>
              <title>{h.source} gave a case to {h.target} {h.count} time(s), last at {clock(h.last_time)} UTC</title>
            </g>
          )
        })}
        {data.agents.map((a) => (
          <Node key={a.name} x={at[a.title].x} y={at[a.title].y} title={a.title} icon={a.created ? 'gem' : a.phase} state={a.now.state} tone={a.created ? 'created' : ''}
            note={a.now.state !== 'standby' ? (a.now.helper || STATE[a.now.state]) : `${a.sub_agents.length} sub-agents${a.record ? ` · ${num(a.record.steps)} steps` : ''}`}
            picked={near(a.title)} onPick={() => setPicked(picked === a.title ? null : a.title)} />
        ))}
      </svg>
      <div className="legend pm-legend">
        <span><i className="am-key plain" />May hand over (from the charter)</span>
        <span><i className="am-key real" />Really handed over, with the count</span>
        <span><i className="am-key make" />Creates</span>
        <span><Icon name="gem" size={13} />Created by the factory's agents</span>
        <span><Dot state="working" />Working now</span>
      </div>
    </div>
  )
}

function Detail({ data, title, act, close }) {
  const a = data.agents.find((x) => x.title === title)
  const other = [data.orchestrator, data.supervisor, ...data.factory].find((x) => x.title === title)
  const x = a ?? other
  if (!x) return null
  const from = data.handovers.filter((h) => h.target === title)
  const to = data.handovers.filter((h) => h.source === title)
  const r = x.record
  return (
    <div className="detail">
      <div className="card-head"><h3><Icon name={a ? (a.created ? 'gem' : a.phase) : 'factory'} />{x.title}</h3><button className="link" onClick={close}>Close</button></div>
      <p>{x.mission}</p>
      <dl className="pairs">
        <dt>Now</dt><dd><Dot state={x.now.state === 'standby' ? 'standby' : 'working'} /> {STATE[x.now.state] ?? x.now.state}{x.now.text ? `: ${x.now.text}` : ''}{x.now.where ? ` (${x.now.where})` : ''}</dd>
        <dt>Record</dt><dd>{r ? `${num(r.steps)} steps in ${num(r.runs)} runs: ${num(r.tools)} tool calls, ${num(r.reports)} reports, ${num(r.errors)} errors. Last worked ${day(r.last_time)} UTC.` : 'Has not worked yet.'}</dd>
        {a && <><dt>Phase</dt><dd>{data.phases.find((p) => p.id === a.phase)?.title}</dd></>}
        {a && <><dt>Responsible for</dt><dd>{a.uses.join(' ') || 'nothing of its own'}</dd></>}
        {a && <><dt>May hand over to</dt><dd>{a.hands_to.join(', ') || 'nobody'}</dd></>}
        {to.length > 0 && <><dt>Really handed to</dt><dd>{to.map((h) => `${h.target} (${h.count})`).join(', ')}</dd></>}
        {from.length > 0 && <><dt>Received from</dt><dd>{from.map((h) => `${h.source} (${h.count})`).join(', ')}</dd></>}
        {a?.created && (
          <>
            <dt>Created because</dt><dd>{a.created.need}</dd>
            <dt>Asked for by</dt><dd>{a.created.requested_by}{a.created.gap ? `, for the gap ${a.created.gap}` : ''}{a.created.time ? ` at ${day(a.created.time)} UTC` : ''}</dd>
            {a.created.models && <><dt>Written and reviewed by</dt><dd className="mono">{a.created.models.written_by} · reviewed by {a.created.models.reviewed_by}</dd></>}
            {a.created.worth && <><dt>What it was worth</dt><dd>{a.created.worth.advice}{a.created.worth.cases ? ` ${num(a.created.worth.tools)} tool calls, ${num(a.created.worth.reports)} reports, ${num(a.created.worth.errors)} errors; ${num(a.created.worth.closed)} of its cases closed, ${num(a.created.worth.needs_person)} went to a person.` : ''}</dd></>}
            {a.created.supports && <><dt>Works under</dt><dd>{String(a.created.supports)}</dd></>}
          </>
        )}
      </dl>
      {a && (
        <>
          <h4>Sub-agents and their tools</h4>
          <ul className="subs-list">
            {a.sub_agents.map((s) => (
              <li key={s.title}>
                <b>{s.title}</b> <span>{s.mission}</span>
                <span className="tools">{s.tools.map((t) => <code key={t.name} title={t.use}>{t.approval && <Icon name="lock" size={12} />}{t.name}</code>)}</span>
              </li>
            ))}
          </ul>
          <p className="note"><Icon name="lock" size={12} /> changes a system: runs only inside the approved response plan, or after a person says yes.</p>
          {a.created && <button className="quiet" onClick={() => act('agents/retire', { name: a.name }, `Remove ${a.title} from the team?`, () => `${a.title} was removed.`)}>Remove this agent</button>}
        </>
      )}
    </div>
  )
}

const FIX = { rule: ['a detection rule', 'Rule Author'], agent: ['a specialist agent', 'Architect, Builder and Reviewer'] }

function Supervision({ s, ai, act, follow }) {
  const [need, setNeed] = useState('')
  const [error, setError] = useState('')
  const ready = ai.agents.length > 0
  const fill = (g) => {
    if (!window.confirm(`Let the factory's agents write ${FIX[g.fix][0]} for this gap? This calls the AI models, which is billed. You decide at the end whether it joins.`)) return
    api('supervisor/fill', { gap: g.id }).then((r) => follow(r.run), (e) => setError(e.message))
  }
  const ask = () => api('runs', { kind: 'agent', target: need.trim() }).then((r) => { setNeed(''); follow(r.id) }, (e) => setError(e.message))
  const open = s.gaps.filter((g) => g.status === 'open' || g.status === 'being filled')
  const rest = s.gaps.filter((g) => !open.includes(g))
  return (
    <section className="card">
      <div className="card-head">
        <h2><Icon name="eye" />The Supervisor: what is the team missing?</h2>
        <span className={`status ${s.auto ? 'done' : 'waiting'}`}><i />{s.auto ? 'Fills gaps by itself' : 'Waits for you to start each one'}</span>
      </div>
      <p>The Supervisor compares what attackers really did here with what the team can see and handle: events from attackers that no rule
        watches, kinds of attack with no specialist, and rules whose alerts are mostly noise. It finds the gaps in code. The factory's
        agents fill them with live AI, and a person approves every new agent and rule before it joins.</p>
      <div className="controls">
        <button className="quiet" onClick={() => act('supervisor/auto', { auto: !s.auto }, s.auto ? null
          : `Let the Supervisor start the factory by itself for every open gap? Each one calls the AI models, which is billed. At most ${s.limit_per_hour} an hour.`)}>
          {s.auto ? 'Stop filling gaps automatically' : 'Fill gaps automatically'}</button>
        <span className="note">{s.started_this_hour} of {s.limit_per_hour} started this hour. AI models: {ready ? `${ai.agents[0].split('/').at(-1)} on ${ai.host}` : 'not set up in .env'}.</span>
      </div>
      {error && <p role="alert">{error}</p>}
      {open.length ? (
        <ul className="gaps">
          {open.map((g) => (
            <li key={g.id} className={g.status === 'being filled' ? 'busy' : ''}>
              <div>
                <h3>{g.title}<span className={`chip ${g.status === 'being filled' ? 'warn' : 'bad'}`}>{g.status}</span></h3>
                <p>{g.detail}</p>
                <small>Fix: {FIX[g.fix][0]}, written by the {FIX[g.fix][1]} · <span className="mono">{g.id}</span></small>
              </div>
              <div className="controls">
                {g.status === 'being filled'
                  ? <button className="quiet" onClick={() => follow(g.run)}>Follow the work</button>
                  : <><button disabled={!ready} onClick={() => fill(g)}>Fill this gap</button><button className="quiet" onClick={() => act('supervisor/dismiss', { gap: g.id })}>Dismiss</button></>}
              </div>
            </li>
          ))}
        </ul>
      ) : <Empty>No open gap. Gaps appear when an attack does something that no rule watches or no agent specializes in.</Empty>}
      {rest.length > 0 && (
        <details>
          <summary>Filled or dismissed ({rest.length})</summary>
          <ul className="gaps">
            {rest.map((g) => (
              <li key={g.id}><div><h3>{g.title}<span className={`chip ${g.status === 'filled' ? 'good' : ''}`}>{g.status}</span></h3>
                <small>{g.filled ? `Filled by ${g.filled.by}: ${g.filled.what}${g.filled.time ? ` at ${day(g.filled.time)} UTC` : ''}` : g.detail}</small></div>
                <div className="controls">{g.status === 'dismissed' && <button className="quiet" disabled={!ready} onClick={() => fill(g)}>Fill it after all</button>}</div></li>
            ))}
          </ul>
        </details>
      )}
      <h3 className="section-title">Ask for an agent in your own words</h3>
      <label className="field">What is the team missing?
        <textarea rows={3} maxLength={600} value={need} placeholder="For example: nobody on the team knows how attackers misuse file uploads to keep a way back in." onChange={(e) => setNeed(e.target.value)} />
      </label>
      <div className="controls">
        <button disabled={!ready || need.trim().length < 20} onClick={ask}>Let the factory create it</button>
        <span className="note">{need.trim().length}/600 characters, at least 20. The new agent can only read; it cannot change any system.</span>
      </div>
    </section>
  )
}

function Work({ runId, close }) {
  const run = useRunEvents(runId)
  const active = ['running', 'waiting'].includes(run.status)
  const shown = run.events.filter((e) => ['building', 'step', 'note', 'replay', 'created', 'outcome', 'error', 'answer'].includes(e.type))
  return (
    <section className={`card ${active ? 'working' : ''}`}>
      <div className="card-head">
        <h2><Icon name="factory" />{run.name ?? 'The factory at work'}</h2>
        <span className="controls">
          <span className={`status ${run.status}`}><i />{run.status}</span>
          {active && <button className="quiet" onClick={() => api(`runs/${runId}/stop`, {}).catch(() => {})}>Stop</button>}
          <button className="link" onClick={close}>Close</button>
        </span>
      </div>
      {run.error && <p role="alert">{run.error}</p>}
      <Question runId={runId} run={run} />
      <ol className="log">
        {shown.map((e, i) => (
          <li key={i} className={`step ${e.type === 'created' ? 'made' : e.type === 'error' || e.tone === 'bad' || e.ok === false ? 'bad' : e.tone === 'good' || e.ok ? 'good' : ''}`}>
            {e.type === 'building' && <p><b>Asked for by {e.requested_by}:</b> {e.need}</p>}
            {e.type === 'step' && <p><b>{e.agent}:</b> {e.text}</p>}
            {e.type === 'note' && <p className="note">{e.text}</p>}
            {e.type === 'replay' && (
              <>
                <p><b>Replay of {e.rule} on the stored events:</b> {Object.entries(e.figures).map(([k, v]) => `${words(k)} ${num(v)}`).join(' · ')}</p>
                {e.examples?.length > 0 && <details className="tool"><summary>Examples it would have fired on</summary><pre>{JSON.stringify(e.examples, null, 1)}</pre></details>}
              </>
            )}
            {e.type === 'created' && <p><b>{e.agent}</b> {e.mission}{e.sub_agents?.length ? ` Sub-agents: ${e.sub_agents.join(', ')}.` : ''}</p>}
            {e.type === 'answer' && <p className="note">A person answered: {e.yes ? 'yes' : 'no'}.</p>}
            {e.type === 'outcome' && <p><b>{e.text}</b></p>}
            {e.type === 'error' && <p><b>The run failed.</b> {e.text}</p>}
          </li>
        ))}
        {active && !shown.length && <li className="step"><p className="note">Starting...</p></li>}
      </ol>
    </section>
  )
}

const KIND = { took_over: 'took over', report: 'reported', handover: 'handed over', task: 'worked', tool: 'used a tool', created: 'created', asked_person: 'asked a person',
  answer: 'got an answer', result: 'finished', error: 'error', factory: 'factory' }

export function Agents({ runId }) {
  const [data, error, reload] = useLive('agents', 3000)
  const [picked, setPicked] = useState(null)
  const [message, act] = useAct(reload)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  const follow = (id) => { window.location.hash = `#/agents/${id}` }
  const created = data.agents.filter((a) => a.created)
  const busy = [data.orchestrator, data.supervisor, ...data.factory, ...data.agents].filter((a) => a.now.state !== 'standby')
  const usage = data.ai.usage
  return (
    <>
      <header className="page-head">
        <h1><Icon name="agents" size={26} />Agents</h1>
        <p>The SOC as a team of agents. Each main agent owns one part of the lifecycle and leads sub-agents, and only sub-agents have tools.
          The Orchestrator gives each case to the next agent. The Supervisor finds what the team is missing, and the factory's agents
          (Architect, Builder, Reviewer, Rule Author) create the agent or rule that fills the gap.</p>
      </header>
      {message && <p role="status" className="note">{message}</p>}
      <Stats items={[
        ['Agents', num(data.agents.length), `${num(data.agents.reduce((n, a) => n + a.sub_agents.length, 0))} sub-agents`],
        ['Created by agents', num(created.length), created.length ? created.map((a) => a.title).join(', ') : 'none yet'],
        ['Working now', num(busy.length), busy.length ? busy.map((a) => a.title).join(', ') : 'all on standby'],
        ['Real handovers', num(data.handovers.reduce((n, h) => n + h.count, 0)), 'recorded while agents worked cases'],
        ['AI calls this hour', usage ? `${num(usage.last_hour)}/${num(usage.budget_per_hour)}` : '–', usage?.last ? `last: ${usage.last.model.split('/').at(-1)} at ${clock(usage.last.time)}` : 'no AI call yet'],
      ]} />
      {runId && <Work key={runId} runId={runId} close={() => { window.location.hash = '#/agents' }} />}
      <section className="card">
        <div className="card-head"><h2>The agent map</h2><small>choose an agent to see its sub-agents, tools and record</small></div>
        <AgentMap data={data} picked={picked} setPicked={setPicked} />
        {picked && <Detail data={data} title={picked} act={act} close={() => setPicked(null)} />}
      </section>
      {data.supervision.enabled
        ? <Supervision s={data.supervision} ai={data.ai} act={act} follow={follow} />
        : <section className="card"><p>The Supervisor needs the infrastructure. Start the SOC with: <code>python run.py</code></p></section>}
      <section className="card">
        <div className="card-head"><h2>Agents that agents created</h2><small>each one was approved by a person before it joined</small></div>
        {created.length ? (
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Created agents">
            <table>
              <thead><tr><th>Agent</th><th>Phase</th><th>Created because</th><th>Asked for by</th><th>Written by / reviewed by</th><th>Worth so far</th><th>When (UTC)</th></tr></thead>
              <tbody>
                {created.map((a) => (
                  <tr key={a.name}>
                    <td><button className="link" onClick={() => setPicked(a.title)}><b>{a.title}</b></button></td><td>{data.phases.find((p) => p.id === a.phase)?.title}</td>
                    <td>{a.created.need}</td><td>{a.created.requested_by}{a.created.gap && <small> {a.created.gap}</small>}</td>
                    <td className="mono">{a.created.models ? `${a.created.models.written_by} / ${a.created.models.reviewed_by}` : '–'}</td>
                    <td>{a.created.worth?.unused ? <span className="chip warn">{a.created.worth.advice}</span> : a.created.worth?.advice ?? '–'}</td><td className="short">{day(a.created.time)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No agent has been created yet. Fill a gap above, or ask for an agent in your own words.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>What the agents did, newest first</h2><small>every step is stored; the AI model is named where one was used</small></div>
        {data.activity.length ? (
          <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Agent activity">
            <table>
              <thead><tr><th>Time (UTC)</th><th>Agent</th><th>Did</th><th>What</th><th>Case</th><th>Model</th></tr></thead>
              <tbody>
                {data.activity.map((r) => (
                  <tr key={r.number}>
                    <td className="short">{clock(r.time)}</td><td><b>{r.agent}</b>{r.sub_agent && <small> {r.sub_agent}</small>}</td>
                    <td>{KIND[r.kind] ?? words(r.kind)}{r.tool && <code> {r.tool}</code>}{r.target && ` → ${r.target}`}</td>
                    <td>{r.text}</td><td className="short">{r.campaign}</td><td className="mono">{r.model.split('/').at(-1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No agent has worked yet. Detection, verdicts, prediction and the response playbook run in code; agents work when a case is opened or a gap is filled.</Empty>}
      </section>
    </>
  )
}
