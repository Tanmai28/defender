// Command Center: the whole SOC on one screen. Every figure is read from the SOC's own database and the infrastructure's controls.
import { Icon } from './icons.jsx'
import { usePulse } from './pulse.jsx'
import { clock, Dot, Empty, Line, num, Off, pct, Sev, span, Stats, useLive, Verdict, words } from './ui.jsx'

function Lifecycle({ phases, p, cases }) {
  const healthy = p.sensors.filter((s) => s.state === 'reporting').length
  const repairs = (p.actions ?? []).filter((a) => ['rebuild_host', 'reset_credentials', 'verify_repair', 'quarantine_file'].includes(a.action)).length
  const live = {
    identify: [`${healthy}/${p.sensors.length}`, 'sensors reporting', '#/telemetry'],
    monitor: [num(p.last_minute), 'events in the last minute', '#/telemetry'],
    detect: [num(p.alerts), `alerts, ${num(p.verdicts?.real ?? 0)} judged real`, '#/signals'],
    protect: [p.blocked == null ? '–' : num(p.blocked), 'blocked at the gateway now', '#/response'],
    heal: [num(repairs), 'repair steps in the last 10 actions', '#/response'],
    manage: [num(cases), 'cases opened by the desk', '#/cases'],
  }
  return (
    <ol className="lifecycle" aria-label="The SOC, phase by phase">
      {phases.map((ph, i) => {
        const [value, note, link] = live[ph.id] ?? ['–', '', '#/']
        return (
          <li key={ph.id}>
            <a href={link}>
              <small><Icon name={ph.id} size={15} />{i + 1}. {ph.title}</small>
              <b>{value}</b>
              <span>{note}</span>
            </a>
          </li>
        )
      })}
    </ol>
  )
}

function Attacks({ t }) {
  if (!t?.enabled) return null
  const shown = (t.campaigns.some((c) => c.active) ? t.campaigns.filter((c) => c.active) : t.campaigns).slice(0, 3)
  const labels = t.graph.stage_labels
  return (
    <section className="card span-2">
      <div className="card-head"><h2><Icon name="route" />Attacks, step by step</h2><a className="text-link" href="#/trajectory">Open the attack trajectory</a></div>
      {shown.length ? shown.map((c) => {
        const reached = new Set(c.seen.map((s) => s.stage))
        const held = c.senders?.all_refused
        const next = held ? null : c.next[0]
        const last = c.seen.at(-1) ?? c.others?.at(-1)
        return (
          <article key={c.id} className="attack">
            <header>
              <a className="mono text-link" href={`#/trajectory/${c.id}`}>{c.id}</a><Sev value={c.severity} />
              <span className={`state ${c.active && !held ? 'bad' : ''}`}>{held ? 'Stopped at the gateway' : c.active ? 'Active now' : `Quiet since ${clock(c.last_time)}`}</span>
            </header>
            <ol className="chain">
              {t.graph.stages.map((s) => <li key={s} className={reached.has(s) ? 'reached' : next?.stage === s ? 'coming' : ''}>{labels[s]}</li>)}
            </ol>
            <p>
              {last && <><b>Last seen:</b> {last.title ?? last.name} at {clock(last.time ?? last.first_time)}.{' '}</>}
              {next ? <><b>Most likely next:</b> {next.title} ({pct(100 * next.probability)}).</> : held ? 'Every address it used is refused.' : c.status === 'closed' ? 'The case is closed.' : c.seen.length ? 'Every next step is closed.' : 'No step of the attack graph was seen, so none is predicted.'}
              {c.closed_off.length > 0 && <> <b>Doors closed:</b> {c.closed_off.length}.</>}
            </p>
          </article>
        )
      }) : <Empty>No attack has reached the gateway. When one does, its steps and the predicted next step appear here.</Empty>}
    </section>
  )
}

function Stream({ recent }) {
  return (
    <section className="card stream-card span-2">
      <div className="card-head"><h2><Icon name="monitor" />Live events</h2><a className="text-link" href="#/telemetry">Observability</a></div>
      {recent.length ? (
        <ol className="stream" aria-label="The newest events">
          {recent.map((e) => (
            <li key={e.id} className={`${e.status >= 400 ? 'denied' : ''} fresh`}>
              <time>{clock(e.time)}</time><span className="src">{e.component}</span><span className="kind">{words(e.kind)}</span>
              <span className="who">{e.client_address}{e.username ? ` ${e.username}` : ''}</span><span className="path">{e.path}</span><span className="code">{e.status ?? ''}</span>
            </li>
          ))}
        </ol>
      ) : <Empty>No events yet.</Empty>}
    </section>
  )
}

function Ahead({ ready }) {
  if (!ready?.enabled) return null
  const tests = Object.values(ready.patching?.last?.tests ?? {})
  const open = tests.filter((x) => x.open).length
  const r = ready.recovery ?? {}
  const urgent = [...(r.running ?? [])].sort((a, b) => (a.left_seconds ?? 0) - (b.left_seconds ?? 0))[0]
  const finished = (r.met ?? 0) + (r.missed ?? 0)
  return (
    <section className="card ahead">
      <div className="card-head"><h2><Icon name="predict" />Ahead of the attacker?</h2><a className="text-link" href="#/readiness">Readiness</a></div>
      <Stats items={[
        ['Weak points open', tests.length ? `${open} of ${tests.length}` : '–', ready.patching?.enabled ? 'closed by the self-scan' : 'self-scan only reports', tests.length ? (open ? 'bad' : 'good') : ''],
        ['Early warning', span(ready.warning?.warning), `${num(ready.warning?.stopped_before_exploit)} stopped before any exploit`],
        [`Recovered in ${r.minutes ?? 15} min`, finished ? `${r.met} of ${finished}` : '–', urgent ? `${urgent.campaign}: ${span(urgent.left_seconds)} left` : 'no clock running', urgent && urgent.left_seconds < 300 ? 'warn' : ''],
        ['Audit trail', ready.audit?.chain?.intact === false ? 'Broken' : 'Intact', `${num(ready.audit?.chain?.entries)} chained entries`, ready.audit?.chain?.intact === false ? 'bad' : 'good'],
        ['ARTEX rows covered', `${ready.artex.totals.covered} + ${ready.artex.totals.partial} partly`, `of ${ready.artex.applicable} possible in this lab`],
      ]} />
    </section>
  )
}

export function Command({ data }) {
  const p = usePulse()
  const [r] = useLive('resilience?minutes=15', 5000)
  const [t] = useLive('trajectory', 4000)
  const [cases] = useLive('cases', 6000)
  const [ready] = useLive('readiness', 5000)
  if (!p) return <p role="status">Loading...</p>
  if (!p.enabled) {
    return (
      <>
        <header className="page-head"><h1>Command Center</h1></header>
        <Off what="The Command Center" />
      </>
    )
  }
  const now = Math.floor(Date.now() / 60000)
  const by = Object.fromEntries(p.per_minute.map((m) => [m.minute, m.events]))
  const points = Array.from({ length: 30 }, (_, i) => now - 29 + i).map((m) => ({ time: new Date(m * 60000).toISOString().slice(11, 16), value: by[m] ?? 0 }))
  const accuracy = t?.enabled ? t.accuracy : null
  const asks = r?.enabled ? r.deadlines : []
  return (
    <>
      <header className="page-head">
        <span className="kicker">Live · read from real traffic</span>
        <h1>Command Center</h1>
        <p>The SOC watches every request through the gateway on port 8100, judges each alert as real or false, predicts the attacker's next
          step and closes it first, and keeps customers served while it does. {data.agents} agents with {data.sub_agents} sub-agents
          stand behind it{data.created_agents ? `, ${data.created_agents} of them created by the factory's agents` : ''}.</p>
      </header>
      <Stats items={[
        ['Customers served', r?.enabled ? pct(r.customers_served_share, 1) : '–', 'of customer requests, last 15 minutes', r?.customers_served_share != null && r.customers_served_share < 99 ? 'warn' : ''],
        ['Attack traffic refused', r?.enabled ? pct(r.attack_refused_share, 1) : '–', `${num(r?.attackers ?? 0)} attacking addresses known`],
        ['Time to detect', r?.enabled ? span(r.speed.detect) : '–', 'median, event to alert'],
        ['Time to contain', r?.enabled ? span(r.speed.contain) : '–', `median, alert to first block; ${num(r?.speed?.contained ?? 0)} campaigns`],
        ['Predictions right', accuracy?.checked ? `${accuracy.in_top_three}/${accuracy.checked}` : '–', 'next step was in the top three'],
        ['AI calls this hour', num(p.ai_last_hour), p.agents_working?.length ? `${p.agents_working.length} agents working` : 'agents on standby'],
      ]} />
      <Lifecycle phases={data.phases} p={p} cases={cases?.enabled ? cases.cases.length : 0} />
      <Ahead ready={ready} />
      <div className="command">
        <Attacks t={t} />
        <section className="card">
          <div className="card-head"><h2><Icon name="funnel" />Alerts and verdicts</h2><a className="text-link" href="#/signals">Signals</a></div>
          {p.latest_alerts?.length ? (
            <ol className="mini">
              {p.latest_alerts.map((a) => (
                <li key={a.id} className={`sev-line ${a.severity}`}>
                  <span><b>{a.rule}</b> {a.name}</span>
                  <small>{clock(a.last_time)} · {a.key} {a.campaign && <a className="text-link" href={`#/trajectory/${a.campaign}`}>{a.campaign}</a>}</small>
                  <span><Verdict value={a.verdict} score={a.confidence} /></span>
                </li>
              ))}
            </ol>
          ) : <Empty>No rule has fired.</Empty>}
        </section>
        <section className="card">
          <div className="card-head"><h2><Icon name="protect" />What the SOC did</h2><a className="text-link" href="#/response">Response</a></div>
          {p.actions?.length ? (
            <ol className="mini">
              {p.actions.map((a) => (
                <li key={a.number} className={`act ${a.outcome}`}>
                  <span><b>{words(a.action)}</b> {a.target}</span>
                  <small>{clock(a.time)} · {a.actor} · {a.outcome}{a.approved_by ? ` · approved by ${a.approved_by}` : ''}</small>
                </li>
              ))}
            </ol>
          ) : <Empty>No action yet.</Empty>}
        </section>
        <Stream recent={p.recent} />
        <section className="card">
          <div className="card-head"><h2><Icon name="clock" />Waiting for you</h2><small>{asks.length ? `${asks.length} open` : 'nothing open'}</small></div>
          {asks.length ? (
            <ol className="mini">
              {asks.slice(0, 6).map((d) => (
                <li key={d.id} className={`sev-line ${d.left_seconds < 0 ? 'critical' : d.severity}`}>
                  <span><b>{d.id}</b> {d.what}</span>
                  <small>{d.left_seconds < 0 ? `late by ${span(-d.left_seconds)}` : `${span(d.left_seconds)} left`} · on the page {d.where}</small>
                </li>
              ))}
            </ol>
          ) : <Empty>No decision is waiting for a person.</Empty>}
        </section>
        <section className="card">
          <div className="card-head"><h2><Icon name="agents" />Agents</h2><a className="text-link" href="#/agents">Agent map</a></div>
          {p.agents_working?.length
            ? <ul className="working-list">{p.agents_working.map((a) => <li key={a}><Dot state="working" />{a}</li>)}</ul>
            : <Empty>Every agent is on standby. The code path (detect, judge, predict, respond) runs without them; agents work cases and fill gaps.</Empty>}
          {p.next?.length > 0 && <p className="note"><Icon name="predict" size={14} /> Predictor: {p.next.map((n) => `${n.campaign} → ${n.title} (${pct(100 * n.probability)})`).join('; ')}</p>}
        </section>
        <section className="card span-2">
          <div className="card-head"><h2><Icon name="monitor" />Events per minute</h2><small>last 30 minutes, heartbeats left out</small></div>
          <Line points={points} label="Events" />
        </section>
      </div>
    </>
  )
}
