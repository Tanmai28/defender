// The live scenario: an attack run by AI agents, and the SOC's answer to it.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { AgentBuild, Assignments, AttackMap, PhaseStrip, Story } from './picture.jsx'
import { Controls, Gate, Result, Step } from './running.jsx'
import { isActive, useRun } from './store.js'
import { Line, View } from './views.jsx'

const SOURCES = [
  ['Microsoft', 'https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/'],
  ['Google', 'https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks'],
  ['Check Point', 'https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/'],
]
const GOALS = {
  map: ['Customer portal', 'server', 'Address blocked, slowed'], break_in: ['Portal servers', 'server', 'Isolated and rebuilt'], password: ['Service password', 'lock', 'Password changed'],
  records: ['Customer records', 'data', 'Password changed'], payments: ['Payments', 'manage', 'Password changed'],
}
const WAY = { none: 'none', trying: 'seen', slowed: 'seen', reached: 'through', blocked: 'stopped', repaired: 'repaired' }

const lanesOf = (stages, now) => stages.map((s) => {
  const state = now.stages[s.id]
  const [target, icon, shield] = GOALS[s.id]
  return { id: s.id, tries: s.title, target, icon, way: WAY[state], status: STAGE[state], latest: ['trying', 'slowed', 'reached'].includes(state),
    shield: ['slowed', 'repaired'].includes(state) ? shield : state === 'blocked' ? (s.id === 'break_in' ? 'Upload form fixed' : shield) : '' }
})

const STAGE = { none: 'Not started', trying: 'Trying', slowed: 'Slowed down', reached: 'Succeeded', blocked: 'Blocked', repaired: 'Repaired' }
const TONE = { trying: 'warn', slowed: 'good', reached: 'bad', blocked: 'good', repaired: 'good', Healthy: 'good', Attacked: 'bad', Isolated: 'warn', Rebuilding: 'warn' }
const time = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`

export function Alerts({ events, phone }) {
  const list = events.filter((e) => e.type === 'notify').reverse()
  const delivery = Object.fromEntries(events.filter((e) => e.type === 'delivery').map((e) => [e.id, e]))
  return (
    <section className="card alerts-feed">
      <header className="card-head"><h3><Icon name="bell" />Alerts</h3><small>{phone ? 'Also sent to your phone' : 'Phone alerts are off'}</small></header>
      {!list.length && <p className="note">Alerts appear here as they are sent.</p>}
      <ol aria-live="polite">
        {list.map((e) => (
          <li key={e.id} className={`alert ${e.severity}`}>
            <b>{e.title}</b>
            <p>{e.message}</p>
            <small>{e.severity[0].toUpperCase() + e.severity.slice(1)}{e.phone && (delivery[e.id] ? (delivery[e.id].ok ? ', sent to phone' : ', could not reach the phone service') : ', sending to phone')}</small>
          </li>
        ))}
      </ol>
    </section>
  )
}

export function Activity({ events, active }) {
  const steps = events.filter((e) => ['step', 'note', 'created', 'answer'].includes(e.type))
  const latest = events.findLast((e) => e.type === 'step')
  return (
    <section className="card">
      <header className="card-head"><h3>What the agents are doing</h3>{active && latest && <small>Latest: {latest.agent}</small>}</header>
      <ol className="log">
        {[...steps].reverse().map((e, i) => {
          const key = steps.length - i
          if (e.type === 'created') return <li key={key} className="step made"><small>New agent, requested by {e.requested_by}</small><p><b>{e.agent}</b> joined the team with {e.sub_agents.join(' and ')}.</p></li>
          if (e.type === 'answer') return <li key={key} className={`step ${e.yes ? 'good' : 'bad'}`}><small>You</small><p>{e.yes ? 'Approved' : 'Denied'}: {events.find((q) => q.type === 'approval' && q.id === e.id).title}</p></li>
          return e.type === 'note' ? <li key={key} className="step"><p>{e.text}</p></li> : <Step key={key} e={e} />
        })}
      </ol>
    </section>
  )
}

export function AgentsHere({ events, active }) {
  const steps = events.filter((e) => e.type === 'step')
  const agents = [...new Set(steps.map((e) => e.agent))]
  return (
    <section className="card">
      <header className="card-head"><h3>Agents on this attack</h3><a className="text-link" href="#/agents">Open repository</a></header>
      <ul className="systems">
        {agents.map((a) => <li key={a}><Icon name={steps.find((e) => e.agent === a).phase} />{a}<span className="state">{active && steps.at(-1).agent === a ? 'Working' : `${steps.filter((e) => e.agent === a).length} done`}</span></li>)}
      </ul>
    </section>
  )
}

export function Attack({ data, mode }) {
  const { scenario } = data
  const id = `attack:${scenario.id}`
  const run = useRun(id)
  const [options, setOptions] = useState(() => Object.fromEntries(Object.entries(scenario.options).map(([n, o]) => [n, o.default])))
  const events = run?.events ?? []
  const ticks = events.filter((e) => e.type === 'tick')
  const now = ticks.at(-1)
  const agents = [...new Set(events.filter((e) => e.type === 'step').map((e) => e.agent))]
  const active = isActive(run)
  const stages = events.find((e) => e.type === 'world')?.stages
  const found = events.find((e) => e.type === 'result')?.figures['Detected after']
  const warned = events.some((e) => e.type === 'notify')
  return (
    <>
      <header className="page-head">
        <h1>{scenario.title}</h1>
        <p>{scenario.problem}</p>
        <p className="note">A simulation, based on public reports about ARTEX from {SOURCES.map(([name, url], i) => <span key={name}>{i > 0 && (i === 2 ? ' and ' : ', ')}<a className="text-link" href={url} target="_blank" rel="noreferrer">{name}</a></span>)}. No attack code is included.{!mode.live && ' Live AI is off, so the agents follow a script, and the results are calculated.'}</p>
      </header>
      <section className="card bar">
        {Object.entries(scenario.options).map(([name, o]) => (
          <label key={name} className="option">{o.label}
            <select value={options[name]} disabled={active} onChange={(e) => setOptions({ ...options, [name]: e.target.value })}>
              {Object.entries(o.choices).map(([v, t]) => <option key={v} value={v}>{t}</option>)}
            </select>
          </label>
        ))}
        <Controls kind="attack" target={scenario.id} run={run} options={options} mode={mode} label="Start the attack" />
      </section>
      <Gate id={id} run={run} />
      {run && <Result run={run} />}
      {events.filter((e) => e.type === 'show').map((e, i) => <View key={`${run.id}-${i}`} event={e} />)}
      {now && <AttackMap lanes={lanesOf(stages, now)} active={active} events={events} />}
      {run && <PhaseStrip phases={data.phases} events={events} active={active} />}
      <Story events={events} />
      <Assignments events={events} live={events.some((e) => e.job)} />
      <AgentBuild events={events} />
      {now && (
        <>
          <dl className="facts">
            <div><dt>Scenario time</dt><dd>{time(now.t)}</dd></div>
            <div><dt>Customer requests completed</dt><dd>{now.success}%</dd></div>
            <div><dt>Customer records copied</dt><dd className={now.records ? 'bad' : ''}>{now.records.toLocaleString('en-US')}</dd></div>
            <div><dt>Attack</dt><dd>{found ? `Found in ${found}` : warned ? 'Detected' : 'Not seen yet'}</dd></div>
            <div><dt>Agents involved</dt><dd>{agents.length}</dd></div>
          </dl>
        </>
      )}
      {run && (
        <div className="split">
          <div className="stack">
            {now && (
              <section className="card">
                <header className="card-head"><h3>Customer requests completed</h3><small>Same attack, with and without the agents</small></header>
                <Line steady height={210} x="Seconds" y="%" series={[
                  { name: 'With the agents', points: ticks.map((t) => [t.t, t.success]) },
                  { name: 'Without (simulated)', points: ticks.map((t) => [t.t, t.without]), dashed: true }]} />
                <h3>Attacker's requests</h3>
                <Line steady height={150} x="Seconds" y="Per second" series={[{ name: 'Attacker', points: ticks.map((t) => [t.t, t.attack]) }]} />
              </section>
            )}
            {now && (
              <section className="card">
                <h3>Customer services</h3>
                <ul className="systems">
                  {Object.entries(now.servers).map(([name, state]) => <li key={name}><Icon name="server" />{name}<span className={`state ${TONE[state]}`}>{state}</span></li>)}
                  <li><Icon name="data" />Customer records<span className={`state ${now.records ? 'bad' : 'good'}`}>{now.records ? 'Being copied' : 'Safe'}</span></li>
                  <li><Icon name="manage" />Payments<span className={`state ${now.payments ? 'good' : 'bad'}`}>{now.payments ? 'Running' : 'Stopped'}</span></li>
                </ul>
              </section>
            )}
          </div>
          <div className="stack">
            <Activity events={events} active={active} />
            <AgentsHere events={events} active={active} />
          </div>
          <div className="stack">
            <Alerts events={events} phone={mode.phone} />
          </div>
        </div>
      )}
    </>
  )
}
