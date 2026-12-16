// Every agent, what it is doing now, and the factory where agents create agents.
import { useCallback, useEffect, useState } from 'react'
import { Icon } from './icons.jsx'
import { AgentBuild } from './picture.jsx'
import { Controls, Gate, Step } from './running.jsx'
import { api, isActive, useRun } from './store.js'

const STATE = { working: 'Working', 'on the case': 'On the case', standby: 'Standby' }

function Now({ now }) {
  return (
    <>
      <span className={`state ${now.state === 'working' ? 'live' : ''}`}>{STATE[now.state]}</span>
      <span className="doing">{now.text ? <>{now.helper && <b>{now.helper}: </b>}{now.text}{now.state === 'standby' && <small> Last seen in {now.where}.</small>}</> : 'Nothing yet. Run a use case or the live attack.'}</span>
    </>
  )
}

const plain = (tool) => tool.replace(/_/g, ' ')

function Agent({ a, remove }) {
  return (
    <article className={`unit ${a.now.state === 'working' ? 'busy' : ''}`}>
      <div className="main-agent">
        <small>{a.created ? 'Main agent, created by agents' : 'Main agent'}</small>
        <h3>{a.title}</h3>
        <p>{a.mission}</p>
        <dl>
          <dt>Used for</dt><dd>{a.uses.join(' ')}</dd>
          <dt>Hands over to</dt><dd>{a.hands_to.join(', ') || 'Nobody'}</dd>
          <dt>Now</dt><dd><Now now={a.now} /></dd>
        </dl>
        {a.created && <p className="note">Requested by {a.created.requested_by}, because: {a.created.need}</p>}
        {a.created && <button className="quiet" onClick={() => remove(a.name)}>Remove from the team</button>}
      </div>
      <ul className="subs" aria-label={`Sub-agents of ${a.title}`}>
        {a.sub_agents.map((s) => (
          <li key={s.title}>
            <small>Sub-agent</small><b>{s.title}</b><p>{s.mission}</p>
            <details><summary>Uses {s.tools.length} {s.tools.length === 1 ? 'tool' : 'tools'}</summary>
              <ul>{s.tools.map((x) => <li key={x.name}><b>{x.approval && <Icon name="lock" size={14} />}{plain(x.name)}</b> {x.use}{x.approval && ' Needs a person\'s approval.'}</li>)}</ul>
            </details>
          </li>
        ))}
      </ul>
    </article>
  )
}

function Create({ needs, mode, team }) {
  const [need, setNeed] = useState(needs[0].id)
  const [own, setOwn] = useState('')
  const id = 'agent:new'
  const run = useRun(id)
  const custom = need === 'own'
  const taken = !custom && team.some((a) => a.created?.need === needs.find((n) => n.id === need).need)
  const outcome = run?.events.find((e) => e.type === 'outcome')
  const error = run?.error ?? run?.events.find((e) => e.type === 'error')?.text
  return (
    <section className="card">
      <h2>Create an agent</h2>
      <p>Describe a gap. The Architect designs an agent for it, the Builder writes it, policy checks limit it, the Reviewer judges it, and you decide whether it joins. A created agent can read, but never change a system.</p>
      {!mode.live && <p className="note">Live AI is off, so the three agents' words are scripted. The policy checks are real.</p>}
      <fieldset disabled={isActive(run)}>
        <legend>What is missing?</legend>
        {needs.map((n) => <label key={n.id}><input type="radio" name="need" checked={need === n.id} onChange={() => setNeed(n.id)} /><span><b>{n.title}</b> {n.need}</span></label>)}
        <label><input type="radio" name="need" checked={custom} disabled={!mode.live} onChange={() => setNeed('own')} /><span><b>Describe your own</b> {!mode.live && 'Needs live AI, which is off.'}</span></label>
        {custom && <textarea aria-label="Your own need" rows={3} maxLength={600} value={own} onChange={(e) => setOwn(e.target.value)} placeholder="For example: nobody checks whether suppliers still need their access." />}
      </fieldset>
      {taken && !isActive(run) ? <p className="note">An agent already fills this gap. Remove it from the team to create a new one.</p>
        : <Controls id={id} kind="agent" target={custom ? own : need} run={isActive(run) ? run : undefined} mode={mode} label="Create this agent" />}
      <Gate id={id} run={run} />
      {run && <AgentBuild events={run.events} />}
      {run && <ol className="log">{run.events.filter((e) => ['step', 'note'].includes(e.type)).map((e, i) => (e.type === 'step' ? <Step key={i} e={e} /> : <li key={i} className="step"><p>{e.text}</p></li>))}</ol>}
      {outcome && <p role="status" className={`decision ${outcome.ok ? 'good' : 'bad'}`}><Icon name={outcome.ok ? 'check' : 'cross'} size={16} />{outcome.text}</p>}
      {error && <p role="alert" className="decision bad">{error}</p>}
    </section>
  )
}

export function Agents({ data, mode }) {
  const [team, setTeam] = useState(null)
  const [error, setError] = useState('')
  const [view, setView] = useState(data.phases[0].id)
  const load = useCallback(() => api('repository').then((r) => { setTeam(r); setError('') }, (e) => setError(e.message)), [])
  useEffect(() => { load(); const timer = setInterval(load, 1000); return () => clearInterval(timer) }, [load])
  const remove = (name) => api('agents/retire', { name }).then(load, (e) => setError(e.message))
  if (!team) return <p role="status">{error || 'Loading...'}</p>
  const working = team.agents.filter((a) => a.now.state !== 'standby').length
  const made = team.agents.filter((a) => a.created).length
  return (
    <>
      <header className="page-head"><h1>Agent repository</h1><p>Who is on the team, what each one is for, and what it is doing now.</p></header>
      {error && <p role="alert" className="decision bad">{error}</p>}
      <dl className="facts">
        <div><dt>Main agents</dt><dd>{team.agents.length}</dd></div>
        <div><dt>Sub-agents</dt><dd>{team.agents.flatMap((a) => a.sub_agents).length}</dd></div>
        <div><dt>Active now</dt><dd>{working}</dd></div>
        <div><dt>Created by agents</dt><dd>{made}</dd></div>
      </dl>
      <dl className="terms card">
        <div><dt>Orchestrator</dt><dd>Decides which main agent works next, and what it must find out. It has no tools and cannot act.</dd></div>
        <div><dt>Main agent</dt><dd>Owns one part of the work. It plans, gives tasks to its sub-agents, judges what they find, and hands the case on.</dd></div>
        <div><dt>Sub-agent</dt><dd>A specialist for one task. Only sub-agents use tools, and each has only the tools its task needs.</dd></div>
        <div><dt>Tool</dt><dd>One thing a sub-agent can do, such as search the logs. Tools that change a system wait for a person's approval.</dd></div>
        <div><dt>Factory agent</dt><dd>Creates other agents. New agents can only read, and join only if a person agrees.</dd></div>
      </dl>
      <article className={`card orchestrator ${team.orchestrator.now.state === 'working' ? 'busy' : ''}`}>
        <div><small>Leads all main agents</small><h3><Icon name="orchestrate" size={20} />{team.orchestrator.title}</h3><p>{team.orchestrator.mission}</p></div>
        <div><Now now={team.orchestrator.now} /></div>
      </article>
      <div className="tabs">
        {data.phases.map((p) => <button key={p.id} aria-current={view === p.id ? 'true' : undefined} onClick={() => setView(p.id)}>{p.title} ({team.agents.filter((a) => a.phase === p.id).length})</button>)}
        <button aria-current={view === 'create' ? 'true' : undefined} onClick={() => setView('create')}>Create an agent</button>
      </div>
      {view === 'create' ? (
        <>
          <Create needs={data.needs} mode={mode} team={team.agents} />
          <section className="card roster">
            <h2><Icon name="factory" />The agents that create agents</h2>
            {team.factory.map((f) => <div key={f.title} className="agent row"><span className="who"><b>{f.title}</b><small>{f.mission}</small></span><Now now={f.now} /></div>)}
          </section>
        </>
      ) : (
        <>
          <p>{data.phases.find((p) => p.id === view).outcome}</p>
          {team.agents.filter((a) => a.phase === view).map((a) => <Agent key={a.name} a={a} remove={remove} />)}
        </>
      )}
    </>
  )
}
