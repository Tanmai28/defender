import { useEffect, useRef, useState } from 'react'
import { Icon } from './icons.jsx'
import { Command } from './pulse.jsx'
import { Controls, Gate, Result, Step } from './running.jsx'
import { api, isActive, useRun } from './store.js'
import { View } from './views.jsx'

export function Home({ data }) {
  const facts = [['Agents', data.agents], ['Sub-agents', data.sub_agents], ['Use cases', data.use_cases.length], ['Log events in one day', data.tables.find((t) => t.id === 'logs').rows.toLocaleString('en-US')]]
  return (
    <>
      <header className="hero">
        <span className="kicker">Real SOC · live · this computer</span>
        <h1>Agentic Security Operations Center</h1>
        <p>It watches real systems all the time, recognizes the type of attack, defends against it by itself within a plan a person approved,
          and keeps repairing until a check proves the damage is gone. AI agents investigate; code enforces every limit.</p>
      </header>
      <Command />
      <h2 className="section-title"><Icon name="attack" />Simulations <small>synthetic data, scripted or live AI</small></h2>
      <section className="lead">
        <div>
          <h2>{data.scenario.title}</h2>
          <p>{data.scenario.problem} Watch the agents notice one early, contain it and repair the damage, while customers keep working.</p>
        </div>
        <div className="controls"><a className="primary" href="#/attack">Open the scenario</a><a className="quiet" href="#/live">Live Defense</a></div>
      </section>
      <dl className="facts">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      <section className="card">
        <h2>The lifecycle</h2>
        <div className="table-wrap" tabIndex={0} role="region" aria-label="The lifecycle">
          <table className="phases">
            <thead><tr><th>Phase</th><th>What it achieves</th><th>Use cases to run</th></tr></thead>
            <tbody>
              {data.phases.map((p) => (
                <tr key={p.id}>
                  <td><a href={`#/phase/${p.id}`}><Icon name={p.id} /><b>{p.title}</b></a></td>
                  <td>{p.outcome}</td>
                  <td>{data.use_cases.filter((u) => u.phase === p.id).map((u) => <a key={u.id} className="text-link" href={`#/phase/${p.id}/${u.id}`}>{u.title}</a>)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <div className="loops">
        <p><b>Monitoring never stops.</b> It runs underneath every phase and checks each event.</p>
        <p><b>Healing repeats.</b> If a repair check fails, the case goes back to Detect to find what was missed. After three visits, a person takes over.</p>
        <p><b>The team grows.</b> When agents find a gap, they can design a new agent. Policy checks limit it, and a person decides whether it joins.</p>
      </div>
    </>
  )
}

function UseCase({ useCase, mode }) {
  const id = `usecase:${useCase.id}`
  const run = useRun(id)
  const [options, setOptions] = useState(() => Object.fromEntries(Object.entries(useCase.options).map(([n, o]) => [n, o.default])))
  const events = run?.events ?? []
  return (
    <>
      <section className="card">
        <h2>{useCase.title}</h2>
        <p>{useCase.problem}</p>
        <p className="note">Led by the {useCase.agent}</p>
        {Object.entries(useCase.options).map(([name, o]) => (
          <label key={name} className="option">{o.label}
            <select value={options[name]} disabled={isActive(run)} onChange={(e) => setOptions({ ...options, [name]: e.target.value })}>
              {Object.entries(o.choices).map(([v, t]) => <option key={v} value={v}>{t}</option>)}
            </select>
          </label>
        ))}
        <Controls kind="usecase" target={useCase.id} run={run} options={options} mode={mode} label="Run this use case" />
      </section>
      {run && (
        <div className="run">
          <aside className="card feed">
            <h3>Agents at work</h3>
            <ol>{events.map((e, i) => (e.type === 'step' ? <Step key={i} e={e} /> : e.type === 'note' ? <li key={i} className="step ai"><p>{e.text}</p></li>
              : e.type === 'answer' ? <li key={i} className={`step ${e.yes ? 'good' : 'bad'}`}><small>You</small><p>{e.yes ? 'Approved' : 'Denied'}: {events.find((q) => q.type === 'approval' && q.id === e.id).title}</p></li> : null))}</ol>
          </aside>
          <div className="stack">
            <Gate id={id} run={run} />
            <Result run={run} />
            {events.map((e, i) => e.type === 'show' && <View key={`${run.id}-${i}`} event={e} />)}
          </div>
        </div>
      )}
    </>
  )
}

export function Phase({ data, phase, useCase, mode }) {
  const cases = data.use_cases.filter((u) => u.phase === phase.id)
  const chosen = cases.find((u) => u.id === useCase) ?? cases[0]
  return (
    <>
      <header className="page-head">
        <h1><Icon name={phase.id} size={26} />{phase.title}</h1>
        <p>{phase.outcome}</p>
      </header>
      <nav className="tabs" aria-label="Use cases">
        {cases.map((u) => <a key={u.id} href={`#/phase/${phase.id}/${u.id}`} aria-current={u === chosen ? 'page' : undefined}>{u.title}</a>)}
      </nav>
      <UseCase key={chosen.id} useCase={chosen} mode={mode} />
    </>
  )
}

/** Groups the events of a case by the agent that was working. */
export function visits(events) {
  const list = []
  for (const e of events) {
    if (e.type === 'agent') list.push({ ...e, work: [] })
    else if (e.type === 'report' && list.length) list.at(-1).report = e
    else if (e.type === 'assign' && list.length) list.at(-1).assign = e
    else if (['step', 'tool', 'note', 'answer'].includes(e.type) && list.length) list.at(-1).work.push(e)
  }
  return list
}

export const Tool = ({ e }) => (
  <details className={`tool ${e.error || e.failed_check ? 'bad' : e.changes ? 'acts' : ''}`}>
    <summary><code>{e.tool}</code> {e.args[0]}{e.failed_check && ' (check failed)'}{e.changes && ' (changes a system)'}</summary>
    <pre>{e.result}</pre>
  </details>
)

export function Case({ data, alert, mode }) {
  const id = `case:${alert.id}`
  const run = useRun(id)
  const list = visits(run?.events ?? [])
  const now = list.at(-1)
  const active = isActive(run)
  const end = useRef(null)
  const outcome = useRef(null)
  const wasActive = useRef(active)
  useEffect(() => { // show the outcome when the case finishes
    if (wasActive.current && !active) outcome.current?.scrollIntoView({ block: 'start' })
    wasActive.current = active
  }, [active])
  useEffect(() => { // keep the newest agent in view, unless the person has scrolled away
    if (active && end.current && end.current.getBoundingClientRect().top < window.innerHeight + 500) end.current.scrollIntoView({ block: 'end' })
  }, [run?.events.length, active])
  const blocked = !alert.scripted && !mode.live
  return (
    <>
      <header className="page-head">
        <h1>Full Case</h1>
        <p>Follow one alert through the whole lifecycle, agent by agent, until it is closed or handed to a person.</p>
      </header>
      <nav className="alerts" aria-label="Alerts">
        {data.alerts.map((a) => (
          <a key={a.id} href={`#/case/${a.id}`} className="card" aria-current={a === alert ? 'page' : undefined}>
            <small>{a.id}, {a.time.slice(11, 16)}{!a.scripted && ', live AI only'}</small>
            <b>{a.rule}</b>
            <span>{a.host ?? a.user}</span>
          </a>
        ))}
      </nav>
      <section className="card sticky">
        <ol className="stages">
          {data.phases.map((p) => {
            const count = list.filter((v) => v.phase === p.id).length
            return <li key={p.id} className={active && now?.phase === p.id ? 'active' : count ? 'done' : ''}><Icon name={p.id} />{p.title}{count > 0 && <small>{count}</small>}</li>
          })}
        </ol>
        {blocked ? <p className="note">There is no scripted version of this alert. Turn on live AI to run it.</p>
          : <Controls kind="case" target={alert.id} run={run} mode={mode} label={mode.live ? 'Run with live AI' : 'Run this case'} />}
        {mode.live && !active && !blocked && <p className="note">With live AI this makes over 100 billed requests and can take many minutes. For a quick demo, turn Live AI off first.</p>}
        <Gate id={id} run={run} />
      </section>
      <div ref={outcome} className="outcome">{run && <Result run={run} />}</div>
      <ol className="visits">
        {list.map((v, i) => (
          <li key={i} className={`card ${v === now && active ? 'working' : ''}`}>
            <header className="card-head"><h3><Icon name={v.phase} />{v.agent}</h3>{v.report && <span className={`tag ${v.report.verdict}`}>{v.report.verdict}, {v.report.severity}</span>}</header>
            {v.work.map((e, j) => (e.type === 'tool' ? <Tool key={j} e={e} /> : e.type === 'answer' ? <p key={j} className={`decision ${e.yes ? 'good' : 'bad'}`}><Icon name={e.yes ? 'check' : 'cross'} size={15} />{e.yes ? 'You approved' : 'You denied'}</p>
              : <p key={j} className="sub"><b>{e.sub_agent ?? 'AI model'}: </b>{e.text}</p>))}
            {v.report && <p className="report">{v.report.text} <b>{v.assign ? 'Recommends' : 'Next'}: {v.report.next}</b></p>}
            {v.assign && <p className="assign"><Icon name="orchestrate" /><span><b>Orchestrator gives the case to: {v.assign.to}.</b> {v.assign.task} {v.assign.reason}</span></p>}
          </li>
        ))}
      </ol>
      <div ref={end} />
    </>
  )
}

export function Data({ data }) {
  const [name, setName] = useState('logs')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const [found, setFound] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let current = true
    const wait = setTimeout(() => {
      api(`data/${name}?q=${encodeURIComponent(query)}&page=${page}`)
        .then((r) => current && (setFound({ ...r, name }), setError('')), (e) => current && setError(e.message))
    }, 200)
    return () => { current = false; clearTimeout(wait) }
  }, [name, query, page])
  const pages = found ? Math.max(1, Math.ceil(found.total / found.page_size)) : 1
  return (
    <>
      <header className="page-head"><h1>Data Explorer</h1><p>The made-up company that every use case works on. Some log text was written by the simulated attacker.</p></header>
      <nav className="tabs" aria-label="Tables">
        {data.tables.map((t) => <button key={t.id} aria-current={t.id === name ? 'page' : undefined} onClick={() => { setName(t.id); setPage(0) }}>{t.title} <small>{t.rows.toLocaleString('en-US')}</small></button>)}
      </nav>
      <section className="card">
        <label className="option">Search<input value={query} placeholder="Try FIN-WS-07 or a.rao" onChange={(e) => { setQuery(e.target.value); setPage(0) }} /></label>
        {error && <p role="alert">{error}</p>}
        {found?.name === name && (
          <>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Data">
              <table>
                <thead><tr>{found.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
                <tbody>{found.rows.map((r, i) => <tr key={i}>{found.columns.map((c) => <td key={c}>{r[c]}</td>)}</tr>)}</tbody>
              </table>
            </div>
            <div className="controls">
              <button className="quiet" disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
              <button className="quiet" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button>
              <span className="note" role="status">{found.total ? `Page ${page + 1} of ${pages}, ${found.total.toLocaleString('en-US')} rows` : 'Nothing matches this search.'}</span>
            </div>
          </>
        )}
      </section>
    </>
  )
}
