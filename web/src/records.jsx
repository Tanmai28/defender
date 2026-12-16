// The permanent record of every attack.
import { useEffect, useState } from 'react'
import { StoryTable } from './picture.jsx'
import { api } from './store.js'
import { Table } from './views.jsx'

const tone = (status) => (status === 'Closed' ? 'good' : status === 'In progress' ? 'live' : 'bad')

function Record({ id }) {
  const [r, setRecord] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const load = () => api(`incidents/${id}`).then(setRecord, (e) => setError(e.message))
    load()
    const timer = setInterval(load, 3000) // it may still be going on
    return () => clearInterval(timer)
  }, [id])
  if (!r) return <p role="status">{error || 'Loading...'}</p>
  return (
    <>
      <header className="page-head">
        <a className="text-link" href="#/records">All incident records</a>
        <h1>{r.id}</h1>
        <p>{r.source}. Opened {r.opened}{r.closed && `, closed ${r.closed}`}. <span className={`state ${tone(r.status)}`}>{r.status}</span></p>
        <p className="note">Saved on this computer as <code>{r.file}</code>. The attack activity is synthetic and the systems are simulated.</p>
      </header>
      <dl className="facts">{Object.entries(r.figures).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      <section className="card"><h2>What happened</h2><StoryTable story={r.story} /></section>
      {r.created.length > 0 && <section className="card"><h2>Agents created during the attack</h2>{r.created.map((c) => <p key={c.agent}><b>{c.agent}.</b> {c.mission} Sub-agents: {c.sub_agents.join(', ')}.</p>)}</section>}
      <section className="card"><h2>Decisions by people</h2>{r.decisions.length ? <Table columns={['Time', 'Question', 'Answer']} rows={r.decisions.map((d) => [d.time, d.question, d.answer])} /> : <p className="note">None.</p>}</section>
      <section className="card"><h2>Alerts</h2><Table columns={['Time', 'Alert', 'Severity']} rows={r.alerts.map((a) => [a.time, a.title, a.severity])} /></section>
      <section className="card"><h2>Full timeline</h2><Table columns={['Time', 'Who', 'What']} rows={r.timeline.map((t) => [t.time, t.who, t.ai ? `${t.text} (AI assessment by ${t.ai})` : t.text])} /></section>
    </>
  )
}

export function Records({ id }) {
  const [list, setList] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => { if (!id) api('incidents').then((r) => setList(r.incidents), (e) => setError(e.message)) }, [id])
  if (id) return <Record key={id} id={id} />
  return (
    <>
      <header className="page-head"><h1>Incident records</h1><p>Every attack is documented by itself: what it was, how it was noticed, what was done, who approved it and which agents were created.</p></header>
      <section className="card">
        {error ? <p role="alert" className="decision bad">{error}</p> : !list ? <p role="status">Loading...</p> : !list.length ? <p>No attacks yet. Start one in <a className="text-link" href="#/live">Live Defense</a>.</p> : (
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Incident records">
            <table>
              <thead><tr><th>Record</th><th>Opened</th><th>Where</th><th>Attacks</th><th>Status</th></tr></thead>
              <tbody>{list.map((r) => <tr key={r.id}><td className="short"><a className="text-link" href={`#/records/${r.id}`}>{r.id}</a></td><td className="short">{r.opened}</td><td>{r.source}</td><td>{r.attacks.join(', ') || 'Not yet known'}</td><td><span className={`state ${tone(r.status)}`}>{r.status}</span></td></tr>)}</tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}
