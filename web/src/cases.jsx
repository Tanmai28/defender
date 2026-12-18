// Cases: the agent team works an attack campaign on the real infrastructure, under the same rules as every case.
import { useEffect, useState } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'
import { Empty, Question, Result, Sev, Tool, useRunEvents, visits } from './ui.jsx'

const STATUS = { open: 'Open', investigating: 'Agents working', closed: 'Closed', needs_person: 'Needs a person', interrupted: 'Interrupted: the SOC was stopped' }

function Follow({ runId }) {
  const run = useRunEvents(runId)
  const list = visits(run.events)
  const waiting = run.events.filter((e) => e.type === 'note' && e.text.includes('waiting for a person')).at(-1)
  return (
    <>
      {run.error && <p role="alert">{run.error}</p>}
      {['running', 'waiting'].includes(run.status) && (
        <p className="note" role="status"><span className={`status ${run.status}`}><i />The agents are working this case.</span>{' '}
          <button className="quiet" onClick={() => api(`runs/${runId}/stop`, {}).catch(() => {})}>Stop</button></p>
      )}
      {['running', 'waiting'].includes(run.status) && waiting && (
        <p className="note" role="status">{waiting.text} <a className="text-link" href="#/response">Open the Response page</a></p>
      )}
      <Question runId={runId} run={run} />
      <Result run={run} />
      <ol className="visits">
        {list.map((v, i) => (
          <li key={i} className="card">
            <header className="card-head"><h3><Icon name={v.phase} />{v.agent}</h3>{v.report && <span className={`tag ${v.report.verdict}`}>{v.report.verdict}, {v.report.severity}</span>}</header>
            {v.work.map((e, j) => (e.type === 'tool' ? <Tool key={j} e={e} /> : e.type === 'specialist'
              ? <p key={j} className="made" style={{ marginLeft: 18 * (e.depth - 1) }}><b>New specialist: {e.sub_agent}.</b> {e.text}</p>
              : <p key={j} className="sub"><b>{e.sub_agent ?? 'Note'}: </b>{e.text}</p>))}
            {v.report && <p className="report">{v.report.text} <b>Next: {v.report.next}</b></p>}
            {v.assign && <p className="assign"><Icon name="orchestrate" /><span><b>Orchestrator gives the case to: {v.assign.to}.</b> {v.assign.task} {v.assign.reason}</span></p>}
          </li>
        ))}
      </ol>
    </>
  )
}

export function Cases({ runId }) {
  const [desk, setDesk] = useState(null)
  const [campaigns, setCampaigns] = useState([])
  const [message, setMessage] = useState('')
  const load = () => Promise.all([api('cases'), api('detection')])
    .then(([d, det]) => { setDesk(d); setCampaigns(det.enabled ? det.campaigns : []) }, (e) => setMessage(e.message))
  useEffect(() => {
    load()
    const timer = setInterval(load, 3000)
    return () => clearInterval(timer)
  }, [])
  const open = (campaign) => {
    if (!window.confirm(`Let the agent team work ${campaign}? This calls the AI models many times, which is billed, and can take many minutes.`)) return
    api('cases/open', { campaign }).then((r) => { window.location.hash = `#/cases/${r.run}`; load() }, (e) => setMessage(e.message))
  }
  const auto = (on) => {
    if (on && !window.confirm('Let the agents open a case for every new campaign of high severity or above? Each case is billed. At most 4 an hour, 2 at a time.')) return
    api('cases/auto', { auto: on }).then(load, (e) => setMessage(e.message))
  }
  const unclear = (on) => {
    if (on && !window.confirm('Also let the agents take campaigns with an alert that stays not clear for ten minutes, whatever its severity? Each case is billed, within the same limit of 4 an hour.')) return
    api('cases/auto', { auto: desk.settings.auto, unclear: on }).then(load, (e) => setMessage(e.message))
  }
  const runs = Object.fromEntries((desk?.cases ?? []).map((c) => [c.campaign, c]))
  return (
    <>
      <header className="page-head">
        <h1>Cases</h1>
        <p>The agent team works an attack campaign on the real infrastructure: it investigates from the stored events, contains, repairs,
          and checks each repair on the systems themselves. If a check fails, the case goes back to Detect. It closes only when every check
          passes and nothing is still isolated or locked. What the approved response plan allows runs at once; everything else waits for you
          on the Response page.</p>
      </header>
      {message && <p role="alert">{message}</p>}
      {desk && !desk.enabled && <section className="card"><p>Cases need the infrastructure. Start the SOC with: <code>python run.py</code></p></section>}
      {desk?.enabled && (
        <>
          <section className="card">
            <div className="card-head"><h2>Automatic cases</h2>
              <span className={`status ${desk.settings.auto ? 'done' : 'waiting'}`}><i />{desk.settings.auto ? 'On' : 'Off'}</span></div>
            <p>{desk.settings.auto
              ? `The agents open a case for every new campaign of ${desk.settings.min_severity} severity or above${desk.settings.unclear ? ', and for alerts that stay not clear for ten minutes' : ''}, at most ${desk.limits.per_hour} an hour.`
              : 'Off: the code playbook still blocks and locks at once, but agents investigate and repair only when you open a case.'}
              {' '}Cases use the live AI models{desk.ai.agents.length ? ` (${desk.ai.agents[0].split('/').at(-1)} on ${desk.ai.host})` : ', which are not set up in .env'}.</p>
            <button className={desk.settings.auto ? 'quiet' : 'primary'} onClick={() => auto(!desk.settings.auto)}>{desk.settings.auto ? 'Turn off' : 'Turn on'}</button>
            {desk.settings.auto && <>{' '}<button className="quiet" onClick={() => unclear(!desk.settings.unclear)}>{desk.settings.unclear ? 'Leave unclear alerts to people' : 'Also take unclear alerts'}</button></>}
          </section>
          <section className="card">
            <div className="card-head"><h2>Campaigns</h2><a className="text-link" href="#/detection">Detection</a></div>
            {campaigns.length ? (
              <div className="table-wrap" tabIndex={0} role="region" aria-label="Campaigns">
                <table>
                  <thead><tr><th>Campaign</th><th>Severity</th><th>Furthest stage</th><th>Alerts</th><th>Status</th><th>Case</th></tr></thead>
                  <tbody>
                    {campaigns.map((c) => (
                      <tr key={c.id}>
                        <td><a className="text-link mono" href={`#/trajectory/${c.id}`}>{c.id}</a></td><td><Sev value={c.severity} /></td><td>{c.furthest}</td><td>{c.alerts}</td><td>{STATUS[c.status] ?? c.status}</td>
                        <td>
                          {runs[c.id] && <a className="text-link" href={`#/cases/${runs[c.id].run}`}>Follow</a>}{' '}
                          {c.status !== 'closed' && !(runs[c.id] && ['running', 'waiting'].includes(runs[c.id].status))
                            && <button className="quiet" onClick={() => open(c.id)}>Investigate with agents</button>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <Empty>No campaigns. Nothing has set off a detection rule.</Empty>}
          </section>
          {runId && <Follow key={runId} runId={runId} />}
        </>
      )}
    </>
  )
}
