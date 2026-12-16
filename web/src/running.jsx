// The parts shared by use cases and full cases: controls, the approval gate and the result.
import { answer, approveRest, isActive, pending, start, stop } from './store.js'

const STATUS = { starting: 'Starting', running: 'Agents are working', waiting: 'Waiting for your decision', done: 'Finished', stopped: 'Stopped', failed: 'Failed' }

export function Controls({ id, kind, target, run, options, mode, label }) {
  const key = id ?? `${kind}:${target}`
  const active = isActive(run)
  return (
    <div className="controls">
      <button className="primary" disabled={active} onClick={() => start(key, { kind, target, options, ...mode })}>{run ? 'Run again' : label}</button>
      {active && <button className="quiet" onClick={() => stop(key)}>Stop</button>}
      <span className={`status ${run?.status ?? ''}`} role="status">
        {run ? <><i />{STATUS[run.status]}</> : mode.live ? 'Uses live AI' : 'Ready'}
      </span>
    </div>
  )
}

export function Gate({ id, run }) {
  const question = pending(run)
  if (!question) return null
  return (
    <section className="gate" role="alert">
      <small>Your approval is needed</small>
      <h3>{question.title}</h3>
      <p>{question.detail}</p>
      <div className="controls">
        <button className="yes" onClick={() => answer(id, question.id, true)}>Approve</button>
        <button className="no" onClick={() => answer(id, question.id, false)}>Deny</button>
        {id.startsWith('case:') && !run.live && <button className="link" onClick={() => approveRest(id, question.id)}>Approve everything in this demo</button>}
      </div>
      <p className="note">Systems are simulated, so nothing real changes.</p>
    </section>
  )
}

export const Step = ({ e }) => (
  <li className={`step ${e.tone}`}>
    <small>{e.agent}, {e.sub_agent}</small>
    <p>{e.text}</p>
    {e.ai && <small className="ai">AI assessment by {e.ai}</small>}
  </li>
)

const SOURCE = { calculated: 'Calculated from synthetic data', 'scripted replies': 'Scripted AI replies, real checks' }

export function Result({ run }) {
  const result = run.events.find((e) => e.type === 'result')
  const error = run.error ?? run.events.find((e) => e.type === 'error')?.text
  if (error) return <section className="card error" role="alert"><h3>This run failed</h3><p>{error}</p></section>
  if (!result) return null
  return (
    <section className="card result">
      <small className="source">{SOURCE[result.source] ?? `Explained by ${result.source}`}</small>
      <h2>{result.headline}</h2>
      <div className="metrics">{Object.entries(result.figures).map(([label, value]) => <div key={label}><small>{label}</small><b className={value.length > 18 ? 'long' : undefined}>{value}</b></div>)}</div>
      <p className="advice"><b>What to do: </b>{result.advice}</p>
      {result.next_steps?.length > 0 && <ul>{result.next_steps.map((s) => <li key={s}>{s}</li>)}</ul>}
      {result.expected && (
        <details><summary>Compare with the right answer</summary><pre>{JSON.stringify(result.expected, null, 2)}</pre></details>
      )}
    </section>
  )
}
