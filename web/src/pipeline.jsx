// Data Pipeline: the way of the data before any AI sees it. What each source sent, how it was cleaned, what each filter stopped, how good a
// source is. Everything comes from /api/pipeline and /api/pipeline/profile.
import { useEffect, useState } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'
import { day, Empty, Meter, num, Off, pct, span, useAct, useLive } from './ui.jsx'
import { PracticeSwitch } from './pulse.jsx'

const STEPS = [['names', 'Renamed'], ['time', 'Time fixed'], ['values', 'Repaired'], ['noise', 'Noise'], ['repeated', 'Repeats'], ['invalid', 'Invalid'], ['kept', 'Stored']]

export function Pipeline() {
  const [data, error, reload] = useLive('pipeline', 1500)
  const [picked, setPicked] = useState('')
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Data Pipeline</h1></header><Off what="The pipeline" /></>
  const { intake, funnel: f, gate } = data
  const t = intake.total
  const steps = [
    ['Received', t.received, 'from every source'],
    ['Stored', t.kept, `${num(t.noise + t.repeated + t.invalid)} left out as noise, repeats or invalid`],
    ['Signals', f.signals, 'not everyday activity'],
    ['Alerts', f.alerts, `${num(f.real)} real, ${num(f.false_alarm)} false, ${num(f.unsure)} not clear`],
    ['Attacks', f.campaigns, 'alerts of one attacker joined'],
    ['AI cases', f.cases, 'only here agents start to work'],
  ]
  return (
    <>
      <header className="page-head">
        <h1><Icon name="data" size={26} />Data Pipeline</h1>
        <p>Every event is cleaned, put into one form and filtered in code. Only what is left at the end reaches an AI. The last 24 hours.</p>
      </header>
      <ol className="funnel" aria-label="From raw data to AI cases">
        {steps.map(([label, n, note]) => <li key={label}><small>{label}</small><b>{num(n)}</b><span>{note}</span></li>)}
      </ol>
      <Gate gate={gate} reload={reload} />
      <section className="card">
        <div className="card-head"><h2><Icon name="funnel" />What was done to each source</h2><small>choose one to look into its data</small></div>
        {intake.sources.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>Source</th><th>Quality</th><th>Received</th>{STEPS.map(([k, l]) => <th key={k}>{l}</th>)}</tr></thead>
            <tbody>{intake.sources.map((s) => (
              <tr key={s.source}><td><button className="link" style={{ textAlign: 'left' }} onClick={() => setPicked(s.source)}>{s.source}</button></td>
                <td><Meter value={s.quality} tone={s.quality >= 90 ? 'good' : s.quality >= 60 ? 'warn' : 'bad'} /></td><td>{num(s.received)}</td>{STEPS.map(([k]) => <td key={k}>{num(s[k])}</td>)}</tr>
            ))}</tbody></table></div>
        ) : <Empty>Nothing has been received yet.</Empty>}
        <p className="note">Renamed: the source's field names became this SOC's. Noise: pictures and styles served as usual. Repeats: the same event sent again. Quality is 100 when nothing had to be repaired or refused. A refused event counts in full, a converted time half, another repaired value a quarter.</p>
      </section>
      {picked && <Profile key={picked} source={picked} close={() => setPicked('')} />}
      <PracticeSwitch />
      <Scratch />
    </>
  )
}

/** Start from scratch: a person removes all the data for a demo that begins empty (soc_app/fresh.py). The SOC starts again by itself. */
function Scratch() {
  const [state, setState] = useState('')
  const clear = () => {
    const word = window.prompt('All events, alerts, attacks, cases and findings are moved out of the SOC into runs/archive, and the SOC starts again empty. '
      + 'The applications you added stay, and you stay signed in. The response plan must be approved again.\n\nType CLEAR to go on.')
    if (word === null) return
    setState('Asking...')
    api('data/clear', { word }).then((r) => {
      setState(`Starting again with empty data${r.applications.length ? `, and ${r.applications.join(', ')} guarded again` : ''}. This page comes back by itself.`)
      const back = () => fetch('/api/pulse', { credentials: 'same-origin' }).then((x) => x.ok ? window.location.reload() : setTimeout(back, 2000), () => setTimeout(back, 2000))
      setTimeout(back, 8000)
    }, (e) => setState(e.message))
  }
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="power" />Start from scratch</h2><small>for a demo that begins with an empty SOC</small></div>
      <p>Removes every event, alert, attack, case and finding, so you can watch the data flow in from the start. Nothing is deleted: it is moved to
        <span className="mono"> runs/archive</span>. The applications you added are guarded again at once.</p>
      <div className="controls">
        <button className="quiet" onClick={clear} disabled={state.startsWith('Starting')}>Remove all data</button>
        {state && <small role="status">{state}</small>}
      </div>
    </section>
  )
}

function Gate({ gate, reload }) {
  const [message, act] = useAct(reload)
  const stop = gate.mode === 'stop'
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="predict" />The model in front of the SOC</h2><span className={`chip ${gate.ready ? stop ? 'good' : 'warn' : 'bad'}`}>{!gate.ready ? 'Not ready' : stop ? 'Stopping attacks' : 'Watching only'}</span></div>
      {gate.error || gate.problem || !gate.counts ? <p role="alert">{gate.error || gate.problem || 'The gateway did not say how the model is.'}</p> : (
        <>
          <p>A small pre-trained model ({gate.name}) reads each request on this computer, without tokens and without training here. It predicts an attack before the application answers.</p>
          <dl className="pairs">
            <dt>Requests read</dt><dd>{num(gate.counts.read)}{gate.ms != null && `, ${gate.ms} ms each`}</dd>
            <dt>Predicted attacks</dt><dd>{num(gate.counts.reported)} (from {pct(gate.report_at * 100)} certainty)</dd>
            <dt>Stopped</dt><dd>{num(gate.counts.refused)} (from {pct(gate.stop_at * 100)} certainty, in stop mode)</dd>
          </dl>
          <div className="controls">
            {stop ? <button className="quiet" onClick={() => act('response/gate', { mode: 'watch' }, undefined, 'It only reports now.')}>Let it only watch</button>
              : <button className="primary" onClick={() => act('response/gate', { mode: 'stop' }, 'Let the model refuse requests it is at least 99% certain about? It refuses the one request, never the sender.', 'It now stops what it predicts.')}>Let it stop attacks</button>}
          </div>
          <p className="note">It misses attacks and is sometimes wrong, so it works beside the gateway's signatures and the rules, never instead of them.</p>
        </>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  )
}

function Profile({ source, close }) {
  const [p, setP] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => { api(`pipeline/profile?source=${encodeURIComponent(source)}`).then(setP, (e) => setError(e.message)) }, [source])
  return (
    <section className="card picked-card">
      <div className="card-head"><h2><Icon name="eye" />A first look at: {source}</h2><button className="link" onClick={close}>Close</button></div>
      {error && <p role="alert">{error}</p>}
      {!p && !error && <p role="status">Loading...</p>}
      {p && <p>{num(p.events)} events{p.from && `, ${day(p.from)} to ${day(p.to)} UTC. Half arrive within ${span(p.delay_s)}.`}</p>}
      {p?.notes.length > 0 && <ul className="reasons">{p.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
      {p?.fields.length > 0 && (
        <div className="table-wrap"><table>
          <thead><tr><th>Field</th><th>Filled</th><th>Different values</th><th>Most common</th><th>Range</th></tr></thead>
          <tbody>{p.fields.map((x) => (
            <tr key={x.field}><td><code>{x.field}</code></td><td>{pct(x.filled)}</td><td>{num(x.different)}</td><td>{x.top.map(([v, n]) => `${v} (${num(n)})`).join(', ')}</td>
              <td>{x.least != null && `${num(x.least)} to ${num(x.most)}`}</td></tr>
          ))}</tbody></table></div>
      )}
    </section>
  )
}
