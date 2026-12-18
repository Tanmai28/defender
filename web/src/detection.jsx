// Detection: alerts that the SOC's rules raised from real events, linked into campaigns. Code decides here, not AI.
import { useEffect, useState } from 'react'
import { api } from './store.js'
import { Empty, num, save, span, Stats, useAct, Verdict } from './ui.jsx'

const LEVEL = { critical: 'failed', high: 'failed', medium: 'waiting', low: '' } // colors from the existing status styles
const clock = (t) => (t ? t.slice(11, 19) : '')

function useEvery(ms, load, deps) {
  useEffect(() => {
    let current = true
    const run = () => load().then((r) => current && r, () => {})
    run()
    const timer = setInterval(run, ms)
    return () => { current = false; clearInterval(timer) }
  }, deps) // eslint-disable-line react-hooks/exhaustive-deps
}

const Severity = ({ value }) => <span className={`status ${LEVEL[value]}`}><i />{value}</span>

function Chain({ stages, reached }) {
  return (
    <ol className="chain" aria-label="How far the attack got">
      {Object.entries(stages).map(([id, label]) => (
        <li key={id} className={reached.includes(id) ? 'reached' : ''}>{label}{reached.includes(id) ? '' : ' (not seen)'}</li>
      ))}
    </ol>
  )
}

const ORDER = ['real', 'unsure', 'false_alarm']
const KINDS = [['address:', 'address'], ['host:', 'computer'], ['user:', 'account'], ['account:', 'account']]

/** What an attack is about: its addresses, or, when a tool saw it on a computer, the computer and the account. */
function who(subjects) {
  for (const [start, name] of KINDS) {
    const found = subjects.filter((s) => s.startsWith(start)).map((s) => s.slice(start.length))
    if (found.length) return `${name} ${found.slice(0, 4).join(', ')}${found.length > 4 ? ` and ${found.length - 4} more` : ''}`
  }
  return 'nothing named'
}

/** The day in figures, and which source raised what: whose alerts are worth a look, and whose are noise. */
function Today({ overview }) {
  const day = overview.day
  if (!day) return null
  const sum = (k) => day.reduce((n, s) => n + s[k], 0)
  const quiet = overview.rules.filter((r) => r.status === 'active' && !r.alerts && !r.in_code && !r.needs).length
  return (
    <>
      <Stats items={[
        ['Open attacks', num(overview.campaigns.filter((c) => c.status !== 'closed').length), `${num(overview.campaigns.length)} listed below`],
        ['Alerts, 24 hours', num(sum('alerts')), `${num(sum('serious'))} high or critical`],
        ['Real attacks', num(sum('real')), 'alerts rated real', sum('real') ? 'bad' : ''],
        ['Not clear yet', num(sum('unsure')), 'nothing acts on them', sum('unsure') ? 'warn' : ''],
        ['False alarms', num(sum('false_alarm')), 'recognized by the Verifier'],
        ['Rules that never fired', num(quiet), 'not proven by a real event here'],
      ]} />
      <section className="card">
        <div className="card-head"><h2>Who raised them</h2><small>the last 24 hours</small></div>
        {day.length ? <BySource rows={day} /> : <Empty>No alert in the last 24 hours.</Empty>}
      </section>
    </>
  )
}

export const BySource = ({ rows }) => (
  <div className="table-wrap" tabIndex={0} role="region" aria-label="Alerts by source">
    <table>
      <thead><tr><th>Source</th><th>Alerts</th><th>High or critical</th><th>Real</th><th>Not clear</th><th>False alarm</th><th>From event to alert</th><th>A person agreed</th></tr></thead>
      <tbody>
        {rows.map((s) => (
          <tr key={s.source}><td><b>{s.source}</b></td><td>{num(s.alerts)}</td><td>{num(s.serious)}</td><td>{num(s.real)}</td><td>{num(s.unsure)}</td><td>{num(s.false_alarm)}</td>
            <td>{span(s.detect)}</td><td>{s.asked ? `${num(s.right)} of ${num(s.asked)}` : 'nobody was asked'}</td></tr>
        ))}
      </tbody>
    </table>
  </div>
)

function Campaign({ campaign, stages, verdicts }) {
  const [open, setOpen] = useState(false)
  const [alerts, setAlerts] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    if (!open) return undefined
    let current = true
    const load = () => api(`detection/alerts?campaign=${campaign.id}`).then((r) => current && setAlerts(r.alerts), (e) => current && setError(e.message))
    load()
    const timer = setInterval(load, 3000)
    return () => { current = false; clearInterval(timer) }
  }, [open, campaign.id, campaign.alerts])
  return (
    <section className="card">
      <div className="card-head">
        <h2>{campaign.id}: {who(campaign.subjects)}</h2>
        <Severity value={campaign.severity} />
      </div>
      <p>{ORDER.filter((v) => verdicts?.[v]).map((v) => <span key={v}>{num(verdicts[v])} <Verdict value={v} />{' '}</span>)}</p>
      <p>{campaign.alerts === 1 ? '1 alert' : `${campaign.alerts} alerts`} from {clock(campaign.first_time)} to {clock(campaign.last_time)} UTC. Furthest stage: <strong>{campaign.furthest || 'not named by the tool'}</strong>.</p>
      <Chain stages={stages} reached={campaign.stages} />
      <p className="note">Linked by: {campaign.subjects.join(', ')}</p>
      <button className="quiet" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? 'Hide alerts' : 'Show alerts and evidence'}</button>
      {error && <p role="alert">{error}</p>}
      {open && alerts && <Alerts alerts={alerts} evidence />}
    </section>
  )
}

function Alerts({ alerts, evidence = false }) {
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Alerts">
      <table>
        <thead><tr><th>Alert</th><th>Source</th><th>Rule</th><th>Severity</th><th>Verdict</th><th>Technique</th><th>Asset</th><th>What was seen</th><th>Seen</th><th>Last (UTC)</th>{evidence && <th>Evidence</th>}</tr></thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id}>
              <td>{a.id}</td><td>{a.source}</td><td>{a.rule} {a.name}</td><td><Severity value={a.severity} /></td><td><Verdict value={a.verdict?.verdict} score={a.verdict?.confidence} /></td><td>{a.technique || 'not named'}</td>
              <td>{a.assets?.length ? a.assets.slice(0, 3).map((i) => <div key={i}><a className="text-link mono" href={`#/assets/${encodeURIComponent(i)}`}>{i}</a></div>) : '–'}{a.assets?.length > 3 && `and ${a.assets.length - 3} more`}</td>
              <td>{a.explanation}</td><td>{a.hits}</td><td>{clock(a.last_time)}</td>
              {evidence && (
                <td>
                  <details><summary>{a.events?.length ?? 0} events</summary>
                    <pre>{(a.events ?? []).map((e) => `${clock(e.time)} ${e.component} ${e.kind} ${e.client_address ?? ''} ${e.username ?? ''} ${e.path ?? ''}`).join('\n')}</pre>
                  </details>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Latest() {
  const [alerts, setAlerts] = useState(null)
  useEvery(3000, () => api('detection/alerts').then((r) => setAlerts(r.alerts)), [])
  if (!alerts) return null
  return (
    <section className="card">
      <div className="card-head"><h2>All alerts</h2><span className="note">Newest first. A repeat within 5 minutes adds to the alert instead of raising a new one.</span></div>
      {alerts.length ? <Alerts alerts={alerts} /> : <p className="note">No alerts.</p>}
    </section>
  )
}

function Replay({ rule }) {
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const run = () => { setError(''); api(`detection/replay?rule=${rule}`).then(setResult, (e) => setError(e.message)) }
  return (
    <>
      <button className="quiet" onClick={run}>Replay</button>
      {error && <span role="alert"> {error}</span>}
      {result && <span className="note"> {result.hits} hits in {result.events_read.toLocaleString('en-US')} stored events</span>}
    </>
  )
}

/** Rules the Rule Author wrote and the Reviewer passed. They wait in the database for a person, so a restart loses neither. */
function Reviewed({ reviewed, act }) {
  if (!reviewed?.length) return null
  return (
    <section className="card asking">
      <div className="card-head"><h2>Reviewed rules waiting for a person</h2><small>{reviewed.length} waiting</small></div>
      {reviewed.map((r) => (
        <article key={r.id} className="gate">
          <small>{r.id} · written at {clock(r.created)} UTC · for the gap {r.gap}</small>
          <h3>{r.rule.name}</h3>
          <p>{r.detail}</p>
          <p className="note">{r.written}. Approved, it runs in shadow first: its alerts are judged, and nothing acts on them.</p>
          <div className="controls">
            <button className="yes" onClick={() => act(`detection/rules/${r.id}`, { approve: true }, `Turn on ${r.id}: ${r.rule.name}?`, (x) => x.text)}>Approve</button>
            <button className="no" onClick={() => act(`detection/rules/${r.id}`, { approve: false }, `Deny ${r.id}? The rule is not turned on.`, (x) => x.text)}>Deny</button>
          </div>
        </article>
      ))}
    </section>
  )
}

function Shadow({ deployed, minutes }) {
  if (!deployed?.length) return null
  return (
    <section className="card">
      <div className="card-head"><h2>New rules on probation</h2><small>{minutes} minutes in shadow before they act</small></div>
      <p className="note">A rule a person approved first runs in shadow: its alerts are stored and judged, but join no attack, so nothing acts on
        them. It becomes active by itself when the time is up, unless one of its shadow alerts was rated a false alarm; then a person decides.</p>
      <table>
        <thead><tr><th>Rule</th><th>Approved (UTC)</th><th>Stage</th><th>Alerts in shadow</th><th>Active from (UTC)</th><th>Why</th></tr></thead>
        <tbody>{deployed.map((d) => (
          <tr key={d.id}><td className="mono">{d.id}</td><td className="short">{clock(d.deployed)}</td>
            <td><span className={`chip ${d.stage === 'shadow' ? 'warn' : 'good'}`}>{d.stage}</span></td><td>{d.shadow_alerts}</td>
            <td className="short">{d.active_from ? clock(d.active_from) : '–'}</td><td>{d.reason}</td></tr>
        ))}</tbody>
      </table>
    </section>
  )
}

function Rules({ rules }) {
  const [saved, setSaved] = useState('')
  return (
    <section className="card">
      <div className="card-head"><h2>Rules</h2><span className="note">In soc_app/detections.yaml. Replay runs a rule over every stored event and changes nothing.</span></div>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Rules">
        <table>
          <thead><tr><th>Rule</th><th>Kind</th><th>Stage</th><th>Technique</th><th>Severity</th><th>Status</th><th>Alerts</th><th>Seen</th><th>Test</th></tr></thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id}>
                <td>{r.id} {r.name}</td><td>{r.kind}</td><td>{r.stage_label}</td><td>{r.technique}</td><td><Severity value={r.severity} /></td>
                <td>{r.status === 'shadow' ? <span className="chip warn" title="Its alerts are judged, but nothing acts on them yet">shadow</span> : r.status}{r.needs === 'wazuh' && <> <span className="chip" title="This rule reads Wazuh's alerts, and no Wazuh manager has sent any">needs Wazuh</span></>}</td><td>{r.alerts}</td><td>{r.hits ?? 0}</td><td>{r.in_code ? 'raised in code' : <Replay rule={r.id} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="controls">
        <button className="quiet" onClick={() => save('export/sigma', setSaved)}>Download the rules as Sigma</button>
        {saved && <span role="status" className="note">{saved}</span>}
      </div>
    </section>
  )
}

export function Detection() {
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  const [message, act] = useAct(() => api('detection').then(setOverview, () => {}))
  useEvery(3000, () => api('detection').then((r) => { setOverview(r); setError('') }, (e) => setError(e.message)), [])
  return (
    <>
      <header className="page-head">
        <h1>Detection</h1>
        <p>Rules in code check every event the SOC stores, about a second after it arrives. No AI decides here. Alerts that share an address, a browser,
          a file, a computer or an account are linked into one campaign, whichever source raised them, so an attack is seen as a whole, with how far it got.</p>
      </header>
      {error && <p role="alert">{error}</p>}
      {overview && !overview.enabled && <section className="card"><p>Detection is off. Start the SOC with its infrastructure: <code>python run.py</code></p></section>}
      {overview?.enabled && (
        <>
          <p className="note" role="status">
            Checked up to event {overview.checked_up_to.toLocaleString('en-US')}; {overview.waiting.toLocaleString('en-US')} waiting.
            {overview.running ? '' : ' The detector is not running.'}{overview.errors ? ` ${overview.errors} rounds failed and were tried again.` : ''}
          </p>
          {message && <p role="status" className="note">{message}</p>}
          <Reviewed reviewed={overview.reviewed} act={act} />
          <Today overview={overview} />
          {overview.campaigns.length
            ? overview.campaigns.map((c) => <Campaign key={c.id} campaign={c} stages={overview.stages} verdicts={overview.verdicts?.[c.id]} />)
            : <section className="card"><p>No campaigns. Nothing has set off a rule.</p></section>}
          <Latest />
          <Shadow deployed={overview.deployed} minutes={overview.shadow_minutes} />
          <Rules rules={overview.rules} />
        </>
      )}
    </>
  )
}
