// Response: real actions on the company infrastructure, the plan a person approves, what waits for a person, and the record.
import { useEffect, useState } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'
import { Meter } from './ui.jsx'

const OUTCOME = { done: 'done', failed: 'failed', refused: 'failed', denied: 'waiting', held: 'waiting' } // colors from the existing status styles
const clock = (t) => (t ? t.slice(11, 19) : '')

function useEvery(ms, load) {
  useEffect(() => {
    let current = true
    const run = () => load().then((r) => current && r, () => {})
    run()
    const timer = setInterval(run, ms)
    return () => { current = false; clearInterval(timer) }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
}

const shown = (r) => { try { return JSON.stringify(JSON.parse(r), null, 1) } catch { return r } }

function Plan({ plan, act }) {
  const approved = plan.approval
  return (
    <section className="card">
      <div className="card-head">
        <h2>Response plan</h2>
        <span className={`status ${approved ? 'done' : 'waiting'}`}><i />{approved ? (approved.by === 'autonomous mode' ? 'In force by itself: autonomous mode'
          : `Approved at ${clock(approved.approved)} UTC`) : 'Not approved'}</span>
      </div>
      <p>{approved
        ? 'The SOC takes the actions this plan allows by itself, at once. Everything else waits for a person below.'
        : 'Until a person approves this plan, every action that changes something waits for a person below.'}</p>
      <details><summary>Read the plan (soc_app/response_plan.yaml)</summary><pre>{plan.text}</pre></details>
      <div className="controls">
        {approved
          ? <button className="quiet" onClick={() => act('response/plan/withdraw', {}, 'Withdraw the approval? Every action will then wait for a person.')}>Withdraw approval</button>
          : <button onClick={() => act('response/plan/approve', { sha256: plan.sha256 },
              'Approve this response plan? The SOC will then block, lock, quarantine, rebuild and reset by itself, within the plan, without asking each time.')}>Approve this plan</button>}
      </div>
    </section>
  )
}

function Safety({ overview, act }) {
  const kill = overview.kill_switch
  const l = overview.limits
  const used = Math.round(100 * l.automatic_changes / l.max)
  return (
    <section className={`card ${kill ? 'asking' : ''}`}>
      <div className="card-head">
        <h2><Icon name="power" />Stop switch and change limit</h2>
        <span className={`status ${kill ? 'failed' : 'done'}`}><i />{kill ? `Automatic response stopped at ${clock(kill.time)} UTC` : 'Automatic response allowed'}</span>
      </div>
      <p>{kill
        ? `Every action that changes a system now waits for a person. The SOC still detects, judges and predicts.${kill.reason ? ` Reason given: ${kill.reason}` : ''}`
        : 'One press stops every automatic change at once, whatever the plan says. The SOC keeps detecting, judging and predicting, and asks a person for each action.'}</p>
      <div className="controls">
        {kill
          ? <button onClick={() => act('response/kill', { on: false }, 'Allow automatic response again? The approved plan decides again, and held actions run.')}>Allow automatic response again</button>
          : <button className="danger" onClick={() => {
              const reason = window.prompt('Stop every automatic change now? You can give a reason for the record.', '')
              if (reason !== null) act('response/kill', { on: true, reason })
            }}>Stop all automatic response</button>}
      </div>
      <dl className="pairs">
        <dt>Change limit</dt>
        <dd><Meter value={Math.min(100, used)} tone={used >= 100 ? 'bad' : used >= 70 ? 'warn' : 'good'} /> {l.automatic_changes} of {l.max} automatic changes in the last {l.window_minutes} minutes.
          Past the limit the SOC asks a person, so a mistake or a tricked rule cannot change the whole company at once.</dd>
        <dt>Customer guard</dt><dd>An address with a long history as a customer is never blocked automatically; that always asks a person.</dd>
      </dl>
    </section>
  )
}

function Shield({ shield, kill, act }) {
  if (!shield) return null
  const stop = shield.mode === 'stop'
  const c = shield.counts
  return (
    <section className="card">
      <div className="card-head">
        <h2><Icon name="lock" />Stopping at the gateway</h2>
        <span className={`status ${stop ? 'done' : 'waiting'}`}><i />{stop ? `Stopping since ${clock(shield.since)} UTC` : 'Watching only'}</span>
      </div>
      <p>The gateway recognizes {shield.signatures.length} kinds of request that are an attack whoever sends them. It needs only the one
        request, so it acts before the Portal sees it and before the SOC has events to add up.{' '}
        {stop
          ? `Now it refuses such a request, and everything from its sender for ${shield.hold_minutes} minutes. A longer block stays the SOC's decision, under the plan.`
          : `Now it lets them through and reports them. With stopping on, it refuses the request, and everything from its sender for ${shield.hold_minutes} minutes.`}</p>
      <div className="controls">
        {stop
          ? <button className="quiet" onClick={() => act('response/shield', { mode: 'watch' }, 'Go back to watching only? The gateway will let these requests through again and only report them.')}>Back to watching only</button>
          : <button disabled={!!kill} onClick={() => act('response/shield', { mode: 'stop' },
              `Turn stopping on? The gateway will then refuse these requests by itself and hold each sender for ${shield.hold_minutes} minutes, without asking.`)}>Turn stopping on</button>}
        {!stop && kill && <span className="note">Not while the stop switch is on.</span>}
      </div>
      <dl className="pairs">
        <dt>Since the gateway started</dt>
        <dd>{c.recognized} recognized, {c.refused} refused, {c.senders_held} senders held.</dd>
        <dt>Held now</dt><dd>{shield.held.length ? shield.held.join(', ') : 'nobody'}</dd>
        <dt>Limits, in code</dt>
        <dd>An established customer is never held: only that one request is refused ({shield.trusted} such addresses now). At most {shield.max_holds} senders
          are held in {shield.window_minutes} minutes. The stop switch puts the gateway back to watching only.</dd>
        <dt>What it recognizes</dt>
        <dd><ul className="recognized">{shield.signatures.map((s) => <li key={s.id}>{s.what}{s.covers ? ` (covers the weak point ${s.covers})` : ''}</li>)}</ul></dd>
      </dl>
    </section>
  )
}

function AttackTypes({ campaigns }) {
  const seen = campaigns.filter((c) => c.types.length)
  return (
    <section className="card">
      <div className="card-head"><h2>Attack types and the defense for each</h2><span className="note">Worked out in code from the rules that fired. No AI.</span></div>
      {seen.length ? (
        <div className="types">
          {seen.map((c) => (
            <div key={c.campaign} className="type-row">
              <span className="mono">{c.campaign} <small>{c.status}</small></span>
              <ol>
                {c.types.map((t) => (
                  <li key={t.id} className={`type ${t.id}`}>
                    <b>{t.title}</b>
                    <small>first seen in {t.first_alert}</small>
                    <p>{t.defense}</p>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      ) : <p className="note">No attack yet. When one starts, its type and the defense the SOC runs by itself appear here.</p>}
    </section>
  )
}

/** An action in an outside tool says which tool and what it does there. */
const did = (r) => (r.action === 'outside_action' ? `${String(r.args.action).replace(/_/g, ' ')} in ${r.args.connector}` : r.action)

function Waiting({ waiting, act }) {
  return (
    <section className="card">
      <div className="card-head"><h2>Waiting for a person</h2><span className="note">Only an explicit yes here makes these happen.</span></div>
      {waiting.length ? (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Waiting for a person">
          <table>
            <thead><tr><th>Request</th><th>Asked by</th><th>Action</th><th>Target</th><th>Reason</th><th>Why a person</th><th>Decide</th></tr></thead>
            <tbody>
              {waiting.map((w) => (
                <tr key={w.id}>
                  <td>{w.id} {clock(w.created)}{w.campaign && <> <a className="text-link" href={`#/trajectory/${w.campaign}`}>{w.campaign}</a></>}</td><td>{w.actor}</td><td>{did(w)}</td><td>{w.target}</td><td>{w.reason}</td><td>{w.why}</td>
                  <td>
                    <button onClick={() => act(`response/requests/${w.id}`, { approve: true }, `Approve ${did(w)} on ${w.target}?`)}>Approve</button>{' '}
                    <button className="quiet" onClick={() => act(`response/requests/${w.id}`, { approve: false })}>Deny</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p className="note">Nothing is waiting.</p>}
    </section>
  )
}

function State({ state, checks, act }) {
  if (state.error) return <section className="card"><p role="alert">{state.error}</p></section>
  const blocks = Object.entries(state.blocks)
  const open = state.weaknesses.filter((w) => w.open)
  const drift = [...state.site.added, ...state.site.changed, ...state.site.missing]
  return (
    <section className="card">
      <div className="card-head"><h2>The infrastructure now</h2><span className="note">Read from the systems themselves.</span></div>
      <ul className="now">
        <li><b>Blocked at the gateway:</b>{' '}
          {blocks.length ? blocks.map(([t, b]) => (
            <span key={t}>{t} {b.until ? `until ${new Date(b.until * 1000).toLocaleTimeString()}` : 'with no end'}{b.by === 'shield' ? ', by the gateway itself' : ''}{' '}
              <button className="quiet" onClick={() => act('response/act', { action: 'unblock_indicator', args: { target: t, reason: 'Lifted by a person on the Response page' } },
                `Lift the block on ${t}?`)}>Lift</button>{' '}
            </span>)) : 'nothing'}
        </li>
        <li><b>Isolated:</b> {state.isolated.join(', ') || 'nothing'}</li>
        <li><b>Locked accounts:</b> {state.locked.join(', ') || 'none'}</li>
        <li><b>Portal files:</b> {drift.length ? `differ from the approved copy: ${drift.join(', ')}` : 'match the approved copy'}</li>
        <li><b>Uploads:</b> {state.uploads.join(', ') || 'none'}</li>
        <li><b>Service password:</b> {state.service_password_matches ? 'the Portal and the Records API agree' : 'the Portal and the Records API disagree'}</li>
        <li><b>Open weak points:</b> {open.map((w) => w.id).join(', ') || 'none'}</li>
        <li><b>Last repair checks:</b> {Object.entries(checks).map(([t, c]) => `${t} ${c.passed === true ? 'passed' : c.passed === false ? 'failed' : 'none run yet'}${c.failed_in_a_row ? `, failed ${c.failed_in_a_row} in a row` : ''}`).join('; ')}</li>
      </ul>
    </section>
  )
}

function Run({ tools, act }) {
  const [name, setName] = useState('block_indicator')
  const [values, setValues] = useState({})
  const tool = tools[name]
  const ready = tool.params.every((p) => values[p]?.trim())
  return (
    <section className="card">
      <div className="card-head"><h2>Run an action yourself</h2><span className="note">Your yes is the approval. The record shows it was you.</span></div>
      <div className="controls">
        <label className="option">Action
          <select value={name} onChange={(e) => { setName(e.target.value); setValues({}) }}>
            {Object.keys(tools).map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </label>
        {tool.params.map((p) => (
          <label className="option" key={p}>{p}<input value={values[p] ?? ''} onChange={(e) => setValues({ ...values, [p]: e.target.value })} /></label>
        ))}
        <button disabled={!ready} onClick={() => act('response/act', { action: name, args: values }, `Run ${name} on ${values.target}?`)}>Run</button>
      </div>
      <p className="note">{tool.description} Targets: an address, portal or records, a Portal account, or records-service.</p>
    </section>
  )
}

function Record({ actions, act }) {
  return (
    <section className="card">
      <div className="card-head"><h2>Every action</h2><span className="note">Newest first. Who asked, who approved, and what happened.</span></div>
      {actions.length ? (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Every action">
          <table>
            <thead><tr><th>Time (UTC)</th><th>Asked by</th><th>Action</th><th>Target</th><th>Approved by</th><th>Outcome</th><th>Took</th><th>Alert</th><th>Result</th><th>Take back</th></tr></thead>
            <tbody>
              {actions.map((a) => (
                <tr key={a.number}>
                  <td>{clock(a.time)}</td><td>{a.actor}</td><td>{did(a)}</td><td>{a.target}</td><td>{a.approved_by}</td>
                  <td><span className={`status ${OUTCOME[a.outcome] ?? ''}`}><i />{a.outcome}</span></td>
                  <td>{a.ms == null ? '' : `${a.ms} ms`}</td><td>{a.alert ?? ''}</td>
                  <td><details><summary>{a.reason || 'Show'}</summary><pre>{shown(a.result)}</pre></details></td>
                  <td>{a.can_undo && <button className="quiet" onClick={() => act('response/undo', { number: a.number }, `Take back action ${a.number}: ${a.can_undo} ${a.target}?`)}><Icon name="undo" size={14} /> {a.can_undo}</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p className="note">No action yet.</p>}
    </section>
  )
}

/** Autonomous mode: no person approves the plan or a request; the guardrails below still hold. */
function Autonomous({ auto, act }) {
  return (
    <section className="card">
      <div className="card-head">
        <h2><Icon name="power" />Autonomous mode</h2>
        <span className={`status ${auto ? 'done' : 'waiting'}`}><i />{auto ? `On since ${clock(auto.since)} UTC` : 'Off: actions wait for a person'}</span>
      </div>
      <p>{auto
        ? 'The SOC acts by itself: the response plan is in force without anyone approving it, the self-scan patches open weak points, and what the SOC\'s own code proposes outside the plan runs after 5 seconds. Nobody needs to be at this page.'
        : 'Every action outside an approved plan waits for a person, and the plan needs a person\'s yes.'}</p>
      <dl className="pairs">
        <dt>Guardrails that always hold</dt>
        <dd>The stop switch; at most 40 changes in ten minutes; never block this computer or an established customer; never isolate the
          Records/Payments API, lift a block, act in an outside tool or repair a system whose check failed three times without a person;
          the plan's never list. Blocks and patches end by themselves.</dd>
        <dt>AI agents</dt>
        <dd>Only the tools of their own role. Inside the plan only: anything else is refused, not asked. Each action's target must appear in
          the case's alert or in a tool result; a name only the model wrote is refused. At most 30 changes per case. Every finding must cite
          evidence. New detection rules and lessons are read by a person first.</dd>
      </dl>
      <div className="controls">
        {auto
          ? <button className="quiet" onClick={() => act('response/autonomous', { on: false }, 'Turn autonomous mode off? Actions will wait for a person again.')}>Turn off</button>
          : <button className="primary" onClick={() => act('response/autonomous', { on: true }, 'Turn autonomous mode on? The SOC will block, patch and repair by itself, inside the guardrails.')}>Turn on</button>}
      </div>
    </section>
  )
}

/** A person's choice: what the SOC proposed runs by itself when nobody answers in 30 seconds. */
function GoAhead({ after, act }) {
  const on = after > 0
  return (
    <section className="card">
      <div className="card-head">
        <h2><Icon name="clock" />When nobody answers</h2>
        <span className={`chip ${on ? 'warn' : 'good'}`}>{on ? `On: what the SOC proposed runs after ${after} s without an answer` : 'Off: requests wait for a person'}</span>
      </div>
      <p className="note">For a live attack with nobody at this page. A request the SOC raised runs as proposed after 30 seconds without an answer, and the
        record says it was allowed by the silence. Still always a person's: new rules and lessons, the Records/Payments API, lifting a block, outside
        tools, a repair that failed three times, anything while the stop switch is on or past 40 changes in ten minutes, and an established customer.</p>
      <div className="controls">
        {on
          ? <button className="quiet" onClick={() => act('response/go-ahead', { seconds: 0 }, 'Turn it off? Requests will wait for a person again.')}>Turn off</button>
          : <button className="primary" onClick={() => act('response/go-ahead', { seconds: 30 }, 'Let what the SOC proposed run by itself when nobody answers in 30 seconds?')}>Go ahead after 30 s without an answer</button>}
      </div>
    </section>
  )
}

function Patching({ act }) {
  const [p, setP] = useState(null)
  const [gate, setGate] = useState({})
  useEvery(4000, () => Promise.all([
    api('patching').then(setP, () => {}),
    api('readiness').then((r) => setGate(r.gateway ?? {}), () => {}),
  ]))
  if (!p?.enabled && p?.enabled !== false) return null
  const open = p.last?.open ?? []
  const patches = Object.entries(gate.patches ?? {})
  return (
    <section className="card">
      <div className="card-head">
        <h2><Icon name="protect" />Patching before and during an attack</h2>
        <span className={`chip ${p.enabled ? 'good' : 'warn'}`}>{p.enabled ? 'On: open weak points are closed by themselves' : p.settings?.paused ? 'Paused by a person' : 'Off in the plan'}</span>
      </div>
      <p className="note">Before an attack, the self-scan closes what it finds every {p.every_seconds} seconds, through the approved plan. During one,
        the gateway first refuses, for everyone, what would use the weak point (a virtual patch), then the Portal is fixed and the patch is lifted.</p>
      <dl className="pairs">
        <dt>Open now</dt><dd className="mono">{open.join(', ') || 'none'}</dd>
        <dt>Closed before any attack</dt><dd>{p.closed_before_attack}, of which {p.proven} proven on the Portal</dd>
        <dt>Covered at the gateway</dt><dd className="mono">{patches.map(([id]) => id).join(', ') || 'none'}</dd>
      </dl>
      <div className="controls">
        {p.settings?.paused
          ? <button className="primary" onClick={() => act('response/patching', { paused: false }, 'Let the self-scan close weak points by itself again?')}>Resume patching</button>
          : <button className="quiet" onClick={() => act('response/patching', { paused: true }, 'Pause patching before an attack? The self-scan keeps reporting but closes nothing by itself, for example during a round.')}>Pause patching</button>}
        <a className="text-link" href="#/readiness">Every weak point on the Readiness page</a>
      </div>
    </section>
  )
}

export function Response() {
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const load = () => api('response').then((r) => { setOverview(r); setError('') }, (e) => setError(e.message))
  useEvery(2000, load)
  const act = (path, body, question) => {
    if (question && !window.confirm(question)) return
    api(path, body).then((r) => { setMessage(r.outcome ? `${r.outcome}: ${typeof r.result === 'string' ? r.result : r.why ?? 'see the record below'}` : 'Done.'); load() },
      (e) => setMessage(e.message))
  }
  return (
    <>
      <header className="page-head">
        <h1>Response</h1>
        <p>Real actions on the company infrastructure: blocks at the gateway, locked accounts, quarantined files, rebuilt pages, new passwords.
          When detection raises an alert, the SOC works out the attack type and runs that type's defense by itself, in code, within the plan a
          person approved, then proves the repair with real checks. Code also decides what must still wait for a person. No AI acts here;
          agents work cases on the Cases page.</p>
      </header>
      {error && <p role="alert">{error}</p>}
      {message && <p role="status" className="note">{message}</p>}
      {overview && !overview.enabled && <section className="card"><p>Response is off. Start the SOC with its infrastructure: <code>python run.py</code></p></section>}
      {overview?.enabled && (
        <>
          {!overview.running && <p className="note">The playbook is not running.</p>}
          <Autonomous auto={overview.autonomous} act={act} />
          <Safety overview={overview} act={act} />
          <Shield shield={overview.shield} kill={overview.kill_switch} act={act} />
          <Plan plan={overview.plan} act={act} />
          <GoAhead after={overview.go_ahead_after} act={act} />
          <Patching act={act} />
          <AttackTypes campaigns={overview.attack_types ?? []} />
          <Waiting waiting={overview.waiting} act={act} />
          <State state={overview.state} checks={overview.checks} act={act} />
          <Run tools={overview.tools} act={act} />
          <Record actions={overview.actions} act={act} />
        </>
      )}
    </>
  )
}
