// Evaluation: rounds of attacker against defender scored against what the attacker really did, and the SOC's own measured figures.
// The attacker's log is read only after a round has ended, and only by the scoring code. Nothing here is estimated.
import { useRef, useState } from 'react'
import { BySource } from './detection.jsx'
import { Icon } from './icons.jsx'
import { clock, day, Empty, num, Off, pct, Rows, span, Stats, useAct, useLive, words } from './ui.jsx'

function Score({ round }) {
  const s = round.score
  if (!s) return <Empty>This round has no score yet.</Empty>
  const truth = s.truth_actions != null
  return (
    <>
      <Stats items={[
        truth && ['Attacker actions caught', `${s.caught}/${s.truth_actions}`, pct(s.caught_share, 1), s.caught_share >= 80 ? 'good' : 'warn'],
        truth && ['Stage named right', `${s.stage_right}/${s.truth_actions}`, 'the alert named the attacker\'s stage'],
        truth && ['Time to an alert', span(s.median_seconds_to_alert), 'median; 0 when the sender already had an alert'],
        truth && ['Alerts about the attacker', pct(s.precision, 1), `${num(s.alerts_about_attacker)} of ${num(s.alerts_about_attacker + s.alerts_about_others)} alerts`],
        truth && ['Attacker got furthest to', s.furthest_stage, `${num(s.attacker_successes)} actions succeeded, ${num(s.attacker_blocked)} blocked`, s.attacker_successes ? 'warn' : 'good'],
        truth && ['First block after', span(s.seconds_to_first_block), `${num(s.succeeded_after_first_block)} of ${num(s.actions_after_first_block)} later actions still succeeded`],
        ['Customers served', pct(s.customers_served_share, 2), `${num(s.customer_requests)} customer requests in the round`],
        ['Alerts', num(s.alerts), `${num(s.real)} real, ${num(s.unsure)} unclear, ${num(s.false_alarm)} false alarms`],
        ['Automatic actions', num(s.automatic_actions), `${num(s.actions_by_people)} more approved by a person`],
        ['Length', span(s.seconds), `${num(s.campaigns)} campaigns`],
      ]} />
      {!truth && <p className="note">Upload the attacker's log to score detection against what the attacker really did. Until then only the SOC's own side is shown.</p>}
      {truth && (
        <div className="cols">
          <div className="stack">
            <h3>By stage of the attack</h3>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Score by stage">
              <table>
                <thead><tr><th>Stage</th><th>Attacker actions</th><th>Caught</th><th>Stage right</th><th>Succeeded</th><th>Blocked</th></tr></thead>
                <tbody>
                  {s.by_stage.map((b) => (
                    <tr key={b.stage}><td>{b.label}</td><td>{num(b.actions)}</td><td>{num(b.caught)} ({pct(100 * b.caught / b.actions)})</td>
                      <td>{num(b.stage_right)}</td><td>{num(b.succeeded)}</td><td>{num(b.blocked)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="note">The Verifier rated {num(s.verifier_right_on_attacker)} of {num(s.alerts_about_attacker)} alerts about the attacker as real,
              and {num(s.verifier_right_on_others)} of {num(s.alerts_about_others)} alerts about others as unclear or false.</p>
          </div>
          <div className="stack">
            <h3>What the SOC missed ({s.missed.length})</h3>
            {s.missed.length ? (
              <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Missed attacker actions">
                <table>
                  <thead><tr><th>Time (UTC)</th><th>Action</th><th>Stage</th><th>Target</th><th>Result</th></tr></thead>
                  <tbody>{s.missed.map((m, i) => <tr key={i}><td className="short">{clock(m.time)}</td><td>{m.action}</td><td>{words(m.stage)}</td><td className="mono">{m.target}</td><td>{m.result}</td></tr>)}</tbody>
                </table>
              </div>
            ) : <Empty>No attacker action went without an alert.</Empty>}
          </div>
        </div>
      )}
      {truth && (
        <details>
          <summary>Every attacker action, and what the SOC saw ({s.actions.length})</summary>
          <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Every attacker action">
            <table>
              <thead><tr><th>Time (UTC)</th><th>Action</th><th>Stage</th><th>Target</th><th>Result</th><th>Caught</th><th>By rules</th><th>Alert after</th></tr></thead>
              <tbody>
                {s.actions.map((m, i) => (
                  <tr key={i}><td className="short">{clock(m.time)}</td><td>{m.action}</td><td>{words(m.stage)}</td><td className="mono">{m.target}</td><td>{m.result}</td>
                    <td><span className={`chip ${m.caught ? 'good' : 'bad'}`}>{m.caught ? (m.stage_right ? 'yes' : 'yes, other stage') : 'missed'}</span></td>
                    <td className="mono">{m.rules.join(', ')}</td><td>{span(m.seconds_to_alert)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </>
  )
}

function Rounds({ arena, act, tell }) {
  const [name, setName] = useState('')
  const [open, setOpen] = useState(null)
  const file = useRef(null)
  const target = useRef(null)
  const running = arena.rounds.find((r) => r.status === 'running')
  const shown = arena.rounds.find((r) => r.id === open) ?? arena.rounds.find((r) => r.status !== 'running')
  const pick = (id) => { target.current = id; file.current.click() }
  const upload = async (e) => {
    const chosen = e.target.files[0]
    e.target.value = ''
    if (!chosen) return
    if (chosen.size > 2_000_000) return tell('The log is too large (2 MB at most).')
    act(`rounds/${target.current}/truth`, { text: await chosen.text() }, null, (r) => `Scored ${r.actions} attacker actions for ${r.id}.`)
  }
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="score" />Rounds: attacker against defender</h2>
        <small>an alert counts for an attacker action from {arena.window.before} s before to {arena.window.after} s after it</small></div>
      <p>Start a round when the attacking team begins and end it when they stop. Afterwards upload their log (one JSON object per line
        with time, stage and result, as agreed in the attacker contract). The SOC never sees that log while a round is running.</p>
      <input ref={file} type="file" accept=".jsonl,.json,.txt,.log" hidden onChange={upload} />
      {running ? (
        <div className="gate">
          <small>Round running</small>
          <h3><span className="mono">{running.id}</span> {running.name}</h3>
          <p>Started at {clock(running.started)} UTC, {span(running.seconds)} ago. Everything the SOC stores from now counts for this round.</p>
          <div className="controls"><button onClick={() => act(`rounds/${running.id}/end`, {}, `End ${running.id}?`, () => `${running.id} ended.`)}>End the round</button></div>
        </div>
      ) : (
        <div className="controls">
          <label className="option">Name<input value={name} maxLength={80} placeholder="Round 1" onChange={(e) => setName(e.target.value)} /></label>
          <button onClick={() => { act('rounds/start', { name }, null, (r) => `${r.id} started.`); setName('') }}>Start a round</button>
        </div>
      )}
      {arena.rounds.length > 0 && (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Rounds">
          <table>
            <thead><tr><th>Round</th><th>Started (UTC)</th><th>Length</th><th>Status</th><th>Caught</th><th>Attacker reached</th><th>Customers served</th><th></th></tr></thead>
            <tbody>
              {arena.rounds.map((r) => (
                <tr key={r.id} className={shown?.id === r.id ? 'best' : ''}>
                  <td><button className="link" onClick={() => setOpen(r.id)}><b className="mono">{r.id}</b> {r.name}</button></td>
                  <td className="short">{day(r.started)}</td><td>{span(r.score?.seconds ?? r.seconds)}</td>
                  <td><span className={`chip ${r.status === 'scored' ? 'good' : r.status === 'running' ? 'warn' : ''}`}>{r.status === 'ended' ? 'ended, no attacker log' : r.status}</span></td>
                  <td>{r.score?.caught_share != null ? pct(r.score.caught_share, 1) : '–'}</td><td>{r.score?.furthest_stage ?? '–'}</td>
                  <td>{pct(r.score?.customers_served_share, 2)}</td>
                  <td>{r.status !== 'running' && <button className="quiet" onClick={() => pick(r.id)}>{r.has_truth ? 'Replace the attacker\'s log' : 'Upload the attacker\'s log'}</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {shown && <><h3 className="section-title">Score of <span className="mono">{shown.id}</span> {shown.name}</h3><Score round={shown} /></>}
      {!arena.rounds.length && <Empty>No round yet.</Empty>}
    </section>
  )
}

const LABELS = { attack: 'Attack', attacker_activity: 'Attacker activity', false_alarm: 'False alarm', unsure: 'Not clear', normal: 'Normal' }
const WINDOWS = [[0, 'Everything stored'], [60, 'The last hour'], [360, 'The last 6 hours'], [1440, 'The last 24 hours']]

function size(bytes) {
  return bytes >= 1_048_576 ? `${(bytes / 1_048_576).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`
}

/** The labelled dataset: real events, labelled by the SOC's alerts and verdicts and, after a scored round, by the attacker's own log. */
function Dataset() {
  const [data, error, reload] = useLive('dataset', 10000)
  const [message, act] = useAct(reload)
  const [minutes, setMinutes] = useState(0)
  const [format, setFormat] = useState('jsonl')
  if (error || !data?.enabled) return null
  const newest = data.files[0]
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="funnel" />Dataset</h2><small>{num(data.stored_events)} events stored</small></div>
      <p>Every stored event with the label the SOC's own work gives it, for training and for measuring false alarms. Nothing is generated:
        the events are the ones the sensors sent, and the labels come from alerts, verdicts and, after a scored round, the attacker's own log.</p>
      <div className="controls">
        <label className="option">Time
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {WINDOWS.map(([m, text]) => <option key={m} value={m}>{text}</option>)}
          </select>
        </label>
        <label className="option">Format
          <select value={format} onChange={(e) => setFormat(e.target.value)}>
            <option value="jsonl">JSON lines, with the raw event</option>
            <option value="csv">CSV, for a spreadsheet</option>
          </select>
        </label>
        <button onClick={() => act('dataset/build', { minutes, format }, null, (r) => `Wrote ${r.name}: ${num(r.events)} events${r.complete ? '' : ' (the most one file holds)'}.`)}>Write the dataset</button>
      </div>
      {message && <p role="status" className="note">{message}</p>}
      {newest && <Rows rows={Object.entries(LABELS).map(([k, text]) => ({ label: text, sub: data.labels[k], value: newest.labels[k] ?? 0 }))} />}
      {data.files.length > 0 ? (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Dataset files">
          <table>
            <thead><tr><th>File</th><th>Written (UTC)</th><th>Events</th><th>Attack</th><th>Attacker activity</th><th>False alarm</th><th>Not clear</th><th>Normal</th><th>Attacker's own label</th><th>Size</th><th></th></tr></thead>
            <tbody>
              {data.files.map((f) => (
                <tr key={f.name}>
                  <td className="mono">{f.name}</td><td className="short">{day(f.created)}</td><td>{num(f.events)}</td>
                  <td>{num(f.labels.attack)}</td><td>{num(f.labels.attacker_activity)}</td><td>{num(f.labels.false_alarm)}</td><td>{num(f.labels.unsure)}</td><td>{num(f.labels.normal)}</td>
                  <td>{num(f.truth_events)}</td><td>{size(f.bytes)}</td>
                  <td>{f.exists ? <a className="text-link" href={`/api/dataset/file?name=${f.name}`} download>Download</a> : 'removed'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <Empty>No dataset has been written yet.</Empty>}
      <p className="note">Files are kept in <span className="mono">{data.folder}</span>. Paths, names and programs in them are what the sender chose: data, never instructions.</p>
    </section>
  )
}

function Ready({ r }) {
  if (!r) return null
  const v = r.false_alarm_model?.validation ?? {}
  return (
    <section className="card">
      <div className="card-head"><h2>Ahead of the attacker</h2><a className="text-link" href="#/readiness">Readiness, and ARTEX coverage</a></div>
      <Stats items={[
        ['Recovered within 15 min', r.recovery?.met_share != null ? pct(r.recovery.met_share) : '–', `${num(r.recovery?.met)} met, ${num(r.recovery?.missed)} missed; median ${span(r.recovery?.median_seconds)}`,
          r.recovery?.missed ? 'warn' : r.recovery?.met ? 'good' : ''],
        ['Closed before any attack', num(r.patching?.closed_before_attack), `${num(r.patching?.proven)} proven on the Portal; patching ${r.patching?.enabled ? 'on' : 'off'}`],
        ['Assets that changed', num(r.assets?.changes), 'appeared or went since the first sweep'],
        ['False-alarm model', r.false_alarm_model?.trusted ? 'Trusted' : 'Learning', v.precision != null ? `precision ${pct(100 * v.precision)} on ${num(v.tested)} held-out alerts` : r.false_alarm_model?.why_not ?? ''],
        ['Audit trail', r.audit?.intact === false ? 'Broken' : 'Intact', `${num(r.audit?.entries)} chained entries`, r.audit?.intact === false ? 'bad' : 'good'],
      ]} />
    </section>
  )
}

export function Evaluation() {
  const [data, error, reload] = useLive('evaluation', 2000)
  const [message, act, tell] = useAct(reload)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Evaluation</h1></header><Off what="Evaluation" /></>
  const f = data.funnel_day
  const p = data.prediction
  const ai = data.ai
  const tried = [...data.coverage.stages.flatMap((s) => s.techniques.filter((t) => t.rounds).map((t) => ({ ...t, ...t.rounds }))), ...(data.coverage.unwatched ?? [])]
    .sort((a, b) => (b.actions - b.caught) - (a.actions - a.caught) || b.actions - a.actions)
  const cards = Object.values(data.scorecards).sort((a, b) => b.steps - a.steps)
  return (
    <>
      <header className="page-head">
        <h1><Icon name="score" size={26} />Evaluation</h1>
        <p>How good is this SOC? Measured, not claimed: each figure is counted from the SOC's database, and a round is scored against the
          attacker's own record of what it did.</p>
      </header>
      {message && <p role="status" className="note">{message}</p>}
      <Ready r={data.readiness} />
      {data.arena && <Rounds arena={data.arena} act={act} tell={tell} />}
      <Dataset />
      <section className="card">
        <div className="card-head"><h2>The last 24 hours</h2><small>counted from the database</small></div>
        <Stats items={[
          ['Events', num(f.events), `${num(f.signals)} were signals`],
          ['Alerts', num(f.alerts), `${num(f.real)} real, ${num(f.unsure)} unclear, ${num(f.false_alarm)} false`],
          ['Campaigns', num(f.campaigns), `${num(f.cases)} worked by agents`],
          ['Automatic actions', num(f.actions), 'within the approved plan'],
          ['Time to detect', span(data.speed.detect), 'median'],
          ['Time to contain', span(data.speed.contain), `median; ${num(data.speed.contained)} campaigns`],
          ['Repair proven', span(data.speed.repair), `median; ${num(data.speed.repaired)} campaigns`],
          ['Customers served', pct(data.resilience.customers_served_share, 2), 'last hour'],
        ]} />
      </section>
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2><Icon name="predict" />Prediction, checked against reality</h2></div>
          {p?.checked ? (
            <>
              <Rows max={p.checked} rows={[
                { label: 'First choice was right', value: p.first_choice_right },
                { label: 'Within the top three', value: p.in_top_three },
                { label: 'Not predicted at all', value: p.not_predicted },
              ]} />
              <p className="note">{num(p.checked)} real next steps checked. Median warning time {span(p.median_lead_seconds)}.
                Predictions made: {Object.entries(p.predictions).map(([k, v]) => `${num(v)} ${words(k)}`).join(', ') || 'none'}.</p>
            </>
          ) : <Empty>No attack has moved from one step to the next yet, so there is nothing to check a prediction against.</Empty>}
          {data.outside_prediction?.checked > 0 && (
            <>
              <h3>Attacks that connected tools reported</h3>
              <Rows max={data.outside_prediction.checked} rows={[
                { label: 'First choice was right', value: data.outside_prediction.first },
                { label: 'Within the top three', value: data.outside_prediction.in_top_three },
                { label: 'Missed or named too late', value: data.outside_prediction.too_late_or_missed },
              ]} />
              <p className="note">{num(data.outside_prediction.checked)} real next tactics checked. Median warning time {span(data.outside_prediction.median_lead)}.</p>
            </>
          )}
        </section>
        <section className="card">
          <div className="card-head"><h2>AI use</h2><small>{ai ? `${num(ai.last_hour)} of ${num(ai.budget_per_hour)} calls this hour` : ''}</small></div>
          {ai?.calls ? (
            <>
              <table>
                <thead><tr><th>Model</th><th>Calls</th><th>Worked</th><th>Tokens in</th><th>Tokens out</th><th>Average time</th></tr></thead>
                <tbody>{ai.models.map((m) => <tr key={m.model}><td className="mono">{m.model}</td><td>{num(m.calls)}</td><td>{num(m.ok)}</td><td>{num(m.prompt_tokens)}</td><td>{num(m.completion_tokens)}</td><td>{span(m.seconds)}</td></tr>)}</tbody>
              </table>
              <Rows rows={ai.purposes.map((x) => ({ label: x.purpose || 'other', sub: `${num(x.tokens)} tokens`, value: x.calls }))} />
            </>
          ) : <Empty>No AI model has been called. Detection, verdicts, prediction and response run in code; AI is used only when agents work a case or the factory fills a gap.</Empty>}
        </section>
      </div>
      <section className="card">
        <div className="card-head"><h2>How good each source is</h2><small>alerts of the last 7 days</small></div>
        {data.by_source?.length ? <BySource rows={data.by_source} /> : <Empty>No alert in the last 7 days.</Empty>}
        <p className="note">The verdicts are the Verifier's own. Only the last column is checked by a person, so only it shows how often a source is right. An alert of an outside tool alone stays "not clear"
          until this SOC sees the attack itself or a person decides.</p>
      </section>
      <section className="card">
        <div className="card-head"><h2>Caught, not only covered</h2><small>scored rounds of the last 30 days</small></div>
        {tried.length ? (
          <>
            <p className="note">A rule for a technique is a claim. This is the proof: what attackers really did in scored rounds, and how much of it raised an alert.</p>
            <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Techniques tried in rounds">
              <table>
                <thead><tr><th>Technique</th><th>Stage</th><th>Attacker actions</th><th>Caught</th><th>Missed</th><th>Rules</th></tr></thead>
                <tbody>
                  {tried.map((t) => (
                    <tr key={t.technique}><td className="mono">{t.technique}</td><td>{words(t.stage)}</td><td>{num(t.actions)}</td>
                      <td>{num(t.caught)} ({pct(100 * t.caught / t.actions)})</td>
                      <td>{t.actions > t.caught ? <span className="chip bad">{num(t.actions - t.caught)} missed</span> : <span className="chip good">none</span>}</td>
                      <td className="mono">{t.rules?.join(', ') || <span className="chip warn">no rule names it</span>}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : <Empty>No round with an attacker's log has been scored in the last 30 days.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>Coverage of attack techniques</h2><small>{num(data.coverage.rules)} rules for {num(data.coverage.techniques)} techniques</small></div>
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Coverage">
          <table>
            <thead><tr><th>Stage</th><th>Rules</th><th>Active</th><th>Have fired</th><th>Techniques and their rules</th></tr></thead>
            <tbody>
              {data.coverage.stages.map((s) => (
                <tr key={s.stage}><td>{words(s.stage)}</td><td>{s.rules}</td><td>{s.active}</td><td>{s.fired}</td>
                  <td>{s.techniques.map((t) => <span key={t.technique} className={`chip ${t.alerts ? 'bad' : ''}`} title={t.rules.join(', ')}>{t.technique}{t.alerts ? ` · ${num(t.alerts)} alerts` : ''}</span>)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section className="card">
        <div className="card-head"><h2><Icon name="agents" />What each agent has done</h2><a className="text-link" href="#/agents">Agent map</a></div>
        {cards.length ? (
          <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Agent scorecards">
            <table>
              <thead><tr><th>Agent</th><th>Runs</th><th>Steps</th><th>Tool calls</th><th>Reports</th><th>Errors</th><th>Last worked (UTC)</th><th>Last step</th></tr></thead>
              <tbody>
                {cards.map((c) => (
                  <tr key={c.agent}><td><b>{c.agent}</b></td><td>{num(c.runs)}</td><td>{num(c.steps)}</td><td>{num(c.tools)}</td><td>{num(c.reports)}</td><td>{num(c.errors)}</td>
                    <td className="short">{day(c.last_time)}</td><td>{c.last?.text}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No agent has worked yet. Open a case on the Cases page, or let the Supervisor fill a gap on the Agents page.</Empty>}
      </section>
      {data.deadlines.length > 0 && <p className="note">{data.deadlines.length} decision(s) are waiting for a person. See <a className="text-link" href="#/resilience">Business Resilience</a>.</p>}
    </>
  )
}
