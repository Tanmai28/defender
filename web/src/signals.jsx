// Signals: the pool of signals, how it narrows to the few that matter, and the Verifier's verdict on every alert with its reasons.
// The verdict is worked out in code from stored events. A person can overrule it here; that is recorded.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { clock, Empty, num, Off, pct, Rows, Sev, Stats, useAct, useLive, Verdict, words } from './ui.jsx'

const SHARE = { Signals: 'events', 'Real attacks': 'alerts' } // only these two are a part of the step before them
const STAND = { waiting: 'bad', open: 'bad', asked: 'warn', watched: 'warn', contained: 'good', closed: 'good', over: 'good' }
const STAND_LABEL = { waiting: 'waits for a person', open: 'not contained', asked: 'owner asked', watched: 'watched', contained: 'contained', closed: 'case closed',
  over: 'over', unresolved: 'never cleared up', dismissed: 'no response', shadow: 'on probation', new: 'not judged' }

function Funnel({ f }) {
  const steps = [
    ['Events', f.events, 'everything the infrastructure logged'],
    ['Signals', f.signals, 'events that are not routine traffic'],
    ['Times a rule fired', f.matches, 'each time an alert was raised or grew'],
    ['Alerts', f.alerts, 'the same thing again joins one alert'],
    ['Real attacks', f.real, 'alerts the Verifier rated real'],
    ['Campaigns', f.campaigns, 'alerts joined into attacks'],
    ['Automatic actions', f.actions, 'changes made inside the approved plan'],
  ]
  return (
    <ol className="funnel" aria-label="From events to action">
      {steps.map(([label, value, note], i) => (
        <li key={label}>
          <small>{label}</small>
          <b>{num(value)}</b>
          <span>{note}</span>
          {SHARE[label] && steps[i - 1][1] > 0 && <em>{pct(100 * value / steps[i - 1][1], value / steps[i - 1][1] < 0.1 ? 2 : 0)} of the {SHARE[label]}</em>}
        </li>
      ))}
    </ol>
  )
}

function Alert({ a, act }) {
  return (
    <details className={`signal ${a.verdict ?? ''}`}>
      <summary>
        <span className="mono">{clock(a.last_time)}</span>
        <span><b>{a.rule}</b> {a.name}<small>{a.key}{a.hits > 1 ? ` · ${num(a.hits)} matches` : ''}{a.fp && <> · <span className={a.fp.false_alarm >= 0.5 ? 'good-ink' : ''}>false-alarm chance {pct(100 * a.fp.false_alarm)}</span></>}</small></span>
        <Sev value={a.severity} />
        <Verdict value={a.verdict} score={a.confidence} />
        {a.stand ? <span className={`chip ${STAND[a.stand.state] ?? ''}`}>{STAND_LABEL[a.stand.state] ?? a.stand.state}</span> : <span />}
      </summary>
      <div className="signal-body">
        <p>{a.explanation}</p>
        {a.stand && <p><b>Where it stands:</b> {a.stand.text}{a.stand.state === 'waiting' && <> <a className="text-link" href="#/response">Decide on the Response page</a></>}
          {a.stand.state === 'asked' && <> <a className="text-link" href="#/entities">Answer on the page Users and Entities</a></>}</p>}
        <h4>Why the Verifier says so</h4>
        {a.reasons.length ? (
          <ul className="points">
            {a.reasons.map((r, i) => <li key={i} className={r.points > 0 ? 'up' : r.points < 0 ? 'down' : ''}><b>{r.points > 0 ? `+${r.points}` : r.points}</b>{r.text}</li>)}
          </ul>
        ) : <p className="note">Not judged yet.</p>}
        {a.fp && (
          <p className="note"><b>False-alarm model:</b> {pct(100 * a.fp.false_alarm)} chance this is a false alarm, mostly from{' '}
            {a.fp.because.map((b) => `${words(b.feature)} (towards ${b.pushes})`).join(', ') || 'nothing in particular'}.{' '}
            {a.fp.trusted ? 'The model is trusted, so it moved the score by at most 15 points.' : 'The model is not trusted yet, so the score above does not use it.'}</p>
        )}
        <p className="note">
          Score {a.confidence ?? '–'} of 100. {a.first_verdict && a.first_verdict !== a.verdict ? `First rated ${words(a.first_verdict)}; changed ${a.changes} time(s) as more evidence came in. ` : ''}
          {a.campaign && <>Part of <a className="text-link" href={`#/trajectory/${a.campaign}`}>{a.campaign}</a>. </>}
          Technique {a.technique}.
        </p>
        <div className="controls">
          <span className="note">Overrule the verdict:</span>
          <button className="quiet" disabled={a.verdict === 'real'} onClick={() => act('signals/verdict', { alert: a.id, real: true },
            `Rate ${a.id} as a real attack? The held response for it runs at once, within the approved plan.`)}>It is a real attack</button>
          <button className="quiet" disabled={a.verdict === 'false_alarm'} onClick={() => act('signals/verdict', { alert: a.id, real: false },
            `Rate ${a.id} as a false alarm? The SOC will not respond to it. If its sender is blocked now and no other alert about it is real, lifting the block is put on the Response page for you to decide.`)}>It is a false alarm</button>
        </div>
      </div>
    </details>
  )
}

function Model({ m }) {
  const v = m.validation ?? {}
  const c = v.confusion ?? {}
  return (
    <section className="card">
      <div className="card-head">
        <h2>The false-alarm model</h2>
        <span className={`chip ${m.trusted ? 'good' : 'warn'}`}>{m.trusted ? 'Trusted: it moves scores by up to 15 points' : 'Learning: shown, not used'}</span>
      </div>
      <p className="note">Machine learning (logistic regression) on each alert's score and pattern: how reliable its rule is, who the client is,
        decoys, other rules and sensors, refused requests, a program instead of a browser, behaviour risk. It learns from what people said on
        this page, from decoy alerts, and from how customers behave. Never from the Verifier's own verdicts. Each answer you give below trains it.</p>
      <Stats items={[
        ['Labelled alerts', num(m.labels), m.classes ? `${num(m.classes.real)} real, ${num(m.classes.false_alarm)} false alarms` : 'none yet'],
        ['Precision', v.precision != null ? pct(100 * v.precision) : '–', 'of what it calls a false alarm, measured on alerts it never saw', v.precision >= 0.9 ? 'good' : v.precision != null ? 'warn' : ''],
        ['Recall', v.recall != null ? pct(100 * v.recall) : '–', 'of the false alarms, how many it finds'],
        ['Accuracy', v.accuracy != null ? pct(100 * v.accuracy) : '–', `5-fold cross-validation over ${num(v.tested ?? 0)} alerts`],
        ['Learned from', m.sources ? Object.entries(m.sources).map(([k, n]) => `${n} ${k}`).join(', ') : '–', m.trained ? `trained ${clock(m.trained)} UTC` : ''],
      ]} />
      {!m.trusted && m.why_not && <p className="note">Not used yet: {m.why_not}</p>}
      {v.tested > 0 && <p className="note">Held-out results: {num(c.false_alarm_said_false_alarm)} false alarms found, {num(c.real_said_false_alarm)} real attacks wrongly called false alarms, {num(c.false_alarm_missed)} false alarms missed.</p>}
    </section>
  )
}

export function Signals() {
  const [data, error, reload] = useLive('signals', 3000)
  const [message, act] = useAct(reload)
  const [tab, setTab] = useState('queue')
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Signals</h1></header><Off what="The pool of signals" /></>
  const f = data.funnel
  const total = data.counts.real + data.counts.unsure + data.counts.false_alarm
  const lists = { queue: data.queue, noise: data.noise, all: data.alerts }
  return (
    <>
      <header className="page-head">
        <h1><Icon name="funnel" size={26} />Signals</h1>
        <p>Thousands of events become a few alerts, and the Verifier rates each alert: a real attack, not clear yet, or a false alarm. It
          scores what the stored events show about the source: a known customer with a long history, or an address that scans, guesses
          and touches decoys. The SOC responds at once only to real attacks. An unclear one is judged again for six hours as
          evidence arrives, and the application's owner is asked when an owner could know.</p>
      </header>
      {message && <p role="status" className="note">{message}</p>}
      <Stats items={[
        ['Real attacks', num(data.counts.real), `alerts of all time, score ${data.thresholds.real_from} or above`, data.counts.real ? 'bad' : ''],
        ['Not clear yet', num(data.unclear_now), `still being judged; ${num(data.counts.unsure - data.unclear_now)} older ones never became clear`, data.unclear_now ? 'warn' : ''],
        ['False alarms', num(data.counts.false_alarm), `of all time, score ${data.thresholds.false_up_to} or below; no response`, 'good'],
        ['Kept away from analysts', total ? pct(100 * data.counts.false_alarm / total) : '–', 'share of alerts rated false alarm'],
        ['Words of a person', num(data.overruled), 'verdicts a person settled; each is kept below'],
      ]} />
      {data.fpmodel && <Model m={data.fpmodel} />}
      {f && (
        <section className="card">
          <div className="card-head"><h2>From events to action</h2><small>last {f.minutes} minutes</small></div>
          <Funnel f={f} />
        </section>
      )}
      {f && (
        <div className="cols">
          <section className="card">
            <div className="card-head"><h2>The pool of signals, by source</h2><small>events, last {f.minutes} minutes</small></div>
            {f.sources.length
              ? <Rows rows={f.sources.map((s) => ({ label: s.component, sub: `${num(s.signals ?? 0)} signals`, value: s.events }))} />
              : <Empty>No events in this window.</Empty>}
          </section>
          <section className="card">
            <div className="card-head"><h2>The signals themselves</h2><small>not routine traffic, most frequent first</small></div>
            {f.kinds.length
              ? <Rows rows={f.kinds.slice(0, 12).map((k) => ({ label: words(k.kind), sub: k.component, value: k.count }))} />
              : <Empty>Only routine traffic in this window.</Empty>}
          </section>
        </div>
      )}
      <section className="card">
        <div className="card-head">
          <h2>Alerts and their verdicts</h2>
          <small>{data.running ? 'the Verifier is running' : 'the Verifier is not running'}{data.errors ? ` · ${data.errors} errors` : ''}</small>
        </div>
        <div className="tabs">
          <button aria-current={tab === 'queue' ? 'true' : undefined} onClick={() => setTab('queue')}>Focus on these ({data.queue.length})</button>
          <button aria-current={tab === 'noise' ? 'true' : undefined} onClick={() => setTab('noise')}>False alarms ({data.noise.length})</button>
          <button aria-current={tab === 'all' ? 'true' : undefined} onClick={() => setTab('all')}>All, newest first ({data.alerts.length})</button>
        </div>
        {lists[tab].length
          ? <div className="signal-list">{lists[tab].map((a) => <Alert key={a.id} a={a} act={act} />)}</div>
          : <Empty>{tab === 'queue' ? 'Nothing needs attention: every real attack is contained or over, and nothing is unclear.' : tab === 'noise' ? 'No alert has been rated a false alarm. One appears here when a customer sets off a rule and the stored events, or a person, clear it.' : 'No rule has fired.'}</Empty>}
      </section>
      {data.overrides.length > 0 && (
        <section className="card">
          <div className="card-head"><h2>What people said about alerts</h2><small>newest first; a later word settles the verdict, earlier ones stay on record</small></div>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Overruled verdicts">
            <table>
              <thead><tr><th>Time (UTC)</th><th>Alert</th><th>Said</th><th>By</th><th>Note</th></tr></thead>
              <tbody>{data.overrides.map((o) => <tr key={o.number}><td className="short">{clock(o.time)}</td><td className="short">{o.alert}</td><td>{words(o.said)}</td><td>{o.by}</td><td>{o.note}</td></tr>)}</tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}
