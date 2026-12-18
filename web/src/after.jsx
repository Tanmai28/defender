// After an attack, two pages. What We Learned: every finished attack looked back at, and proposals a person makes lessons (/api/learning).
// Restart: the whole organization closed, cleaned in order, proven and opened again by a person (/api/restart).
import { Icon } from './icons.jsx'
import { clock, day, Empty, num, Off, pct, Sev, span, Stats, useAct, useLive } from './ui.jsx'

const PLACES = { trajectory: 'Attack Trajectory', readiness: 'Readiness', response: 'Response', detection: 'Detection', applications: 'Applications' }
const Attack = ({ id }) => <a className="text-link mono" href={`#/trajectory/${id}`}>{id}</a>
const time = (s) => (s == null ? '–' : s < 1 ? 'under 1 s' : span(s))

export function Learning() {
  const [data, error, reload] = useLive('learning', 5000)
  const [message, act] = useAct(reload)
  if (error && !data) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>What We Learned</h1></header><Off what="The review of finished attacks" /></>
  const open = data.proposals.filter((p) => p.status === 'open')
  const decided = data.proposals.filter((p) => p.status !== 'open')
  const last = data.reviews[0]
  return (
    <>
      <header className="page-head">
        <h1><Icon name="clock" size={26} />What We Learned</h1>
        <p>When an attack is over, the SOC compares what it expected with what came. What it learns goes back in: some of it at once, the rest after your yes. The agents of the next case then read it.</p>
      </header>
      <Stats items={[
        ['Attacks reviewed', num(data.reviewed), `each once recovered, or ${data.quiet_minutes} minutes quiet`],
        ['Waiting for you', num(open.length), 'proposals', open.length ? 'warn' : ''],
        ['Lessons in use', num(data.lessons.length), 'read by the agents in every case', data.lessons.length ? 'good' : ''],
        ['Last one noticed in', last ? time(last.noticed) : '–', last ? `${last.campaign}, by ${last.first_rule}` : 'no attack yet'],
      ]} />
      <section className="card">
        <div className="card-head"><h2><Icon name="check" />Proposals</h2><small>from the SOC's own findings, never from what an attacker wrote</small></div>
        <p>A yes makes it a lesson that the agents read. It changes no setting: do that on the page named beside it.</p>
        {message && <p role="status">{message}</p>}
        {open.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>What should change</th><th>Seen in</th><th>Act on it in</th><th>Your decision</th></tr></thead>
            <tbody>{open.map((p) => (
              <tr key={p.id}>
                <td>{p.lesson}</td><td>{num(p.campaigns.length)} attack{p.campaigns.length > 1 ? 's' : ''}, last <Attack id={p.campaigns.at(-1)} /></td>
                <td><a className="text-link" href={`#/${p.page}`}>{PLACES[p.page] ?? p.page}</a></td>
                <td><div className="controls">
                  <button className="primary" onClick={() => act('learning/decide', { id: p.id, yes: true }, undefined, 'Learned. The agents read it from the next case on.')}>Learn it</button>
                  <button className="quiet" onClick={() => act('learning/decide', { id: p.id, yes: false }, undefined, 'Declined. It is not asked again.')}>No</button>
                </div></td>
              </tr>
            ))}</tbody>
          </table></div>
        ) : <Empty>{data.reviewed ? 'Nothing waits for you.' : 'The first proposals come after the first attack is over.'}</Empty>}
        {decided.length > 0 && (
          <details><summary>Decided before ({num(decided.length)})</summary>
            <div className="table-wrap"><table>
              <thead><tr><th>Proposal</th><th>Decision</th><th>Came back afterwards</th></tr></thead>
              <tbody>{decided.map((p) => <tr key={p.id}><td>{p.lesson}</td><td><span className={`chip ${p.status === 'learned' ? 'good' : ''}`}>{p.status}</span></td>
                <td>{p.status !== 'learned' ? '–' : p.again ? <b className="warn-ink">in {num(p.again)} later attack{p.again > 1 ? 's' : ''}</b> : 'no'}</td></tr>)}</tbody>
            </table></div></details>
        )}
      </section>
      <Trend trend={data.trend} from={data.compare_from} reviewed={data.reviewed} />
      <section className="card">
        <div className="card-head"><h2><Icon name="route" />Every finished attack</h2><small>newest first</small></div>
        {data.reviews.length ? data.reviews.map((r) => <Review key={r.campaign} r={r} />) : <Empty>No attack rated real is over yet.</Empty>}
      </section>
    </>
  )
}

function Trend({ trend, from, reviewed }) {
  const rows = trend && [
    ['Steps that came as predicted', ...[trend.earlier, trend.later].map((t) => (t.predicted == null ? 'none to check' : `${pct(t.predicted)} of ${num(t.steps_checked)}`))],
    ['First alert after', time(trend.earlier.noticed), time(trend.later.noticed)],
    ['Contained after', ...[trend.earlier, trend.later].map((t) => `${time(t.contained)} (${num(t.contained_count)} of ${num(t.attacks)})`)],
  ]
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="score" />Is it getting better?</h2>{trend && <small>middle value of each half</small>}</div>
      {trend ? (
        <>
          <div className="table-wrap"><table>
            <thead><tr><th>Measure</th><th>Earlier {num(trend.earlier.attacks)} attacks</th><th>Later {num(trend.later.attacks)} attacks</th></tr></thead>
            <tbody>{rows.map(([name, a, b]) => <tr key={name}><td>{name}</td><td>{a}</td><td>{b}</td></tr>)}</tbody>
          </table></div>
          <p className="note">Different attacks are not equally hard, so a difference is a sign and no proof.</p>
        </>
      ) : <Empty>Shown from {from} reviewed attacks on. So far: {num(reviewed)}.</Empty>}
    </section>
  )
}

function Review({ r }) {
  const hit = r.predictions.filter((p) => p.rank >= 1 && p.rank <= 3).length
  return (
    <details>
      <summary><b className="mono">{r.campaign}</b> <Sev value={r.severity} /> {day(r.started)} · noticed in {time(r.noticed)} · {r.contained == null ? 'not contained' : `contained in ${time(r.contained)}`}
        {r.predictions.length > 0 && ` · ${hit} of ${r.predictions.length} steps predicted`}</summary>
      <dl className="pairs">
        <dt>First alert</dt><dd>{r.first_name} ({r.first_rule})</dd>
        <dt>What it did</dt><dd>{r.steps.map((s) => s.title).join(', then ') || 'No step of the attack graph was recognized.'}</dd>
        <dt>Predicted</dt><dd>{r.predictions.map((p) => `${p.title}: ${p.rank >= 1 && p.rank <= 3 ? `yes, as number ${p.rank}` : p.rank ? `only as number ${p.rank}` : 'no'}`).join('. ') || 'It took no further step to check a prediction on.'}</dd>
        <dt>Its requests</dt><dd>{num(r.door.asked)} at the gateway, {num(r.door.answered)} answered, {num(r.door.answered_after)} of them after the first alert</dd>
        <dt>Changed by itself</dt><dd>{r.changed.join(' ') || 'Nothing.'}</dd>
        <dt>Follow it</dt><dd><Attack id={r.campaign} /></dd>
      </dl>
    </details>
  )
}

const STATES = { done: ['done', 'good'], running: ['working', 'warn'], failed: ['stopped here', 'bad'], waiting: ['waits for you', 'warn'], next: ['next', ''] }
const SAID = { never: ['Not needed so far', ''], running: ['Working', 'warn'], ready: ['Proven, waits for you', 'warn'], stopped: ['Stopped', 'bad'], open: ['Open again', 'good'], ended: ['Ended by a person', ''] }

export function Restart() {
  const [data, error, reload] = useLive('restart', 2000)
  const [message, act] = useAct(reload)
  if (error && !data) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Restart the Organization</h1></header><Off what="The restart" /></>
  const w = data.would
  const idle = ['never', 'open', 'ended', 'stopped'].includes(data.status)
  const everything = w && [...w.services.map((s) => (s === 'records' ? 'the Records API' : 'the Portal')), ...w.applications]
  const begin = () => act('restart/begin', { sure: true }, `Close ${everything.join(', ')} for every visitor, end every session, and set new passwords for ${w.accounts.length} account(s) and between the services? `
    + 'Customers see "closed" until you open the doors.', 'Started. Everything closes first.')
  return (
    <>
      <header className="page-head">
        <h1><Icon name="power" size={26} />Restart the Organization</h1>
        <p>For the worst day, when the attacker may be anywhere. Everything closes, is cleaned in a fixed order and proven clean. Then you open the doors. Opening one system while another is still infected lets the attacker walk back in.</p>
      </header>
      <Stats items={[
        ['Now', SAID[data.status]?.[0] ?? data.status, data.started ? `started ${day(data.started)} UTC` : 'started only by a person', SAID[data.status]?.[1]],
        ['Closed at the moment', num(data.closed_now.length), data.closed_now.join(', ') || 'every service is open', data.closed_now.length ? 'warn' : 'good'],
        ['Last time it took', data.past.length ? span(data.past[0].seconds) : '–', data.past.length ? 'from closing to open doors' : 'never done'],
      ]} />
      {data.unreachable && <p role="alert">{data.unreachable}</p>}
      {data.problem && data.status === 'stopped' && <p role="alert">{data.problem} Everything that was closed is still closed.</p>}
      <section className="card">
        <div className="card-head"><h2><Icon name="orchestrate" />The order</h2><small>each stage must be proven before the next begins</small></div>
        <div className="table-wrap"><table>
          <thead><tr><th>Stage</th><th>What happens</th><th>State</th><th>Proof</th></tr></thead>
          <tbody>{data.stages.map((s, i) => (
            <tr key={s.id}>
              <td><b>{i + 1}. {s.title}</b></td><td>{s.about}</td>
              <td><span className={`chip ${STATES[s.state][1]}`}>{STATES[s.state][0]}</span>{s.done && <small> {clock(s.done)}, {time(s.seconds)}</small>}</td>
              <td>{s.did?.length ? s.did.map((d) => <div key={d}>{d}</div>) : '–'}</td>
            </tr>
          ))}</tbody>
        </table></div>
        {data.held?.length > 0 && <p className="note"><b>Stays closed:</b> {data.held.map((h) => `${h.name}. ${h.why}`).join(' ')} Open it on the <a className="text-link" href="#/response">Response</a> page once its check passes.</p>}
        {message && <p role="status">{message}</p>}
        <div className="controls">
          {idle && <button className="danger" disabled={!w} onClick={begin}>{data.status === 'stopped' ? 'Start again' : 'Close and restart everything'}</button>}
          {data.status === 'ready' && <button className="primary" onClick={() => act('restart/reopen', { sure: true }, 'Open the doors for every visitor?', 'Open again.')}>Open the doors</button>}
          {['ready', 'stopped'].includes(data.status) && <button className="quiet" onClick={() => act('restart/cancel', { sure: true }, 'End the restart? Nothing opens by that: open each system on the Response page.', 'Ended. Nothing was opened.')}>End it without opening</button>}
        </div>
      </section>
      {w && idle && (
        <section className="card">
          <div className="card-head"><h2><Icon name="eye" />What it would touch now</h2></div>
          <dl className="pairs">
            <dt>Closed for visitors</dt><dd>{everything.join(', ')}</dd>
            <dt>New passwords</dt><dd>{w.accounts.join(', ') || 'No account was touched by an attack in the last day.'} Always: the password between the services.</dd>
            <dt>Goes on</dt><dd>The gateway, the SOC and the record of every action.</dd>
          </dl>
        </section>
      )}
      <section className="card">
        <div className="card-head"><h2>What it cannot do</h2></div>
        <p>It does not rebuild your own applications or the computers under them: their owners do that from backups, and the SOC then tests them before they open. It does not compare customer records with a backup, because it has none.</p>
      </section>
    </>
  )
}
