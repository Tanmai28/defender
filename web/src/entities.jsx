// Users and Entities: what is normal for each account and address, what was unusual, and the force checks the SOC asks the
// application's owner to answer. Profiles are learned in code from the stored events.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { clock, day, Empty, Meter, num, Off, span, Stats, useAct, useLive, words } from './ui.jsx'

function Checks({ checks, act }) {
  const waiting = checks.filter((c) => c.status === 'waiting')
  return (
    <section className={`card ${waiting.length ? 'asking' : ''}`}>
      <div className="card-head">
        <h2><Icon name="user" />Force checks: questions for the application's owner</h2>
        <small>{waiting.length ? `${waiting.length} waiting` : 'none waiting'}</small>
      </div>
      <p>When an account behaves unlike itself, the SOC makes it prove who it is again (its sessions end and the next sign-in needs the
        second step) and asks the owner whether the activity was expected. "Not expected" locks the account and blocks the address.</p>
      {waiting.length ? waiting.map((c) => (
        <article key={c.id} className="gate">
          <small>{c.id} · asked at {clock(c.created)} UTC · {span(Date.now() / 1000 - c.at)} ago · to: {c.asked_of}</small>
          <h3>{c.question}</h3>
          <dl className="pairs">
            <dt>Why the SOC asks</dt><dd>{c.context.why}</dd>
            <dt>What was unusual</dt><dd>{c.context.kind}</dd>
            {c.username && <><dt>Usual addresses</dt><dd className="mono">{c.context.usual_addresses?.join(', ') || 'none known'}</dd></>}
            <dt>Earlier sign-ins from other addresses</dt><dd>{num(c.context.sign_ins_before)}</dd>
            <dt>Risk when asked</dt><dd><Meter value={c.context.risk ?? 0} /></dd>
            {c.forced && <><dt>Forced to prove itself</dt><dd>{c.forced}</dd></>}
          </dl>
          <div className="controls">
            <button className="yes" onClick={() => act(`checks/${c.id}`, { expected: true }, 'Confirm that this activity was expected? The SOC will trust this address for this account from now on.',
              (r) => `Recorded as expected. ${r.done.join(' ')}`)}>Expected: it was them</button>
            <button className="no" onClick={() => act(`checks/${c.id}`, { expected: false }, 'Say this was not expected? The account is locked and the address blocked, within the approved plan.',
              (r) => `Recorded as not expected. ${r.done.join(' ')}`)}>Not expected</button>
          </div>
        </article>
      )) : <Empty>No question is waiting. One appears here when the SOC is unsure about an account or an alert.</Empty>}
    </section>
  )
}

function One({ name, close }) {
  const [e, error] = useLive(`entities/one?name=${encodeURIComponent(name)}`, 4000)
  if (error) return <section className="card"><p role="alert">{error}</p><button className="link" onClick={close}>Close</button></section>
  if (!e) return null
  const account = e.type === 'account'
  const list = (o) => Object.entries(o ?? {}).map(([k, v]) => `${k} (${num(v)})`).join(', ') || 'none'
  return (
    <section className="card picked-card">
      <div className="card-head"><h2><Icon name={account ? 'user' : 'server'} /><span className="mono">{e.name}</span></h2><button className="link" onClick={close}>Close</button></div>
      <dl className="pairs">
        <dt>Kind</dt><dd>{account ? `Account${e.role ? `, ${e.role}` : ''}` : 'Address'}</dd>
        <dt>Risk now</dt><dd><Meter value={e.risk} /></dd>
        <dt>First seen</dt><dd>{day(e.first_seen)} UTC</dd>
        <dt>Last seen</dt><dd>{day(e.last_seen)} UTC</dd>
        {account ? (
          <>
            <dt>Sign-ins</dt><dd>{num(e.sign_ins)} good, {num(e.failed_sign_ins)} failed</dd>
            <dt>Usual addresses</dt><dd className="mono">{list(e.usual_addresses)}</dd>
            <dt>Usual hours (UTC)</dt><dd>{e.usual_hours}{e.hours_known ? '' : ' so far. Unusual hours are judged after a full day of sign-ins.'}</dd>
            <dt>Confirmed by the owner</dt><dd className="mono">{e.confirmed_by_owner.join(', ') || 'none'}</dd>
            <dt>What it does</dt><dd>{list(Object.fromEntries(Object.entries(e.actions).map(([k, v]) => [words(k), v])))}</dd>
          </>
        ) : (
          <>
            <dt>Events</dt><dd>{num(e.events)}</dd>
            <dt>Busiest minute</dt><dd>{num(e.most_requests_in_a_minute)} requests (the busiest customer: {num(e.customer_peak)})</dd>
            <dt>Different pages</dt><dd>{num(e.different_pages)}</dd>
            <dt>Accounts signed in</dt><dd className="mono">{list(e.accounts_signed_in)}</dd>
            <dt>Accounts it failed on</dt><dd>{num(e.accounts_failed)}</dd>
            <dt>Programs</dt><dd className="mono">{e.programs.join(' | ')}</dd>
          </>
        )}
      </dl>
      <h4>Unusual behavior</h4>
      {e.unusual.length
        ? <ul className="points">{e.unusual.map((u, i) => <li key={i} className="up"><b>+{u.points}</b><span><b>{u.kind}</b> at {clock(u.time)}. {u.detail}</span></li>)}</ul>
        : <p className="note">Nothing unusual recorded.</p>}
    </section>
  )
}

export function Entities() {
  const [data, error, reload] = useLive('entities', 3000)
  const [message, act] = useAct(reload)
  const [name, setName] = useState(null)
  const [only, setOnly] = useState('risky')
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Users and Entities</h1></header><Off what="Behavior analysis" /></>
  const b = data.baseline
  const clients = only === 'risky' ? data.clients.filter((c) => c.risk > 0 || c.kind !== 'customer') : data.clients
  const decided = data.checks.filter((c) => c.status !== 'waiting')
  return (
    <>
      <header className="page-head">
        <h1><Icon name="user" size={26} />Users and Entities</h1>
        <p>The SOC learns what is normal for every account and every address from the stored events: where an account signs in from,
          how fast an address asks, which pages it opens. What does not fit raises that account's or address's risk, and the risk fades
          again when nothing more happens (it halves every {b.half_life_minutes} minutes). One finding worth {b.ask_from} points
          on an account starts a force check, and so do small findings that add up to a risk of {b.ask_total}.</p>
        <p className="note">After a forced re-check, an owner who signs in again and passes the second step settles the question by that alone.</p>
      </header>
      {message && <p role="status" className="note">{message}</p>}
      <Stats items={[
        ['Accounts known', num(b.accounts), 'each has signed in for real'],
        ['Addresses known', num(b.addresses), `${num(data.clients.filter((c) => c.kind === 'in an attack campaign').length)} in an attack campaign`],
        ['Typical customer peak', num(b.customer_peak_per_minute), 'requests in one minute, the middle value over all customers'],
        ['Unusual events', num(data.anomalies.length), 'the newest are below'],
        ['Force checks', num(data.checks.length), `${data.waiting} waiting for the owner`, data.waiting ? 'warn' : ''],
      ]} />
      {!data.ready && <p className="note">Still reading the stored events to learn what is normal.</p>}
      <Checks checks={data.checks} act={act} />
      {name && <One key={name} name={name} close={() => setName(null)} />}
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2>Accounts</h2><small>highest risk first</small></div>
          {data.users.length ? (
            <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Accounts">
              <table>
                <thead><tr><th>Account</th><th>Risk</th><th>Sign-ins</th><th>Failed</th><th>From</th></tr></thead>
                <tbody>
                  {data.users.map((u) => (
                    <tr key={u.name} className="pick" onClick={() => setName(u.name)}>
                      <td><button className="link mono">{u.name}</button>{u.role && <small> {u.role}</small>}</td><td><Meter value={u.risk} /></td>
                      <td>{num(u.sign_ins)}</td><td>{num(u.failures)}</td><td className="mono">{u.addresses[0]}{u.address_count > 1 ? ` +${u.address_count - 1}` : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <Empty>No account has signed in yet.</Empty>}
        </section>
        <section className="card">
          <div className="card-head">
            <h2>Addresses</h2>
            <span className="tabs small">
              <button aria-current={only === 'risky' ? 'true' : undefined} onClick={() => setOnly('risky')}>Not plain customers</button>
              <button aria-current={only === 'all' ? 'true' : undefined} onClick={() => setOnly('all')}>All ({data.clients.length})</button>
            </span>
          </div>
          {clients.length ? (
            <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Addresses">
              <table>
                <thead><tr><th>Address</th><th>Risk</th><th>Kind</th><th>Events</th><th>Peak/min</th><th>Pages</th><th>Tried</th><th>Errors</th></tr></thead>
                <tbody>
                  {clients.map((c) => (
                    <tr key={c.address} className="pick" onClick={() => setName(c.address)}>
                      <td><button className="link mono">{c.address}</button></td><td><Meter value={c.risk} /></td>
                      <td><span className={`chip ${c.kind === 'in an attack campaign' ? 'bad' : c.kind === 'customer' ? 'good' : ''}`}>{c.kind}</span></td>
                      <td>{num(c.events)}</td><td>{num(c.peak)}</td><td>{num(c.pages)}</td><td>{num(c.tried)}</td><td>{c.errors}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <Empty>Every address behaves like a customer.</Empty>}
        </section>
      </div>
      <section className="card">
        <div className="card-head"><h2>Unusual behavior, newest first</h2><small>each line raised the risk of one account or address</small></div>
        {data.anomalies.length ? (
          <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Unusual behavior">
            <table>
              <thead><tr><th>Time (UTC)</th><th>Who</th><th>What</th><th>Risk</th><th>Detail</th></tr></thead>
              <tbody>
                {data.anomalies.map((a) => (
                  <tr key={a.number}><td className="short">{clock(a.time)}</td><td><button className="link mono" onClick={() => setName(a.entity)}>{a.entity}</button></td>
                    <td>{a.title}</td><td>+{a.points}</td><td>{a.detail}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>Nothing unusual. Every account and address is behaving as it usually does.</Empty>}
      </section>
      {data.browsers.length > 0 && (
        <section className="card">
          <div className="card-head"><h2>One browser, several addresses</h2><small>a new address does not start with a clean record</small></div>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Browsers seen at several addresses">
            <table>
              <thead><tr><th>Browser</th><th>Whose</th><th>Highest risk</th><th>Addresses</th></tr></thead>
              <tbody>
                {data.browsers.map((x) => (
                  <tr key={x.browser}><td className="mono">{x.browser.slice(0, 12)}</td>
                    <td><span className={`chip ${x.in_attack ? 'bad' : x.customer ? 'good' : ''}`}>{x.in_attack ? 'in an attack campaign' : x.customer ? 'a customer' : 'not known'}</span></td>
                    <td><Meter value={x.risk} /></td>
                    <td>{x.addresses.map((a) => <button key={a} className="link mono" onClick={() => setName(a)}>{a} </button>)}{x.count > x.addresses.length ? `+${x.count - x.addresses.length}` : ''}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      {decided.length > 0 && (
        <section className="card">
          <div className="card-head"><h2>Earlier force checks</h2></div>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Earlier force checks">
            <table>
              <thead><tr><th>Check</th><th>Asked (UTC)</th><th>Question</th><th>Answer</th><th>What followed</th></tr></thead>
              <tbody>
                {decided.map((c) => (
                  <tr key={c.id}><td className="short">{c.id}</td><td className="short">{clock(c.created)}</td><td>{c.question}</td>
                    <td><span className={`chip ${c.answer === 'expected' || c.status === 'proven' ? 'good' : c.answer ? 'bad' : ''}`}>{c.answer ?? (c.status === 'proven' ? 'proved itself' : c.status)}</span></td><td>{c.outcome}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}
