// Business Resilience: did customers keep being served while the SOC fought the attack? Counted from the gateway's own log:
// every request, whether it was served or refused, and whether its address belongs to an attack campaign.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { bucket, clock, Columns, day, Empty, num, Off, pct, Sev, span, Stats, useLive, words } from './ui.jsx'

const WINDOWS = [[15, '15 minutes'], [60, '1 hour'], [180, '3 hours'], [720, '12 hours']]
const CUSTOMERS = [
  { key: 'customers_served', label: 'Served', slot: 1 },
  { key: 'customers_refused', label: 'Refused by a SOC control', slot: 2 },
  { key: 'customers_unavailable', label: 'Not available', slot: 3 },
]
const ATTACKERS = [
  { key: 'attackers_refused', label: 'Refused', slot: 1 },
  { key: 'attackers_served', label: 'Got an answer', slot: 2 },
]

/** Each service as its visitors had it, and whether the company came back within its own target. */
function Services({ data }) {
  const r = data.recovery
  const once = data.restarts?.status && data.restarts.status !== 'never' ? data.restarts : null
  return (
    <section className="card">
      <div className="card-head"><h2>Each service, as its visitors had it</h2><a className="text-link" href="#/restart">Restart the organization</a></div>
      {data.services.length ? (
        <div className="table-wrap" tabIndex={0} role="region" aria-label="Each service">
          <table>
            <thead><tr><th>Service</th><th>Now</th><th>Available</th><th>Requests</th><th>Served</th><th>Turned away</th><th>Not available</th><th>Minutes down</th><th>Answer time</th><th>Attack requests</th></tr></thead>
            <tbody>
              {data.services.map((s) => (
                <tr key={s.id}><td><b>{s.title}</b>{s.owner && <><br /><small>owner: {s.owner}</small></>}</td><td><span className={`chip ${s.now === 'open' ? 'good' : 'bad'}`}>{s.now}</span></td>
                  <td><b>{pct(s.available, 2)}</b></td><td>{num(s.asked)}</td><td>{num(s.served)}</td><td>{num(s.refused)}</td><td>{num(s.unavailable)}</td>
                  <td>{num(s.down_minutes)}</td><td>{span(s.ms == null ? null : s.ms / 1000)}</td><td>{num(s.attack)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <Empty>No service answered a request in this window.</Empty>}
      <p className="note">Requests from addresses in an attack are counted on their own, not as visitors. A minute is down when no visitor was served in it and at least one was not.</p>
      {r && (
        <Stats items={[
          ['Recovery target', `${num(r.minutes)} min`, 'from the first suspicious event to every repair proven'],
          ['Target met', r.met_share == null ? '–' : pct(r.met_share), `${num(r.met)} met, ${num(r.missed)} missed`, r.missed ? 'warn' : r.met ? 'good' : ''],
          ['Usual recovery', span(r.median_seconds), 'median of finished attacks'],
          ['Recovering now', num(r.running.length), r.running.length ? `nearest deadline in ${span(Math.max(0, Math.min(...r.running.map((x) => x.left_seconds))))}` : 'nothing', r.running.length ? 'warn' : ''],
          ['Last full restart', once ? words(once.status) : 'never', once?.started ? `${day(once.started)} UTC` : 'a restart was not tried yet'],
          ['Data that could be lost', 'Not known', 'no backup is connected to this SOC'],
        ]} />
      )}
    </section>
  )
}

export function Resilience() {
  const [minutes, setMinutes] = useState(60)
  const [data, error] = useLive(`resilience?minutes=${minutes}`, 5000)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Business Resilience</h1></header><Off what="Business resilience" /></>
  const s = data.status
  const t = data.totals
  const rows = bucket(data.series)
  const customers = t.customers_served + t.customers_refused + t.customers_unavailable
  const attack = t.attackers_served + t.attackers_refused
  return (
    <>
      <header className="page-head">
        <h1><Icon name="resilience" size={26} />Business Resilience</h1>
        <p>Stopping an attack is half the job. The other half is that paying customers never notice. This page counts every request through
          the gateway: customers served, customers the SOC's own controls turned away, and what the attacker got. An address counts as an
          attacker when it is in a campaign the Verifier did not dismiss, as a customer's when an account has signed in from it as its own,
          and as unknown when it is neither.</p>
      </header>
      <div className="tabs" role="tablist" aria-label="Time window">
        {WINDOWS.map(([m, label]) => <button key={m} aria-current={minutes === m ? 'true' : undefined} onClick={() => setMinutes(m)}>Last {label}</button>)}
      </div>
      <Stats items={[
        ['Customers served', pct(data.customers_served_share, 2), `${num(t.customers_served)} of ${num(customers)} customer requests`,
          data.customers_served_share != null && data.customers_served_share < 99 ? 'warn' : 'good'],
        ['Served while under attack', pct(data.customers_served_under_attack, 2), `${num(data.minutes_under_attack)} minutes had attack traffic`],
        ['Attack traffic refused', pct(data.attack_refused_share, 1), `${num(t.attackers_refused)} of ${num(attack)} requests from attackers`],
        ['Customers turned away', num(t.customers_refused), 'by a block, a speed limit or a lock', t.customers_refused ? 'warn' : ''],
        ['Unknown senders', num(data.strangers.addresses), `${num(data.strangers.served)} requests served, ${num(data.strangers.refused)} refused; counted with nobody`],
        ['Customers blocked now', s.error ? '–' : num(s.customer_blocks?.length ?? 0), 'addresses not in any campaign', s.customer_blocks?.length ? 'bad' : ''],
      ]} />
      {data.services && <Services data={data} />}
      <section className="card">
        <div className="card-head"><h2>Customer requests</h2><small>per {rows.length < data.series.length ? `${Math.ceil(data.series.length / rows.length)} minutes` : 'minute'}, UTC</small></div>
        {customers ? <Columns rows={rows} series={CUSTOMERS} label="Customer requests over time" />
          : <Empty>No customer request in this window. The customers are started with the infrastructure.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>Requests from attacking addresses</h2><small>{num(data.attackers)} addresses in a campaign</small></div>
        {attack ? <Columns rows={rows} series={ATTACKERS} label="Attack requests over time" height={140} />
          : <Empty>No request from an address in an attack campaign in this window.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>What attackers got, and what was refused to them</h2><small>from the services' own logs, in this window</small></div>
        <div className="table-wrap" tabIndex={0} role="region" aria-label="What attackers achieved">
          <table>
            <thead><tr><th>What</th><th>Outcome</th><th>Addresses in an attack</th><th>Unknown senders</th></tr></thead>
            <tbody>
              {data.achieved.map((a) => (
                <tr key={a.kind}><td>{a.what}</td><td><span className={`chip ${a.got ? (a.attackers + a.strangers ? 'bad' : '') : 'good'}`}>{a.got ? 'got through' : 'refused'}</span></td>
                  <td>{num(a.attackers)}</td><td>{num(a.strangers)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="note">Reading one's own record is what a customer does. For an address in an attack, or one no account calls its own, it is not.</p>
      </section>
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2>How fast the SOC is</h2><small>medians over {num(data.speed.campaigns.length)} campaigns</small></div>
          <Stats items={[
            ['Detect', span(data.speed.detect), 'event stored to alert'],
            ['Contain', span(data.speed.contain), `alert to first block or lock; ${num(data.speed.contained)} contained`],
            ['Repair proven', span(data.speed.repair), `alert to a passed repair check; ${num(data.speed.repaired)} repaired`],
          ]} />
          {data.speed.campaigns.length > 0 && (
            <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Speed for each campaign">
              <table>
                <thead><tr><th>Campaign</th><th>Severity</th><th>Started (UTC)</th><th>Detect</th><th>Contain</th><th>Repair</th></tr></thead>
                <tbody>
                  {data.speed.campaigns.map((c) => (
                    <tr key={c.campaign}>
                      <td className="short"><a className="text-link" href={`#/trajectory/${c.campaign}`}>{c.campaign}</a></td><td><Sev value={c.severity} /></td>
                      <td className="short">{clock(c.first_time)}</td><td>{span(c.detect_seconds)}</td><td>{span(c.contain_seconds)}</td><td>{span(c.repair_seconds)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <section className="card">
          <div className="card-head"><h2>What is restricted right now</h2><small>read from the gateway and the Portal</small></div>
          {s.error ? <p role="alert">{s.error}</p> : (
            <dl className="pairs">
              <dt>Blocked at the gateway</dt><dd>{num(s.blocks)}{s.customer_blocks.length > 0 && <b className="bad-ink"> · {s.customer_blocks.length} are not in any campaign: {s.customer_blocks.join(', ')}</b>}</dd>
              <dt>Speed limits</dt><dd>{num(s.limits)}</dd>
              <dt>Isolated systems</dt><dd>{s.isolated.join(', ') || 'none'}</dd>
              <dt>Locked accounts</dt><dd className="mono">{s.locked.join(', ') || 'none'}</dd>
              <dt>Must prove themselves again</dt><dd className="mono">{s.rechecking.join(', ') || 'none'}</dd>
              <dt>Customers signed in</dt><dd>{Array.isArray(s.sessions) ? num(s.sessions.length) : num(s.sessions)}</dd>
              <dt>Weak points still open</dt><dd className="mono">{s.open_weaknesses.join(', ') || 'none'}</dd>
              <dt>Weak points closed</dt><dd className="mono">{s.closed_weaknesses.join(', ') || 'none'}</dd>
            </dl>
          )}
        </section>
      </div>
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2>Customers who were turned away</h2><small>addresses not in any campaign</small></div>
          {data.customers_affected.length ? (
            <table>
              <thead><tr><th>Address</th><th>Requests not served</th></tr></thead>
              <tbody>{data.customers_affected.map((c) => <tr key={c.address}><td className="mono">{c.address}</td><td>{num(c.requests)}</td></tr>)}</tbody>
            </table>
          ) : <Empty>No customer was turned away in this window.</Empty>}
        </section>
        <section className="card">
          <div className="card-head"><h2>Decisions waiting for a person</h2><small>each has a deadline by severity</small></div>
          {data.deadlines.length ? (
            <table>
              <thead><tr><th>What</th><th>Severity</th><th>Waiting</th><th>Time left</th><th>Where</th></tr></thead>
              <tbody>
                {data.deadlines.map((d) => (
                  <tr key={d.id}>
                    <td><b className="mono">{d.id}</b> {d.what}</td><td><Sev value={d.severity} /></td><td>{span(d.waiting_seconds)}</td>
                    <td>{d.left_seconds < 0 ? <b className="bad-ink">late by {span(-d.left_seconds)}</b> : span(d.left_seconds)}</td>
                    <td><a className="text-link" href={d.where === 'Response' ? '#/response' : '#/entities'}>{d.where}</a></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty>Nothing is waiting for a person.</Empty>}
        </section>
      </div>
    </>
  )
}
