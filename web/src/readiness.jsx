// Readiness: is the SOC ahead of the attacker right now? Read in the order an attack happens. Before: weak points closed by the
// self-scan, secrets found, what appeared on the machine. During: a 15-minute recovery clock for every attack. After: what was met
// or missed, and the audit trail that proves it. Then how far ARTEX-style attacks are covered. Everything comes from /api/readiness.
import { useEffect, useState } from 'react'
import { Icon } from './icons.jsx'
import { clock, day, Empty, num, Off, pct, Sev, span, Stats, useAct, useLive, words } from './ui.jsx'

const TABS = [['before', 'Before an attack'], ['during', 'During an attack'], ['after', 'After, and the proof'], ['artex', 'ARTEX coverage']]
const WEAK = {
  'W-UPLOAD-TYPE': 'Upload accepts scripts', 'W-UPLOAD-NAME': 'Upload name can leave its folder', 'W-DEBUG-PAGE': 'Public diagnostics page',
  'W-NO-LOCKOUT': 'No limit on failed sign-ins', 'W-NO-SECOND-STEP': 'Password alone signs in', 'W-WEAK-PASSWORD': 'Staff account with a common password',
}
const STATUS = { covered: ['Covered', 'good'], partial: ['Partial', 'warn'], missing: ['Missing', 'bad'], not_applicable: ['Not in this lab', ''] }

/** Seconds left until an ISO time, ticking every second on the page itself. */
function useLeft(deadline) {
  const [now, setNow] = useState(Date.now())
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t) }, [])
  return deadline ? Math.round((Date.parse(deadline) - now) / 1000) : null
}
const mmss = (s) => `${s < 0 ? '-' : ''}${Math.floor(Math.abs(s) / 60)}:${String(Math.abs(s) % 60).padStart(2, '0')}`

export function Readiness() {
  const [tab, setTab] = useState('before')
  const [data, error, reload] = useLive('readiness', 2000)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Readiness</h1></header><Off what="Readiness" /></>
  const p = data.patching, r = data.recovery, a = data.audit, f = data.flood, w = data.warning
  const tests = p.enabled !== undefined ? (p.last?.tests ?? {}) : {}
  const open = Object.values(tests).filter((t) => t.open).length
  const total = Object.keys(tests).length
  const finished = (r.met ?? 0) + (r.missed ?? 0)
  return (
    <>
      <header className="page-head">
        <h1><Icon name="predict" size={26} />Readiness</h1>
        <p>Is the SOC ahead of the attacker right now? Before an attack, the self-scan closes the Portal's weak points and finds leaked
          secrets. During one, every attack has a {r.minutes ?? 15}-minute clock from its first suspicious event to contained and
          repaired. Afterwards, the record shows what was met, and its chain shows nothing was changed since.</p>
      </header>
      <Stats items={[
        ['Weak points open', total ? `${open} of ${total}` : '–', p.last?.time ? `self-scan ${clock(p.last.time)} UTC, every ${p.every_seconds} s` : 'waiting for the first self-scan',
          !total ? '' : open ? 'bad' : 'good'],
        ['Early warning', span(w?.warning), `median time an alert came before the first exploit; ${num(w?.stopped_before_exploit)} stopped before any exploit`,
          w?.stopped_before_exploit ? 'good' : ''],
        [`Recovered within ${r.minutes ?? 15} min`, finished ? `${r.met} of ${finished}` : '–', r.running?.length ? `${r.running.length} clock(s) running now` : `median ${span(r.median_seconds)}`,
          r.missed ? 'warn' : finished ? 'good' : ''],
        ['Audit trail', a.chain?.intact === false ? 'Broken' : a.chain ? 'Intact' : '–', a.chain ? `${num(a.chain.entries)} chained entries` : '',
          a.chain?.intact === false ? 'bad' : a.chain ? 'good' : ''],
        ['Alerts per minute', num(f.per_minute), f.flooding ? 'A flood: only critical attacks get an AI case' : `a flood is ${f.flood_at} or more`, f.flooding ? 'bad' : ''],
      ]} />
      <div className="tabs" role="tablist" aria-label="Part of the attack">
        {TABS.map(([k, label]) => (
          <button key={k} aria-current={tab === k ? 'true' : undefined} onClick={() => setTab(k)}>
            {label}{k === 'during' && r.running?.length > 0 && <em className="badge">{r.running.length}</em>}
          </button>
        ))}
      </div>
      {tab === 'before' ? <Before data={data} reload={reload} />
        : tab === 'during' ? <During data={data} />
        : tab === 'after' ? <After data={data} />
        : <Artex data={data.artex} />}
    </>
  )
}

function Before({ data, reload }) {
  const p = data.patching
  const [message, act] = useAct(reload)
  if (!p.enabled && p.enabled !== false) return <Off what="Patching" />
  const tests = p.last?.tests ?? {}
  const covered = data.gateway?.patches ?? {}
  const before = new Set(p.patches.filter((x) => x.how === 'before_attack' && x.proven).map((x) => x.weakness))
  const findings = p.last?.findings ?? []
  const assets = data.assets
  return (
    <>
      <section className="card">
        <div className="card-head">
          <h2>Weak points of the Portal</h2>
          <small>{p.enabled ? 'closed by the self-scan through the approved plan' : p.settings?.paused ? 'paused by a person' : 'the plan does not allow it'}</small>
        </div>
        <p className="note">Each check runs the Portal's own code with a harmless made-up input and changes nothing. An open weak point is
          closed through the response plan; while an attack is on one, the gateway covers it first, for everyone, until the fix is proven.</p>
        {Object.keys(tests).length ? (
          <div className="wp-grid">
            {Object.entries(tests).map(([id, t]) => {
              const gate = covered[id]
              const tone = !t.open ? 'good' : gate ? 'warn' : 'bad'
              return (
                <div key={id} className={`wp ${tone}`}>
                  <div className="card-head"><b>{WEAK[id] ?? id}</b><span className={`chip ${tone}`}>{!t.open ? 'Closed' : gate ? 'Covered at the gateway' : 'Open'}</span></div>
                  <small className="mono">{id}</small>
                  <p>{t.proof}</p>
                  {before.has(id) && <span className="chip good"><Icon name="check" size={13} />Closed before any attack</span>}
                  {gate && <small>The gateway refuses what would use it until {day(new Date(gate.until * 1000).toISOString())} UTC</small>}
                </div>
              )
            })}
          </div>
        ) : <Empty>The first self-scan runs within {p.every_seconds} seconds of the start.</Empty>}
        <div className="controls">
          {p.settings?.paused
            ? <button className="primary" onClick={() => act('response/patching', { paused: false }, 'Let the self-scan close weak points by itself again?', 'Patching before an attack is on again.')}>Resume patching</button>
            : <button className="quiet" onClick={() => act('response/patching', { paused: true }, 'Pause patching before an attack? The self-scan keeps reporting, but closes nothing by itself. Use it for a round in which the attacker should find the weak points open.', 'Paused. The self-scan only reports now.')}>Pause patching</button>}
          {!p.plan_says && <small>The response plan does not allow patching before an attack (<code>patch_before_attack</code>).</small>}
          {message && <small role="status">{message}</small>}
        </div>
      </section>
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2>Secrets in served files</h2><small>the value never leaves the Portal</small></div>
          {findings.length ? (
            <table>
              <thead><tr><th>File</th><th>Kind</th><th>Fingerprint</th></tr></thead>
              <tbody>{findings.map((x) => (
                <tr key={x.file + x.fingerprint}><td className="mono">{x.file}</td><td>{x.kind}{x.live_service_password && <b className="bad-ink"> · the live service password</b>}</td><td className="mono">{x.fingerprint}</td></tr>
              ))}</tbody>
            </table>
          ) : <Empty>No real secret in any file the Portal serves.</Empty>}
        </section>
        <section className="card">
          <div className="card-head"><h2>What the company has</h2><small>swept every {assets.every_seconds} s</small></div>
          {assets.enabled === false ? <Off what="Asset discovery" /> : (
            <table>
              <thead><tr><th>Kind</th><th>Known</th><th>Declared</th><th>Discovered</th><th>New</th><th>Gone</th></tr></thead>
              <tbody>{Object.entries(assets.counts ?? {}).map(([kind, c]) => (
                <tr key={kind}><td>{words(kind)}s</td><td>{num(c.total)}</td><td>{num(c.declared)}</td><td>{num(c.discovered)}</td>
                  <td>{c.new ? <b className="bad-ink">{c.new}</b> : 0}</td><td>{c.gone ? <b className="warn-ink">{c.gone}</b> : 0}</td></tr>
              ))}</tbody>
            </table>
          )}
        </section>
      </div>
      <section className="card">
        <div className="card-head"><h2>What appeared or went</h2><small>a new port is DET-102, a new account DET-103</small></div>
        {assets.changes?.length ? (
          <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Changes to the assets">
            <table>
              <thead><tr><th>Time (UTC)</th><th>Asset</th><th>Kind</th><th>Change</th></tr></thead>
              <tbody>{assets.changes.map((c) => (
                <tr key={c.number}><td className="short">{clock(c.time)}</td><td className="mono">{c.name}</td><td>{c.kind}</td>
                  <td><span className={`chip ${c.change === 'appeared' ? 'bad' : c.change === 'gone' ? 'warn' : 'good'}`}>{c.change}</span></td></tr>
              ))}</tbody>
            </table>
          </div>
        ) : <Empty>Nothing has appeared or gone since the first sweep.</Empty>}
      </section>
      <RepoScan data={data.reposcan} />
      <Supply data={data.supplychain} flood={data.flood} />
      <Outbound data={data.egress} />
    </>
  )
}

function RepoScan({ data }) {
  if (!data || data.enabled === false) return null
  const found = data.last?.findings ?? []
  return (
    <section className="card">
      <div className="card-head"><h2>Secrets in the project's own files</h2><small>{data.last?.time ? `scanned ${clock(data.last.time)} UTC, every ${Math.round(data.every_seconds / 60)} min` : 'first scan soon'}</small></div>
      <p className="note">Keys in code are published with any copy of it (DET-117). Never opened: {data.skipped.join(', ')}. The value is never shown.</p>
      {found.length ? (
        <table>
          <thead><tr><th>File</th><th>Line</th><th>Kind</th><th>Fingerprint</th></tr></thead>
          <tbody>{found.map((x) => <tr key={x.file + x.fingerprint}><td className="mono">{x.file}</td><td>{x.line}</td><td>{x.kind}</td><td className="mono">{x.fingerprint}</td></tr>)}</tbody>
        </table>
      ) : <Empty>No real key in the project's files.</Empty>}
    </section>
  )
}

function Supply({ data, flood }) {
  if (!data || data.enabled === false) return null
  const last = data.last ?? {}
  const key = flood?.ai_key
  const compared = flood?.ai_key_compared
  return (
    <section className="card">
      <div className="card-head"><h2>What the SOC itself is built from</h2><small>{last.time ? `checked ${clock(last.time)} UTC, every ${Math.round(data.every_seconds / 60)} min` : 'first check soon'}</small></div>
      <p className="note">Every package and image is pinned by its hash, and installed files are compared with what was installed. One that differs is an alert (DET-120).</p>
      <p><span className={`chip ${!last.time ? '' : last.problems?.length ? 'bad' : 'good'}`}>{!last.time ? 'Not checked yet' : last.problems?.length ? `${last.problems.length} changed` : 'Nothing changed'}</span>{' '}
        {last.time && `${num(last.packages)} Python packages, ${num(last.web_packages)} web packages, ${num(last.images)} container image(s)`}</p>
      {last.problems?.length > 0 && <ul>{last.problems.map((p) => <li key={p.package}><b>{p.package}</b>: {p.why}</li>)}</ul>}
      {last.items?.length > 0 && <details><summary>{last.items.length} thing(s) for a person to look at</summary><ul>{last.items.map((i) => <li key={i}>{i}</li>)}</ul></details>}
      <p><b>The AI key</b> {key ? <span className={`chip ${key.due ? 'warn' : 'good'}`}>{key.due ? `Change it: in use for ${key.days} days` : `In use for ${key.days} day(s) here`}</span> : <span className="chip">No key in use</span>}{' '}
        {compared ? `The provider counted ${num(compared.theirs)} output tokens in ${compared.hours} hour(s), the SOC ${num(compared.ours)}.` : 'Use of it elsewhere is seen only with the Anthropic usage report connected in Settings.'}</p>
    </section>
  )
}

function Outbound({ data }) {
  if (!data || data.enabled === false) return null
  return (
    <section className="card">
      <div className="card-head"><h2>Where the company's services connect to</h2><small>reported from inside each service</small></div>
      <p className="note">None of them has a reason to connect out, so each place is an alert: a capture, paste, tunnel or chat service (DET-122), a name server
        (DET-121), a listed host (DET-119), or anywhere else (DET-116).{data.resolvers_allowed.length > 0 && ` Allowed resolvers: ${data.resolvers_allowed.join(', ')}.`}</p>
      {data.places.length ? (
        <table>
          <thead><tr><th>Time (UTC)</th><th>Service</th><th>Place</th><th>Port</th></tr></thead>
          <tbody>{data.places.slice(0, 12).map((p, i) => <tr key={p.time + i}><td className="short">{day(p.time)}</td><td>{p.service}</td><td className="mono">{p.host || p.address}</td><td>{p.port}</td></tr>)}</tbody>
        </table>
      ) : <Empty>No service has connected out.</Empty>}
    </section>
  )
}

function Unanswered({ data }) {
  if (!data || data.enabled === false) return null
  const d = data.deadlines_minutes ?? {}
  return (
    <section className="card">
      <div className="card-head"><h2>When nobody answers</h2><small>{num(data.waiting)} request(s) waiting for a person</small></div>
      <p className="note">A block or an account lock that waits past its deadline (critical {d.critical} min, high {d.high}, medium {d.medium}, low {d.low})
        gets the lesser step the plan allows: a speed limit instead of a block, a fresh sign-in check instead of a lock. The request
        still waits for the person.</p>
      {data.recent?.length ? (
        <table>
          <thead><tr><th>Time (UTC)</th><th>Request</th><th>Lesser step</th><th>Outcome</th></tr></thead>
          <tbody>{data.recent.slice(0, 12).map((x) => (
            <tr key={x.request}><td className="short">{clock(x.time)}</td><td className="mono">{x.request}</td><td>{words(x.action)} {x.target}</td>
              <td><span className={`chip ${x.outcome === 'done' ? 'good' : 'warn'}`}>{x.outcome}</span></td></tr>
          ))}</tbody>
        </table>
      ) : <Empty>No request has waited past its deadline.</Empty>}
    </section>
  )
}

function Operations({ data }) {
  if (!data || data.enabled === false) return null
  return (
    <section className="card">
      <div className="card-head"><h2>Operations: many addresses, one attacker</h2><small>DET-110</small></div>
      <p className="note">Addresses that never signed in as an owner are joined when they share a client, a program no customer uses,
        the same accounts or the same strange requests. Once one of them is in an alert, the whole group is contained together.</p>
      {data.groups?.length ? (
        <table>
          <thead><tr><th>Addresses</th><th>Joined by</th><th>In an alert</th></tr></thead>
          <tbody>{data.groups.map((g) => (
            <tr key={g.addresses[0]}><td className="mono">{g.addresses.join(', ')}</td><td>{g.how.join('; ') || 'shared marks'}</td>
              <td>{g.alerted.length ? <span className="chip bad">{g.alerted.length}</span> : <span className="chip">none yet</span>}</td></tr>
          ))}</tbody>
        </table>
      ) : <Empty>No group of addresses acts as one operator right now.</Empty>}
    </section>
  )
}

function Practice({ data }) {
  if (!data) return null
  return (
    <section className="card">
      <div className="card-head"><h2>Caught in practice</h2><small>{data.average != null ? `${data.average}% on average` : 'no round scored yet'}</small></div>
      <p className="note">The practice attackers' rounds are scored by themselves after each ends, against their own record of every action,
        which the SOC never reads. What was missed goes to the Supervisor as a gap.</p>
      {data.rounds?.length ? (
        <table>
          <thead><tr><th>Round</th><th>Started (UTC)</th><th>Actions</th><th>Caught</th><th>Median to alert</th><th>Furthest</th></tr></thead>
          <tbody>{data.rounds.map((r) => (
            <tr key={r.id}><td className="short">{r.id}</td><td className="short">{day(r.started)}</td><td>{num(r.truth_actions)}</td>
              <td>{r.caught_share != null ? <b className={r.caught_share >= 80 ? 'good-ink' : 'warn-ink'}>{r.caught_share}%</b> : r.status}</td>
              <td>{span(r.median_seconds_to_alert)}</td><td>{r.furthest_stage ?? '–'}</td></tr>
          ))}</tbody>
        </table>
      ) : <Empty>The first practice round is scored about 20 minutes after the start.</Empty>}
    </section>
  )
}

function Sealed({ data }) {
  if (!data) return null
  return (
    <section className="card">
      <div className="card-head"><h2>Evidence sealed</h2><small>{data.check?.intact === false ? <b className="bad-ink">broken at seal {data.check.broken_at}</b> : `intact · ${num(data.sealed_events)} events`}</small></div>
      <p className="note">Every minute the new events are sealed in a chain, so a later change to any of them shows. Events older than
        {` ${data.retain_days}`} days are removed once sealed; their seal stays as the anchor.{data.check?.why && <b className="bad-ink"> {data.check.why}</b>}</p>
      <Stats items={[['Seals', num(data.seals), data.last_seal ? `last ${clock(data.last_seal)} UTC` : 'first seal soon', ''],
        ['Removed by retention', num(data.removed_events), data.last_removed ? `last ${day(data.last_removed)}` : 'nothing yet', ''],
        ['Checked now', num(data.check?.checked), 'latest seals recomputed from the events', data.check?.intact === false ? 'bad' : 'good']]} />
    </section>
  )
}

function Clock({ item, minutes }) {
  const left = useLeft(item.deadline)
  const limit = 60 * minutes
  const used = Math.max(0, Math.min(1, (limit - left) / limit))
  const tone = left < 0 ? 'bad' : left < limit / 3 ? 'warn' : 'good'
  return (
    <li className={`clock-item ${tone}`}>
      <div className="card-head">
        <a className="text-link" href={`#/trajectory/${item.campaign}`}><b>{item.campaign}</b></a>
        <b className={`mono clock-left ${tone}-ink`}>{left < 0 ? `late by ${mmss(-left)}` : `${mmss(left)} left`}</b>
      </div>
      <span className="clock-track"><i className={tone} style={{ width: `${100 * used}%` }} /></span>
      <small>Started {clock(item.started)} UTC, at the first suspicious event{item.escalated && ` · escalated ${clock(item.escalated)}`}</small>
      <ul className="clock-missing">
        {item.missing.map((m) => <li key={m}><Icon name="cross" size={13} />{m.startsWith('waiting for a person') ? <a className="text-link" href="#/response">{m}</a> : m}</li>)}
      </ul>
    </li>
  )
}

function During({ data }) {
  const r = data.recovery
  const f = data.flood
  return (
    <>
      <section className="card">
        <div className="card-head"><h2>Recovery clocks</h2><small>contained, every repair proven, nothing left isolated or locked</small></div>
        <p className="note">Every attack the Verifier rates real gets a clock. Until it is met, the SOC runs the attack's defense again every
          minute, under the plan; at two thirds of the time it escalates.</p>
        {r.running?.length ? <ul className="clocks">{r.running.map((c) => <Clock key={c.campaign} item={c} minutes={r.minutes} />)}</ul>
          : <Empty>No attack is being recovered from right now.</Empty>}
      </section>
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2>Covered at the gateway now</h2><small>virtual patches</small></div>
          {Object.keys(data.gateway?.patches ?? {}).length ? (
            <table>
              <thead><tr><th>Weak point</th><th>Until (UTC)</th><th>Why</th></tr></thead>
              <tbody>{Object.entries(data.gateway.patches).map(([id, g]) => (
                <tr key={id}><td><b>{WEAK[id] ?? id}</b><br /><small className="mono">{id}</small></td><td className="short">{day(new Date(g.until * 1000).toISOString())}</td><td>{g.reason}</td></tr>
              ))}</tbody>
            </table>
          ) : <Empty>No virtual patch is in place.</Empty>}
        </section>
        <section className="card">
          <div className="card-head"><h2>Alert flood guard</h2><small>{f.flooding ? 'flooding now' : 'calm'}</small></div>
          <div className="flood">
            <span className="clock-track"><i className={f.flooding ? 'bad' : f.per_minute >= f.flood_at / 2 ? 'warn' : 'good'} style={{ width: `${Math.min(100, 100 * f.per_minute / f.flood_at)}%` }} /></span>
            <small>{num(f.per_minute)} alerts in the last minute; {f.flood_at} is a flood</small>
          </div>
          {f.top_sources?.length > 0 && <p className="note">Most came from: {f.top_sources.map(([s, n]) => `${s} (${n})`).join(', ')}</p>}
          {f.floods?.length ? (
            <table>
              <thead><tr><th>Started</th><th>Ended</th><th>Peak a minute</th></tr></thead>
              <tbody>{f.floods.map((x) => <tr key={x.number}><td>{day(x.started)}</td><td>{x.ended ? day(x.ended) : <b className="bad-ink">still on</b>}</td><td>{num(x.peak)}</td></tr>)}</tbody>
            </table>
          ) : <Empty>No flood so far.</Empty>}
        </section>
      </div>
      <div className="cols">
        <Unanswered data={data.fallback} />
        <Operations data={data.operations} />
      </div>
    </>
  )
}

function After({ data }) {
  const r = data.recovery
  const a = data.audit
  const done = (r.campaigns ?? []).filter((c) => c.status !== 'running')
  return (
    <>
      <div className="cols">
        <section className="card">
          <div className="card-head"><h2>Recovered in time?</h2><small>{pct(r.met_share)} met · median {span(r.median_seconds)}</small></div>
          {done.length ? (
            <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Recovery of each attack">
              <table>
                <thead><tr><th>Attack</th><th>First event (UTC)</th><th>Recovered after</th><th>Result</th></tr></thead>
                <tbody>{done.map((c) => (
                  <tr key={c.campaign}>
                    <td className="short"><a className="text-link" href={`#/trajectory/${c.campaign}`}>{c.campaign}</a></td><td className="short">{day(c.started)}</td>
                    <td>{c.seconds != null ? span(c.seconds) : '–'}</td>
                    <td><span className={`chip ${c.status === 'recovered' ? 'good' : 'bad'}`}>{c.status === 'recovered' ? `Within ${r.minutes} min` : c.recovered_at ? 'Late' : 'Not yet'}</span></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          ) : <Empty>No attack has been through the clock yet.</Empty>}
        </section>
        <section className="card">
          <div className="card-head"><h2>Warned before the exploit?</h2><small>per attack</small></div>
          {data.warning_campaigns?.length ? (
            <table>
              <thead><tr><th>Attack</th><th>Severity</th><th>Warning before the exploit</th></tr></thead>
              <tbody>{data.warning_campaigns.map((c) => (
                <tr key={c.campaign}><td className="short"><a className="text-link" href={`#/trajectory/${c.campaign}`}>{c.campaign}</a></td><td><Sev value={c.severity} /></td>
                  <td>{c.stopped_before_exploit ? <span className="chip good">Stopped before any exploit</span> : span(c.warning_seconds)}</td></tr>
              ))}</tbody>
            </table>
          ) : <Empty>No attack has reached an exploit, or been stopped before one, yet.</Empty>}
        </section>
      </div>
      <div className="cols">
        <Practice data={data.practice} />
        <Sealed data={a.events} />
      </div>
      <section className="card">
        <div className="card-head">
          <h2>Audit trail</h2>
          <small>{a.chain?.intact === false ? <b className="bad-ink">broken at entry {a.chain.broken_at}</b> : `intact · ${num(a.chain?.entries)} entries`}</small>
        </div>
        <p className="note">Every action the SOC takes and every person's word on an alert is chained: each entry holds the fingerprint of the
          one before it, so a later change to any of them shows here.{a.chain?.why && <b className="bad-ink"> {a.chain.why}</b>}</p>
        {a.recent?.length ? (
          <div className="table-wrap tall" tabIndex={0} role="region" aria-label="The audit trail">
            <table>
              <thead><tr><th>#</th><th>Time (UTC)</th><th>Who</th><th>What</th><th>Target</th><th>Fingerprint</th></tr></thead>
              <tbody>{a.recent.map((e) => (
                <tr key={e.number}><td>{e.number}</td><td className="short">{clock(e.time)}</td><td>{e.actor}</td><td>{words(e.kind)}</td>
                  <td className="mono">{e.target}</td><td className="mono" title={e.hash}>{e.hash.slice(0, 12)}</td></tr>
              ))}</tbody>
            </table>
          </div>
        ) : <Empty>Nothing has been recorded yet.</Empty>}
      </section>
    </>
  )
}

function Artex({ data }) {
  const [only, setOnly] = useState('all')
  const rows = data.rows.filter((r) => only === 'all' || r.status === only)
  return (
    <>
      <section className="card">
        <div className="card-head"><h2>ARTEX-style attacks</h2><small>{data.applicable} of 32 behaviours can happen in this lab</small></div>
        <p className="note">ARTEX runs long-known techniques with many AI agents at machine speed. Each of its 32 behaviours, how this SOC
          covers it, and whether its detections have fired on real traffic here. Nothing here runs or imitates ARTEX.</p>
        <div className="artex-grid" aria-label="Coverage at a glance">
          {data.rows.map((r) => <a key={r.id} href={`#artex-${r.id}`} className={`artex-cell ${STATUS[r.status][1] || 'na'}`} title={`${r.id} ${r.behaviour}: ${STATUS[r.status][0]}`}>{r.id}</a>)}
        </div>
        <Stats items={[
          ['Covered', num(data.totals.covered), 'in code and tested', 'good'], ['Partial', num(data.totals.partial), 'a part is missing', 'warn'],
          ['Missing', num(data.totals.missing), 'possible here, not covered', data.totals.missing ? 'bad' : ''],
          ['Not in this lab', num(data.totals.not_applicable), 'no directory, cloud or identity provider'],
          ['Seen live', num(data.seen_live), 'rows whose detections caught a real attack here'],
        ]} />
      </section>
      <div className="tabs small" role="tablist" aria-label="Show">
        {[['all', 'All'], ['covered', 'Covered'], ['partial', 'Partial'], ['missing', 'Missing'], ['not_applicable', 'Not in this lab']].map(([k, l]) => (
          <button key={k} aria-current={only === k ? 'true' : undefined} onClick={() => setOnly(k)}>{l}</button>
        ))}
      </div>
      <section className="card">
        <div className="table-wrap" tabIndex={0} role="region" aria-label="ARTEX coverage">
          <table>
            <thead><tr><th>Row</th><th>Behaviour</th><th>ATT&amp;CK</th><th>Status</th><th>Detections</th><th>Alerts (real)</th><th>How, and what is missing</th></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.id} id={`artex-${r.id}`}>
                <td><b>{r.id}</b></td><td>{r.behaviour}</td><td className="mono short">{r.attack}</td>
                <td><span className={`chip ${STATUS[r.status][1]}`}>{STATUS[r.status][0]}</span></td>
                <td className="mono">{r.rules.join(' ') || '–'}</td>
                <td>{r.rules.length ? <>{num(r.alerts)} ({num(r.real)}){r.seen_live && <Icon name="check" size={13} />}</> : '–'}</td>
                <td>{r.how}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </section>
    </>
  )
}
