// Assets: what the company has, found by putting several sources side by side, the attackers' own requests among them. For each: is it
// on the company's list, was it seen, did the SOC confirm it, is it protected, and what is missing. Everything comes from /api/register.
// Paths are what a sender chose to ask for: shown as text only.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { clock, day, Empty, num, Off, Stats, useAct, useLive } from './ui.jsx'

const TABS = [['checked', 'Door or not'], ['attack', 'Found through attacks'], ['all', 'All assets'], ['known', 'Known vulnerabilities'], ['wishes', 'What attackers look for'], ['meaning', 'What counts as an asset']]
const FINDING = {
  weak: ['Weak point', 'bad'], claim: ['List is wrong', 'bad'], exposed: ['Exposed', 'bad'], blind: ['Not watched', 'warn'], unchecked: ['Not checked', 'warn'],
  path: ['Open way in', 'bad'], unlisted: ['Not on the list', 'warn'], owner: ['No owner', 'warn'],
}
const THING = {
  'records-service': 'service password', records: 'Records/Payments API', 'customer-records': 'customer records', payments: 'payments', uploads: 'uploaded documents',
  accounts: 'customer accounts',
}
const ANSWER = { open: ['Real door', 'bad'], closed: ['Closed now', 'good'], decoy: ['Our decoy', 'good'], missing: ['Does not exist', ''] }
const MEANING = [
  ['Doors', 'Every way in: web pages, APIs, open ports', 'Attack traffic, visitors, the SOC\'s own check, the sweep of this computer'],
  ['Systems', 'What runs the business: servers, services, devices', 'The company\'s list, the sweep, what sends logs'],
  ['Identities', 'Who can act: people, service accounts', 'The applications that hold them'],
  ['Data', 'What an attacker wants: customer records, documents, payments', 'The applications that hold it'],
  ['Software', 'What it is built from: packages, container images', 'The pinned lists, compared with what is installed and, by Trivy, with the published vulnerabilities'],
  ['Suppliers', 'Who outside has access: AI provider, connected tools', 'The SOC\'s settings'],
]

const kinds = (items) => [...new Set(items.map((f) => f.kind))].map((k) => [k, items.filter((f) => f.kind === k)])
const Findings = ({ items }) => items.length
  ? <span className="chips">{kinds(items).map(([k, list]) => (
      <span key={k} className={`chip ${FINDING[k]?.[1] ?? ''}`} title={list.map((f) => f.text).join('\n')}>{FINDING[k]?.[0] ?? k}{list.length > 1 && <b>{list.length}</b>}</span>
    ))}</span>
  : <span className="chip good"><Icon name="check" size={13} />Nothing missing</span>

const Mark = ({ on, label }) => <span className={`mark-cell ${on ? 'on' : ''}`}><Icon name={on ? 'check' : 'cross'} size={14} /><span className="sr">{label}: {on ? 'yes' : 'no'}</span></span>

const sentence = (text) => (text.endsWith('.') ? text : `${text}.`)

// The totals for one service, counted as the register counts them (soc_app/register.py): decoys left out.
const countsOf = (assets) => {
  const real = assets.filter((a) => !a.decoy)
  return { all: real.length, unlisted: real.filter((a) => !a.claimed).length, by_attack: real.filter((a) => a.found_by === 'attack').length,
    protected: real.filter((a) => a.protected).length, confirmed: real.filter((a) => a.confirmed).length, no_owner: real.filter((a) => !a.owner).length }
}

export function Assets({ asset: asked }) {
  const [picked, setTab] = useState(null)
  const [service, setService] = useState('')
  const tab = picked ?? (asked ? 'all' : 'checked')
  const [all, error, reload] = useLive('register', 2000)
  if (error) return <p role="alert">{error}</p>
  if (!all) return <p role="status">Loading...</p>
  if (!all.enabled) return <><header className="page-head"><h1>Assets</h1></header><Off what="The asset register" /></>
  const services = [...new Set(all.assets.filter((a) => !a.ended && a.service).map((a) => a.service))].sort()
  const mine = service ? all.assets.filter((a) => a.service === service) : all.assets
  const data = service ? { ...all, assets: mine, counts: countsOf(mine.filter((a) => !a.ended)) } : all
  const c = data.counts
  return (
    <>
      <header className="page-head">
        <h1><Icon name="server" size={26} />Assets</h1>
        <p>You cannot protect what you do not know you have. This register compares the company's own list with what attackers ask for, what
          visitors use and what the SOC checks by itself. What attackers ask for is only a lead: nothing is listed until the application confirms it.</p>
      </header>
      <Stats items={[
        ['Assets known', num(c.all), `${num(c.confirmed)} confirmed by the SOC's own check`],
        ['Not on the list', num(c.unlisted), 'found, but nobody had written them down', c.unlisted ? 'warn' : 'good'],
        ['Found by attacks first', num(c.by_attack), 'attack traffic showed them before anything else did', c.by_attack ? 'bad' : ''],
        ['Protected', `${num(c.protected)} of ${num(c.all)}`, 'confirmed, watched and with no open weakness', c.protected === c.all ? 'good' : 'warn'],
        ['No owner', num(c.no_owner), 'nobody to call when it is attacked', c.no_owner ? 'warn' : 'good'],
      ]} />
      <label className="field inline"><span>Show the assets of</span>
        <select value={service} onChange={(e) => setService(e.target.value)}>
          <option value="">every service, the SOC's own lab and this computer included</option>
          {services.map((s) => <option key={s} value={s}>{s}</option>)}
        </select></label>
      <div className="tabs" role="tablist" aria-label="Assets">
        {TABS.map(([k, label]) => <button key={k} aria-current={tab === k ? 'true' : undefined} onClick={() => setTab(k)}>{label}</button>)}
      </div>
      {tab === 'checked' ? <Checked asked={all.asked} service={service} /> : tab === 'attack' ? <ByAttack data={data} /> : tab === 'all' ? <All key={asked} data={data} reload={reload} asked={asked} /> : tab === 'known' ? <Known scan={data.scan} assets={data.assets} /> : tab === 'wishes' ? <Wishes data={data} /> : <Meaning data={data} />}
    </>
  )
}

function Step({ title, time, text, state }) {
  return <li className={state}><b>{title}</b><small>{time ? `${day(time)} UTC` : text}</small></li>
}

/** One weak point's way from found to proven. */
function Way({ asset, work, data }) {
  const proven = !work.open
  return (
    <div className="way">
      <small className="mono">{work.id}</small>
      <ol>
        <Step title="Found" time={asset.found} state="done" />
        <Step title="Confirmed" time={asset.confirmed} state="done" />
        <Step title="Shielded" time={work.shielded} text={proven ? 'not needed' : 'not yet'} state={work.shielded ? 'done' : ''} />
        <Step title="Fixed" time={work.fixed} text={proven ? 'before this record' : work.waiting ? 'waits for a person' : !data.approved ? 'the plan is not approved' : 'not yet'}
          state={work.fixed || proven ? 'done' : 'wait'} />
        <Step title="Proven closed" text={proven ? 'by the latest check' : 'still open'} state={proven ? 'done' : 'wait'} />
      </ol>
    </div>
  )
}

function ByAttack({ data }) {
  const doors = data.assets.filter((a) => a.type === 'door' && a.attackers > 0).sort((a, b) => (b.found_by === 'attack') - (a.found_by === 'attack') || b.attackers - a.attackers)
  const first = doors.filter((d) => d.found_by === 'attack')
  const others = doors.filter((d) => d.found_by !== 'attack')
  const weak = others.filter((d) => d.work?.length)
  const sound = others.filter((d) => !d.work?.length)
  return (
    <>
      {!data.approved && <p className="note">The response plan is not approved, so nothing here is shielded or fixed by itself. <a href="#/response">Read and approve it on the Response page</a>.</p>}
      {data.approved && !data.patching && <p className="note">Patching before an attack is paused, so nothing here is fixed by itself. <a href="#/readiness">Resume it on the Readiness page</a>.</p>}
      <section className="card">
        <div className="card-head"><h2>Doors that attackers showed us</h2><small>no visitor had used them before, and they are on no list</small></div>
        {first.length ? first.map((a) => <Door key={a.id} asset={a} data={data} />) : <Empty>No attacker has reached a door that was not known already.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>What they are likely to try next</h2><small>attackers active in the last 30 minutes</small></div>
        {data.next.length ? (
          <table>
            <thead><tr><th>Door they have not tried</th><th>Earlier attackers who asked for it too</th><th>State</th></tr></thead>
            <tbody>{data.next.map((n) => (
              <tr key={n.door}><td className="mono">{n.door}</td><td>{n.chance}% of {num(n.earlier)}</td>
                <td><span className={`chip ${n.protected ? 'good' : 'bad'}`}>{n.protected ? 'Protected' : 'Not protected'}</span></td></tr>
            ))}</tbody>
          </table>
        ) : <Empty>No attacker is active, or they have tried every door that earlier ones did.</Empty>}
      </section>
      <section className="card">
        <div className="card-head"><h2>Known doors that attackers also use</h2><small>ordinary visitors or the SOC had shown them first</small></div>
        {others.length ? weak.map((a) => <Door key={a.id} asset={a} data={data} />) : <Empty>None yet.</Empty>}
        {sound.length > 0 && <p className="note">Also used by attackers, with no known weak point: {sound.map((a) => <code key={a.id}>{a.name} </code>)}</p>}
      </section>
    </>
  )
}

function Door({ asset: a, data }) {
  return (
    <article className="asset">
      <div className="card-head">
        <h3 className="mono">{a.name} <small>ID {a.id}</small></h3>
        <span>{a.status === 'closed' ? <span className="chip good"><Icon name="check" size={13} />Closed{a.ended && ` ${day(a.ended)} UTC`}</span> : <Findings items={a.findings} />}</span>
      </div>
      <p>{sentence(a.what)} {a.status === 'open' && <>Opens for: <b>{a.opens_for}</b>.</>} {num(a.attackers)} attacking address(es) asked for it {num(a.asks)} times, and it answered {num(a.answered)} of them{a.refused > 0 && `; the gateway refused ${num(a.refused)}`}.</p>
      {a.chain?.length > 0 && (
        <p className="chain"><small>{a.status === 'open' ? 'Leads to' : 'Led to'}</small>{a.chain.map((x, i) => <span key={x}>{i > 0 && <Icon name="next" size={13} />}{THING[x] ?? x}</span>)}</p>
      )}
      {a.findings.filter((f) => ['claim', 'exposed'].includes(f.kind)).map((f) => <p key={f.text} className="note">{f.text}</p>)}
      {a.work?.map((w) => <Way key={w.id} asset={a} work={w} data={data} />)}
    </article>
  )
}

function All({ data, reload, asked }) {
  const [type, setType] = useState('')
  const [gaps, setGaps] = useState(false)
  const [chosen, setChosen] = useState(asked ?? null)
  const shown = data.assets.filter((a) => (!type || a.type === type) && (!gaps || a.findings.length)).sort((a, b) => a.protected - b.protected)
  const asset = data.assets.find((a) => a.id === chosen)
  return (
    <>
      {asked && !asset && <p className="note">No asset has the ID <span className="mono">{asked}</span> now.</p>}
      {asset && <One key={asset.id} asset={asset} data={data} reload={reload} />}
      <section className="card">
        <div className="card-head"><h2>By business service</h2><small>what each part of the business stands on</small></div>
        <table>
          <thead><tr><th>Service</th><th>Assets</th><th>Protected</th><th>Findings</th></tr></thead>
          <tbody>{data.services.map((s) => <tr key={s.name}><td>{s.name}</td><td>{num(s.assets)}</td><td>{num(s.protected)}</td><td>{num(s.findings)}</td></tr>)}</tbody>
        </table>
      </section>
      <section className="card">
        <div className="card-head"><h2>The register</h2><small>{data.last?.time ? `checked ${day(data.last.time)} UTC, every ${data.every_seconds} s` : 'the first check is running'}</small></div>
        <div className="controls">
          <label>Type <select value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">All</option>{Object.entries(data.types).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select></label>
          <label><input type="checkbox" checked={gaps} onChange={(e) => setGaps(e.target.checked)} /> Only those with something missing</label>
          <small>{num(shown.length)} shown</small>
        </div>
        <div className="table-wrap tall" tabIndex={0} role="region" aria-label="The asset register">
          <table>
            <thead><tr><th>Asset and its ID</th><th>Type</th><th>Found by</th><th title="On the company's list">Claimed</th><th>Seen</th><th>Confirmed</th><th>Protected</th><th>Owner</th><th>What is missing</th></tr></thead>
            <tbody>{shown.map((a) => (
              <tr key={a.id}>
                <td><button className="link mono" onClick={() => setChosen(chosen === a.id ? null : a.id)} aria-expanded={chosen === a.id}>{a.name}</button><br /><small className="mono">{a.id}</small></td>
                <td>{data.types[a.type]}</td><td>{data.how[a.found_by]}</td>
                <td><Mark on={a.claimed} label="Claimed" /></td><td><Mark on={a.seen} label="Seen" /></td><td><Mark on={!!a.confirmed} label="Confirmed" /></td><td><Mark on={a.protected} label="Protected" /></td>
                <td>{a.owner || '–'}</td><td>{a.decoy ? <span className="chip">Our decoy</span> : <Findings items={a.findings} />}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </section>
    </>
  )
}

function One({ asset: a, data, reload }) {
  const [owner, setOwner] = useState(a.owner)
  const [importance, setImportance] = useState(a.importance)
  const [message, act] = useAct(reload)
  return (
    <section className="card">
      <div className="card-head"><h2 className="mono">{a.name}</h2><small>{data.types[a.type]} of {a.supports}</small></div>
      <p><b>Asset ID:</b> <span className="mono">{a.id}</span>{a.tool_id && <>. {a.tool}'s own ID for it: <span className="mono">{a.tool_id}</span></>}</p>
      <p>{sentence(a.what)} {a.opens_for && <>Opens for: <b>{a.opens_for}</b>.</>}</p>
      {a.chain?.length > 0 && <p className="chain"><small>Leads to</small>{a.chain.map((x, i) => <span key={x}>{i > 0 && <Icon name="next" size={13} />}{THING[x] ?? x}</span>)}</p>}
      <p><b>How we know:</b> {Object.entries(a.sources).map(([k, t]) => `${data.how[k]} (${day(t)})`).join(', ')}. {a.proof && `${a.proof}.`}</p>
      {a.attackers > 0 && <p><b>Under attack:</b> {num(a.attackers)} attacking address(es) sent it {num(a.asks)} requests. It answered {num(a.answered)}{a.refused > 0 && `, and the gateway refused ${num(a.refused)}`}. Last at {day(a.last_attack)} UTC.</p>}
      {a.tool_alerts > 0 && <p><b>Alerts from {a.tool}:</b> {num(a.tool_alerts)}, the last at {day(a.last_attack)} UTC.</p>}
      {a.findings.length > 0 && <ul>{a.findings.map((f) => <li key={f.text}><b>{FINDING[f.kind]?.[0]}:</b> {f.text}</li>)}</ul>}
      <div className="controls">
        <label>Owner <input value={owner} maxLength={60} onChange={(e) => setOwner(e.target.value)} /></label>
        <label>Importance <select value={importance} onChange={(e) => setImportance(e.target.value)}>{data.importance.map((i) => <option key={i}>{i}</option>)}</select></label>
        <button className="quiet" disabled={!owner.trim()} onClick={() => act('register/claim', { id: a.id, owner, importance }, null, 'On the company\'s list now.')}>
          {a.claimed ? 'Save' : 'Put on the company\'s list'}
        </button>
        {message && <small role="status">{message}</small>}
      </div>
    </section>
  )
}

const LIST = { python: 'Python packages', web: 'Web packages' }
const TONE = { critical: 'bad', high: 'bad', medium: 'warn' }

/** What Trivy found when it compared the packages with the published vulnerabilities. Its text is written by others: shown as text only. */
function Known({ scan, assets }) {
  if (!scan?.enabled || !scan.on) return <Off what="The vulnerability scan" />
  const { last, error } = scan
  const answers = Object.entries(last.answers ?? {})
  const found = answers.flatMap(([, a]) => a.found)
  const all = answers.reduce((n, [, a]) => n + a.all, 0)
  const open = assets.filter((a) => a.type === 'software').flatMap((a) => a.findings.filter((f) => f.kind === 'unchecked').map((f) => [a.name, f.text]))
  return (
    <>
      {error && <p className="note" role="status"><b>The latest scan gave no answer.</b> {error} {last.time && 'The result below is from the scan before it.'}</p>}
      {!last.time ? (
        <section className="card"><Empty>{scan.installed ? 'The first scan has not finished yet.' : 'Trivy is not on this computer. ASSETS.md says how to put it there.'}</Empty></section>
      ) : (
        <>
          <Stats items={[
            ['Packages compared', num(answers.reduce((n, [, a]) => n + a.compared, 0)), answers.map(([k, a]) => `${num(a.compared)} ${LIST[k] ?? k}`).join(', ')],
            ['Known vulnerabilities', num(all), all ? 'a newer version closes those with a fix' : 'in these exact versions', all ? 'bad' : 'good'],
            ['Scanner tested', `${num(last.tested)} found`, 'in two old packages added to every scan on purpose; a scan that misses them is not believed', 'good'],
            ['List of vulnerabilities', last.database ? `${day(last.database)} UTC` : 'unknown', last.renewed ? 'when it was made' : 'could not be renewed at the latest scan', last.renewed ? '' : 'warn'],
          ]} />
          <section className="card">
            <div className="card-head"><h2>Known vulnerabilities in our packages</h2><small>{last.tool}, {day(last.time)} UTC; again every {scan.every_seconds / 3600} hours and when a list changes</small></div>
            {found.length ? (
              <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Known vulnerabilities">
                <table>
                  <thead><tr><th>Package</th><th>Version here</th><th>Severity</th><th>Vulnerability</th><th>Fixed in</th></tr></thead>
                  <tbody>{found.map((v) => (
                    <tr key={`${v.package} ${v.version} ${v.id}`}><td className="mono">{v.package}</td><td className="mono">{v.version}</td>
                      <td><span className={`chip ${TONE[v.severity] ?? ''}`}>{v.severity}</span></td>
                      <td><span className="mono">{v.id}</span> {v.title}</td><td className="mono">{v.fixed_in || 'no fix yet'}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            ) : <Empty>None of the packages on our lists has a published vulnerability in the version we use.</Empty>}
            <p className="note">Nothing is updated by itself: a person moves a package to a fixed version, and the tests say whether the application still works with it.
              The comparison runs on this computer, and no package name leaves it.</p>
          </section>
        </>
      )}
      <section className="card">
        <div className="card-head"><h2>Still open</h2><small>what this does not tell</small></div>
        <ul>
          {open.map(([name, text]) => <li key={name}><b>{name}:</b> {text}</li>)}
          <li>Python and Windows themselves are not compared, and a vulnerability that nobody has published is on no list.</li>
        </ul>
      </section>
    </>
  )
}

const WHAT = {
  door: ['Real door', 'bad', 'The application answered with its own content: an asset.'],
  'home page only': ['Not a door: home page', '', 'The application gave its home page, as it does for any path it does not have.'],
  'not found': ['Not found', '', 'The application said there is nothing there.'],
  error: ['Error', 'warn', 'The application failed on it: it was reached, and something broke.'],
  refused: ['Refused', 'good', 'The gateway refused it before it reached the application.'],
}

/** Every path asked of each application and what it really was, counted from the stored events (Applications.asked). */
function Checked({ asked, service }) {
  const [only, setOnly] = useState('')
  if (!asked) return <Empty>Nothing asked yet.</Empty>
  const apps = Object.entries(asked.apps).filter(([a]) => !service || a === service)
  const rows = asked.paths.filter((p) => (!service || p.app === service) && (!only || p.what === only))
  return (
    <section className="card">
      <div className="card-head"><h2>Door or not: every path asked, and what it really was</h2><small>counted from the stored requests; the SOC's own self-test left out</small></div>
      {apps.length ? apps.map(([a, c]) => (
        <Stats key={a} items={[
          [`${a}: paths asked`, num(c.paths), 'different paths, all senders'],
          ['Real doors', num(c.doors), 'answered with its own content', c.doors ? 'bad' : ''],
          ['Not doors: home page', num(c.home_page_only), 'only the home page, given for any unknown path'],
          ['Not found', num(c.not_found), 'the application said nothing is there'],
          ['Errors', num(c.errors), 'the application failed on the request', c.errors ? 'warn' : ''],
          ['Refused', num(c.refused), 'stopped at the gateway', c.refused ? 'good' : ''],
        ]} />
      )) : <Empty>No application was asked anything yet.</Empty>}
      <p className="note">A real door is listed in the register; the rest are not assets. How it is told apart: the size of the application's home page
        {Object.entries(asked.home_sizes ?? {}).map(([a, size]) => ` (${a}: ${size} bytes)`).join('')}, learned from its own answer to "/"; an answer of exactly that size for another path is the home page, not a page.</p>
      <label className="field inline"><span>Show</span>
        <select value={only} onChange={(e) => setOnly(e.target.value)}>
          <option value="">every path</option>
          {Object.entries(WHAT).map(([k, [label]]) => <option key={k} value={k}>{label}</option>)}
        </select></label>
      {rows.length ? (
        <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Every path asked">
          <table>
            <thead><tr><th>Application</th><th>Path</th><th>Asked</th><th>By attackers</th><th>Own content</th><th>Home page</th><th>Not found</th><th>Errors</th><th>Refused</th><th>What it is</th><th>Last</th></tr></thead>
            <tbody>{rows.map((p) => {
              const [label, tone, why] = WHAT[p.what] ?? [p.what, '', '']
              return (
                <tr key={`${p.app}${p.path}`}>
                  <td>{p.app}</td><td className="mono">{p.path}</td><td>{num(p.asks)}</td><td>{num(p.by_attackers)}</td><td>{num(p.real)}</td><td>{num(p.home)}</td>
                  <td>{num(p.missing)}</td><td>{num(p.errors)}</td><td>{num(p.refused)}</td><td><span className={`chip ${tone}`} title={why}>{label}</span></td><td>{clock(p.last)}</td>
                </tr>
              )
            })}</tbody>
          </table>
        </div>
      ) : <Empty>No path of this kind.</Empty>}
    </section>
  )
}

function Wishes({ data }) {
  const w = data.wishes
  return (
    <section className="card">
      <div className="card-head"><h2>What attackers look for</h2><small>{num(w.paths)} different addresses, {num(w.missing)} of them do not exist here</small></div>
      <p className="note">Their guesses are a free list of what to check. The SOC asks the applications about every one of them, and about the addresses that scanners
        everywhere try, every {data.every_seconds} seconds, without opening anything. So a new door with one of these names is found before an attacker tries it.</p>
      {w.top.length ? (
        <div className="table-wrap tall" tabIndex={0} role="region" aria-label="What attackers asked for">
          <table>
            <thead><tr><th>Address</th><th>Attackers</th><th>Requests</th><th>What is there</th></tr></thead>
            <tbody>{w.top.map((x) => {
              const [label, tone] = ANSWER[x.answer] ?? [x.answer, '']
              return <tr key={x.path}><td className="mono">{x.path}</td><td>{num(x.attackers)}</td><td>{num(x.asks)}</td><td><span className={`chip ${tone}`}>{label}</span></td></tr>
            })}</tbody>
          </table>
        </div>
      ) : <Empty>No attacker has asked for anything yet.</Empty>}
    </section>
  )
}

function Meaning({ data }) {
  const m = data.measure
  return (
    <>
      <section className="card">
        <div className="card-head"><h2>What counts as an asset</h2></div>
        <p><b>Anything that would hurt the business if it were stolen, misused or stopped, whether or not anyone wrote it down.</b></p>
        <table>
          <thead><tr><th>Type</th><th>What it is</th><th>Where it is found here</th></tr></thead>
          <tbody>{MEANING.map(([a, b, c]) => <tr key={a}><td><b>{a}</b></td><td>{b}</td><td>{c}</td></tr>)}</tbody>
        </table>
        <ul>
          <li><b>Claimed:</b> it is on the company's list, with an owner.</li>
          <li><b>Seen:</b> someone used it, or the sweep of this computer found it.</li>
          <li><b>Confirmed:</b> the SOC's own check showed that it exists.</li>
          <li><b>Protected:</b> confirmed, watched, with no open weak point, and no more open than it is meant to be.</li>
        </ul>
      </section>
      <section className="card">
        <div className="card-head"><h2>How complete is this?</h2></div>
        <p>The applications' own code names <b>{num(m.doors)}</b> web doors. Attack traffic, visitors and the SOC's own check found <b>{num(m.found)}</b> of them without looking there.
          {m.only_in_code.length > 0 && <> Only the code showed: <span className="mono">{m.only_in_code.join(', ')}</span>.</>}</p>
        <p className="note">Not covered yet: cloud accounts, other servers and laptops, SaaS applications, and published
          vulnerabilities in container images, Python and Windows themselves. Nobody can prove that a register is complete.</p>
      </section>
    </>
  )
}
