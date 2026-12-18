// Applications: protect any web application by its address, its log file or its folder, and see what the SOC finds and does about it.
// Everything comes from /api/applications. Paths are what a visitor chose to ask for: shown as text only.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { day, Empty, num, Off, Sev, span, Stats, useAct, useLive } from './ui.jsx'

const STATUS = { open: ['Open', 'bad'], covered: ['Covered at the gateway', 'warn'], closed: ['Closed and proven', 'good'] }
const FIELDS = [
  ['title', 'Name', 'Shop', ''],
  ['address', 'Address', 'http://127.0.0.1:3000', 'A website, localhost, or another machine. The SOC then opens a guarded address in front of it.'],
  ['log', 'Log file', 'C:\\app\\logs\\access.log', 'A file or a folder on this computer. Enough by itself to detect, not to block.'],
  ['folder', 'Folder of the application', 'C:\\app', 'For its package lists: known vulnerabilities and their fixes.'],
  ['owner', 'Owner', 'Web team', ''],
]

export function Applications({ picked }) {
  const [data, error, reload] = useLive('applications', 2000)
  const [azure, , reloadAzure] = useLive('azure', 5000)
  const [adding, setAdding] = useState(false)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Applications</h1></header><Off what="Protecting applications" /></>
  const all = data.apps.flatMap((a) => a.findings)
  const open = all.filter((f) => f.status === 'open').length
  const app = data.apps.find((a) => a.id === picked) ?? data.apps[0]
  return (
    <>
      <header className="page-head">
        <h1><Icon name="window" size={26} />Applications</h1>
        <p>Give the SOC a web application. It stands in front of it, finds its weak points by itself, covers them at the gateway, and follows every
          attacker page by page.</p>
      </header>
      <Stats items={[
        ['Protected', num(data.apps.filter((a) => a.guarded).length), 'behind a guarded address'],
        ['Log only', num(data.apps.filter((a) => !a.guarded).length), 'attacks are detected, not blocked'],
        ['Open weak points', num(open), open ? 'see each application' : 'none known', open ? 'bad' : 'good'],
        ['Covered or closed', num(all.length - open), 'by a virtual patch, or repaired'],
        ['Attacks now', num(data.apps.reduce((n, a) => n + a.attackers.length, 0)), 'campaigns rated real'],
      ]} />
      {data.error && <p role="alert">{data.error}</p>}
      {!data.approved && <p className="note"><b className="warn-ink">The response plan is not approved</b>, so nothing is patched or blocked by itself. <a className="text-link" href="#/response">Approve it on the Response page</a>.</p>}
      {data.apps.length > 0 && (
        <div className="tabs" aria-label="Applications">
          {data.apps.map((a) => <button key={a.id} aria-current={a.id === app.id && !adding ? 'true' : undefined} onClick={() => { setAdding(false); window.location.hash = `#/applications/${a.id}` }}>{a.title}</button>)}
          <button aria-current={adding ? 'true' : undefined} onClick={() => setAdding(true)}>Add an application</button>
        </div>
      )}
      {azure?.enabled && <Azure s={azure} reload={reloadAzure} />}
      {(data.apps.length > 0 || azure?.workspace) && <Shown apps={[...data.apps, ...(azure?.workspace ? [{ id: azure.app, title: 'Azure logs' }] : [])]}
        shown={data.shown} since={data.since} reload={reload} />}
      {adding || !app ? <Add reload={reload} done={(id) => { setAdding(false); window.location.hash = `#/applications/${id}` }} /> : <One key={app.id} app={app} every={data.every} reload={reload} />}
    </>
  )
}

// An Azure workspace's logs: a person gives its ID and turns the reading on. Off until then. Read only; the sign-in is the Azure CLI's.
function Azure({ s, reload }) {
  const [workspace, setWorkspace] = useState(s.workspace)
  const [message, act] = useAct(reload)
  const save = (on) => act('azure/save', { workspace, on }, undefined, (r) => (r.on ? 'Reading the workspace. The first records come within a minute.' : 'Reading stopped. What came in stays.'))
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="server" />Azure logs</h2>
        <small>{s.on ? `on: ${s.read} records read${s.last ? `, last asked ${day(s.last)}` : ''}` : 'off'}</small></div>
      <p>Reads an Azure Log Analytics workspace: its App Service request logs and its activity log, every {s.every} seconds. Read only, with this
        computer's Azure CLI sign-in. An attack seen there is detected, not refused.</p>
      <div className="controls">
        <label className="field"><span>Workspace ID</span>
          <input value={workspace} placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" spellCheck="false" autoComplete="off" onChange={(e) => setWorkspace(e.target.value)} /></label>
        <label className="option"><input type="checkbox" checked={s.on} onChange={(e) => save(e.target.checked)} />Read this workspace's logs</label>
      </div>
      {s.sites.length > 0 && <p className="note">Sites seen: {s.sites.join(', ')}</p>}
      {s.error && <p role="alert">{s.error}</p>}
      {message && <p role="status">{message}</p>}
    </section>
  )
}

// For a demo: choose one application and press Start; the SOC's counts, live stream and chart then show its data from that moment.
// Every application stays guarded and judged, and all its data is kept.
function Shown({ apps, shown, since, reload }) {
  const [chosen, setChosen] = useState(shown || apps[0].id)
  const [message, act] = useAct(reload)
  const title = (id) => apps.find((a) => a.id === id)?.title ?? id
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="eye" />Data shown in the SOC</h2>
        <small>{shown ? `Live: ${title(shown)}, since ${day(new Date(since * 1000).toISOString())}` : 'All applications'}</small></div>
      <p>Choose an application and press Start: the counts, the live stream and the chart then show its data from that moment. Every application stays guarded either way.</p>
      <div className="tabs" aria-label="Application to show">
        {apps.map((a, i) => <button key={a.id} aria-current={chosen === a.id ? 'true' : undefined} onClick={() => setChosen(a.id)}>{`${i + 1}. ${a.title}`}</button>)}
      </div>
      <div className="controls">
        <button className="primary" onClick={() => act('applications/show', { id: chosen }, undefined, () => `Started: the SOC shows the data of ${title(chosen)} from now on.`)}>Start</button>
        {shown && <button className="quiet" onClick={() => act('applications/show', { id: '' }, undefined, 'The SOC shows the data of every application again.')}>Show all applications</button>}
      </div>
      {message && <p role="status">{message}</p>}
    </section>
  )
}

function Add({ reload, done }) {
  const [values, setValues] = useState({})
  const [mine, setMine] = useState(false)
  const [past, setPast] = useState(false)
  const [message, act] = useAct(reload)
  const send = () => act('applications/add', { ...values, mine, past }, undefined, (r) => { done(r.id); return 'Added.' })
  return (
    <section className="card cx-form">
      <div className="card-head"><h2>Add an application</h2></div>
      <p>Fill in the address, the log file or the folder. One is enough; the address gives the most protection.</p>
      <fieldset className="cx-fields">
        <legend>The application</legend>
        {FIELDS.map(([k, label, example, hint]) => (
          <label className="field" key={k}><span>{label}</span>
            <input value={values[k] ?? ''} placeholder={example} spellCheck="false" autoComplete="off" onChange={(e) => setValues({ ...values, [k]: e.target.value })} />
            {hint && <small>{hint}</small>}</label>
        ))}
        {values.log && <label className="option"><input type="checkbox" checked={past} onChange={(e) => setPast(e.target.checked)} />Read what the log already holds, too</label>}
        <label className="option"><input type="checkbox" checked={mine} onChange={(e) => setMine(e.target.checked)} />This application is ours, or its owner lets us test it</label>
      </fieldset>
      <div className="controls"><button className="primary" disabled={!mine || !values.title?.trim()} onClick={send}>Protect it</button></div>
      {message && <p role="status">{message}</p>}
    </section>
  )
}

function One({ app: a, every, reload }) {
  const [message, act] = useAct(reload)
  const shown = a.findings.filter((f) => f.status !== 'closed')
  const gone = a.findings.filter((f) => f.status === 'closed')
  const word = gone.filter((f) => f.how === 'word')
  const state = a.problem ? [a.problem, 'bad'] : a.isolated ? ['Isolated', 'warn'] : !a.guarded ? ['Log only', 'warn'] : a.open ? ['Guarded', 'good'] : ['Door closed', 'bad']
  return (
    <>
      <section className="card">
        <div className="card-head"><h2>{a.title}</h2><span className={`chip ${state[1]}`}>{state[0]}</span></div>
        {a.guarded && <p>Send visitors, and the attackers, to <code>{a.guarded}</code>. What goes straight to <code>{a.address}</code> is not protected and not seen, unless its log is read.</p>}
        <dl className="pairs">
          {a.log && <><dt>Log</dt><dd>{a.log.path}: {num(a.log.lines)} lines read{a.log.error && <b className="bad-ink"> {a.log.error}</b>}</dd></>}
          {a.folder && <><dt>Folder</dt><dd>{a.folder}</dd></>}
          {a.owner && <><dt>Owner</dt><dd>{a.owner}</dd></>}
          <dt>Pages discovered</dt><dd>{num(a.pages_known)}, from the traffic</dd>
          {a.guarded && <><dt>Self-test</dt><dd>every {span(every)}{a.last_test?.time && `, last at ${day(a.last_test.time)}`}</dd></>}
          {a.patches.length > 0 && <><dt>Virtual patches on</dt><dd>{a.patches.map((p) => p.what).join('; ')}</dd></>}
          {a.locked.length > 0 && <><dt>Locked accounts</dt><dd>{a.locked.join(', ')}</dd></>}
        </dl>
        <div className="controls">
          {a.guarded && <button className="quiet" onClick={() => act('applications/deep', { id: a.id }, `Send up to 40 harmless test requests to ${a.title}?`, 'Tested. New findings are listed below.')}>Test more deeply</button>}
          {a.packages.found > 0 && <button className="quiet" onClick={() => act('applications/packages', { id: a.id }, `Send the names and versions of ${a.packages.found} packages to OSV, a public vulnerability database? Nothing else is sent.`, (r) => `${r.compared} packages compared, ${r.vulnerable.length} with known vulnerabilities.`)}>Check its packages</button>}
          <button className="danger" onClick={() => act('applications/remove', { id: a.id }, `Stop protecting ${a.title}? Its guarded address closes.`, 'Taken out.')}>Stop protecting</button>
        </div>
        {message && <p role="status">{message}</p>}
      </section>

      <section className="card">
        <div className="card-head"><h2><Icon name="attack" />Who is attacking it</h2><small>the last day, rated real</small></div>
        {a.attackers.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>Attack</th><th>Severity</th><th>How far it got</th><th>Addresses</th><th>Requests</th><th>Answered</th><th>Last</th></tr></thead>
            <tbody>{a.attackers.map((c) => (
              <tr key={c.campaign}><td><a className="text-link" href={`#/trajectory/${c.campaign}`}>{c.campaign}</a></td><td><Sev value={c.severity} /></td>
                <td>{c.stages.join(', then ')}</td><td>{num(c.addresses)}</td><td>{num(c.asks)}</td><td>{num(c.answered)}</td><td>{day(c.last)}</td></tr>
            ))}</tbody></table></div>
        ) : <Empty>No attack on this application is under way.</Empty>}
      </section>

      <section className="card">
        <div className="card-head"><h2><Icon name="protect" />Weak points</h2><small>{gone.length - word.length} closed and proven{word.length > 0 && `, ${word.length} closed on a person's word`}</small></div>
        {shown.length ? (
          <ul className="subs-list">{shown.map((f) => (
            <li key={f.id}>
              <div className="controls"><Sev value={f.severity} /><b>{f.title}</b><span className={`chip ${STATUS[f.status][1]}`}>{STATUS[f.status][0]}</span></div>
              <span>{f.proof}</span><span><b>Real repair: </b>{f.fix}</span>
              {f.status === 'covered' && <span className="note">{f.id.startsWith('reached:') ? 'The gateway refuses this now. Check it once before the owner repairs it and once after: only then can the test prove the repair.'
                : f.id === 'sign-in' ? 'The gateway limits it now.' : 'The gateway covers this now. It closes by itself once the owner has repaired it.'}</span>}
              {f.id === 'sign-in' && <div><button className="link" onClick={() => act('applications/repaired', { id: a.id, finding: f.id }, 'Does the application itself limit failed sign-ins? The gateway then stops doing it.', (r) => r.text)}>The application does this itself</button></div>}
              {f.id.startsWith('reached:') && <div><button className="link" onClick={() => act('applications/repaired', { id: a.id, finding: f.id }, 'Ask the attacked pages again, with up to 40 harmless requests?', (r) => r.text)}>Check the repair</button>{' '}
                <button className="link" onClick={() => act('applications/repaired', { id: a.id, finding: f.id, word: true }, 'Has the owner repaired this? If the test cannot see it, it closes on your word and stays covered for now.', (r) => r.text)}>Close it on my word</button></div>}
            </li>
          ))}</ul>
        ) : <Empty>{a.guarded ? 'The self-test found nothing open.' : 'Weak points are tested only for an application with an address.'}</Empty>}
      </section>

      <section className="card">
        <div className="card-head"><h2><Icon name="gem" />Its packages</h2><small>{a.packages.found} with an exact version{a.packages.time && `, checked ${day(a.packages.time)}`}</small></div>
        {a.packages.vulnerable?.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>Package</th><th>Version</th><th>Known vulnerabilities</th><th>Fixed in</th><th /></tr></thead>
            <tbody>{a.packages.vulnerable.map((p) => (
              <tr key={`${p.list}${p.name}`}><td>{p.name}<br /><small>{p.list}</small></td><td>{p.version}</td>
                <td>{(p.vulnerabilities ?? []).slice(0, 4).map((v) => v.id).join(', ')}{p.vulnerabilities?.length > 4 && ` and ${p.vulnerabilities.length - 4} more`}</td><td>{p.fix || 'no version yet'}</td>
                <td>{p.fix && (p.list.endsWith('.txt')
                  ? <button className="quiet" onClick={() => act('applications/fix', { id: a.id, name: p.name }, `Write ${p.name} ${p.fix} into ${p.list}? The old list is kept.`, (r) => `Changed. Next: ${r.next}`)}>Patch</button>
                  : <code>{p.command}</code>)}</td></tr>
            ))}</tbody></table></div>
        ) : <Empty>{a.packages.time ? 'No package has a known vulnerability.' : a.packages.found ? 'Not checked yet.' : 'Give the application\'s folder to check its packages.'}</Empty>}
      </section>

      <section className="card">
        <div className="card-head"><h2><Icon name="identify" />Pages discovered</h2><small>the most used first</small></div>
        {a.pages.length ? (
          <div className="table-wrap"><table>
            <thead><tr><th>Page</th><th>Requests</th><th>Answered</th><th>Refused</th><th>First seen</th></tr></thead>
            <tbody>{a.pages.slice(0, 25).map((p) => <tr key={p.path}><td><code>{p.path}</code></td><td>{num(p.asks)}</td><td>{num(p.answered)}</td><td>{num(p.refused)}</td><td>{day(p.first)}</td></tr>)}</tbody>
          </table></div>
        ) : <Empty>No traffic has come through yet.</Empty>}
      </section>
    </>
  )
}
