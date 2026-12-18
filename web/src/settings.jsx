// Settings: the security tools this SOC works with. Choose a tool, connect it through its own API or an MCP server, test it, choose
// what is exchanged, and turn it on. Below that, the feed of known marks. A saved secret is never shown again: the API only says
// that there is one. What a tool sends is text from outside and is only ever shown as text.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { api } from './store.js'
import { day, Dot, Empty, num, Off, Stats, useAct, useLive, words } from './ui.jsx'

const TABS = [['connected', 'Connected tools'], ['add', 'Add a tool'], ['feed', 'Indicator feed'], ['log', 'What was exchanged']]
const LEVELS = ['low', 'medium', 'high', 'critical']
const STATE = { working: ['Working', 'good'], failing: ['Failing', 'bad'], off: ['Off', ''] }
const INWARD = ['alerts_in', 'push_in', 'indicators_in', 'exposure_in', 'usage_in']
// Which steps of an MCP server an exchange needs, and those it can do without.
const STEPS_FOR = {
  alerts_in: ['alerts_in'], indicators_in: ['indicators_in'], alerts_out: ['alerts_out'], message_out: ['message_out', 'message_end'],
  case_out: ['case_open', 'case_note', 'case_close', 'case_state'], indicators_out: ['indicators_out'], verdict_out: ['verdict_out'],
  actions: ['block_address', 'undo_block_address', 'isolate_host', 'undo_isolate_host', 'suspend_user', 'undo_suspend_user', 'end_sessions'],
}

export function Settings() {
  const [tab, setTab] = useState('connected')
  const [form, setForm] = useState(null) // { tool, how, id, saved } while a tool is being connected or changed
  const [data, error, reload] = useLive('connectors', 4000)
  const [feed, , reloadFeed] = useLive('indicators', 10000)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>Settings</h1></header><Off what="Connecting tools" /></>
  const on = data.connectors.filter((c) => c.on)
  const failing = on.filter((c) => c.state === 'failing')
  const open = (next) => { setForm(next); setTab('add') }
  return (
    <>
      <header className="page-head">
        <h1><Icon name="plug" size={26} />Settings</h1>
        <p>Connect this SOC to the security tools your company already uses. Their alerts come in and are judged like any other. Attacks
          this SOC rates real go out to them as alerts, cases and messages, and its verdicts go back.</p>
      </header>
      <Stats items={[
        ['Tools connected', num(data.connectors.length), `${data.catalog.length} in the catalog`],
        ['Turned on', num(on.length), on.length ? on.map((c) => c.name).slice(0, 3).join(', ') : 'nothing is exchanged yet', on.length ? 'good' : ''],
        ['Failing', num(failing.length), failing.length ? failing.map((c) => c.name).join(', ') : 'none', failing.length ? 'bad' : ''],
        ['Known marks in force', num(feed?.in_force), 'matched against every event'],
      ]} />
      <div className="tabs" role="tablist" aria-label="Settings">
        {TABS.map(([k, label]) => (
          <button key={k} aria-current={tab === k ? 'true' : undefined} onClick={() => { setTab(k); if (k === 'add') setForm(null) }}>{label}</button>
        ))}
      </div>
      {tab === 'connected' ? <Connected data={data} reload={reload} open={open} add={() => open(null)} />
        : tab === 'add' ? (form
          ? <Form key={form.id ?? form.tool} data={data} form={form} reload={reload} back={() => setForm(null)} done={() => { setForm(null); setTab('connected') }} />
          : <Catalog data={data} open={open} />)
        : tab === 'feed' ? <Feed data={feed} reload={reloadFeed} />
        : <Log data={data} />}
    </>
  )
}

// --- The tools that are connected ---

function Connected({ data, reload, open, add }) {
  if (!data.connectors.length) {
    return (
      <section className="card">
        <h2>No tool is connected yet</h2>
        <p>Choose your SIEM, ticket system, endpoint or identity tool from the list. You need its address and a key, or the address of its MCP server.</p>
        <button className="primary" onClick={add}>Add a tool</button>
      </section>
    )
  }
  return <div className="stack">{data.connectors.map((c) => <One key={c.id} c={c} data={data} reload={reload} open={open} />)}</div>
}

function One({ c, data, reload, open }) {
  const [message, act, setMessage] = useAct(reload)
  const [busy, setBusy] = useState(false)
  const tool = data.catalog.find((t) => t.id === c.tool)
  const [label, tone] = STATE[c.state]
  const wait = (path, body, done) => {
    setBusy(true)
    setMessage('Waiting for the tool to answer...')
    api(path, body).then((r) => setMessage(done(r)), (e) => setMessage(e.message)).finally(() => { setBusy(false); reload() })
  }
  const synced = ({ done }) => Object.entries(done).map(([k, v]) => `${data.exchanges[k]}: ${v}`).join('. ') || 'Nothing to exchange by asking: this tool only pushes.'
  return (
    <section className="card">
      <div className="card-head">
        <h2>{c.name}{c.name !== c.title && <small> {c.title}</small>}</h2>
        <span className={`chip ${c.tested || c.on ? tone : 'warn'}`}>{c.on ? label : c.tested ? 'Tested, off' : 'Not tested'}</span>
      </div>
      <p className="note">{c.kind}, through {c.how === 'mcp' ? 'an MCP server' : 'its API'}{c.settings.url ? ` at ${c.settings.url}` : ''}.</p>
      <ul className="cx-flows">
        {c.exchanges.map((e) => (
          <li key={e} className={c.errors[e] ? 'is-bad' : ''}>
            <span className="cx-way">{e === 'actions' ? 'Asks' : INWARD.includes(e) ? 'In' : 'Out'}</span>
            <span>{data.exchanges[e]}{c.errors[e] && <small>{c.errors[e]}</small>}</span>
            <small>{c.done[e]?.last ? `${num(c.done[e].count)} so far, last ${day(c.done[e].last)} UTC` : ''}</small>
          </li>
        ))}
        {!c.exchanges.length && <li><span>No exchange is chosen.</span></li>}
      </ul>
      {c.hook && c.exchanges.includes('push_in') && (
        <p className="note">The tool pushes alerts as JSON to <code>http://127.0.0.1:{data.collector_port ?? 8120}{c.hook}</code> with the header <code>Authorization: Bearer</code> and
          its own token. This address is open to this computer only. A tool on another machine needs a relay or a reverse proxy with https in front of it.</p>
      )}
      {c.cases.length > 0 && (
        <details>
          <summary>{c.cases.length} case(s) kept there</summary>
          <div className="table-wrap"><table>
            <thead><tr><th>Campaign</th><th>Case in the tool</th><th>From here</th><th>State there</th></tr></thead>
            <tbody>{c.cases.map((x) => (
              <tr key={x.campaign}><td><a className="text-link" href={`#/trajectory/${x.campaign}`}>{x.campaign}</a></td><td className="mono">{x.outside}</td><td>{x.status}</td><td>{x.state || 'not asked yet'}</td></tr>
            ))}</tbody>
          </table></div>
        </details>
      )}
      {c.actions.length > 0 && <Ask c={c} names={data.action_names} act={act} />}
      <div className="controls">
        <button className={c.tested ? 'quiet' : 'primary'} disabled={busy} onClick={() => wait('connectors/test', { id: c.id }, (r) => (r.ok ? `Passed. ${r.text}` : `Not passed. ${r.text}`))}>Test</button>
        <button className={c.on || !c.tested ? 'quiet' : 'primary'} disabled={busy || (!c.on && !c.tested)} title={!c.tested ? 'Test it first' : undefined}
          onClick={() => act('connectors/switch', { id: c.id, on: !c.on }, undefined, (r) => (r.on ? 'On. It begins with what happens from now on.' : 'Off. Nothing is exchanged.'))}>{c.on ? 'Turn off' : 'Turn on'}</button>
        {c.on && <button className="quiet" disabled={busy} onClick={() => wait('connectors/sync', { id: c.id }, synced)}>Exchange now</button>}
        <button className="quiet" disabled={busy} onClick={() => open({ tool: c.tool, how: c.how, id: c.id, saved: c })}>Change</button>
        <button className="quiet" disabled={busy} onClick={() => act('connectors/remove', { id: c.id }, `Remove ${c.name}? Its settings and key are deleted here. Nothing changes in the tool.`)}>Remove</button>
      </div>
      {message && <p role="status">{message}</p>}
      {tool && <p className="note">How the calls were checked: {tool.checked}. The Test button is the first proof against your own {tool.title}.</p>}
    </section>
  )
}

function Ask({ c, names, act }) {
  const [action, setAction] = useState(c.actions[0])
  const [target, setTarget] = useState('')
  const [reason, setReason] = useState('')
  const what = action === 'block_address' ? 'Address' : action === 'isolate_host' ? 'Host name' : 'User'
  return (
    <details>
      <summary>Ask for an action in {c.name}</summary>
      <p className="note">It waits on the Response page until a person says yes there, whatever the response plan allows. Most actions can be taken back on that page.</p>
      <div className="controls">
        <label className="option">Action<select value={action} onChange={(e) => setAction(e.target.value)}>{c.actions.map((a) => <option key={a} value={a}>{names[a]}</option>)}</select></label>
        <label className="option">{what}<input value={target} onChange={(e) => setTarget(e.target.value)} /></label>
        <label className="option">Reason<input value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <button className="primary" disabled={!target.trim() || !reason.trim()}
          onClick={() => act('connectors/act', { connector: c.id, action, target: target.trim(), reason: reason.trim() }, undefined, 'It now waits on the Response page for a yes.')}>Ask</button>
      </div>
    </details>
  )
}

// --- Choosing a tool ---

function Catalog({ data, open }) {
  const [find, setFind] = useState('')
  const shown = data.catalog.filter((t) => `${t.title} ${t.kind} ${t.about}`.toLowerCase().includes(find.trim().toLowerCase()))
  const kinds = [...new Set(shown.map((t) => t.kind))]
  return (
    <div className="stack">
      <label className="field">Find a tool<input value={find} placeholder="Splunk, tickets, endpoint..." onChange={(e) => setFind(e.target.value)} /></label>
      {kinds.map((kind) => (
        <section key={kind} className="cx-kind">
          <h2>{kind}</h2>
          <div className="cx-grid">
            {shown.filter((t) => t.kind === kind).map((t) => (
              <button key={t.id} className="cx-tool" onClick={() => open({ tool: t.id, how: t.id === 'mcp' ? 'mcp' : 'api' })}>
                <b>{t.title}</b><span>{t.about}</span>
                {data.connectors.some((c) => c.tool === t.id) && <em className="chip good">Connected</em>}
              </button>
            ))}
          </div>
        </section>
      ))}
      {!shown.length && <Empty>No tool by that name. “Any MCP server” and “Any tool with a webhook” connect most others.</Empty>}
    </div>
  )
}

const mapping = (saved) => Object.fromEntries(Object.entries(saved ?? {}).map(([k, v]) => [k, {
  tool: v.tool, arguments: JSON.stringify(v.arguments ?? {}, null, 1), list: v.list ?? '', fields: Object.keys(v.fields ?? {}).length ? JSON.stringify(v.fields, null, 1) : '' }]))

function Form({ data, form, reload, back, done }) {
  const tool = data.catalog.find((t) => t.id === form.tool)
  const old = form.saved
  const [ident, setIdent] = useState(form.id)
  const [how, setHow] = useState(form.how)
  const preset = tool.preset?.steps ? tool.preset : null
  const fields = how === 'mcp' ? data.mcp_fields : tool.fields
  const [values, setValues] = useState(old?.settings ?? {})
  const [name, setName] = useState(old?.name ?? tool.title)
  const [chosen, setChosen] = useState(old?.exchanges ?? [])
  const [levels, setLevels] = useState({ least_in: old?.least_in ?? 'medium', least_out: old?.least_out ?? 'high' })
  const [steps, setSteps] = useState(mapping(old?.steps))
  const [offered, setOffered] = useState([])
  const [message, setMessage] = useState('')
  const [token, setToken] = useState(null)
  const [busy, setBusy] = useState(false)
  const [passed, setPassed] = useState(false)
  const kept = (f) => f.secret && old?.how === how && old?.secrets?.[f.name]
  const flip = (e) => { setPassed(false); setChosen(chosen.includes(e) ? chosen.filter((x) => x !== e) : [...chosen, e]) }

  const body = () => {
    const read = (text, what) => { try { return text.trim() ? JSON.parse(text) : {} } catch { throw new Error(`${what}: this is not valid JSON.`) } }
    return {
      id: ident, tool: tool.id, how, name, exchanges: chosen, ...levels,
      settings: Object.fromEntries(fields.map((f) => [f.name, values[f.name] ?? (f.secret ? '' : f.default)])),
      steps: how === 'mcp' ? Object.fromEntries(Object.entries(steps).filter(([, s]) => s.tool?.trim()).map(([k, s]) => [k, {
        tool: s.tool.trim(), arguments: read(s.arguments ?? '', `${words(k)}, arguments`), list: s.list ?? '', fields: read(s.fields ?? '', `${words(k)}, fields`) }])) : {},
    }
  }
  const submit = async (more = {}) => {
    setBusy(true)
    setMessage('Saving, then asking the tool...')
    try {
      const saved = await api('connectors/save', { ...body(), ...more })
      setIdent(saved.id)
      if (saved.hook_token) setToken(saved.hook_token)
      const said = await api('connectors/test', { id: saved.id })
      setOffered(said.tools ?? [])
      setPassed(said.ok)
      setMessage(said.ok ? `Saved. The test passed: ${said.text}` : `Saved, but the test did not pass: ${said.text}`)
    } catch (e) { setMessage(e.message); setPassed(false) }
    setBusy(false)
    reload()
  }
  const throughMcp = () => {
    setHow('mcp')
    setPassed(false)
    if (!preset || old?.how === 'mcp') return  // what a person saved is never replaced
    setValues({ ...values, url: preset.url, header: preset.header })
    setSteps(mapping(preset.steps))
    if (!chosen.length) setChosen(['alerts_in'])
  }
  const turnOn = () => api('connectors/switch', { id: ident, on: true }).then(() => { reload(); done() }, (e) => setMessage(e.message))
  const wanted = how === 'mcp' ? chosen.flatMap((e) => STEPS_FOR[e] ?? []) : []

  return (
    <section className="card cx-form">
      <div className="card-head"><h2>{old ? `Change ${old.name}` : `Connect ${tool.title}`}</h2><button className="link" onClick={back}>All tools</button></div>
      <p>{tool.about}</p>
      {tool.id !== 'mcp' && (
        <div className="tabs small" aria-label="How it is connected">
          <button aria-current={how === 'api' ? 'true' : undefined} onClick={() => { setHow('api'); setPassed(false) }}>Through its API</button>
          <button aria-current={how === 'mcp' ? 'true' : undefined} onClick={throughMcp}>Through an MCP server</button>
        </div>
      )}
      {how === 'mcp' && <p className="note">The server must speak MCP over Streamable HTTP. This SOC calls it as plain code, with no AI reading its answers, and you choose which of its tools does what.</p>}
      {how === 'mcp' && preset && <p className="note">Filled in for you: {preset.note}</p>}
      <fieldset className="cx-fields">
        <legend>1. Connection</legend>
        <label className="field">Name on this page<input value={name} maxLength={60} onChange={(e) => setName(e.target.value)} /></label>
        {fields.map((f) => {
          const set = (e) => { setValues({ ...values, [f.name]: e.target.value }); setPassed(false) }
          const value = values[f.name] ?? (f.secret ? '' : f.default)
          return (
            <label className="field" key={f.name}>
              <span>{f.label}{!f.required && <small> optional</small>}</span>
              {f.choices.length ? <select value={value} onChange={set}>{f.choices.map((c) => <option key={c}>{c}</option>)}</select>
                : f.name === 'ca' ? <textarea rows={2} className="mono" spellCheck="false" value={value} placeholder="-----BEGIN CERTIFICATE-----" onChange={set} />
                : f.secret ? <input type="password" className="cx-secret" autoComplete="new-password" value={value} placeholder={kept(f) ? 'Saved. Leave empty to keep it' : ''} onChange={set} />
                : <input value={value} spellCheck="false" autoComplete="off" onChange={set} />}
              {f.hint && <small>{f.hint}</small>}
            </label>
          )
        })}
        <p className="note">Keys are kept in <code>local/connectors.json</code> on this computer, and this page never shows one again. If you change the address, you enter the key again.</p>
      </fieldset>
      <fieldset className="cx-fields">
        <legend>2. What is exchanged</legend>
        <div className="cx-checks">
          {tool.exchanges.map((e) => (
            <label key={e}><input type="checkbox" checked={chosen.includes(e)} onChange={() => flip(e)} /><span>{data.exchanges[e]}</span>
              <small>{e === 'actions' ? 'Each one waits for a person on the Response page.' : INWARD.includes(e) ? 'Into this SOC' : 'Out of this SOC'}</small></label>
          ))}
        </div>
        <div className="controls">
          {chosen.some((e) => ['alerts_in', 'push_in'].includes(e)) && (
            <label className="option">Take alerts from<select value={levels.least_in} onChange={(e) => { setPassed(false); setLevels({ ...levels, least_in: e.target.value }) }}>{LEVELS.map((l) => <option key={l}>{l}</option>)}</select></label>
          )}
          {chosen.some((e) => ['alerts_out', 'message_out', 'case_out', 'indicators_out'].includes(e)) && (
            <label className="option">Send from<select value={levels.least_out} onChange={(e) => { setPassed(false); setLevels({ ...levels, least_out: e.target.value }) }}>{LEVELS.map((l) => <option key={l}>{l}</option>)}</select></label>
          )}
        </div>
      </fieldset>
      {how === 'mcp' && wanted.length > 0 && (
        <fieldset className="cx-fields">
          <legend>3. Which of the server's tools does it</legend>
          <p className="note">Save and test first to see the server's tools here. Words in braces are filled in by the SOC, for example {'{"title": "{title}"}'}.</p>
          {offered.length > 0 && (
            <details open><summary>{offered.length} tools offered</summary>
              <ul className="cx-offered">{offered.map((t) => <li key={t.name}><code>{t.name}</code> {t.about}{t.takes.length > 0 && <small> takes {t.takes.join(', ')}</small>}</li>)}</ul></details>
          )}
          {wanted.map((s) => <Step key={s} name={s} words_={data.steps[s] ?? []} offered={offered} value={steps[s] ?? {}} set={(v) => { setPassed(false); setSteps({ ...steps, [s]: v }) }} />)}
        </fieldset>
      )}
      {token && (
        <div className="cx-token" role="status">
          <b>The token for pushing alerts, shown this once</b><code>{token}</code>
          <small>Put it into the tool now, as the header Authorization: Bearer. Only its fingerprint is kept here.</small>
        </div>
      )}
      {old?.hook && !token && chosen.includes('push_in') && <button className="link" disabled={busy} onClick={() => window.confirm('Make a new push token? The old one stops working at once.') && submit({ new_hook: true })}>Make a new push token</button>}
      {message && <p role="status">{message}</p>}
      <div className="controls">
        <button className={passed ? 'quiet' : 'primary'} disabled={busy} onClick={() => submit()}>Save and test</button>
        {passed && chosen.length > 0 && <button className="primary" disabled={busy} onClick={turnOn}>Turn on</button>}
        <button className="link" onClick={ident ? done : back}>Close</button>
      </div>
      <p className="note">How the calls were checked: {how === 'mcp' ? 'the MCP specification 2026-07-28' : tool.checked}. None has run against a real product yet, so the test is the first proof.</p>
    </section>
  )
}

function Step({ name, words_, offered, value, set }) {
  const put = (k) => (e) => set({ ...value, [k]: e.target.value })
  return (
    <div className="cx-step">
      <b>{words(name)}</b>
      <label className="field">Tool
        {offered.length ? <select value={value.tool ?? ''} onChange={put('tool')}><option value="">Not used</option>{offered.map((t) => <option key={t.name}>{t.name}</option>)}
            {value.tool && !offered.some((t) => t.name === value.tool) && <option>{value.tool}</option>}</select>
          : <input value={value.tool ?? ''} placeholder="The tool's name" onChange={put('tool')} />}
      </label>
      {value.tool && (
        <>
          <label className="field">Arguments, as JSON<textarea rows={3} className="mono" spellCheck="false" value={value.arguments ?? ''} placeholder="{}" onChange={put('arguments')} />
            <small>Words the SOC fills in: {words_.map((w) => `{${w}}`).join(' ')}</small></label>
          {name === 'alerts_in' && (
            <>
              <label className="field">Where the list of alerts is in the answer<input value={value.list ?? ''} placeholder="data.items (empty: the first list found)" onChange={put('list')} /></label>
              <label className="field">Names of its fields, as JSON<textarea rows={2} className="mono" spellCheck="false" value={value.fields ?? ''}
                placeholder='{"title": "summary", "address": "source.ip"} (empty: the usual names are tried)' onChange={put('fields')} /></label>
            </>
          )}
        </>
      )}
    </div>
  )
}

// --- The feed of known marks ---

function Feed({ data, reload }) {
  const [message, act, setMessage] = useAct(reload)
  const [kind, setKind] = useState('address')
  const [value, setValue] = useState('')
  const [note, setNote] = useState('')
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <Off what="The indicator feed" />
  const load = async (file) => {
    if (!file) return
    try { act('indicators/import', { bundle: JSON.parse(await file.text()) }, undefined, (r) => `${r.added} new, ${r.known} known already, ${r.skipped} not usable.`) } catch { setMessage('This file is not JSON.') }
  }
  return (
    <section className="card">
      <div className="card-head"><h2>Known marks of attack tools</h2><small>{num(data.in_force)} in force</small></div>
      <p className="note">Addresses, programs, files and hosts that others have seen attack, matched against every event (DET-119). A match alone never
        counts as a real attack, because lists grow old. A program or path that fits {data.limits.broad_after} established customers is set aside, and a mark ends after {data.limits.days} days unless its source says otherwise.</p>
      <div className="controls">
        <label className="option">Kind<select value={kind} onChange={(e) => setKind(e.target.value)}>{Object.entries(data.kinds).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
        <label className="option">Value<input value={value} spellCheck="false" onChange={(e) => setValue(e.target.value)} /></label>
        <label className="option">Note<input value={note} onChange={(e) => setNote(e.target.value)} /></label>
        <button className="primary" disabled={!value.trim()} onClick={() => { act('indicators/add', { kind, value: value.trim(), note }, undefined, (r) => (r.new ? 'Added.' : 'It was on the list. It is kept longer now.')); setValue(''); setNote('') }}>Add</button>
        <label className="cx-file">Import a STIX 2.1 file<input type="file" accept=".json,application/json" onChange={(e) => { load(e.target.files[0]); e.target.value = '' }} /></label>
      </div>
      {message && <p role="status">{message}</p>}
      {data.indicators.length ? (
        <div className="table-wrap tall" tabIndex={0} role="region" aria-label="Known marks"><table>
          <thead><tr><th>Kind</th><th>Value</th><th>From</th><th>Until</th><th>Seen</th><th>State</th><th /></tr></thead>
          <tbody>{data.indicators.map((i) => (
            <tr key={i.number}><td>{data.kinds[i.kind].split(' (')[0]}</td><td className="mono cx-wrap">{i.value}</td><td>{i.source}{i.note && <small> {i.note}</small>}</td><td>{String(i.until).slice(0, 10)}</td>
              <td>{num(i.hits)}</td><td><span className={`chip ${i.status === 'active' ? 'good' : ''}`}>{i.status === 'active' ? 'in force' : words(i.status)}</span></td>
              <td><button className="quiet" onClick={() => act('indicators/remove', { number: i.number }, `Remove the mark ${i.value}?`)}>Remove</button></td></tr>
          ))}</tbody>
        </table></div>
      ) : <Empty>No marks yet. Add one, import a STIX file, or connect MISP or a TAXII server.</Empty>}
    </section>
  )
}

function Log({ data }) {
  const names = Object.fromEntries(data.connectors.map((c) => [c.id, c.name]))
  return (
    <section className="card">
      <div className="card-head"><h2>What was exchanged</h2><small>Newest first. No key and no content, only what happened.</small></div>
      {data.log.length ? (
        <div className="table-wrap tall" tabIndex={0} role="region" aria-label="What was exchanged"><table>
          <thead><tr><th>Time (UTC)</th><th>Tool</th><th>What</th><th>Outcome</th><th>Detail</th></tr></thead>
          <tbody>{data.log.map((l) => (
            <tr key={l.number}><td className="short">{day(l.time)}</td><td>{names[l.connector] ?? l.connector}</td><td>{data.exchanges[l.what] ?? words(l.what)}</td>
              <td><Dot state={l.outcome === 'done' ? 'good' : l.outcome === 'failed' ? 'bad' : 'warn'} /> {l.outcome}</td><td>{l.detail}</td></tr>
          ))}</tbody>
        </table></div>
      ) : <Empty>Nothing has been exchanged yet.</Empty>}
      <p className="note">Limits in code: {num(data.limits.alerts_in)} alerts taken from one tool in {data.limits.window_minutes} minutes, {data.limits.messages} messages an hour to one channel, {data.limits.waiting} outside actions waiting at a time.</p>
    </section>
  )
}
