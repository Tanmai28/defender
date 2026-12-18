// AI Cost: what the AI was used for and what it cost, what keeps it low, the daily limit, and the cost at a customer's size.
// Everything comes from /api/cost. Each projected figure says whether it was measured here or assumed.
import { useState } from 'react'
import { Icon } from './icons.jsx'
import { Empty, num, Off, pct, Stats, useAct, useLive } from './ui.jsx'

const money = (n) => (n == null ? '–' : n >= 1000 ? `$${num(Math.round(n))}` : `$${Number(n).toFixed(n && n < 0.1 ? 4 : 2)}`)
const WEIGHT = { code: ['Code, no AI', 'good'], small: ['Small model', ''], medium: ['Medium model', ''], heavy: ['Heavy model', 'warn'] }
const Weight = ({ value }) => <span className={`chip ${WEIGHT[value]?.[1] ?? ''}`}>{WEIGHT[value]?.[0] ?? value}</span>

// Every model the application uses, by role, in the order they are tried. From .env: the names only, never a key.
function InUse({ data }) {
  if (!data) return null
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="orchestrate" />Models in use</h2>
        <small>{data.host ? `${data.host}, signed in with ${data.sign_in || 'nothing'}` : 'No AI provider is set up in .env'}</small></div>
      {data.roles.some((r) => r.models.length) ? (
        <div className="table-wrap"><table>
          <thead><tr><th>Role</th><th>What it does</th><th>First</th><th>Then, if it fails</th><th>Price a million tokens (in, out)</th></tr></thead>
          <tbody>{data.roles.map((r) => (
            <tr key={r.role}><td>{r.role}</td><td>{r.does}</td>
              <td className="mono">{r.models[0]?.name ?? '–'}</td>
              <td className="mono">{r.models.slice(1).map((m) => m.name).join(', ') || '–'}</td>
              <td>{r.models[0]?.price ? `$${r.models[0].price.input}, $${r.models[0].price.output}` : 'not known to the SOC'}</td></tr>
          ))}</tbody></table></div>
      ) : <Empty>No models are set. Put them in .env (LLM_MODELS and the others in .env.example).</Empty>}
    </section>
  )
}

export function Cost() {
  const [size, setSize] = useState({ terabytes: 1, attacks: 50 })
  const [data, error, reload] = useLive(`cost?terabytes=${size.terabytes || 1}&attacks=${size.attacks || 0}`, 6000)
  if (error && !data) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading...</p>
  if (!data.enabled) return <><header className="page-head"><h1>AI Cost</h1></header><Off what="The cost page" /></>
  const { ledger: l, cases: c } = data
  const s = l.saving
  const saved = s.all_main_no_cache ? 100 * (1 - s.dollars / s.all_main_no_cache) : null
  return (
    <>
      <header className="page-head">
        <h1><Icon name="coin" size={26} />AI Cost</h1>
        <p>Code reads every event; an AI works only on attacks. So the bill grows with the number of attacks, not with the amount of data.</p>
      </header>
      <Stats items={[
        ['Today', money(data.today), `of ${money(data.limit)} allowed`, data.stopped ? 'bad' : 'good'],
        ['In all', money(l.dollars), `${num(l.tokens)} tokens in ${num(l.calls)} requests`],
        ['One case', money(c.dollars), c.count ? `${c.tracked ? '' : 'at most, '}mean of ${num(c.count)} cases, ${num(c.finished)} finished` : 'no case yet'],
        ['Settled without AI', num(data.settled.count), 'early attacks contained and proven in code', 'good'],
        ['Saved', saved == null ? '–' : pct(saved), saved == null ? 'shown after the first request with this version' : 'against the main model without a cache', saved ? 'good' : ''],
      ]} />
      {data.stopped && <p role="alert">{data.stopped}</p>}
      {l.upper_bound_calls > 0 && <p className="note">{num(l.upper_bound_calls)} older requests were recorded without noting what the cache served, so their cost is the most it can have been.</p>}
      <InUse data={data.in_use} />
      <Projection data={data.projection} size={size} setSize={setSize} />
      <section className="card">
        <div className="card-head"><h2><Icon name="orchestrate" />Which work needs which model</h2><small>{data.by_weight.map((w) => `${WEIGHT[w.weight][0]}: ${w.features}`).join(' · ')}</small></div>
        <div className="table-wrap"><table>
          <thead><tr><th>Work</th><th>Done by</th><th>Why that is enough</th><th>What keeps it safe</th></tr></thead>
          <tbody>{data.workloads.map((w) => <tr key={w.feature}><td>{w.feature}</td><td><Weight value={w.weight} /></td><td>{w.why}</td><td>{w.safe}</td></tr>)}</tbody>
        </table></div>
        {data.models.length > 0 && <p className="note">{data.models.map((m) => `${WEIGHT[m.weight][0]}: ${m.models[0]}${m.price ? ` ($${m.price.input} in, $${m.price.output} out for a million tokens)` : ''}`).join('. ')}. Prices of {data.prices_from}.</p>}
      </section>
      <div className="cols">
        <Spent title="By model" rows={l.models} />
        <Spent title="By agent" rows={l.agents} none="Agents are noted from this version on." />
        <Spent title="By piece of work" rows={l.purposes} />
        <Limit data={data} reload={reload} />
      </div>
    </>
  )
}

function Projection({ data: p, size, setSize }) {
  const put = (k) => (e) => setSize({ ...size, [k]: e.target.value })
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="data" />What a customer's data would cost</h2></div>
      <div className="controls">
        <label className="option">Data, in terabytes<input type="number" min="0.001" step="any" value={size.terabytes} onChange={put('terabytes')} /></label>
        <label className="option">Attacks in it<input type="number" min="0" value={size.attacks} onChange={put('attacks')} /></label>
      </div>
      <div className="table-wrap"><table>
        <thead><tr><th>Way of working</th><th>Tokens</th><th>Cost</th></tr></thead>
        <tbody>{p.ways.map((w) => <tr key={w.name}><td>{w.ours ? <b>{w.name}</b> : w.name}</td><td>{num(w.tokens)}</td><td>{w.ours ? <b className="good-ink">{money(w.dollars)}</b> : money(w.dollars)}</td></tr>)}</tbody>
      </table></div>
      <details><summary>The figures behind it</summary>
        <div className="table-wrap"><table>
          <thead><tr><th>Figure</th><th>Value</th><th>Known how</th><th>From</th></tr></thead>
          <tbody>{p.figures.map((f) => <tr key={f.name}><td>{f.name}</td><td>{f.unit === 'dollars' ? money(f.value) : `${num(f.value)} ${f.unit}`}</td>
            <td><span className={`chip ${f.basis === 'measured' ? 'good' : 'warn'}`}>{f.basis}</span></td><td>{f.from}</td></tr>)}</tbody>
        </table></div></details>
      <p className="note">Only input tokens are counted for the first two ways, so they would cost more. This is the AI's cost only: storage and servers are not in it.</p>
    </section>
  )
}

const Spent = ({ title, rows, none = 'Nothing spent yet.' }) => (
  <section className="card">
    <div className="card-head"><h2>{title}</h2></div>
    {rows.length ? (
      <div className="table-wrap"><table>
        <thead><tr><th>Name</th><th>Requests</th><th>Tokens</th><th>From cache</th><th>Cost</th></tr></thead>
        <tbody>{rows.slice(0, 12).map((r) => <tr key={r.name}><td>{r.name || 'not named'}</td><td>{num(r.calls)}</td><td>{num(r.prompt + r.completion)}</td><td>{r.read ? pct(100 * r.read / r.prompt) : '–'}</td>
          <td>{r.priced ? money(r.dollars) : 'price not known'}</td></tr>)}</tbody>
      </table></div>
    ) : <Empty>{none}</Empty>}
  </section>
)

function Limit({ data, reload }) {
  const [message, act] = useAct(reload)
  const [value, setValue] = useState('')
  return (
    <section className="card">
      <div className="card-head"><h2><Icon name="lock" />The daily limit</h2></div>
      <p>At this limit no further request is sent, even in a case under way: a person gets the case. Detection, blocking and patching go on, because they are code.</p>
      <div className="controls">
        <label className="option">Dollars a day<input type="number" min="0" step="1" value={value} placeholder={String(data.limit)} onChange={(e) => setValue(e.target.value)} /></label>
        <button className="primary" disabled={value === ''} onClick={() => act('cost/limit', { dollars: Number(value) }, undefined, (r) => `The limit is now $${r.limit} a day.`)}>Set</button>
      </div>
      {message && <p role="status">{message}</p>}
    </section>
  )
}
