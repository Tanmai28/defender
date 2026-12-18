import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Learning, Restart } from './after.jsx'
import { Agents } from './agents.jsx'
import { Applications } from './applications.jsx'
import { Assets } from './assets.jsx'
import { Cases } from './cases.jsx'
import { Command } from './command.jsx'
import { Cost } from './cost.jsx'
import { Detection } from './detection.jsx'
import { Entities } from './entities.jsx'
import { Evaluation } from './evaluation.jsx'
import { Icon } from './icons.jsx'
import { Pipeline } from './pipeline.jsx'
import { ThreatStrip, usePulse } from './pulse.jsx'
import { Readiness } from './readiness.jsx'
import { Resilience } from './resilience.jsx'
import { Response } from './response.jsx'
import { Settings } from './settings.jsx'
import { Signals } from './signals.jsx'
import { Simulation } from './simulation.jsx'
import { api } from './store.js'
import { Telemetry } from './telemetry.jsx'
import { Trajectory } from './trajectory.jsx'
import './styles.css'

function useRoute() {
  const read = () => window.location.hash.replace(/^#\/?/, '').split('/').map((part) => { try { return decodeURIComponent(part) } catch { return part } })
  const [route, setRoute] = useState(read)
  useEffect(() => {
    const change = () => setRoute(read())
    window.addEventListener('hashchange', change)
    return () => window.removeEventListener('hashchange', change)
  }, [])
  return route
}

function Phone({ on, setOn }) {
  const dialog = useRef(null)
  const [topic, setTopic] = useState('')
  const [saved, setSaved] = useState(null)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const attempt = async (work) => {
    setBusy(true)
    try { await work() } catch (e) { setMessage(e.message) }
    setBusy(false)
  }
  const save = () => attempt(async () => {
    const result = await api('phone', { topic: topic.trim() })
    setSaved(result)
    setTopic(result.topic)
    setMessage('')
    setOn(true)
  })
  const test = () => attempt(async () => {
    setMessage('Sending...')
    await api('phone/test', {})
    setMessage('Sent. It should appear on the phone within a few seconds.')
  })
  return (
    <>
      <button className="theme" onClick={() => dialog.current.showModal()}><Icon name="bell" size={16} />Phone alerts: {on ? 'set up' : 'not set up'}</button>
      <dialog ref={dialog}>
        <h2>Send case messages to a phone</h2>
        <p>Messages go through the ntfy app. They say that a case needs a person and how serious it is, and never name systems, accounts or people.</p>
        <label className="field">Topic name<input value={topic} autoComplete="off" spellCheck="false" placeholder="Leave empty to use the saved topic or a new one" onChange={(e) => { setTopic(e.target.value); setSaved(null) }} /></label>
        {!saved ? <button className="primary" disabled={busy} onClick={save}>Save</button> : (
          <>
            <p>In the ntfy app, subscribe to <code>{saved.topic}</code>{saved.server !== 'https://ntfy.sh' && <> on {saved.server}</>}. Anyone who knows this name can read the messages, so keep it private.</p>
            <button className="quiet" disabled={busy} onClick={test}>Send a test message</button>
          </>
        )}
        {message && <p role="status">{message}</p>}
        <button className="link" onClick={() => dialog.current.close()}>Close</button>
      </dialog>
    </>
  )
}

const PAGES = [
  ['', 'command', 'Command Center'],
  ['simulation', 'attack', 'Defense Simulation'],
  'Attack',
  ['trajectory', 'route', 'Attack Trajectory'],
  ['signals', 'funnel', 'Signals'],
  ['entities', 'user', 'Users and Entities'],
  'Defense',
  ['applications', 'window', 'Applications'],
  ['assets', 'server', 'Assets'],
  ['readiness', 'predict', 'Readiness'],
  ['response', 'protect', 'Response'],
  ['cases', 'heal', 'Cases'],
  ['agents', 'agents', 'Agents'],
  'After an attack',
  ['learning', 'clock', 'What We Learned'],
  ['restart', 'power', 'Restart'],
  'Assurance',
  ['resilience', 'resilience', 'Business Resilience'],
  ['evaluation', 'score', 'Evaluation'],
  ['cost', 'coin', 'AI Cost'],
  'Engineering',
  ['pipeline', 'data', 'Data Pipeline'],
  ['detection', 'detect', 'Detection'],
  ['telemetry', 'monitor', 'Observability'],
  'Setup',
  ['settings', 'plug', 'Settings'],
]

function App() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [theme, setTheme] = useState(() => localStorage.getItem('look') ?? 'dark') // the operations-room look first
  const [page, first] = useRoute()
  const pulse = usePulse()
  useEffect(() => { api('overview').then(setData, (e) => setError(e.message)) }, [page])
  useEffect(() => { window.scrollTo(0, 0) }, [page])
  useEffect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem('look', theme) }, [theme])
  if (!data) return <main className="alone" role="status">{error || 'Loading...'}</main>

  const badge = { response: pulse?.waiting, entities: pulse?.checks_waiting, signals: pulse?.verdicts?.unsure }
  const ai = data.ai
  return (
    <div className="app">
      <aside className="sidebar">
        <a className="brand" href="#/">
          <span className="mark" aria-hidden="true"><Icon name="protect" size={22} /></span>
          <span><b>Agentic SOC</b><small>Live defense</small></span>
        </a>
        <nav aria-label="Main">
          {PAGES.map((p) => (typeof p === 'string' ? <small key={p}>{p}</small> : (
            <a key={p[0]} href={`#/${p[0]}`} aria-current={(page || '') === p[0] ? 'page' : undefined}>
              <Icon name={p[1]} />{p[2]}{badge[p[0]] > 0 && <em className="badge">{badge[p[0]]}</em>}
            </a>
          )))}
        </nav>
        <div className="settings">
          <div className="ai-state">
            <small>AI models</small>
            {ai.agents.length
              ? <><b>{ai.agents[0].split('/').at(-1)}</b><small>{ai.host} · {ai.agents.length} for the agents, {ai.reviewer.length} for review</small></>
              : <><b className="warn-ink">Not set up</b><small>Put the provider's address, key and models in .env</small></>}
          </div>
          <Phone on={data.phone} setOn={(phone) => setData({ ...data, phone })} />
          <button className="theme" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}><Icon name="theme" size={16} />{theme === 'light' ? 'Dark' : 'Light'} theme</button>
          <small>{data.real_only ? 'Real applications only: no practice customers and no practice attackers.' : 'Every figure here comes from real traffic through the gateway on port 8100. The customers and the attackers with addresses from 127.66 are for practice.'} Only the Defense Simulation page is scripted, and it says so.</small>
        </div>
      </aside>
      <main key={page || 'home'}>
        {page !== 'simulation' && <ThreatStrip />}
        {page === 'simulation' ? <Simulation auto={first === 'auto'} />
          : page === 'trajectory' ? <Trajectory campaign={first} />
          : page === 'signals' ? <Signals />
          : page === 'entities' ? <Entities />
          : page === 'applications' ? <Applications picked={first} />
          : page === 'pipeline' ? <Pipeline />
          : page === 'cost' ? <Cost />
          : page === 'assets' ? <Assets asset={first} />
          : page === 'readiness' ? <Readiness />
          : page === 'response' ? <Response />
          : page === 'cases' ? <Cases runId={first} />
          : page === 'agents' ? <Agents runId={first} />
          : page === 'resilience' ? <Resilience />
          : page === 'learning' ? <Learning />
          : page === 'restart' ? <Restart />
          : page === 'evaluation' ? <Evaluation />
          : page === 'detection' ? <Detection />
          : page === 'telemetry' ? <Telemetry />
          : page === 'settings' ? <Settings />
          : <Command data={data} />}
      </main>
    </div>
  )
}

createRoot(document.getElementById('root')).render(<App />)
