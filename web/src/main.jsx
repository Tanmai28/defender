import { useEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Attack } from './attack.jsx'
import { Icon } from './icons.jsx'
import { Live } from './live.jsx'
import { Case, Data, Home, Phase } from './pages.jsx'
import { Records } from './records.jsx'
import { Agents } from './repository.jsx'
import { api } from './store.js'
import { Telemetry } from './telemetry.jsx'
import { Detection } from './detection.jsx'
import { Response } from './response.jsx'
import { Cases } from './cases.jsx'
import { ThreatStrip } from './pulse.jsx'
import './styles.css'

function useRoute() {
  const read = () => window.location.hash.replace(/^#\/?/, '').split('/')
  const [route, setRoute] = useState(read)
  useEffect(() => {
    const change = () => setRoute(read())
    window.addEventListener('hashchange', change)
    return () => window.removeEventListener('hashchange', change)
  }, [])
  return route
}

function LiveSwitch({ models, live, setLive }) {
  const dialog = useRef(null)
  return (
    <div className="mode">
      <label><input type="checkbox" role="switch" checked={live} disabled={!models.length} onChange={() => (live ? setLive(false) : dialog.current.showModal())} />Live AI</label>
      <small>{live ? `On: ${models[0]}, billed` : models.length ? 'Off: no AI cost' : 'Off: no gateway key or Azure sign-in found'}</small>
      <dialog ref={dialog}>
        <h2>Turn on live AI?</h2>
        <p>Runs will send data to these models, best first: {models.join(', ')}. Each call is billed by its provider.</p>
        <p>A use case makes one AI request, to explain its result. Creating an agent makes four or more. Live Defense makes up to 40, plus those for a new agent. A full case can make over 100.</p>
        <div className="controls">
          <button className="primary" onClick={() => { setLive(true); dialog.current.close() }}>Turn on</button>
          <button className="quiet" onClick={() => dialog.current.close()}>Keep it off</button>
        </div>
      </dialog>
    </div>
  )
}

function PhoneSwitch({ phone, setPhone }) {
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
  })
  const test = () => attempt(async () => {
    setMessage('Sending...')
    await api('phone/test', {})
    setMessage('Sent. It should appear on your phone within a few seconds.')
  })
  return (
    <div className="mode">
      <label><input type="checkbox" role="switch" checked={phone} onChange={() => (phone ? setPhone(false) : dialog.current.showModal())} />Phone alerts</label>
      <small>{phone ? 'On: sent through ntfy' : 'Off: shown on screen only'}</small>
      <dialog ref={dialog}>
        <h2>Send alerts to your phone</h2>
        <p>Alerts go through the ntfy app. They say what is happening and how serious it is, but never name systems or people.</p>
        <label className="field">Topic name<input value={topic} autoComplete="off" spellCheck="false" placeholder="Leave empty to use your saved topic or a new one" onChange={(e) => { setTopic(e.target.value); setSaved(null) }} /></label>
        {!saved ? <button className="primary" disabled={busy} onClick={save}>Continue</button> : (
          <>
            <p>In the ntfy app, subscribe to <code>{saved.topic}</code>{saved.server !== 'https://ntfy.sh' && <> on {saved.server}</>}. Anyone who knows this name can read the alerts, so keep it private.</p>
            <div className="controls">
              <button className="quiet" disabled={busy} onClick={test}>Send a test message</button>
              <button className="primary" onClick={() => { setPhone(true); dialog.current.close() }}>Turn on phone alerts</button>
            </div>
          </>
        )}
        {message && <p role="status">{message}</p>}
        <button className="link" onClick={() => dialog.current.close()}>Close</button>
      </dialog>
    </div>
  )
}

function App() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [liveOn, setLive] = useState(() => localStorage.getItem('live') !== 'off') // on, unless the person turned it off
  const [phoneOn, setPhone] = useState(() => localStorage.getItem('phone') !== 'off') // on, unless the person turned it off
  const [theme, setTheme] = useState(() => localStorage.getItem('look') ?? 'dark') // the operations-room look first
  const [page, first, second] = useRoute()
  useEffect(() => { api('overview').then(setData, (e) => setError(e.message)) }, [page])
  useEffect(() => { window.scrollTo(0, 0) }, [page, first])
  useEffect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem('look', theme) }, [theme])
  useEffect(() => { localStorage.setItem('phone', phoneOn ? 'on' : 'off') }, [phoneOn])
  useEffect(() => { localStorage.setItem('live', liveOn ? 'on' : 'off') }, [liveOn])
  if (!data) return <main className="alone" role="status">{error || 'Loading...'}</main>

  const phone = phoneOn && data.phone
  const live = liveOn && data.live_models.length > 0
  const turnPhone = (on) => { setPhone(on); if (on) setData({ ...data, phone: true }) }
  const mode = { live, phone }
  const phase = page === 'phase' && data.phases.find((p) => p.id === first)
  const link = (href, icon, title, current) => <a href={href} aria-current={current ? 'page' : undefined}><Icon name={icon} />{title}</a>
  return (
    <div className="app">
      <aside className="sidebar">
        <a className="brand" href="#/">
          <span className="mark" aria-hidden="true"><Icon name="protect" size={22} /></span>
          <span><b>Agentic SOC</b><small>Cyber defense center</small></span>
        </a>
        <nav aria-label="Main">
          {link('#/', 'home', 'Overview', !page)}
          <small>Real SOC</small>
          {link('#/telemetry', 'monitor', 'Telemetry', page === 'telemetry')}
          {link('#/detection', 'detect', 'Detection', page === 'detection')}
          {link('#/response', 'protect', 'Response', page === 'response')}
          {link('#/cases', 'heal', 'Cases', page === 'cases')}
          {link('#/agents', 'agents', 'Agent Repository', page === 'agents')}
          {link('#/records', 'manage', 'Incident Records', page === 'records')}
          <small>Simulations</small>
          {link('#/live', 'monitor', 'Live Defense', page === 'live')}
          {link('#/attack', 'attack', 'AI Agent Attack', page === 'attack')}
          {link('#/case/ALERT-1001', 'case', 'Full Case', page === 'case')}
          {link('#/data', 'data', 'Synthetic Data', page === 'data')}
          <small>Simulated use cases by phase</small>
          {data.phases.map((p) => <span key={p.id} className="slot">{link(`#/phase/${p.id}`, p.id, p.title, phase === p)}</span>)}
        </nav>
        <div className="settings">
          <PhoneSwitch phone={phone} setPhone={turnPhone} />
          <LiveSwitch models={data.live_models} live={live} setLive={setLive} />
          <button className="theme" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}><Icon name="theme" size={16} />{theme === 'light' ? 'Dark' : 'Light'} theme</button>
          <small>Simulations use synthetic data. The company infrastructure on ports 8100 to 8110 is real and runs on this computer.</small>
        </div>
      </aside>
      <main key={page || 'home'}>
        <ThreatStrip />
        {phase ? <Phase data={data} phase={phase} useCase={second} mode={mode} />
          : page === 'live' ? <Live data={data} mode={mode} /> : page === 'attack' ? <Attack data={data} mode={mode} />
            : page === 'case' ? <Case key={first} data={data} alert={data.alerts.find((a) => a.id === first) ?? data.alerts[0]} mode={mode} />
              : page === 'records' ? <Records id={first} /> : page === 'agents' ? <Agents data={data} mode={mode} />
                : page === 'telemetry' ? <Telemetry />
                : page === 'detection' ? <Detection />
                : page === 'response' ? <Response />
                : page === 'cases' ? <Cases runId={first} />
                : page === 'data' ? <Data data={data} /> : <Home data={data} />}
      </main>
    </div>
  )
}

createRoot(document.getElementById('root')).render(<App />)
