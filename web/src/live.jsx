// Live Defense: the agents answer activity that a separate program sends to this application.
import { useState } from 'react'
import { Activity, AgentsHere, Alerts } from './attack.jsx'
import { Icon } from './icons.jsx'
import { AgentBuild, Assignments, AttackMap, PhaseStrip, Story } from './picture.jsx'
import { Controls, Gate, Result } from './running.jsx'
import { isActive, useRun } from './store.js'

const TONE = { Working: 'good', Attacked: 'bad', Isolated: 'warn', Rebuilding: 'warn' }
const ICON = { 'Network edge': 'protect', 'Sign-in page': 'agents', 'VPN sign-in': 'lock' }

const LANES = [['perimeter', 'Network edge', 'protect'], ['login_page', 'Sign-in page', 'agents'], ['vpn_login', 'VPN sign-in', 'lock'], ['internal_app', 'Internal application', 'server']]

/** What the picture shows: the latest hostile activity on each service in this attack. */
function lanesOf(incoming, now) {
  const hostile = incoming.filter((e) => e.kind !== 'normal_activity' && e.wave === now.waves.length)
  return LANES.map(([id, target, icon]) => {
    const last = hostile.findLast((e) => e.service === id)
    const state = now.states[id]
    const lane = { id, target, icon, shield: now.shields[id], tries: last?.what, count: last?.count, latest: last && last === hostile.at(-1) }
    if (!last) return { ...lane, way: 'none', status: state === 'Working' ? 'Working' : state }
    if (state !== 'Working') return { ...lane, way: 'through', status: { Attacked: 'Breached', Isolated: 'Isolated, standby in use', Rebuilding: 'Being rebuilt' }[state] }
    if (last.stopped === last.count) return { ...lane, way: 'stopped', status: 'Not reached' }
    if (['exploit_attempt', 'unknown'].includes(last.kind)) return { ...lane, way: 'repaired', status: 'Repaired and working' }
    return { ...lane, way: 'seen', status: lane.shield ? 'Attacker now blocked' : 'Being watched' }
  })
}

export function Live({ data, mode }) {
  const { live } = data
  const id = `live:${live.id}`
  const run = useRun(id)
  const [team, setTeam] = useState(live.options.team.default)
  const events = run?.events ?? []
  const now = events.findLast((e) => e.type === 'tick')
  const incoming = events.filter((e) => e.type === 'incoming')
  const active = isActive(run)
  const command = `python attacker_console.py.txt --url ${window.location.origin}/ingest`
  return (
    <>
      <header className="page-head">
        <h1>{live.title}</h1>
        <p>{live.problem}</p>
        <p className="note">The attack program sends made-up activity records, as a sensor would. It attacks nothing. The agents react to what arrives, and this application refuses what they block. {mode.live ? 'Live AI is on: the Orchestrator assigns the work, and the agents assess the attack, with your Azure models. Blocking stays in code, so it is instant.' : 'Live AI is off, so the agents use prepared sentences.'}</p>
      </header>
      <section className="card bar">
        <label className="option">{live.options.team.label}
          <select value={team} disabled={active} onChange={(e) => setTeam(e.target.value)}>
            {Object.entries(live.options.team.choices).map(([v, t]) => <option key={v} value={v}>{t}</option>)}
          </select>
        </label>
        <Controls kind="live" target={live.id} run={run} options={{ team }} mode={mode} label="Start defending" />
      </section>
      <Gate id={id} run={run} />
      {run && <Result run={run} />}
      {(!run || (active && now && !incoming.length)) && (
        <section className="card">
          <h3>How to attack</h3>
          <p>{run ? 'The agents are ready.' : 'First start defending and approve the response plan.'} Then open a second terminal in the project folder and run one of these:</p>
          <pre>{command}</pre>
          <p className="note">A menu where you choose each attack.</p>
          <pre>{command} --auto</pre>
          <p className="note">The whole attack in order, by itself. Run it twice to see the defense hold.</p>
        </section>
      )}
      {now && <AttackMap lanes={lanesOf(incoming, now)} active={active} events={events} />}
      {run && <PhaseStrip phases={data.phases} events={events} active={active} />}
      <Story events={events} />
      <Assignments events={events} live={events.some((e) => e.job)} />
      <AgentBuild events={events} />
      {now && (
        <dl className="facts">
          <div><dt>Hostile records</dt><dd>{now.hostile}</dd></div>
          <div><dt>Stopped</dt><dd>{now.stopped}</dd></div>
          <div><dt>Systems reached</dt><dd className={now.affected > now.repaired ? 'bad' : ''}>{now.affected}</dd></div>
          <div><dt>Systems repaired</dt><dd>{now.repaired}</dd></div>
          <div><dt>Normal activity let through</dt><dd>{now.normal}</dd></div>
        </dl>
      )}
      {run && (
        <div className="split">
          <div className="stack">
            <section className="card">
              <h3>Incoming activity</h3>
              {!incoming.length ? <p className="note">Nothing yet.</p> : (
                <div className="table-wrap incoming" tabIndex={0} role="region" aria-label="Incoming activity">
                  <table>
                    <thead><tr><th>Time</th><th>What</th><th>Result</th></tr></thead>
                    <tbody>
                      {[...incoming].reverse().slice(0, 100).map((e, i) => (
                        <tr key={incoming.length - i}>
                          <td className="short">{e.time}</td>
                          <td>{e.what}{e.count > 1 && ` (${e.count})`}<small className="where">{e.source} to {e.target}</small></td>
                          <td><span className={`state ${e.stopped ? 'good' : e.what === 'Normal activity' ? '' : 'warn'}`}>{e.stopped === e.count ? 'Stopped' : e.stopped ? `${e.stopped} stopped` : 'Let through'}</span>{e.by && <small className="where">{e.by}</small>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
            {now && (
              <section className="card">
                <h3>Services</h3>
                <ul className="systems">{Object.entries(now.services).map(([name, state]) => <li key={name}><Icon name={ICON[name] ?? 'server'} />{name}<span className={`state ${TONE[state]}`}>{state}</span></li>)}</ul>
                <h3>Defenses in place</h3>
                {now.guards.length ? <ul className="systems">{now.guards.map((g) => <li key={g}><Icon name="check" />{g}</li>)}</ul> : <p className="note">None yet. The agents add them when they see a reason.</p>}
              </section>
            )}
            {now?.waves.length > 0 && (
              <section className="card">
                <h3>Holding up over time</h3>
                <table>
                  <thead><tr><th>Attack</th><th>Hostile</th><th>Stopped</th><th>Reached</th></tr></thead>
                  <tbody>{now.waves.map((w, i) => <tr key={i}><td>{i + 1}</td><td>{w.hostile}</td><td>{Math.round((100 * w.stopped) / w.hostile)}%</td><td>{w.affected}</td></tr>)}</tbody>
                </table>
                <p className="note">A new attack starts after 15 quiet seconds.</p>
              </section>
            )}
          </div>
          <div className="stack">
            <Activity events={events} active={active} />
            <AgentsHere events={events} active={active} />
          </div>
          <div className="stack"><Alerts events={events} phone={mode.phone} /></div>
        </div>
      )}
    </>
  )
}
