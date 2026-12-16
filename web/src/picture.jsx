// The attack as a picture, and in plain words: what it is, how it was noticed, what was done, and where it is recorded.
import { Icon } from './icons.jsx'

const ROW = 78
const TOP = 34
const COLOR = { none: 'var(--edge)', stopped: 'var(--good)', seen: 'var(--warn)', through: 'var(--bad)', repaired: 'var(--good)' }

/** Each lane: { id, tries, count, way, shield, target, status, icon }. `way` is none, stopped, seen, through or repaired. */
export function AttackMap({ lanes, active, events }) {
  const over = events.findLastIndex((e) => e.type === 'notify' && e.title === 'All clear') > events.findLastIndex((e) => e.type === 'incident')
  const height = TOP + lanes.length * ROW + 6
  const middle = TOP + (lanes.length * ROW) / 2
  const words = lanes.filter((l) => l.way !== 'none').map((l) => `${l.tries} on ${l.target}: ${l.status}.`).join(' ')
  return (
    <section className="card">
      <header className="card-head"><h3>The attack, as it happens</h3>
        <div className="legend"><span><i style={{ background: 'var(--bad)' }} />Got through</span><span><i style={{ background: 'var(--warn)' }} />Seen by the agents</span><span><i style={{ background: 'var(--good)' }} />Stopped or repaired</span></div>
      </header>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Picture of the attack">
        <svg className="map" viewBox={`0 0 1000 ${height}`} role="img" aria-label={words || 'No attack yet'}>
          <text x="75" y="16" textAnchor="middle" className="head">Attacker</text><text x="320" y="16" textAnchor="middle" className="head">What it tries</text>
          <text x="550" y="16" textAnchor="middle" className="head">Defense</text><text x="872" y="16" textAnchor="middle" className="head">What it wants to reach</text>
          <rect x="10" y={middle - 44} width="130" height="88" rx="6" className={`box ${words && !over ? 'hostile' : ''}`} />
          <g transform={`translate(63 ${middle - 32})`} className="sign"><Icon name="attack" size={24} /></g>
          <text x="75" y={middle + 16} textAnchor="middle" className="strong">{!words ? 'Nobody yet' : over ? 'Attack stopped' : 'Attack under way'}</text>
          {lanes.map((l, i) => {
            const y = TOP + i * ROW + ROW / 2
            const color = COLOR[l.way]
            const passes = ['seen', 'through', 'repaired'].includes(l.way)
            const moving = active && !over && l.latest ? 'moving' : ''
            return (
              <g key={l.id}>
                <path d={`M140 ${middle} C 190 ${middle}, 180 ${y}, 232 ${y} H 448`} stroke={color} className={`way ${l.way} ${moving}`} />
                {l.way !== 'none' && <text x="320" y={y - 9} textAnchor="middle" className="strong">{l.tries}{l.count > 1 && ` (${l.count})`}</text>}
                {l.way === 'none' && <text x="320" y={y - 9} textAnchor="middle">Not tried yet</text>}
                <rect x="460" y={y - 24} width="180" height="48" rx="6" className={`box ${l.shield ? 'shield' : 'open'}`} />
                <text x="550" y={y + 5} textAnchor="middle" className={l.shield ? 'strong' : ''}>{l.shield || 'No defense yet'}</text>
                {l.way === 'stopped' && <g transform={`translate(438 ${y - 10})`} style={{ color }}><circle cx="10" cy="10" r="11" fill="var(--card)" stroke={color} strokeWidth="2" /><g transform="translate(3 3)"><Icon name="cross" size={14} /></g></g>}
                {passes ? <><path d={`M640 ${y} H 756`} stroke={color} className={`way ${l.way} ${moving}`} /><path d={`M750 ${y - 6} l10 6 l-10 6 z`} fill={color} /></>
                  : <path d={`M640 ${y} H 758`} stroke="var(--edge)" className="way none" />}
                <rect x="764" y={y - 29} width="226" height="58" rx="6" className={`box ${l.way === 'through' ? 'hostile' : ''}`} />
                <g transform={`translate(778 ${y - 11})`} className="sign"><Icon name={l.icon} size={22} /></g>
                <text x="812" y={y - 5} className="strong">{l.target}</text>
                <text x="812" y={y + 15} style={{ fill: l.way === 'none' ? undefined : color }}>{l.status}</text>
              </g>
            )
          })}
        </svg>
      </div>
    </section>
  )
}

/** Which phase of the lifecycle the agents are in. */
export function PhaseStrip({ phases, events, active }) {
  const steps = events.filter((e) => e.type === 'step' && !['factory', 'orchestrate'].includes(e.phase))
  return (
    <ol className="stages" aria-label="Phases of the lifecycle">
      {phases.map((p) => {
        const count = steps.filter((e) => e.phase === p.id).length
        return <li key={p.id} className={active && steps.at(-1)?.phase === p.id ? 'active' : count ? 'done' : ''}><Icon name={p.id} />{p.title}{count > 0 && <small>{count}</small>}</li>
      })}
    </ol>
  )
}

export function StoryTable({ story }) {
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="The attack in plain words">
      <table className="story">
        <thead><tr><th>Type of attack</th><th>How we noticed it</th><th>What we did</th><th>Result</th></tr></thead>
        <tbody>
          {story.map((s) => (
            <tr key={s.id}>
              <td><b>{s.attack}</b><small className="where">{s.what}</small>{s.code && <a className="text-link" href={`https://attack.mitre.org/techniques/${s.code.replace('.', '/')}/`} target="_blank" rel="noreferrer">MITRE {s.code}</a>}</td>
              <td>{s.noticed}</td><td>{s.did}</td><td className={`outcome-${s.tone}`}>{s.result}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Story({ events }) {
  const from = events.findLastIndex((e) => e.type === 'incident')
  if (from < 0) return null
  const incident = events[from]
  const story = [...new Map(events.slice(from).filter((e) => e.type === 'explain').map((e) => [e.id, e])).values()]
  return (
    <section className="card">
      <header className="card-head"><h3>The attack in plain words</h3><a className="text-link recorded" href={`#/records/${incident.id}`}><Icon name="manage" size={16} />Recorded as {incident.id}</a></header>
      {story.length ? <StoryTable story={story} /> : <p className="note">The agents are working out what this is.</p>}
    </section>
  )
}

/** Who the Orchestrator gave the work to, and what came back. */
export function Assignments({ events, live }) {
  const given = events.filter((e) => e.phase === 'orchestrate').slice(-5).reverse()
  if (!given.length) return null
  return (
    <section className="card">
      <header className="card-head"><h3><Icon name="orchestrate" />The Orchestrator assigns the work</h3><small>{live ? 'Decided by AI' : 'Live AI is off: the usual agent gets the work'}</small></header>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Work given by the Orchestrator">
        <table className="story">
          <thead><tr><th>Main agent</th><th>Its task</th>{live && <><th>Sub-agent it chose</th><th>What it found</th></>}</tr></thead>
          <tbody>
            {given.map((g, i) => {
              const back = g.job && events.find((e) => e.job === g.job && e !== g)
              return <tr key={given.length - i}><td><b>{g.to}</b></td><td>{g.task}{live && <small className="where">{g.reason}</small>}</td>{live && <><td>{back ? back.sub_agent : 'Working on it'}</td><td>{back && back.text}</td></>}</tr>
            })}
          </tbody>
        </table>
      </div>
    </section>
  )
}

/** Agents creating an agent, step by step. Shows the latest one. */
export function AgentBuild({ events }) {
  const from = events.findLastIndex((e) => e.type === 'building')
  if (from < 0) return null
  const mine = events.slice(from)
  const made = mine.find((e) => e.type === 'created')
  const question = mine.find((e) => e.type === 'approval' && e.title.startsWith('Add '))
  const answer = question && mine.find((e) => e.type === 'answer' && e.id === question.id)
  const by = (agent) => mine.filter((e) => e.type === 'step' && e.phase === 'factory' && e.agent === agent)
  const drafts = by('Builder').filter((e) => e.tone === 'bad').length
  const ended = mine.some((e) => e.type === 'note' && e.text.startsWith('No agent was created'))
  const at = made ? 5 : answer ? (answer.yes ? 4 : 3) : question ? 3 : by('Builder').some((e) => e.tone !== 'bad') ? 2 : by('Architect').some((e) => e.tone !== 'bad') ? 1 : 0
  const refused = answer && !answer.yes
  const parts = [
    ['Architect', 'Designs the agent'],
    ['Builder', drafts ? `Writes it. The checks sent back ${drafts} ${drafts === 1 ? 'draft' : 'drafts'}` : 'Writes it, within policy limits'],
    ['Reviewer', 'Judges it independently'],
    ['You', refused ? 'You said no' : answer ? 'You approved it' : 'Decide whether it joins'],
    [made ? made.agent : 'New agent', made ? 'On the team and at work' : 'Joins the team'],
  ]
  return (
    <section className="card build">
      <header className="card-head"><h3><Icon name="factory" />Agents creating an agent</h3><small>Asked for by {mine[0].requested_by}</small></header>
      <p><b>The gap:</b> {mine[0].need}</p>
      <ol>
        {parts.map(([who, what], i) => {
          const state = i < at || made ? 'done' : i === at && !refused && !ended ? 'active' : ''
          return <li key={i} className={state}><b>{state === 'done' && <Icon name="check" size={16} />}{who}</b><small>{what}</small></li>
        })}
      </ol>
      {made && <div className="made"><p><b>{made.agent}</b> {made.mission}</p><p className="note">Its sub-agents: {made.sub_agents.join(', ')}. It can only read, never change a system.</p></div>}
    </section>
  )
}
