import { useEffect, useMemo, useRef, useState } from 'react'
import { Icon } from './icons.jsx'
import { Stats, num } from './ui.jsx'

// The one page of this application that is scripted, and it says so on the page. A scenario of 320 attacker agents plays in
// 110 seconds, in the browser only: nothing is read from the SOC's API and nothing is sent anywhere. Every step is one this
// SOC has, and the scenario keeps the SOC's own limits: 40 automatic changes in ten minutes, a shield that holds 30 senders
// and only in a mode a person chose, a lock that needs a critical alert, the lesser step after a deadline, 15 minutes to recover.

const END = 110         // seconds the scenario plays
const AGENTS = 320
const LIMIT = 40        // automatic changes in ten minutes (MAX_AUTOMATIC in soc_app/response.py)
const ALLOWED = 900     // the recovery clock, in seconds (recover_within_minutes in the response plan)

// The scenario's own clock: seconds since the first suspicious event, at each second played. It runs faster than the page.
const CLOCK = [[0, -600], [12, 0], [27, 90], [41, 210], [58, 360], [73, 540], [82, 775], [88, 800], [92, 800], [110, 1800]]

const PHASES = [
  { key: 'preempt', name: 'Preempt', from: 0, to: 12, when: 'before the attack',
    head: 'Before anyone attacks, the SOC closes what an attacker would use.',
    text: 'The self-scan runs every 30 seconds. It closes open weak points through the plan a person approved, proves each fix, and quarantines secrets left in served files.' },
  { key: 'identify', name: 'Identify', from: 12, to: 27, when: 'first alert in 0.4 s',
    head: '320 attacker agents start. The first alert comes 0.4 seconds after their first request.',
    text: 'Rules in code read every event. The Verifier rates each alert real or false alarm, and the operations correlator joins hundreds of addresses into three operations.' },
  { key: 'predict', name: 'Predict', from: 27, to: 41, when: 'the next step',
    head: 'The attack graph says what they will try next, and the SOC is there first.',
    text: 'Each prediction carries a chance and is checked against what then happens. Machines are slowed, and paths only the attackers asked for become decoys.' },
  { key: 'contain', name: 'Contain', from: 41, to: 58, when: 'lock, cover, hold',
    head: 'The attack lands. Each part of it is stopped where that costs customers the least.',
    text: 'A stolen account is locked, a reopened weak point is covered at the gateway for everyone, and the shield holds the loudest senders. Customers keep being served.' },
  { key: 'remediate', name: 'Remediate', from: 58, to: 73, when: 'repair, then proof',
    head: 'Every repair is made on the real systems, then proven by a check.',
    text: 'Quarantine, rebuild from the approved copy, close the weak point, a new password. The virtual patch is lifted only once the real fix is proven.' },
  { key: 'recover', name: 'Recover', from: 73, to: 92, when: 'within 15 minutes',
    head: 'Recovered means contained, every repair proven, nothing left isolated or locked.',
    text: 'The playbook blocks the remaining addresses until the change limit stops it, and the person on duty decides the rest. What nobody answers in time gets the lesser step.' },
  { key: 'learn', name: 'Prove and learn', from: 92, to: END, when: 'record, score, improve',
    head: 'Afterwards the record proves what happened, and the SOC improves itself.',
    text: 'Actions and events are hash-chained. The round is scored against the attackers\u2019 own log. The Supervisor finds what was missed, and a rule and an agent are written for it.' },
]

// What happens, at the second played. `auto` is how many automatic changes the step makes, `person` how many decisions of a person.
const FEED = [
  [0.8, 'Plan', 'warn', 'A person approved the response plan. Inside it the SOC acts by itself; outside it, it asks.', 0, 1],
  [2.5, 'Patching', '', 'Self-scan, every 30 s: 6 weak points are open on the Portal.'],
  [4.5, 'Patching', 'good', 'All 6 closed through the plan, each fix proven by a real check.', 6],
  [6.5, 'Patching', '', 'A secret left in a served file is quarantined. The project\u2019s own files hold no keys.', 1],
  [8.5, 'Assets', '', 'Asset sweep: every port, account and sensor is known. 6 of 6 sensors report.'],
  [10.3, 'Decoys', '', 'Decoy ports and a decoy login are set. 20 customers are being served.'],

  [12.2, 'Attackers', 'bad', '320 attacker agents start. Wave 1: headless browsers crawl the Portal on a timer.'],
  [14, 'Shield', '', 'The gateway\u2019s shield recognizes attack requests at first sight (DET-109).'],
  [15.8, 'Detection', '', 'First alert 0.4 s after the first event: headless browsers (DET-114), timed waves (DET-112).'],
  [18, 'Decoys', '', 'A decoy port is touched. No customer ever does that.'],
  [20, 'Verifier', '', 'Verdicts in code, no AI: 41 alerts real, 6 set aside as false alarms, with reasons.'],
  [22.3, 'Operations', '', '320 addresses, 3 shared client fingerprints, the same targets: 3 operations (DET-110).'],
  [24.3, 'Recovery', '', 'A 15-minute recovery clock runs for every attack, from its first suspicious event.'],
  [25.8, 'Agents', '', 'The agent team opens a case on the critical operation: Identify, Monitor, Detect, in order.'],

  [27.5, 'Prediction', '', 'Attack graph: they are looking around. Most likely next: guess or spray passwords (72%).'],
  [29.3, 'Response', '', '8 machine-paced clients are slowed at once: a speed limit slows a machine, not a person.', 8],
  [31.2, 'Response', '', '3 paths only the attackers asked for become decoys: their own wordlist is now a tripwire.', 3],
  [33.5, 'Attackers', 'bad', 'Wave 2: a password spray, spread thin over 212 addresses to stay under every threshold.'],
  [35.5, 'Behavior', '', 'Seen anyway: one account failed from many addresses (DET-111), a slow spray (DET-105). Lockout holds.'],
  [36.8, 'Response', 'warn', 'A lock for the account they aim at is asked of a person: the plan locks by itself only when critical.'],
  [39, 'Prediction', 'good', 'The prediction was right. Next: sign in with a leaked password (64%).'],

  [41.2, 'Attackers', 'bad', 'Wave 3: all 320 at once. One leaked password is valid. A new Portal release reopens the upload check.'],
  [43, 'Behavior', '', 'A stranger signs in with a valid password (DET-108), the second step relayed from elsewhere (DET-113).'],
  [44.8, 'Response', '', 'Forced re-check: sessions ended. The owner answers "not me": the account is locked.', 1],
  [46.6, 'Detection', '', 'As predicted, a script is uploaded through the reopened weak point (DET-010). Nothing uploaded is ever run.'],
  [48.2, 'Response', '', 'Virtual patch at the gateway in 2 s: that upload is now refused for everyone.', 1],
  [50, 'Person', 'warn', 'The person on duty turns the shield to stop mode: it holds the 30 loudest senders, never a customer.', 0, 1],
  [52, 'Flood guard', '', 'Alert flood, 96 a minute (DET-106): only critical attacks get an AI case.'],
  [54, 'Prediction', '', 'Next: call the Records API with the service password (55%). The way in is already closed.'],
  [56, 'Resilience', 'good', 'Customers through all of it: 99.6% of their requests served, none of them blocked.'],

  [58.3, 'Response', '', 'The uploaded script goes to quarantine, kept as evidence.', 1],
  [60.3, 'Response', '', 'The Portal\u2019s files are put back as the approved copy has them. The weak point is closed for real.', 2],
  [62.5, 'Response', 'good', 'Repair checks on the real systems pass: upload refused, files match. The virtual patch is lifted.', 1],
  [64.8, 'Response', '', 'The taken-over account gets a new password and goes back to its owner.', 1],
  [67, 'Agents', '', 'The case moves through Protect and Self-heal. No agent both repairs a system and verifies the repair.'],
  [69.5, 'Records', 'good', 'Customer records read by an attacker: 0. None of them reached the Records API.'],

  [73.3, 'Recovery', '', 'Not recovered yet: attacker addresses can still reach the gateway. The playbook blocks them one by one.'],
  [75.5, 'Response', 'warn', '22 addresses blocked. That makes 40 automatic changes in 10 minutes: the limit. The SOC stops and asks.', 22],
  [78.5, 'Person', 'warn', 'The person on duty blocks the 3 client fingerprints the operations share: 3 decisions, 320 agents shut out.', 0, 3],
  [82, 'Fallback', '', 'The lock asked 10 minutes ago got no answer: the lesser step the plan allows is taken, a re-check.', 1],
  [84.5, 'Recovery', '', 'Check: contained, every repair proven, nothing left isolated or locked.'],
  [88, 'Recovery', 'good', 'Recovered in 13 min 20 s of the 15 allowed. Every clock is met.'],
  [90, 'Agents', '', 'The case closes in Manage: a confirmed incident closes only when every repair check passes.'],

  [92.5, 'Audit', '', 'Every action and every person\u2019s word is in a hash-chained audit trail. The chain is intact.'],
  [95, 'Evidence', '', 'The events themselves are sealed as evidence in a hash chain and kept for 30 days.'],
  [97.5, 'Evaluation', 'good', 'The round is scored against the attackers\u2019 own log, only after it ended: 97% of their actions caught.'],
  [100, 'Supervisor', '', 'The Supervisor finds the other 3% in code: a technique no rule caught. It asks for the gap to be filled.'],
  [102.5, 'Factory', '', 'The Rule Author writes a rule, the factory an agent. A person approves; the rule runs in shadow first.'],
  [105, 'Model', '', 'The false-alarm model learns from people\u2019s verdicts, and is used only while its precision is at least 0.9.'],
  [107.5, 'Recovery', 'good', 'Blocks stay for 60 minutes; lifting one early is a person\u2019s decision. Ready for the next wave.'],
].map(([t, who, tone, text, auto = 0, person = 0]) => ({ t, who, tone, text, auto, person }))

const PREDICTIONS = [
  { at: 27.5, step: 'guess or spray passwords', chance: 72, seen: 35.5 },
  { at: 39, step: 'sign in with a leaked password', chance: 64, seen: 43 },
  { at: 43, step: 'upload a script', chance: 58, seen: 46.6 },
  { at: 54, step: 'call the Records API', chance: 55, stopped: 69.5 },
]

// The systems on the right of the picture, and what each says from which second on.
const SYSTEMS = [
  { key: 'portal', name: 'Customer Portal', y: 0.2, states: [[0, '', 'Self-scan running'], [2.5, 'warn', '6 weak points open'],
    [4.5, 'good', '0 weak points open, each fix proven'], [41.2, 'warn', 'New release: the upload check is open again'],
    [46.6, 'bad', 'A script was uploaded (never run)'], [48.2, 'warn', 'Covered at the gateway by a virtual patch'],
    [58.3, 'work', 'Quarantine, rebuild, close'], [62.5, 'good', 'Rebuilt from the approved copy, proven']] },
  { key: 'accounts', name: 'Sign-in and accounts', y: 0.43, states: [[0, 'good', '20 customer accounts'], [33.5, 'warn', 'Password spray: lockout holds'],
    [43, 'bad', '1 account entered with a leaked password'], [44.8, 'warn', '1 account locked: its owner said "not me"'],
    [64.8, 'good', 'New password, back with its owner']] },
  { key: 'records', name: 'Records and Payments API', y: 0.66, states: [[0, 'good', 'Customer records: untouched'],
    [54, 'good', 'The predicted target. Never reached'], [69.5, 'good', '0 records read by an attacker']] },
  { key: 'decoys', name: 'Decoys', y: 0.88, states: [[0, '', 'Decoy ports and a decoy login'], [18, 'warn', 'Touched: only an attacker does that'],
    [31.2, 'work', '3 more planted from the attackers\u2019 own wordlist'], [80.5, '', 'Tripwires stay in place']] },
]
const GATE = 0.47, WALL = 0.62            // where the gateway and the systems stand, as shares of the picture's width
const CENTERS = [[0.12, 0.26], [0.27, 0.44], [0.13, 0.62]]   // the three operations
const PASS = [[12, 0.85], [29.3, 0.85], [29.4, 0.6], [35.5, 0.45], [48.2, 0.4], [48.3, 0.15], [50, 0.15], [50.1, 0.06], [62.5, 0.06], [62.6, 0.02], [END, 0.02]]

const SENT = [[12, 0], [27, 2400], [33.5, 4100], [41, 11200], [50, 26800], [58, 35600], [73, 44100], [80.5, 48200], [END, 48200]]
const REFUSED = [[12, 0], [27, 0.14], [33.5, 0.3], [41, 0.52], [50, 0.71], [58, 0.85], [73, 0.93], [80.5, 0.968], [END, 0.968]]
const ALERTS = [[12, 0], [15.8, 5], [20, 47], [27, 86], [33.5, 112], [41, 197], [50, 322], [58, 368], [73, 398], [80.5, 412], [END, 412]]
const FALSE_ALARMS = [[12, 0], [20, 6], [41, 19], [58, 33], [80.5, 41], [END, 41]]
const SERVED = [[0, 100], [12, 100], [27, 99.9], [41, 99.8], [50, 99.6], [58, 99.6], [73, 99.7], [88, 99.8], [END, 99.9]]

function between(keys, t) {
  if (t <= keys[0][0]) return keys[0][1]
  for (let i = 1; i < keys.length; i++) {
    if (t <= keys[i][0]) {
      const [a, x] = keys[i - 1], [b, y] = keys[i]
      return x + (y - x) * (t - a) / (b - a || 1)
    }
  }
  return keys[keys.length - 1][1]
}
const latest = (states, t) => states.reduce((now, s) => (t >= s[0] ? s : now), states[0])
const two = (n) => String(Math.floor(n)).padStart(2, '0')
const span = (seconds) => `${two(seconds / 60)}:${two(seconds % 60)}`
const stamp = (seconds) => `T${seconds < 0 ? '\u2212' : '+'}${span(Math.abs(Math.round(seconds)))}`
const chance = (a, b) => { const x = Math.sin(a * 127.1 + b * 311.7) * 43758.5453; return x - Math.floor(x) }

function crowd() {
  // The same 320 agents and 20 customers every time: where each stands, when it starts, and how it is stopped.
  let seed = 20261217
  const rand = () => {
    seed = (seed + 0x6D2B79F5) | 0
    let x = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296
  }
  const shuffled = () => {
    const list = Array.from({ length: AGENTS }, (_, i) => i)
    for (let i = list.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [list[i], list[j]] = [list[j], list[i]] }
    return list
  }
  const first = shuffled(), last = shuffled()
  const agents = Array.from({ length: AGENTS }, (_, i) => {
    const op = i % 3, r = Math.sqrt(rand()), turn = rand() * Math.PI * 2
    return { i, op, x: CENTERS[op][0] + Math.cos(turn) * r * 0.105, y: CENTERS[op][1] + Math.sin(turn) * r * 0.14, phase: rand() * 6 }
  })
  first.forEach((i, rank) => {
    const a = agents[i]
    a.start = rank < 80 ? 12.2 + rank / 80 * 2.8 : rank < 140 ? 15 + (rank - 80) / 60 * 10 : rank < 212 ? 33.5 + (rank - 140) / 72 * 1.5 : 41.2 + (rank - 212) / 108 * 1.5
    if (rank < 8) a.slow = 29.3 + rank * 0.12                       // the machine-paced clients, slowed at once
  })
  last.forEach((i, rank) => {
    const a = agents[i]
    if (rank < 30) a.held = 50 + rank / 30                          // the loudest senders, held by the shield
    a.out = 78.5 + a.op * 0.7 + rand() * 0.5                        // the operation's client fingerprint is blocked
    if (rank >= 30 && rank < 52) a.out = 73.5 + (rank - 30) / 22 * 2  // blocked one by one, up to the change limit
  })
  const customers = Array.from({ length: 20 }, (_, i) => ({ i, x: 0.04 + (i % 10) * 0.034 + rand() * 0.008, y: 0.865 + Math.floor(i / 10) * 0.045, phase: rand() * 3 }))
  return { agents, customers }
}
const stateOf = (a, t) => (t < a.start ? 'off' : t >= a.out ? 'blocked' : a.held != null && t >= a.held ? 'held' : a.slow != null && t >= a.slow ? 'slowed' : 'sending')

function target(sent, pick) {
  if (sent < 27) return pick < 0.85 ? 0 : 3
  if (sent < 33.5) return pick < 0.6 ? 0 : 3
  if (sent < 41.2) return pick < 0.8 ? 1 : 0
  return pick < 0.45 ? 1 : pick < 0.9 ? 0 : 2
}

function paint(canvas, { agents, customers }, t) {
  if (!canvas) return
  const W = canvas.clientWidth, H = canvas.clientHeight, ratio = window.devicePixelRatio || 1
  if (!W || !H) return
  if (canvas.width !== Math.round(W * ratio) || canvas.height !== Math.round(H * ratio)) { canvas.width = Math.round(W * ratio); canvas.height = Math.round(H * ratio) }
  const look = getComputedStyle(document.documentElement)
  const color = (name) => look.getPropertyValue(name).trim()
  const bad = color('--bad'), warn = color('--warn'), good = color('--good'), quiet = color('--quiet'), edge = color('--edge'), accent = color('--accent'), muted = color('--muted')
  const g = canvas.getContext('2d')
  g.setTransform(ratio, 0, 0, ratio, 0, 0)
  g.clearRect(0, 0, W, H)
  const dot = (x, y, r, fill, alpha = 1) => { g.globalAlpha = alpha; g.fillStyle = fill; g.beginPath(); g.arc(x, y, r, 0, Math.PI * 2); g.fill() }
  const ring = (x, y, r, stroke, alpha = 1, width = 1.4) => { g.globalAlpha = alpha; g.strokeStyle = stroke; g.lineWidth = width; g.beginPath(); g.arc(x, y, r, 0, Math.PI * 2); g.stroke() }
  const gx = GATE * W, tx = WALL * W

  // the gateway
  g.globalAlpha = 1
  g.fillStyle = t >= 50 ? accent : edge
  g.fillRect(gx - 2, H * 0.11, 4, H * 0.86)

  // the three operations, once the correlator has joined them
  if (t >= 22.3) {
    g.setLineDash([5, 5])
    CENTERS.forEach(([cx, cy], n) => {
      g.globalAlpha = 0.7; g.strokeStyle = edge; g.lineWidth = 1
      g.beginPath(); g.ellipse(cx * W, cy * H, 0.115 * W, 0.158 * H, 0, 0, Math.PI * 2); g.stroke()
      g.globalAlpha = 1; g.fillStyle = muted; g.font = '600 11px Consolas, monospace'
      g.fillText(`OPERATION ${'ABC'[n]}`, (cx + 0.075) * W, (cy - 0.158) * H + 16)
    })
    g.setLineDash([])
  }

  const travel = (from, to, sent, refused, fill) => {
    const u = (t - sent) / 1.2
    if (u < 0 || u > 1.3) return
    const ty = SYSTEMS[to].y * H, gy = ty + (from.y * H - ty) * 0.35
    if (u <= 0.6) dot(from.x * W + (gx - from.x * W) * (u / 0.6), from.y * H + (gy - from.y * H) * (u / 0.6), 1.7, fill, 0.9)
    else if (refused) ring(gx, gy, 2 + 7 * (u - 0.6) / 0.7, fill, Math.max(0, 1 - (u - 0.6) / 0.7))
    else if (u <= 1) dot(gx + (tx - gx) * ((u - 0.6) / 0.4), gy + (ty - gy) * ((u - 0.6) / 0.4), 1.7, fill, 0.9)
  }

  for (const c of customers) {
    const k = Math.floor((t + c.phase) / 2.8), sent = k * 2.8 - c.phase
    travel(c, chance(c.i + 0.3, k) < 0.6 ? 0 : 1, sent, false, good)
    dot(c.x * W, c.y * H, 3, good)
  }
  for (const a of agents) {
    const state = stateOf(a, t)
    if (state === 'sending' || state === 'slowed') {
      const every = state === 'slowed' ? 6 : 1.7
      const k = Math.floor((t + a.phase) / every), sent = k * every - a.phase
      if (sent >= a.start) {
        const to = target(sent, chance(a.i + 0.5, k))
        travel(a, to, sent, state === 'slowed' || to === 2 || chance(a.i, k) >= between(PASS, sent), bad)
      }
    }
    const x = a.x * W, y = a.y * H
    if (state === 'off') dot(x, y, 1.6, quiet, 0.45)
    else if (state === 'sending') dot(x, y, 2.7, bad)
    else if (state === 'slowed') dot(x, y, 2.7, warn)
    else if (state === 'held') ring(x, y, 2.6, warn)
    else dot(x, y, 2.2, quiet, 0.9)
  }
  g.globalAlpha = 1
}

export function Simulation({ auto }) {
  const everyone = useMemo(crowd, [])
  const [t, setT] = useState(0)
  const [playing, setPlaying] = useState(!!auto)
  const now = useRef(0)
  const canvas = useRef(null)
  const page = useRef(null)

  useEffect(() => {
    if (!playing) return undefined
    let frame = 0, last = performance.now(), shown = 0
    const tick = (time) => {
      now.current = Math.min(END, now.current + (time - last) / 1000)
      last = time
      paint(canvas.current, everyone, now.current)
      if (time - shown > 100 || now.current >= END) { shown = time; setT(now.current) }
      if (now.current >= END) { setPlaying(false); return }
      frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [playing, everyone])

  useEffect(() => {
    // paused: the picture follows the time chosen, the window's size and the theme
    const again = () => paint(canvas.current, everyone, now.current)
    again()
    window.addEventListener('resize', again)
    const theme = new MutationObserver(again)
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    document.addEventListener('fullscreenchange', again)
    return () => { window.removeEventListener('resize', again); theme.disconnect(); document.removeEventListener('fullscreenchange', again) }
  }, [t, everyone])

  const jump = (to) => { now.current = to; setT(to) }
  const toggle = () => { if (!playing && now.current >= END) jump(0); setPlaying(!playing) }
  const full = () => (document.fullscreenElement ? document.exitFullscreen() : page.current?.requestFullscreen?.())

  const sim = between(CLOCK, t)
  const phase = PHASES.find((p) => t < p.to) ?? PHASES[PHASES.length - 1]
  const said = FEED.filter((e) => e.t <= t)
  const states = everyone.agents.map((a) => stateOf(a, t))
  const sending = states.filter((s) => s === 'sending' || s === 'slowed').length
  const out = states.filter((s) => s === 'blocked' || s === 'held').length
  const changes = said.filter((e) => e.auto && between(CLOCK, e.t) > sim - 600).reduce((n, e) => n + e.auto, 0)
  const decisions = said.reduce((n, e) => n + e.person, 0)
  const alerts = Math.round(between(ALERTS, t)), set = Math.round(between(FALSE_ALARMS, t))
  const made = PREDICTIONS.filter((p) => t >= p.at), guess = made[made.length - 1]
  const right = made.filter((p) => p.seen && t >= p.seen).length
  const started = t >= 12, recovered = t >= 88
  const elapsed = Math.max(0, Math.min(800, sim))
  const checks = [['Contained', t >= 80.5], ['Repairs proven', t < 43 || t >= 64.8], ['Nothing left locked', t < 44.8 || t >= 64.8]]

  return (
    <div className="sim" ref={page}>
      <header className="sim-head">
        <h1><Icon name="attack" size={24} />Live defense simulation</h1>
        <span className="chip warn">Simulation: scripted, invented numbers</span>
        <span className="time" aria-label="Time in the scenario, and time played">{stamp(sim)} · {span(t)} of {span(END)}</span>
        <button className="primary" onClick={toggle}>{playing ? 'Pause' : t >= END ? 'Play again' : t > 0 ? 'Resume' : 'Start'}</button>
        <button className="quiet" onClick={() => { jump(0); setPlaying(true) }}>Restart</button>
        <button className="quiet" onClick={full}>Full screen</button>
      </header>

      <ol className="sim-rail" aria-label="Steps of the defense">
        {PHASES.map((p, n) => (
          <li key={p.key} className={t >= p.to ? 'done' : t >= p.from ? 'now' : ''} style={{ flexGrow: p.to - p.from }}>
            <button className="step" onClick={() => jump(p.from)} aria-current={phase === p ? 'step' : undefined}>
              <b>{n + 1} {p.name}</b><small>{p.when}</small>
              <i style={{ width: `${Math.max(0, Math.min(1, (t - p.from) / (p.to - p.from))) * 100}%` }} />
            </button>
          </li>
        ))}
      </ol>

      <p className="sim-say"><b>{phase.head}</b> {phase.text}</p>

      <div className="sim-main">
        <div className="sim-stage">
          <canvas ref={canvas} role="img" aria-label={`${sending} of ${AGENTS} attacker agents are sending; ${out} are blocked or held. 20 customers are served throughout.`} />
          <span className="zone" style={{ left: 12, top: 9 }}>{AGENTS} attacker agents{t >= 22.3 ? ', 3 operations' : ''}</span>
          <span className="zone" style={{ left: 12, top: '79.5%' }}>20 customers, served throughout</span>
          <span className="sim-gate">
            <b>Gateway</b>
            <small className={t >= 50 ? 'on' : ''}>{t >= 50 ? 'shield: stopping, 30 held' : 'shield: watching'}{t >= 48.2 && t < 62.5 ? ' · virtual patch' : ''}</small>
          </span>
          {SYSTEMS.map((s) => {
            const [, tone, text] = latest(s.states, t)
            return <div key={s.key} className={`sim-sys ${tone}`} style={{ top: `${s.y * 100}%` }}><b>{s.name}</b><small>{text}</small></div>
          })}
          <ul className="sim-key" aria-label="What the dots mean">
            <li><i className="k-send" />attacker</li><li><i className="k-slow" />slowed</li><li><i className="k-held" />held</li>
            <li><i className="k-out" />blocked</li><li><i className="k-ours" />customer</li>
          </ul>
        </div>

        <div className="sim-side">
          <section className={`sim-clock ${recovered ? 'is-met' : started ? 'is-running' : ''}`} aria-label="Recovery clock">
            <div>
              <span><small>{recovered ? 'Recovered in' : 'Recovery clock'}</small>
                <small>{recovered ? 'of the 15 minutes allowed' : started ? 'of 15:00, since the first suspicious event' : 'starts at the first suspicious event'}</small></span>
              <b>{started ? span(elapsed) : span(ALLOWED)}</b>
            </div>
            <span className="sim-bar"><i style={{ width: `${started ? elapsed / ALLOWED * 100 : 0}%` }} /></span>
            <ul>{checks.map(([label, ok]) => <li key={label} className={!started ? '' : ok ? 'met' : 'unmet'}><Icon name={started && !ok ? 'cross' : 'check'} size={13} />{label}</li>)}</ul>
          </section>
          <ol className="sim-feed" role="log" aria-label="What the SOC does">
            {said.slice(-7).reverse().map((e) => (
              <li key={e.t} className={e.tone}><span><b>{e.who}</b><time>{stamp(between(CLOCK, e.t))}</time></span>{e.text}</li>
            ))}
            {!said.length && <li className="idle">Press Start. The scenario plays in {span(END)} minutes; a step above jumps to it.</li>}
          </ol>
        </div>
      </div>

      <Stats items={[
        ['Attackers sending', `${sending} of ${AGENTS}`, started ? `${out} blocked or held` : 'none yet', sending ? 'bad' : started ? 'good' : ''],
        ['Attack requests', num(Math.round(between(SENT, t))), `${(between(REFUSED, t) * 100).toFixed(1)}% refused before they reached a system`],
        ['Alerts judged in code', num(alerts), `${num(alerts - set)} real, ${num(set)} false alarms set aside`],
        ['Next step predicted', right ? `${right} of ${right} right` : made.length ? '1 made' : '\u2013',
          !guess ? 'once an attack is seen' : guess.seen && t >= guess.seen ? `seen: ${guess.step}`
            : guess.stopped && t >= guess.stopped ? `${guess.step}: stopped before it happened` : `next: ${guess.step} (${guess.chance}%)`, right ? 'good' : ''],
        ['Automatic changes', `${changes} of ${LIMIT}`, `in 10 minutes; ${decisions} decision${decisions === 1 ? '' : 's'} by a person`, changes >= LIMIT ? 'warn' : ''],
        ['Customers served', `${between(SERVED, t).toFixed(1)}%`, '20 customers, none of them blocked', 'good'],
      ]} />

      <p className="sim-note"><b>Simulation</b>A scripted scenario with invented numbers, played in this page only: nothing here is read from the
        live systems or sent to them. Every step shown is one this SOC has, within its real limits; the other pages show them on real
        traffic. In the scenario a person has approved the response plan and turned on automatic cases and the Supervisor.</p>
    </div>
  )
}
