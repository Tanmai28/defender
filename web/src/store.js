// Talks to the Python server, and keeps every run so that it survives moving between pages.
import { useSyncExternalStore } from 'react'

export async function api(path, body) {
  let response
  try {
    response = await fetch(`/api/${path}`, body && {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    })
  } catch {
    throw new Error('The application is not running. Start it again with: python run.py')
  }
  const result = await response.json()
  if (!response.ok) throw new Error(result.error)
  return result
}

const runs = new Map() // key, such as "usecase:attack-paths" -> { id, status, events, live, auto, error }
const listeners = new Set()

const set = (key, change) => {
  runs.set(key, { ...runs.get(key), ...change })
  listeners.forEach((tell) => tell())
}
const subscribe = (tell) => {
  listeners.add(tell)
  return () => listeners.delete(tell)
}

export const useRun = (key) => useSyncExternalStore(subscribe, () => runs.get(key))
export const isActive = (run) => ['starting', 'running', 'waiting'].includes(run?.status)

/** The approval a person still has to answer, if any. */
export const pending = (run) =>
  run?.status === 'waiting'
    ? run.events.findLast((e) => e.type === 'approval' && !run.events.some((a) => a.type === 'answer' && a.id === e.id))
    : undefined

/** `request` is { kind, target, options, live, phone }. */
export async function start(key, request) {
  const { live } = request
  await stop(key)
  const token = {}
  runs.set(key, { token, status: 'starting', events: [], live })
  set(key, {})
  const current = () => runs.get(key)?.token === token
  try {
    const { id } = await api('runs', request)
    set(key, { id })
    while (current()) {
      const { status, events } = await api(`runs/${id}?after=${runs.get(key).events.length}`)
      if (!current()) return
      const before = runs.get(key)
      if (events.length || status !== before.status) set(key, { status, events: [...before.events, ...events] })
      if (!isActive({ status })) return
      const question = pending(runs.get(key))
      if (question && runs.get(key).auto) await answer(key, question.id, true)
      await new Promise((done) => setTimeout(done, 250))
    }
  } catch (error) {
    if (current()) set(key, { status: 'failed', error: error.message })
  }
}

export async function answer(key, question, yes) {
  try {
    await api(`runs/${runs.get(key).id}/answer`, { question, yes })
  } catch { /* already answered: the next update shows what happened */ }
}

/** A person's explicit choice to say yes to the rest of one scripted run. Never offered with live AI. */
export function approveRest(key, question) {
  set(key, { auto: true })
  return answer(key, question, true)
}

export async function stop(key) {
  const run = runs.get(key)
  if (run?.id && isActive(run)) await api(`runs/${run.id}/stop`, {}).catch(() => {})
}

// Closing the page stops its runs, so that live AI never keeps working with nobody watching.
window.addEventListener('pagehide', () => {
  for (const run of runs.values()) {
    if (run.id && isActive(run)) {
      fetch(`/api/runs/${run.id}/stop`, { method: 'POST', keepalive: true, headers: { 'Content-Type': 'application/json' }, body: '{}' })
    }
  }
})
