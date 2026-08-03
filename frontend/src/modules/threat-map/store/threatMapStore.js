/**
 * Store léger Threat Map (hors composants React).
 * Sépare logique métier / UI.
 */
const listeners = new Set()

const state = {
  events: /** @type {any[]} */ ([]),
  stats: null,
  heatmap: [],
  selectedId: null,
  filters: {
    severities: /** @type {string[]} */ (['critical', 'high', 'medium', 'low']),
    types: /** @type {string[]} */ ([]),
    countries: /** @type {string[]} */ ([]),
    sources: /** @type {string[]} */ ([]),
  },
  connected: false,
  lastUpdate: null,
  replay: { active: false, cursor: 0, speed: 20 },
  reducedMotion: typeof window !== 'undefined'
    && window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches,
}

const MAX_EVENTS = 8000

export function getThreatMapState() {
  return state
}

export function subscribeThreatMap(fn) {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

function emit() {
  listeners.forEach((fn) => fn(state))
}

export function setConnected(v) {
  state.connected = v
  emit()
}

export function ingestSnapshot(events, stats) {
  state.events = Array.isArray(events) ? events.slice(-MAX_EVENTS) : []
  if (stats) state.stats = stats
  state.lastUpdate = Date.now()
  emit()
}

export function ingestEvent(event) {
  if (!event?.id) return
  // dedupe
  if (state.events.some((e) => e.id === event.id)) return
  state.events = [...state.events.slice(-(MAX_EVENTS - 1)), event]
  state.lastUpdate = Date.now()
  emit()
}

export function setStats(stats) {
  state.stats = stats
  emit()
}

export function setHeatmap(countries) {
  state.heatmap = countries || []
  emit()
}

export function selectEvent(id) {
  state.selectedId = id
  emit()
}

export function setFilters(partial) {
  state.filters = { ...state.filters, ...partial }
  emit()
}

export function toggleSeverity(sev) {
  const set = new Set(state.filters.severities)
  if (set.has(sev)) set.delete(sev)
  else set.add(sev)
  state.filters = { ...state.filters, severities: [...set] }
  emit()
}

export function toggleType(t) {
  const set = new Set(state.filters.types)
  if (set.has(t)) set.delete(t)
  else set.add(t)
  state.filters = { ...state.filters, types: [...set] }
  emit()
}

export function setReplay(partial) {
  state.replay = { ...state.replay, ...partial }
  emit()
}

export function getFilteredEvents() {
  const { severities, types, countries, sources } = state.filters
  return state.events.filter((e) => {
    if (severities.length && !severities.includes(e.severity)) return false
    if (types.length && !types.includes(e.type)) return false
    if (countries.length && !countries.includes(e.country)) return false
    if (sources.length && !sources.includes(e.source)) return false
    return true
  })
}

export function getSelectedEvent() {
  if (!state.selectedId) return null
  return state.events.find((e) => e.id === state.selectedId) || null
}
