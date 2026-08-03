import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import {
  getThreatMapState,
  ingestEvent,
  ingestSnapshot,
  setConnected,
  setHeatmap,
  setStats,
  subscribeThreatMap,
} from '../store/threatMapStore'
import client from '../../../api/client'

function wsUrl() {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
  // Via Vite proxy en dev
  return `${proto}://${window.location.host}/threat-map/ws`
}

export function useThreatMapStore() {
  return useSyncExternalStore(subscribeThreatMap, getThreatMapState, getThreatMapState)
}

/**
 * WebSocket live + bootstrap REST.
 * Aucune logique métier dans les composants — tout passe par le store.
 */
export function useThreatSocket({ enabled = true } = {}) {
  const [error, setError] = useState('')
  const wsRef = useRef(null)
  const retryRef = useRef(0)

  useEffect(() => {
    if (!enabled) return undefined

    let alive = true
    let pingTimer

    async function bootstrap() {
      try {
        const [ev, st, hm] = await Promise.all([
          client.get('/threat-map/events', { params: { hours: 24, limit: 1500 } }),
          client.get('/threat-map/stats'),
          client.get('/threat-map/heatmap'),
        ])
        if (!alive) return
        ingestSnapshot(ev.data?.events || [], st.data)
        setHeatmap(hm.data?.countries || [])
      } catch {
        /* WS pourra hydrater */
      }
    }

    function connect() {
      const ws = new WebSocket(wsUrl())
      wsRef.current = ws

      ws.onopen = () => {
        setConnected(true)
        setError('')
        retryRef.current = 0
        pingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) ws.send('ping')
        }, 20000)
      }

      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(msg.data)
          if (data.type === 'snapshot') {
            ingestSnapshot(data.events || [], data.stats)
          } else if (data.type === 'event' && data.event) {
            ingestEvent(data.event)
          } else if (data.type === 'pong') {
            /* noop */
          }
        } catch {
          /* ignore */
        }
      }

      ws.onclose = () => {
        setConnected(false)
        clearInterval(pingTimer)
        if (!alive) return
        const delay = Math.min(10000, 800 * (2 ** retryRef.current))
        retryRef.current += 1
        setTimeout(connect, delay)
      }

      ws.onerror = () => {
        setError('WebSocket threat-map indisponible')
      }
    }

    bootstrap().then(connect)

    const statsPoll = setInterval(() => {
      client.get('/threat-map/stats').then((r) => setStats(r.data)).catch(() => {})
      client.get('/threat-map/heatmap').then((r) => setHeatmap(r.data?.countries || [])).catch(() => {})
    }, 15000)

    return () => {
      alive = false
      clearInterval(pingTimer)
      clearInterval(statsPoll)
      wsRef.current?.close()
      setConnected(false)
    }
  }, [enabled])

  return { error }
}
