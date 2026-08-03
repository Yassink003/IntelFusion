/**
 * Clustering géo simple (grille) pour 10k events.
 * @param {Array} events
 * @param {number} cellDeg taille cellule en degrés
 */
export function clusterEvents(events, cellDeg = 4, zoom = 1) {
  const cell = Math.max(0.8, cellDeg / Math.max(zoom, 1))
  /** @type {Record<string, {id:string, lat:number, lng:number, count:number, severity:string, events:any[]}>} */
  const buckets = {}

  const sevRank = { critical: 4, high: 3, medium: 2, low: 1 }

  for (const e of events) {
    const gx = Math.floor((e.longitude + 180) / cell)
    const gy = Math.floor((e.latitude + 90) / cell)
    const key = `${gx}:${gy}`
    if (!buckets[key]) {
      buckets[key] = {
        id: key,
        lat: e.latitude,
        lng: e.longitude,
        count: 0,
        severity: e.severity || 'medium',
        events: [],
      }
    }
    const b = buckets[key]
    b.count += 1
    b.events.push(e)
    b.lat = (b.lat * (b.count - 1) + e.latitude) / b.count
    b.lng = (b.lng * (b.count - 1) + e.longitude) / b.count
    if ((sevRank[e.severity] || 0) > (sevRank[b.severity] || 0)) {
      b.severity = e.severity
    }
  }

  return Object.values(buckets)
}
