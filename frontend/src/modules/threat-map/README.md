# Global Cyber Threat Map — Cyber Command Center

Module de supervision CTI temps réel intégré à IntelFusion.

## Architecture

```
backend/app/services/threat_map/
  schema.py          # modèle normalisé GeoThreatEvent
  hub.py             # ring buffer 10k + WebSocket broadcast
  engine.py          # orchestre les plugins (asyncio)
  plugins/
    base.py          # interface plugin
    simulator.py     # flux vivant (1–3 evt/3s)
    nvd.py           # CVE NVD
    openphish.py     # phishing feed
    rss_intel.py     # THN / BleepingComputer

frontend/src/modules/threat-map/
  store/             # logique métier hors composants
  hooks/             # WebSocket
  utils/             # clustering, severity
  components/        # Map, Stats, Filters, Timeline, Details
```

## API

- `GET /threat-map/events`
- `GET /threat-map/stats`
- `GET /threat-map/heatmap`
- `GET /threat-map/plugins`
- `WS  /threat-map/ws`

## UI

Stats · filtres · carte (pulses, arcs, clusters, heatmap) · panneau détail · timeline · Replay 24h.
