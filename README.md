# IntelFusion — AI Cyber Intelligence Platform

```
                AI Cyber Intelligence Platform
                        Dashboard
────────────────────────────────────────────────────────────
 Threat Intelligence      Fraud Intelligence
────────────────────────────────────────────────────────────
         Correlation & Knowledge Graph Engine
────────────────────────────────────────────────────────────
                AI Cyber Analyst (Chatbot)
────────────────────────────────────────────────────────────
                 Reports • Search • Cases
```

## CFI — contenu du rapport

1. Classification · 2. Preuves · 3. Score détaillé · 4. IOC enrichis  
5. ATT&CK · 6. Kill Chain · 7. Timeline · 8. Corrélation · 9. Confiance  
10. Impact potentiel · 11. Actions SOC · 12. Knowledge Graph  
+ justification **Pourquoi frauduleux ?**

## Global Cyber Threat Map

Cyber Command Center temps réel : `Global Threat Map` dans la sidebar.

- WebSocket `/threat-map/ws`
- Plugins : simulator, NVD, OpenPhish, RSS
- Pulses, arcs d'attaque, clusters, heatmap, timeline, Replay 24h

## Lancement

```powershell
cd c:\Users\HP\Desktop\Projet_SECIA\security-platform
docker compose up -d --build
```

Ou localement : backend uvicorn `:8000` + frontend Vite `:5173`.

Connexion : `admin@intelfusion.local` / `fusion123`
