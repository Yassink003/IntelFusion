/** @typedef {'critical'|'high'|'medium'|'low'} Severity */
/** @typedef {import('./types').GeoThreatEvent} GeoThreatEvent */

export const SEVERITY_COLOR = {
  critical: '#e0524a',
  high: '#e8914a',
  medium: '#e0a33f',
  low: '#5b8def',
}

export const TYPE_LABELS = {
  cve: 'CVE',
  zero_day: 'Zero Day',
  ransomware: 'Ransomware',
  apt: 'APT',
  malware: 'Malware',
  botnet: 'Botnet',
  phishing: 'Phishing',
  campaign: 'Campaign',
  incident: 'Incident',
  ioc: 'IOC',
}

export function pulseRadius(event) {
  const cvss = event.cvss ?? ({ critical: 9.5, high: 7.5, medium: 5, low: 2 }[event.severity] || 5)
  return 4 + (cvss / 10) * 14
}

export function arcSpeed(severity) {
  return ({ critical: 1.8, high: 1.35, medium: 1, low: 0.7 }[severity] || 1)
}
