// Raggruppamento della flotta per TIPOLOGIA dell'agente, non per "sito".
// Il luogo fisico non e' un asse separato: l'hostname lo identifica gia', e un
// campo libero chiamato "site" faceva pensare al sito web. Il profilo
// dell'agente (sensor / endpoint / unified / router) e' invece un fatto che il
// brain riceve nell'heartbeat, quindi il gruppo e' derivato e non inventato.
export type FleetGroup = 'unified' | 'sensor' | 'other'

export const GROUP_LABEL: Record<FleetGroup, string> = {
  unified: 'Unified',
  sensor: 'Sensor only',
  other: 'Other',
}

export const GROUP_ORDER: FleetGroup[] = ['unified', 'sensor', 'other']

// Un agente "sensor only" osserva ma non puo' contenere; "unified" fa
// telemetria e risposta. Il profilo arriva in capabilities.profile; per gli
// agenti che non lo riportano si usa agent_type, che dopo la 5.0 e' "unified".
export function fleetGroup(agent: any): FleetGroup {
  const caps = agent?.capabilities
  const profile = String(caps?.profile ?? '').toLowerCase()
  const mode = String(caps?.mode ?? '').toLowerCase()
  const type = String(caps?.agent_type ?? agent?.agent_type ?? '').toLowerCase()

  if (profile === 'sensor' || profile === 'router') return 'sensor'
  if (mode === 'sensor') return 'sensor'
  if (profile === 'unified' || profile === 'endpoint') return 'unified'
  if (type === 'unified') return 'unified'
  return 'other'
}
