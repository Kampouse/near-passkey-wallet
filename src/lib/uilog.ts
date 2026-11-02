// On-screen activity log — the user MUST be able to see what the app is doing.
// Everything important calls uiLog(); the Dashboard renders the tail live.
export interface UiLogLine { t: string; msg: string }
const lines: UiLogLine[] = []
const MAX = 8
const EV = 'uilog'

export function uiLog(msg: string): void {
  const t = new Date().toLocaleTimeString('en-GB', { hour12: false })
  lines.push({ t, msg: msg.slice(0, 220) })
  if (lines.length > MAX) lines.shift()
  window.dispatchEvent(new CustomEvent(EV))
}

export function uiLogSnapshot(): UiLogLine[] {
  return [...lines]
}

export const UILOG_EVENT = EV
