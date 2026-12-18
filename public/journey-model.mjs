// A deliberately synthetic, browser-only model. Not an authentication engine.
export const initial = () => ({ phase: 'idle', revision: 0, history: [] });
const active = s => ['waiting', 'approved'].includes(s.phase);
export function can(s, event) {
  switch (event) {
    case 'start': return s.phase === 'idle';
    case 'approve': return s.phase === 'waiting';
    case 'resume': case 'cancel': case 'expire': return active(s);
    case 'replay': return s.revision > 1 || (s.revision > 0 && !active(s));
    case 'reset': return s.phase !== 'idle';
    default: return false;
  }
}
export function transition(s, event) {
  if (!can(s, event)) return s;
  if (event === 'reset') return initial();
  const log = (message, patch = {}) => ({ ...s, ...patch, history: [...s.history, message].slice(-6) });
  switch (event) {
    case 'start': return log('Checkpoint created · waiting for mock e-ID', { phase: 'waiting', revision: 1 });
    case 'approve': return log('Mock provider approved · resume still required', { phase: 'approved' });
    case 'resume': return s.phase === 'waiting'
      ? log('Still pending · checkpoint replaced', { revision: s.revision + 1 })
      : log('Checkpoint consumed · journey completed', { phase: 'completed' });
    case 'cancel': return log('Checkpoint cancelled · sign-in stopped', { phase: 'cancelled' });
    case 'expire': return log('Checkpoint expired · sign-in stopped', { phase: 'expired' });
    case 'replay': return log('Old checkpoint rejected · journey unchanged');
  }
}
