import { initial, can, transition } from './journey-model.mjs';

const root = document.querySelector('#playground');
const status = root.querySelector('[data-status]');
const description = root.querySelector('[data-description]');
const summary = root.querySelector('[data-summary]');
const ticket = root.querySelector('[data-ticket]');
const trace = root.querySelector('[data-trace]');
const symbol = root.querySelector('[data-symbol]');
const primary = root.querySelector('[data-primary]');
const operation = root.querySelector('[data-operation]');
const execution = root.querySelector('[data-execution]');
const lines = [...root.querySelectorAll('[data-line]')];
const scenarioNote = root.querySelector('[data-scenario-note]');
const steps = [...root.querySelectorAll('[data-step]')];
const controls = [...root.querySelectorAll('button[data-event]')];
let state = initial();

const views = {
  idle: ['Sign in to your demo app', 'No account needed. Start a mock identity check.', 'Start sign-in', 'Forma is ready to start your sign-in.', 'Not started', '→', 0],
  waiting: ['Waiting for e-ID approval', 'Imagine opening BankID and approving the request. This demo uses a fake provider.', 'Approve in mock e-ID', 'Forma saves your place while the identity provider is pending. It can resume once approval arrives.', 'Saved · waiting', '…', 1],
  approved: ['Identity check approved', 'The mock provider approved your request.', 'Continue', 'Your approval is ready. Forma can continue where you left off.', 'Saved · approved', '✓', 1],
  completed: ['You signed in!', 'The mock provider approved your identity. No real session or token was issued.', 'Try again', 'Forma resumed your original request instead of restarting authentication.', 'Used · cannot be reused', '✓', 2],
  cancelled: ['Sign-in cancelled', 'Nothing was authenticated. You can start again.', 'Start again', 'Forma cleared your progress. Nothing was authenticated.', 'Cancelled', '×', 1],
  expired: ['Sign-in expired', 'Your saved progress timed out. Start a new sign-in.', 'Start again', 'Your saved progress has expired. Forma requires a new sign-in.', 'Expired', '×', 1],
};

// The inspector is a projection of the same simulated state as the login.
// The action only identifies which operation produced that state.
function render(action = 'reset') {
  const view = views[state.phase];
  status.textContent = view[0];
  status.dataset.phase = state.phase;
  description.textContent = view[1];
  primary.textContent = view[2] + ' →';
  primary.disabled = false;
  summary.textContent = view[3];
  ticket.textContent = view[4] + (['waiting', 'approved'].includes(state.phase) ? ' · #' + state.revision : '');
  symbol.textContent = view[5];
  symbol.dataset.phase = state.phase;
  for (const [index, step] of steps.entries()) {
    step.dataset.state = index < view[6] || state.phase === 'completed' ? 'done' : index === view[6] ? 'current' : 'next';
    if (step.dataset.state === 'current') step.setAttribute('aria-current', 'step');
    else step.removeAttribute('aria-current');
  }
  const inspector = {
    idle: ['1 · Request', 'Ready', 'start'],
    waiting: ['2 · Verify', 'Paused', 'wait'],
    approved: ['2 · Verify', 'Approved', 'resume'],
    completed: ['3 · Complete', 'Completed', 'resume'],
    cancelled: ['2 · Verify', 'Cancelled', 'cancel'],
    expired: ['2 · Verify', 'Expired', 'wait'],
  }[state.phase];
  const replay = action === 'replay';
  const polling = action === 'resume' && state.phase === 'waiting';
  operation.textContent = inspector[0];
  execution.textContent = replay ? 'Replay rejected' : polling ? 'Pending · saved again' : inspector[1];
  execution.dataset.tone = replay || ['expired', 'cancelled'].includes(state.phase) ? 'error'
    : state.phase === 'completed' ? 'success' : state.phase === 'idle' ? 'neutral' : 'waiting';
  const activeLine = replay || polling ? 'resume' : inspector[2];
  for (const line of lines) {
    line.hidden = line.dataset.line === 'cancel' && state.phase !== 'cancelled';
    line.dataset.active = String(line.dataset.line === activeLine);
    if (line.dataset.active === 'true') line.setAttribute('aria-current', 'step');
    else line.removeAttribute('aria-current');
  }
  if (replay) summary.textContent = 'Old sign-in progress cannot be reused. Your current sign-in is unchanged.';
  else if (polling) summary.textContent = 'The identity provider is still pending. Forma saves your updated progress.';
  trace.replaceChildren(...(state.history.length ? state.history : ['Start a sign-in to see what happens.']).map(message => {
    const item = document.createElement('li');
    item.textContent = message;
    return item;
  }));
  for (const button of controls) {
    const available = can(state, button.dataset.event) && (button.dataset.event !== 'resume' || state.phase === 'waiting');
    button.disabled = !available;
    button.hidden = !available;
  }
  scenarioNote.hidden = controls.some(button => !button.hidden && button.closest('.playground-controls'));
}

primary.addEventListener('click', () => {
  if (state.phase === 'idle') state = transition(state, 'start');
  else if (state.phase === 'waiting') {
    state = transition(state, 'approve');
    state = transition(state, 'resume');
  } else if (state.phase === 'approved') state = transition(state, 'resume');
  else state = transition(initial(), 'start');
  render();
});
for (const button of controls) button.addEventListener('click', () => {
  state = transition(state, button.dataset.event);
  render(button.dataset.event);
});
render();
