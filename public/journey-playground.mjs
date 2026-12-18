import { initial, can, transition } from './journey-model.mjs';

const root = document.querySelector('#playground');
const status = root.querySelector('[data-status]');
const description = root.querySelector('[data-description]');
const summary = root.querySelector('[data-summary]');
const ticket = root.querySelector('[data-ticket]');
const trace = root.querySelector('[data-trace]');
const symbol = root.querySelector('[data-symbol]');
const primary = root.querySelector('[data-primary]');
const code = root.querySelector('[data-code]');
const scenarioNote = root.querySelector('[data-scenario-note]');
const steps = [...root.querySelectorAll('[data-step]')];
const controls = [...root.querySelectorAll('button[data-event]')];
let state = initial();

const views = {
  idle: ['Sign in to your demo app', 'No account needed. Start a mock identity check.', 'Start sign-in', 'Ready to receive the sign-in request.', 'Not started', '→', 0],
  waiting: ['Waiting for your approval', 'Imagine switching to your e-ID app. Your progress is saved here.', 'Approve in mock e-ID', 'Forma saved the journey and is waiting for the provider.', 'Saved · waiting', '…', 1],
  approved: ['Identity check approved', 'The mock provider approved your request.', 'Continue', 'Forma can now resume the original journey.', 'Saved · approved', '✓', 1],
  completed: ['You signed in!', 'Your mock identity check is complete. No real session or token was issued.', 'Try again', 'Forma resumed the journey and used up the saved checkpoint.', 'Used · cannot be reused', '✓', 2],
  cancelled: ['Sign-in cancelled', 'Nothing was authenticated. You can start again.', 'Start again', 'Forma removed the saved progress and stopped the journey.', 'Cancelled', '×', 1],
  expired: ['Sign-in expired', 'Your saved progress timed out. Start a new sign-in.', 'Start again', 'Forma rejected the expired checkpoint and stopped the journey.', 'Expired', '×', 1],
};

function render() {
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
  code.textContent = state.phase === 'idle'
    ? 'let ticket = journey.start(&binding).await?;'
    : '// Resume checks binding and expiry.\njourney.resume(&ticket, &binding).await?;';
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
  render();
});
render();
