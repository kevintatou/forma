import { initial, can, transition } from './journey-model.mjs';

const root = document.querySelector('#playground');
const status = root.querySelector('[data-status]');
const ticket = root.querySelector('[data-ticket]');
const trace = root.querySelector('[data-trace]');
const controls = [...root.querySelectorAll('button[data-event]')];
const names = { idle: 'Ready to start', waiting: 'Waiting for e-ID', approved: 'Approved · ready to resume', completed: 'Journey completed', cancelled: 'Journey cancelled', expired: 'Journey expired' };
let state = initial();

function render() {
  status.textContent = names[state.phase];
  status.dataset.phase = state.phase;
  ticket.textContent = ['waiting', 'approved'].includes(state.phase)
    ? 'Demo checkpoint #' + state.revision : 'No active checkpoint';
  trace.replaceChildren(...(state.history.length ? state.history : ['Start a journey to see its trace.']).map(message => {
    const item = document.createElement('li');
    item.textContent = message;
    return item;
  }));
  for (const button of controls) button.disabled = !can(state, button.dataset.event);
}
for (const button of controls) button.addEventListener('click', () => {
  state = transition(state, button.dataset.event);
  render();
});
render();
