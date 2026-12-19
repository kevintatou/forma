import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initial, can, transition as step } from '../public/journey-model.mjs';
test('approval is not completion; resume consumes the checkpoint', () => {
  let s = step(initial(), 'start');
  s = step(s, 'approve');
  assert.equal(s.phase, 'approved');
  s = step(s, 'resume');
  assert.equal(s.phase, 'completed');
  assert.equal(can(s, 'resume'), false);
  assert.equal(step(s,'resume'), s);
});
test('pending resume replaces checkpoint; old ticket cannot advance journey', () => {
  let s = step(step(initial(), 'start'), 'resume');
  assert.equal(s.revision, 2);
  assert.equal(s.phase, 'waiting');
  s = step(s, 'replay');
  assert.equal(s.revision, 2);
  assert.equal(s.phase, 'waiting');
  assert.match(s.history.at(-1), /rejected/);
});
for (const [action, phase] of [['cancel', 'cancelled'], ['expire', 'expired']]) {
  test(action + ' terminates the journey, including after approval', () => {
    for (const approved of [false, true]) {
      let s = step(initial(), 'start');
      if (approved) s = step(s, 'approve');
      s = step(s, action);
      assert.equal(s.phase, phase);
      assert.equal(step(s, 'resume'), s);
      assert.equal(step(s, 'approve'), s);
      assert.equal(step(s, 'replay').phase, phase);
    }
  });
}
test('unknown events have no effect, history is bounded, reset clears state', () => {
  let s = initial();
  assert.equal(step(s, 'arbitrary-code'), s);
  s = step(s, 'start');
  for (let i=0; i<20; i++) s = step(s, 'resume');
  assert.equal(s.history.length, 6);
  assert.deepEqual(step(s, 'reset'), initial());
});
