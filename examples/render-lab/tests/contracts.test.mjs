import test from 'node:test';
import assert from 'node:assert/strict';
import { handle } from '../api.mjs';

// A deliberately limited setter test double, not a browser or XSS exploit model.
class MemoryElement {
  #value = '';
  set innerHTML(value) { this.#value = String(value); }
  get innerHTML() { return this.#value; }
  set textContent(value) { this.#value = String(value); }
  get textContent() { return this.#value; }
}

test('plain text lookup retains the return value and target contents', () => {
  const element = new MemoryElement();
  assert.equal(handle({ query: { message: 'Alice' } }, element), 'Alice');
  assert.equal(element.textContent, 'Alice');
});

test('empty text remains empty', () => {
  assert.equal(handle({ query: { message: '' } }, new MemoryElement()), '');
});
