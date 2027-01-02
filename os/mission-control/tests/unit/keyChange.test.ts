// Unit tests for src/store/keyChange.ts: what is signed when the owner's signing key changes.
// The layout is os/kernel/kernel/src/anchor/v4.rs (owner_msg) and anchor.rs (rotate_msg, enroll_msg).
// Run: npm run test:unit
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { changeOrder, orderDevice } from '../../src/store/keyChange.ts';

const OLD = '0a'.repeat(32), NEW = '0b'.repeat(32), DEVICE = '00112233445566778899aabbccddeeff';
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

test('with a device both keys sign the same 94 bytes: HQROT2, device, old key, new key, generation', () => {
  const { order, proof } = changeOrder(OLD, NEW, 0x0102, DEVICE);
  assert.equal(order.length, 94);
  assert.equal(hex(order), '4851524f5432' + DEVICE + OLD + NEW + '0201000000000000');
  assert.equal(hex(proof), hex(order));
});

test('without one it is the order of before, and the proof is the one of the first key', () => {
  const { order, proof } = changeOrder(OLD, NEW, 2, null);
  assert.equal(hex(order), '4851524f5431' + NEW + '0200000000000000');
  assert.equal(hex(proof), '4851454e5231' + NEW);
});

test('the device says which one it takes', () => {
  const two = 'HQROT2 || device_id || enrolled public_key || new public_key || generation u64 LE (…); or HQROT1 || new public_key || …';
  const one = 'HQROT1 || new public_key || generation u64 LE (signed by the enrolled key)';
  assert.equal(orderDevice({ device_id: DEVICE, rotate_message: two }), DEVICE);
  assert.equal(orderDevice({ device_id: DEVICE, rotate_message: one }), null, 'an older image, or a trust record without a MAC');
  assert.equal(orderDevice({ device_id: DEVICE }), null, 'an image that does not say');
  assert.equal(orderDevice({ device_id: null, rotate_message: two }), null, 'a device without a number');
});

test('a key or a device that is not what it should be is never signed', () => {
  assert.throws(() => changeOrder(OLD, NEW, 2, DEVICE.slice(2)));
  assert.throws(() => changeOrder(OLD, NEW.replace('0b', 'zz'), 2, DEVICE));
  assert.throws(() => changeOrder('', NEW, 2, DEVICE));
});
