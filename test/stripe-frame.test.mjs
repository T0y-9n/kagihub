import assert from 'node:assert/strict'
import { test } from 'vitest'
import { isStripePaymentFrame } from '../extension/stripe-frame.js'

const checkout = 'https://checkout.example'
const stripe = 'https://js.stripe.com'

test('only an official Stripe document under the same checkout origin can receive card data', () => {
  assert.equal(isStripePaymentFrame(checkout, stripe, [checkout]), true)
  assert.equal(isStripePaymentFrame(checkout, stripe, [checkout, checkout]), true)
  for (const [origin, ancestors] of [
    [stripe, []],
    [stripe, ['https://intermediary.example', checkout]],
    [stripe, [checkout, 'https://other-checkout.example']],
    [stripe, ['null', checkout]],
    ['https://js.stripe.com.example', [checkout]],
    ['https://js.stripe.com:8443', [checkout]],
    ['http://js.stripe.com', [checkout]],
    ['null', [checkout]],
  ]) {
    assert.equal(isStripePaymentFrame(checkout, origin, ancestors), false)
  }
})
