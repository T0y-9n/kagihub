export const STRIPE_PAYMENT_ORIGIN = "https://js.stripe.com";

export function isStripePaymentFrame(topOrigin, origin, ancestors) {
  return typeof topOrigin === "string" && topOrigin.startsWith("https://")
    && origin === STRIPE_PAYMENT_ORIGIN && Array.isArray(ancestors)
    && ancestors.length > 0 && ancestors.every(ancestor => ancestor === topOrigin);
}

// Serialized by chrome.scripting and executed in the extension's isolated world.
function identifyFrame() {
  return {
    origin: window.origin,
    ancestors: window.location.ancestorOrigins ? Array.from(window.location.ancestorOrigins) : [],
  };
}

export async function stripePaymentDocuments(tabId, topOrigin) {
  const frames = await chrome.scripting.executeScript({
    target: { tabId, allFrames: true },
    func: identifyFrame,
  });
  return frames.filter(({ frameId, documentId, result }) => frameId !== 0 && documentId
    && result && isStripePaymentFrame(topOrigin, result.origin, result.ancestors))
    .map(({ documentId }) => documentId);
}

async function runInDocument(tabId, documentId, func, args) {
  const [output] = await chrome.scripting.executeScript({ target: { tabId, documentIds: [documentId] }, func, args });
  return output?.documentId === documentId ? output.result : undefined;
}

export async function observeStripeFrames(tabId, topOrigin, documentIds, paymentId, requestId) {
  const observed = await Promise.all(documentIds.map(async documentId => {
    await chrome.scripting.executeScript({
      target: { tabId, documentIds: [documentId] }, files: ["structured-fill.js"],
    });
    const roles = await runInDocument(tabId, documentId,
      (id, origin, request) => globalThis.__keyVaultStructuredFill.observeStripeFrame(id, origin, request),
      [paymentId, topOrigin, requestId]);
    return { documentId, roles };
  }));
  const frames = observed.filter(frame => frame.roles?.length);
  const roles = frames.flatMap(frame => frame.roles);
  if (!roles.includes("cc-number") || new Set(roles).size !== roles.length ||
    (roles.includes("cc-exp") && (roles.includes("cc-exp-month") || roles.includes("cc-exp-year")))) return null;
  return frames;
}

export async function checkStripeFrames(tabId, topOrigin, frames, paymentId) {
  const current = await stripePaymentDocuments(tabId, topOrigin);
  if (frames.some(frame => !current.includes(frame.documentId))) return false;
  const checks = await Promise.all(frames.map(({ documentId }) => runInDocument(tabId, documentId,
    (id, origin) => globalThis.__keyVaultStructuredFill?.checkStripeFrame(id, origin), [paymentId, topOrigin])));
  return checks.every(check => check === true);
}

const fieldRoles = new Map([
  ["card-number", ["cc-number"]],
  ["card-holder", ["cc-name"]],
  ["card-expiry", ["cc-exp", "cc-exp-month", "cc-exp-year"]],
  ["card-cvc", ["cc-csc"]],
]);

export async function fillStripeFrames(tabId, topOrigin, frames, paymentId, fields, includeSecurityCode) {
  const results = await Promise.all(frames.map(({ documentId, roles }) => {
    const frameFields = fields.filter(field => fieldRoles.get(field.purpose)?.some(role => roles.includes(role)))
      .map(({ purpose, value }) => ({ purpose, value }));
    return runInDocument(tabId, documentId,
      (id, origin, values, includeCode) => globalThis.__keyVaultStructuredFill?.fillStripeFrame(id, origin, values, includeCode),
      [paymentId, topOrigin, frameFields, includeSecurityCode]);
  }));
  return results.every(result => result === true);
}
