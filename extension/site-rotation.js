const bindingKeys = ['origin', 'tabId', 'documentId', 'rotationId', 'entryId', 'generation', 'purpose', 'mode'];

export class SiteRotationTickets {
  current = null;
  issue(context, now = Date.now()) {
    const id = crypto.randomUUID();
    this.current = { id, context, expiresAt: now + 60_000 };
    return id;
  }
  clear() { this.current = null; }
  consume(id, context, now = Date.now()) {
    const ticket = this.current;
    if (!ticket || ticket.id !== id) return false;
    this.clear();
    return now < ticket.expiresAt && bindingKeys.every(key => ticket.context[key] === context[key]);
  }
}

// Chrome serializes this function into the isolated world of the approved top document.
// `previous` is the vault's current password (checked against the vault by the caller); a change form's
// single empty current-password box gets it, so the person does not have to look it up and type it.
export function fillSiteRotation(origin, purpose, mode, next, deadline, previous = '') {
  if (window !== window.top || location.origin !== origin || Date.now() >= deadline ||
      !['password', 'username'].includes(purpose) || !['change', 'login'].includes(mode)) return false;
  const pick = purpose === 'username' ? 'username' : mode === 'change' ? 'new-password' : 'current-password';
  const fields = [...document.querySelectorAll('input')].filter(field => {
    if (!field.autocomplete.toLowerCase().split(/\s+/).includes(pick)) return false;
    const box = field.getBoundingClientRect(), style = getComputedStyle(field);
    return (purpose === 'password' ? field.type === 'password' : ['text', 'email'].includes(field.type)) &&
      !field.disabled && !field.readOnly && box.width > 0 && box.height > 0 &&
      style.visibility === 'visible' && Number(style.opacity) > 0;
  });
  const form = fields[0]?.form;
  if (!form || fields.length > (pick === 'new-password' ? 2 : 1) ||
      fields.some(field => field.form !== form || field.value !== '') || form.method.toLowerCase() !== 'post' ||
      new URL(form.action).origin !== origin || (form.target && form.target !== '_self')) return false;
  const passwords = [...form.elements].filter(el => el instanceof HTMLInputElement && el.type === 'password' &&
    !el.disabled && !el.readOnly && el.getClientRects().length);
  const hasToken = (el, token) => el.autocomplete.toLowerCase().split(/\s+/).includes(token);
  if (mode === 'login' && (passwords.filter(el => hasToken(el, 'current-password')).length !== 1 ||
      passwords.some(el => hasToken(el, 'new-password')))) return false;
  if (mode === 'change' && purpose === 'username' && passwords.length) return false;
  if ([...form.elements].some(el =>
    el.hasAttribute('formaction') && new URL(el.formAction).origin !== origin ||
    el.hasAttribute('formmethod') && el.formMethod.toLowerCase() !== 'post' ||
    el.hasAttribute('formtarget') && el.formTarget !== '_self')) return false;
  // Exactly one current-password box gets the vault value. With two or more, which one the site checks is unknown,
  // so they stay empty for the person (the new boxes are still filled, as before). A box already typed into is theirs.
  const currents = mode === 'change' && purpose === 'password' ? passwords.filter(el => hasToken(el, 'current-password')) : [];
  const current = typeof previous === 'string' && previous.length > 0 && currents.length === 1 && currents[0].value === '' ? currents[0] : null;
  const filled = globalThis.__keyVaultAutofilledFields ??= new WeakSet();
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  if (current) {
    setValue.call(current, previous);
    filled.add(current);
  }
  for (const field of fields) {
    setValue.call(field, next);
    filled.add(field);
  }
  for (const field of current ? [current, ...fields] : fields) {
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  }
  return true;
}
