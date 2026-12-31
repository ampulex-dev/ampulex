function ampulexAbortCurrentScript(path, needle) {
  const marker = `ampulex-${Math.random()}`;
  addEventListener("error", (event) => event.error?.message === marker && event.preventDefault());
  const expression = /^\/.+\/$/.test(needle ?? "") ? new RegExp(needle.slice(1, -1)) : null;
  const matches = (text) => (expression ? expression.test(text) : text.includes(needle ?? ""));
  const own = document.currentScript;
  const keys = path.split(".");
  const key = keys.pop();
  const owner = keys.reduce((object, name) => object?.[name], window);
  if (owner === null || (typeof owner !== "object" && typeof owner !== "function")) return;
  let old = Object.getOwnPropertyDescriptor(owner, key);
  if (old && !old.configurable) return;
  // Many accessors, such as `document.cookie`, are on a prototype.
  for (let next = Object.getPrototypeOf(owner); !old && next; next = Object.getPrototypeOf(next)) {
    old = Object.getOwnPropertyDescriptor(next, key);
  }
  let value = owner[key];
  const check = () => {
    const script = document.currentScript;
    if (script && script !== own && !script.src && matches(script.textContent)) throw new ReferenceError(marker);
  };
  Object.defineProperty(owner, key, {
    configurable: true,
    get() {
      check();
      return old?.get ? old.get.call(this) : value;
    },
    set(next) {
      check();
      if (old?.set) old.set.call(this, next);
      else value = next;
    },
  });
}
