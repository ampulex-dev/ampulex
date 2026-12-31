function ampulexSetConstant(path, text) {
  const constants = {
    undefined: undefined,
    null: null,
    true: true,
    false: false,
    "''": "",
    emptyArr: [],
    emptyObj: {},
    noopFunc: () => {},
    trueFunc: () => true,
    falseFunc: () => false,
    noopPromiseResolve: () => Promise.resolve(new Response()),
  };
  // Other values are refused, so a rule cannot plant arbitrary content.
  const isNumber = /^-?\d{1,5}$/.test(text);
  if (!isNumber && !Object.hasOwn(constants, text)) return;
  const value = isNumber ? Number(text) : constants[text];
  // Functions carry properties too, such as the settings of a library.
  const isHolder = (value) => value !== null && (typeof value === "object" || typeof value === "function");
  const define = (owner, keys) => {
    const [key, ...rest] = keys;
    if (rest.length === 0) {
      // Unlike Object's, this returns false instead of throwing for a key that cannot be redefined or an
      // object that takes no new one, also when the page's own assignment brought us here.
      Reflect.defineProperty(owner, key, { configurable: true, enumerable: true, get: () => value, set() {} });
      return;
    }
    // Another rule may wait for this object too, so what it set up stays in use. So does an accessor
    // that the object inherits, such as `document.body`.
    let old;
    for (let next = owner; next && !old; next = Object.getPrototypeOf(next)) {
      old = Object.getOwnPropertyDescriptor(next, key);
    }
    let current;
    try {
      current = owner[key];
    } catch {
      // Another rule aborts reads of it, or a getter of the page does. It stays in charge.
      return;
    }
    if (isHolder(current)) {
      define(current, rest);
      return;
    }
    const read = () => (old?.get ? old.get.call(owner) : current);
    // The page has not created this object yet; wait for it.
    Reflect.defineProperty(owner, key, {
      configurable: true,
      enumerable: true,
      get: read,
      set(next) {
        const previous = read();
        if (old?.set) old.set.call(owner, next);
        else current = next;
        // Pages assign `a = a || {}` again and again.
        if (next !== previous && isHolder(next)) define(next, rest);
      },
    });
  };
  define(window, path.split("."));
}
