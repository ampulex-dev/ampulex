function ampulexAbortOnWrite(path) {
  const marker = `ampulex-${Math.random()}`;
  addEventListener("error", (event) => event.error?.message === marker && event.preventDefault());
  // Functions carry properties too, such as the settings of a library.
  const isHolder = (value) => value !== null && (typeof value === "object" || typeof value === "function");
  const trap = (owner, keys) => {
    const [key, ...rest] = keys;
    if (rest.length === 0) {
      // Unlike Object's, this returns false instead of throwing for a key that cannot be redefined or an
      // object that takes no new one, also when the page's own assignment brought us here.
      // In one step: deleting first would lose the property of an object that takes no new one.
      Reflect.defineProperty(owner, key, {
        configurable: false,
        enumerable: false,
        get: undefined,
        set() {
          throw new ReferenceError(marker);
        },
      });
      return;
    }
    // Another rule may wait for this object too, so what it set up stays in use. So does an accessor
    // that the object inherits, such as `document.body`.
    let before;
    for (let next = owner; next && !before; next = Object.getPrototypeOf(next)) {
      before = Object.getOwnPropertyDescriptor(next, key);
    }
    let current;
    try {
      current = owner[key];
    } catch {
      // Another rule aborts reads of it, or a getter of the page does. It stays in charge.
      return;
    }
    if (isHolder(current)) {
      trap(current, rest);
      return;
    }
    const read = () => (before?.get ? before.get.call(owner) : current);
    Reflect.defineProperty(owner, key, {
      configurable: true,
      get: read,
      set(next) {
        const previous = read();
        if (before?.set) before.set.call(owner, next);
        else current = next;
        // Pages assign `a = a || {}` again and again.
        if (next !== previous && isHolder(next)) trap(next, rest);
      },
    });
  };
  trap(window, path.split("."));
}
