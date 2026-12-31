function ampulexAbortOnRead(path) {
  const marker = `ampulex-${Math.random()}`;
  addEventListener("error", (event) => event.error?.message === marker && event.preventDefault());
  // Functions carry properties too, such as the settings of a library.
  const isHolder = (value) => value !== null && (typeof value === "object" || typeof value === "function");
  const trap = (owner, keys) => {
    const [key, ...rest] = keys;
    if (rest.length === 0) {
      const old = Object.getOwnPropertyDescriptor(owner, key);
      if (old && !old.configurable) return;
      Object.defineProperty(owner, key, {
        configurable: true,
        get() {
          throw new ReferenceError(marker);
        },
        set() {},
      });
      return;
    }
    let current = owner[key];
    if (isHolder(current)) {
      trap(current, rest);
      return;
    }
    Object.defineProperty(owner, key, {
      configurable: true,
      get: () => current,
      set(next) {
        current = next;
        if (isHolder(next)) trap(next, rest);
      },
    });
  };
  trap(window, path.split("."));
}
