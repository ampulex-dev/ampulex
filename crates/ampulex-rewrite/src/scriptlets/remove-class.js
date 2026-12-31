function ampulexRemoveClass(names, selector) {
  const list = (names ?? "").split(/\s*\|\s*/).filter(Boolean);
  if (list.length === 0) return;
  const target = selector || list.map((name) => `.${name}`).join(",");
  const run = () => {
    for (const element of document.querySelectorAll(target)) {
      // Removing a class that is not there changes the attribute too, which
      // would call for another run without end.
      for (const name of list) if (element.classList.contains(name)) element.classList.remove(name);
    }
  };
  run();
  new MutationObserver(run).observe(document, { subtree: true, childList: true, attributeFilter: ["class"] });
}
