(url) => {
  // Generic cosmetic rules depend on the classes and ids of the page. New ones
  // are sent to the proxy, which answers with the selectors to hide.
  // Before the scriptlets, which can replace these.
  const send = window.fetch.bind(window);
  const later = window.setTimeout.bind(window);
  const seen = new Set();
  let classes = [];
  let ids = [];
  let timer = 0;
  let failures = 0;
  const add = (list, prefix, name) => {
    if (name && name.length < 200 && !seen.has(prefix + name)) {
      seen.add(prefix + name);
      list.push(name);
    }
  };
  const scan = (element) => {
    add(ids, "#", element.id);
    for (const name of element.classList ?? []) add(classes, ".", name);
  };
  const flush = async () => {
    timer = 0;
    if (classes.length + ids.length === 0) return;
    const sent = { url: location.href, classes: classes.splice(0, 500), ids: ids.splice(0, 500) };
    try {
      const body = JSON.stringify(sent);
      const answer = await send(url, { method: "POST", body, credentials: "omit", cache: "no-store" });
      if (!answer.ok) throw new Error();
      const selectors = await answer.json();
      if (selectors.length > 0) {
        // A constructed sheet needs no exception in the page's policy.
        const sheet = new CSSStyleSheet();
        for (const selector of selectors) {
          try {
            sheet.insertRule(`${selector}{display:none!important}`);
          } catch {}
        }
        document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
      }
      failures = 0;
    } catch {
      // Asked again a few times, then given up. What comes later is tried once.
      if (failures < 5) {
        failures++;
        classes.unshift(...sent.classes);
        ids.unshift(...sent.ids);
        // A timer that was set meanwhile would not wait long enough.
        clearTimeout(timer);
        timer = 0;
      }
    }
    if (classes.length + ids.length > 0) schedule();
  };
  const schedule = () => {
    timer ||= later(flush, 50 * 4 ** failures);
  };
  new MutationObserver((changes) => {
    for (const change of changes) {
      if (change.type === "attributes") scan(change.target);
      for (const node of change.addedNodes) {
        if (node.nodeType !== 1) continue;
        scan(node);
        for (const child of node.querySelectorAll("[id],[class]")) scan(child);
      }
    }
    schedule();
  }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ["class", "id"] });
  // What is there already, such as the class of `<html>`, is never reported.
  for (const element of document.querySelectorAll("[id],[class]")) scan(element);
  schedule();
}
