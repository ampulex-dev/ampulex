// The automatic proxy configuration. Ahead of it the proxy defines `proxy`, the
// answer for everything else, and the names of this network as keys of three
// objects: `domains` (a name and all below it), `names` (that name alone) and
// `parents` (all below a name, from `*.` records).
function FindProxyForURL(url, host) {
  if (
    isPlainHostName(host) ||
    shExpMatch(host, '*.local') ||
    shExpMatch(host, '*.lan') ||
    // Only of addresses: names such as 10.ads.example are public.
    (/^\d+\.\d+\.\d+\.\d+$/.test(host) && /^(127|10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(host)) ||
    host.indexOf(':') >= 0
  )
    return 'DIRECT';
  // The proxy refuses this server and most private addresses, to which the
  // names of this network lead.
  var has = Object.prototype.hasOwnProperty;
  var name = host.toLowerCase().replace(/\.$/, '');
  if (has.call(names, name) || has.call(domains, name)) return 'DIRECT';
  for (var dot = name.indexOf('.'); dot >= 0; dot = name.indexOf('.', dot + 1)) {
    var parent = name.slice(dot + 1);
    if (has.call(domains, parent) || has.call(parents, parent)) return 'DIRECT';
  }
  return proxy;
}
