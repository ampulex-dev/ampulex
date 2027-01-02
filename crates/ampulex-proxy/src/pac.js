// The automatic proxy configuration. Ahead of it the proxy defines `proxy`, the
// answer for everything else, `other`, the one for `share` percent of the sites
// when two instances divide them, and the names of this network as keys of three
// objects: `domains` (a name and all below it), `names` (that name alone) and
// `parents` (all below a name, from `*.` records).
function FindProxyForURL(url, host) {
  if (
    isPlainHostName(host) ||
    shExpMatch(host, '*.local') ||
    shExpMatch(host, '*.lan') ||
    // Only of addresses: names such as 10.ads.example are public. Those from
    // 100.64 to 100.127 are of Tailscale, or of the provider.
    (/^\d+\.\d+\.\d+\.\d+$/.test(host) &&
      /^(127|10|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(host)) ||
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
  // A site always gets the same one, so that its connections stay together.
  var hash = 0;
  for (var at = 0; at < name.length; at++) hash = (hash * 31 + name.charCodeAt(at)) % 1000003;
  return hash % 100 < share ? other : proxy;
}
