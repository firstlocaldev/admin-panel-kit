const net = require('net');

const IPV6_GROUPS = 8;
const IPV6_PREFIX_GROUPS = 4; // /64: one home or office gets a whole /64, so lock the network, not one address

// 2001:db8::1.2.3.4 -> 2001:db8::102:304, so the groups can be counted
function dottedTailToHex(ip) {
  const m = ip.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return ip;
  const [a, b, c, d] = m.slice(2).map(Number);
  return `${m[1]}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
}

// What to count failures by: the IPv4 address itself, or the /64 network of an IPv6 address.
function ipKey(ip) {
  if (typeof ip !== 'string' || !ip) return '';
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i); // IPv4 inside IPv6 (what Express shows on dual-stack)
  if (mapped) return mapped[1];
  const zoneless = ip.split('%')[0]; // drop the zone id (fe80::1%eth0)
  if (!net.isIPv6(zoneless)) return ip;
  const bare = dottedTailToHex(zoneless);
  const [head, tail] = bare.split('::');
  const part = (text) => (text ? text.split(':') : []);
  const front = part(head);
  const back = part(tail);
  const gap = bare.includes('::') ? Array(IPV6_GROUPS - front.length - back.length).fill('0') : [];
  const groups = [...front, ...gap, ...back].slice(0, IPV6_PREFIX_GROUPS).map((g) => parseInt(g, 16).toString(16));
  return `${groups.join(':')}::/64`;
}

module.exports = { ipKey };
