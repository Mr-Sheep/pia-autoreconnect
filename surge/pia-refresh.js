const PIA_USER = 'p0123456';
const PIA_PASS = 'xxx';

const PUBLIC_KEYS = {
  '<section-name1>': '<public-key1>',
  '<section-name2>': '<public-key2>',
};

const CHECK_URL = 'http://1.1.1.1/cdn-cgi/trace';
const FAILURE_NOTICE_KEY = 'pia-refresh-last-failure-notice';
const KEY_PATTERN = /^([A-Za-z0-9+/]{43}=|[0-9a-fA-F]{64})$/;

function request(method, options) {
  return new Promise((resolve, reject) => {
    $httpClient[method](options, (error, response, data) => {
      if (error) reject(new Error(`${options.url.split('?')[0]}: ${error}`));
      else resolve({ status: response.status, data });
    });
  });
}

function api(method, path, body) {
  return new Promise((resolve) => $httpAPI(method, path, body, resolve));
}

function parseJSON(text) {
  try {
    return JSON.parse(text);
  } catch (e) {
    return null;
  }
}

function parseRegionMap(argument) {
  const map = {};
  for (const pair of argument.split('&')) {
    const [section, region] = pair.split('=').map((s) => s.trim());
    if (section && region) map[section] = region;
  }
  return map;
}

async function loadTunnels() {
  const regions = parseRegionMap(typeof $argument === 'string' ? $argument : '');
  const sections = Object.keys(regions);
  if (!sections.length) {
    throw new Error('no tunnels in the script argument, e.g. argument="<section-name1>=us_seattle"');
  }
  const proxy = await api('GET', '/v1/profiles/section', { name: 'Proxy' });
  if (!proxy || proxy.error) throw new Error(`reading [Proxy]: ${proxy ? proxy.error : 'no response'}`);
  const policies = {};
  for (const line of String(proxy.content).split('\n')) {
    if (/^\s*(#|\/\/|;)/.test(line)) continue;
    const match = /^\s*(.+?)\s*=\s*wireguard\s*,.*\bsection-name\s*=\s*([^,\s]+)/.exec(line);
    if (match) policies[match[2]] = match[1];
  }
  return sections.map((section) => {
    if (!policies[section]) throw new Error(`no wireguard policy in [Proxy] with section-name=${section}`);
    if (!PUBLIC_KEYS[section]) throw new Error(`no public key for ${section} in PUBLIC_KEYS`);
    return {
      section,
      region: regions[section],
      policy: policies[section],
      publicKey: PUBLIC_KEYS[section],
    };
  });
}

async function tunnelWorks(tunnel) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const res = await request('get', { url: CHECK_URL, policy: tunnel.policy, timeout: 8 });
      if (res.status === 204 || res.status === 200) return true;
      console.log(`${tunnel.policy}: check attempt ${attempt} got HTTP ${res.status}`);
    } catch (e) {
      console.log(`${tunnel.policy}: check attempt ${attempt} failed: ${e.message}`);
    }
  }
  return false;
}

async function fetchRegions() {
  const res = await request('get', {
    url: 'https://serverlist.piaservers.net/vpninfo/servers/v6',
    policy: 'DIRECT',
    timeout: 10,
  });
  // The first line is the JSON server list; a signature follows it.
  const list = parseJSON(res.data.split('\n')[0]);
  if (!list || !list.regions) throw new Error('could not read the PIA server list');
  return list.regions;
}

function pickServer(regions, tunnel, currentEndpoint) {
  const region = regions.find((r) => r.id === tunnel.region);
  const servers = (region && region.servers.wg) || [];
  if (!servers.length) throw new Error(`no WireGuard servers for region ${tunnel.region}`);
  const others = servers.filter((s) => s.ip !== currentEndpoint);
  const pool = others.length ? others : servers;
  return pool[Math.floor(Math.random() * pool.length)];
}

async function getToken() {
  const boundary = `pia${Date.now()}`;
  const field = (name, value) =>
    `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`;
  const res = await request('post', {
    url: 'https://www.privateinternetaccess.com/api/client/v2/token',
    policy: 'DIRECT',
    timeout: 10,
    headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
    body: field('username', PIA_USER) + field('password', PIA_PASS) + `--${boundary}--\r\n`,
  });
  const json = parseJSON(res.data);
  if (!json || !json.token) {
    throw new Error(`token request failed (HTTP ${res.status}): ${String(res.data).slice(0, 200)}`);
  }
  return json.token;
}

async function addKey(server, token, publicKey) {
  const res = await request('get', {
    url: `https://${server.ip}:1337/addKey?pt=${encodeURIComponent(token)}&pubkey=${encodeURIComponent(publicKey)}`,
    policy: 'DIRECT',
    timeout: 10,
    insecure: true,
  });
  const json = parseJSON(res.data);
  if (!json || json.status !== 'OK') {
    throw new Error(`addKey on ${server.cn} failed (HTTP ${res.status}): ${String(res.data).slice(0, 200)}`);
  }
  return json;
}

async function readSection(tunnel) {
  const name = `WireGuard ${tunnel.section}`;
  const result = await api('GET', '/v1/profiles/section', { name });
  if (!result || result.error) throw new Error(`reading [${name}]: ${result ? result.error : 'no response'}`);
  return result;
}

function currentEndpoint(content) {
  const match = /endpoint\s*=\s*([^:,\s)]+)/.exec(content || '');
  return match ? match[1] : null;
}

function keptLines(tunnel, content) {
  const kept = (content || '').split('\n').filter((line) => line.trim() && !/^\s*(self-ip|peer)\s*=/.test(line));
  const keyLine = kept.find((line) => /^\s*private-key\s*=/.test(line));
  const key = keyLine ? keyLine.slice(keyLine.indexOf('=') + 1).trim() : '';
  const usesKeystore = kept.some((line) => /^\s*private-key-keystore-name\s*=/.test(line));
  if (!usesKeystore && !KEY_PATTERN.test(key)) {
    throw new Error(`can't read the private key in [WireGuard ${tunnel.section}]`);
  }
  return kept;
}

async function writeSection(tunnel, server, wg) {
  const name = `WireGuard ${tunnel.section}`;
  const current = await readSection(tunnel);
  const content = [
    ...keptLines(tunnel, current.content),
    `self-ip = ${wg.peer_ip.split('/')[0]}`,
    `peer = (public-key = ${wg.server_key}, allowed-ips = 0.0.0.0/0, endpoint = ${server.ip}:${wg.server_port}, keepalive = 25)`,
  ].join('\n');
  const result = await api('POST', '/v1/profiles/section', { name, content, revision: current.revision });
  if (!result || result.error) throw new Error(`writing [${name}]: ${result ? result.error : 'no response'}`);
}

function notifyFailure(message) {
  const last = Number($persistentStore.read(FAILURE_NOTICE_KEY) || 0);
  if (Date.now() - last < 3600 * 1000) return;
  $persistentStore.write(String(Date.now()), FAILURE_NOTICE_KEY);
  $notification.post('PIA refresh failed', '', message);
}

(async () => {
  const tunnels = await loadTunnels();
  const health = await Promise.all(tunnels.map(tunnelWorks));
  const broken = tunnels.filter((tunnel, i) => !health[i]);
  if (!broken.length) return;
  console.log(`PIA not working: ${broken.map((t) => t.policy).join(', ')}`);

  const regions = await fetchRegions();
  const token = await getToken();
  const failures = [];
  const ready = [];
  for (const tunnel of broken) {
    try {
      const { content } = await readSection(tunnel);
      keptLines(tunnel, content);
      const server = pickServer(regions, tunnel, currentEndpoint(content));
      const wg = await addKey(server, token, tunnel.publicKey);
      ready.push({ tunnel, server, wg });
    } catch (e) {
      failures.push(`${tunnel.policy}: ${e.message}`);
    }
  }

  const fixed = [];
  for (const { tunnel, server, wg } of ready) {
    try {
      await writeSection(tunnel, server, wg);
      fixed.push(`${tunnel.policy}: ${server.cn}`);
    } catch (e) {
      failures.push(`${tunnel.policy}: ${e.message}`);
    }
  }

  if (fixed.length) {
    console.log(`PIA reconnected: ${fixed.join(', ')}`);
    $notification.post('PIA reconnected', '', fixed.join('\n'));
  }
  if (failures.length) throw new Error(failures.join('\n'));
  $persistentStore.write('', FAILURE_NOTICE_KEY);
})()
  .catch((e) => {
    console.log(`PIA refresh failed: ${e.message}`);
    notifyFailure(e.message);
  })
  .finally(() => $done());
