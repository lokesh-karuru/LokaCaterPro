const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const STATE_FILE = path.join(ROOT, 'data', 'state.json');
const USERS_FILE = path.join(ROOT, 'data', 'users.json');

const scrypt = (password, salt) =>
  crypto.scryptSync(password, salt, 64).toString('hex');

function passwordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${scrypt(password, salt)}`;
}

function verifyPassword(password, encoded) {
  const [salt, stored] = String(encoded).split(':');
  if (!salt || !stored) return false;
  const candidate = Buffer.from(scrypt(password, salt), 'hex');
  const expected = Buffer.from(stored, 'hex');
  return candidate.length === expected.length &&
    crypto.timingSafeEqual(candidate, expected);
}

function ensureUsers() {
  ensureStateDir();
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([
      { id: 1, name: 'AeroNexus Admin', email: 'admin@aeronexus.ai', passwordHash: passwordHash('Admin@123'), role: 'admin', status: 'Active' },
      { id: 2, name: 'AeroNexus User', email: 'user@aeronexus.ai', passwordHash: passwordHash('User@123'), role: 'user', status: 'Active' }
    ], null, 2));
  }
  return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
}

let users = ensureUsers();
const sessions = new Map();

function getSession(req) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/(?:^|;\s*)aeronexus_session=([^;]+)/);
  return match ? sessions.get(match[1]) : null;
}

function getCurrentUser(req) {
  const session = getSession(req);
  return session
    ? users.find(user => user.id === session.userId) || null
    : null;
}

const seedState = {
  flights: [
    { id: 'AI302', number: 'AI 302', status: 'Delayed', gate: 'A2', delayMinutes: 55, passengers: 248 },
    { id: 'SG328', number: 'SG 328', status: 'On Time', gate: 'C4', delayMinutes: 0, passengers: 186 },
    { id: 'UK811', number: 'UK 811', status: 'Delayed', gate: 'B6', delayMinutes: 32, passengers: 210 },
    { id: 'VY102', number: 'VY 102', status: 'On Time', gate: 'B5', delayMinutes: 0, passengers: 156 }
  ],
  gates: [
    { id: 'A2', terminal: 'T1', status: 'Occupied', flight: 'AI 302' },
    { id: 'B5', terminal: 'T2', status: 'Available', flight: null },
    { id: 'B6', terminal: 'T2', status: 'Occupied', flight: 'UK 811' },
    { id: 'C4', terminal: 'T3', status: 'Occupied', flight: 'SG 328' }
  ],
  disruptions: [
    { id: 'DSP-RAIN', category: 'Heavy Rainfall', severity: 'Critical', status: 'Active', location: 'Airport-wide' }
  ],
  recoveryPlans: [
    { id: 'RP-101', title: 'Heavy Rainfall Gate Reallocation', status: 'Pending Approval', priority: 'Critical', steps: ['Move arrivals to covered T2 gates.', 'Deploy reserve ground crews.', 'Stagger departure pushbacks.'] }
  ],
  alerts: [
    { id: 'ALT-1', severity: 'Critical', title: 'Heavy Rainfall & Wet Runway Advisory', read: false, resolved: false }
  ]
};

function ensureStateDir() {
  fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
}

function loadState() {
  ensureStateDir();
  if (!fs.existsSync(STATE_FILE)) {
    fs.writeFileSync(STATE_FILE, JSON.stringify(seedState, null, 2));
  }
  return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
}

let state = loadState();

function saveState() {
  ensureStateDir();
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(data));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 1_000_000) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!body) return resolve({});
      try { resolve(JSON.parse(body)); } catch { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function getMime(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon'
  }[ext] || 'application/octet-stream';
}

async function handleApi(req, res, pathname) {
  if (pathname === '/api/health' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, service: 'AeroNexus', time: new Date().toISOString() });
  }

  const cookieHeader = req.headers.cookie || '';
  const cookies = Object.fromEntries(cookieHeader.split(';').map(part => {
    const [key, ...rest] = part.trim().split('=');
    return [key, rest.join('=')];
  }).filter(([key]) => key));
  const session = sessions.get(cookies.aeronexus_session);
  const publicUser = user => ({
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    status: user.status
  });

  if (pathname === '/api/auth/register' && req.method === 'POST') {
    const body = await readJson(req);
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const role = 'user';
    if (name.length < 2 || !email.includes('@') || password.length < 8) {
      return sendJson(res, 400, { error: 'Enter a name, valid email, and password of at least 8 characters.' });
    }
    if (users.some(user => user.email.toLowerCase() === email)) {
      return sendJson(res, 409, { error: 'An account already exists with this email.' });
    }
    const user = {
      id: Date.now(),
      name,
      email,
      passwordHash: passwordHash(password),
      role,
      status: 'Active'
    };
    users.push(user);
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id, createdAt: Date.now() });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Set-Cookie': `aeronexus_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`
    });
    return res.end(JSON.stringify({ user: publicUser(user) }));
  }

  if (pathname === '/api/auth/login' && req.method === 'POST') {
    const body = await readJson(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const user = users.find(item => item.email.toLowerCase() === email);
    if (!user || user.status !== 'Active' || !verifyPassword(password, user.passwordHash)) {
      return sendJson(res, 401, { error: 'Invalid email or password.' });
    }
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id, createdAt: Date.now() });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Set-Cookie': `aeronexus_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`
    });
    return res.end(JSON.stringify({ user: publicUser(user) }));
  }

  if (pathname === '/api/auth/me' && req.method === 'GET') {
    if (!session) return sendJson(res, 401, { authenticated: false });
    const user = users.find(item => item.id === session.userId);
    return user
      ? sendJson(res, 200, { authenticated: true, user: publicUser(user) })
      : sendJson(res, 401, { authenticated: false });
  }

  if (pathname === '/api/auth/logout' && req.method === 'POST') {
    if (cookies.aeronexus_session) sessions.delete(cookies.aeronexus_session);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Set-Cookie': 'aeronexus_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'
    });
    return res.end(JSON.stringify({ ok: true }));
  }

  if (pathname === '/api/admin/users' && req.method === 'GET') {
    if (!session) return sendJson(res, 401, { error: 'Authentication required.' });
    const currentUser = users.find(user => user.id === session.userId);
    if (!currentUser || currentUser.role !== 'admin') {
      return sendJson(res, 403, { error: 'Admin access required.' });
    }
    return sendJson(res, 200, {
      users: users.map(publicUser).sort((a, b) => a.name.localeCompare(b.name))
    });
  }

  if (pathname === '/api/state' && req.method === 'GET') {
    return sendJson(res, 200, state);
  }

  if (pathname === '/api/flights' && req.method === 'GET') {
    return sendJson(res, 200, { flights: state.flights });
  }

  if (pathname === '/api/gates' && req.method === 'GET') {
    return sendJson(res, 200, { gates: state.gates });
  }

  if (pathname === '/api/recovery-plans' && req.method === 'GET') {
    return sendJson(res, 200, { plans: state.recoveryPlans });
  }

  const planMatch = pathname.match(/^\/api\/recovery-plans\/([^/]+)\/(approve|reject)$/);
  if (planMatch && req.method === 'POST') {
    const plan = state.recoveryPlans.find(item => item.id === planMatch[1]);
    if (!plan) return sendJson(res, 404, { error: 'Recovery plan not found' });
    plan.status = planMatch[2] === 'approve' ? 'Approved' : 'Rejected';
    plan.updatedAt = new Date().toISOString();
    saveState();
    return sendJson(res, 200, { plan });
  }

  if (pathname === '/api/weather/live' && req.method === 'GET') {
    try {
      const latitude = '17.2403';
      const longitude = '78.4294';
      const weatherUrl = `https://api.open-meteo.com/v1/forecast?latitude=${latitude}&longitude=${longitude}&current=temperature_2m,rain,wind_speed_10m`;
      const response = await fetch(weatherUrl);
      if (!response.ok) throw new Error(`Weather provider returned ${response.status}`);
      const data = await response.json();
      return sendJson(res, 200, {
        source: 'open-meteo',
        current: data.current,
        location: 'Hyderabad Airport'
      });
    } catch (error) {
      return sendJson(res, 502, { error: 'Live weather unavailable', fallback: true });
    }
  }

  if (pathname === '/api/ai/recovery-plan' && req.method === 'POST') {
    await readJson(req);
    return sendJson(res, 200, {
      source: 'AeroNexus Operations Engine',
      summary: 'Adopt covered gate reassignment, stagger turnarounds, and stage reserve ground crews.',
      steps: [
        'Reallocate delayed arrivals to covered gates.',
        'Deploy reserve ground turnaround crews.',
        'Stagger departure pushbacks by 10-minute intervals.',
        'Send multilingual passenger updates.'
      ]
    });
  }

  if (pathname === '/api/simulations/fog' && req.method === 'POST') {
    const disruption = {
      id: `DSP-VY102-${Date.now()}`,
      category: 'Heavy Fog',
      severity: 'High',
      status: 'Active',
      location: 'Runway 09R & T1 Approach',
      affectedFlight: 'VY 102',
      detectedAt: new Date().toISOString()
    };
    state.disruptions.unshift(disruption);
    state.flights = state.flights.map(flight =>
      flight.number === 'VY 102'
        ? { ...flight, status: 'Delayed', delayMinutes: 30, disruptionReason: 'Heavy Fog (RVR 350m)' }
        : flight
    );
    state.gates = state.gates.map(gate =>
      gate.id === 'B5' ? { ...gate, status: 'Reserved', flight: 'VY 102' } : gate
    );
    state.recoveryPlans.unshift({
      id: `RP-VY102-${Date.now()}`,
      title: 'VY 102 Heavy Fog Recovery',
      status: 'Pending Approval',
      priority: 'High',
      steps: ['Reserve gate B5.', 'Deploy follow-me fog vehicle.', 'Notify passengers.']
    });
    saveState();
    return sendJson(res, 200, { ok: true, disruption, state });
  }

  return sendJson(res, 404, { error: 'API endpoint not found' });
}

function serveStatic(req, res, pathname) {
  let relativePath = pathname === '/' ? 'f71.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
  const currentUser = getCurrentUser(req);

  if (pathname === '/') relativePath = 'f71.html';
  if (relativePath === 'auth.html' || relativePath === 'user.html') {
    res.writeHead(302, { Location: '/' });
    return res.end();
  }

  let filePath = path.resolve(ROOT, relativePath);
  const allowedRoot = path.resolve(ROOT);
  if (!filePath.startsWith(allowedRoot + path.sep)) {
    return sendJson(res, 403, { error: 'Forbidden' });
  }

  if (!fs.existsSync(filePath) && fs.existsSync(path.join(PUBLIC_DIR, relativePath))) {
    filePath = path.join(PUBLIC_DIR, relativePath);
  }

  fs.stat(filePath, (error, stats) => {
    if (error || !stats.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }
    res.writeHead(200, {
      'Content-Type': getMime(filePath),
      'Cache-Control': 'no-cache'
    });
    fs.createReadStream(filePath).pipe(res);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname.startsWith('/api/')) {
    handleApi(req, res, url.pathname).catch(error =>
      sendJson(res, 500, { error: error.message || 'Internal server error' })
    );
  } else {
    serveStatic(req, res, url.pathname);
  }
});

server.listen(PORT, HOST, () => {
  console.log(`AeroNexus running at http://${HOST}:${PORT}`);
});
