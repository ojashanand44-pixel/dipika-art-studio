/**
 * ╔══════════════════════════════════════════════════════╗
 * ║   DIPIKA ART — BACKEND SERVER                        ║
 * ║   Node.js built-ins only · No npm dependencies       ║
 * ║   Port: 3000                                         ║
 * ╚══════════════════════════════════════════════════════╝
 *
 * API Routes:
 *  GET    /api/artworks           – list all / filter
 *  GET    /api/artworks/:id       – single artwork + bump view count
 *  POST   /api/artworks           – create artwork (admin)
 *  PUT    /api/artworks/:id       – update artwork (admin)
 *  DELETE /api/artworks/:id       – delete artwork (admin)
 *
 *  POST   /api/orders             – place an order / enquiry
 *  GET    /api/orders             – list orders (admin)
 *  PUT    /api/orders/:id         – update order status (admin)
 *
 *  POST   /api/commissions        – submit commission request
 *  GET    /api/commissions        – list commissions (admin)
 *  PUT    /api/commissions/:id    – update commission status (admin)
 *
 *  POST   /api/newsletter         – subscribe
 *  GET    /api/newsletter         – list subscribers (admin)
 *  DELETE /api/newsletter/:email  – unsubscribe
 *
 *  POST   /api/auth/login         – admin login → token
 *  POST   /api/auth/logout        – invalidate token
 *  GET    /api/auth/me            – verify token
 *
 *  GET    /api/stats              – dashboard stats (admin)
 *
 *  Static files served from /public
 */

'use strict';

const http    = require('http');
const fs      = require('fs');
const path    = require('path');
const crypto  = require('crypto');
const url     = require('url');

const PORT     = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const PUB_DIR  = path.join(__dirname, 'public');

/* ══════════════════════════════════════
   DATABASE — flat JSON files
══════════════════════════════════════ */
const DB = {
  _cache: {},

  _file(name) { return path.join(DATA_DIR, `${name}.json`); },

  read(name) {
    if (this._cache[name]) return structuredClone(this._cache[name]);
    try {
      const raw = fs.readFileSync(this._file(name), 'utf8');
      this._cache[name] = JSON.parse(raw);
    } catch { this._cache[name] = []; }
    return structuredClone(this._cache[name]);
  },

  write(name, data) {
    delete this._cache[name]; // invalidate so next read is fresh
    this._cache[name] = structuredClone(data);
    fs.writeFileSync(this._file(name), JSON.stringify(data, null, 2));
  }
};

/* ══════════════════════════════════════
   AUTH — token store (in-memory)
══════════════════════════════════════ */
const TOKEN_TTL = 1000 * 60 * 60 * 24 * 7; // 7 days

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}
function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}
function issueToken(userId) {
  const token = generateToken();
  const tokens = DB.read('tokens') || {};
  tokens[token] = { userId, expiresAt: Date.now() + TOKEN_TTL };
  DB.write('tokens', tokens);
  return token;
}
function verifyToken(token) {
  if (!token) return null;
  const tokens = DB.read('tokens') || {};
  const entry = tokens[token];
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) { 
    delete tokens[token]; 
    DB.write('tokens', tokens);
    return null; 
  }
  return entry;
}
function revokeToken(token) { 
  const tokens = DB.read('tokens') || {};
  delete tokens[token]; 
  DB.write('tokens', tokens);
}

function requireAuth(req, res) {
  const auth  = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  const entry = verifyToken(token);
  if (!entry) {
    sendJSON(res, 401, { error: 'Unauthorized' });
    return null;
  }
  const users = DB.read('users');
  const user = users.find(u => u.id === entry.userId);
  if (!user) {
    sendJSON(res, 401, { error: 'Unauthorized' });
    return null;
  }
  return user;
}

function requireAdmin(req, res) {
  const user = requireAuth(req, res);
  if (!user) return null;
  if (user.role !== 'admin') {
    sendJSON(res, 403, { error: 'Forbidden: Admin only' });
    return null;
  }
  return user;
}

/* ══════════════════════════════════════
   HELPERS
══════════════════════════════════════ */
function uid(prefix = 'id') {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
}

function sendJSON(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type':                'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers':'Authorization, Content-Type',
    'Access-Control-Allow-Methods':'GET, POST, PUT, DELETE, OPTIONS',
    'Content-Length':              Buffer.byteLength(payload)
  });
  res.end(payload);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; if (body.length > 1e6) req.destroy(); });
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { resolve({}); }
    });
    req.on('error', reject);
  });
}

// Parse multipart/form-data for file uploads
function readMultipart(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const buf = Buffer.concat(chunks);
      const ct = req.headers['content-type'] || '';
      const bm = ct.match(/boundary=(.+)$/);
      if (!bm) return resolve({});
      const boundary = Buffer.from('--' + bm[1]);
      const parts = [];
      let start = 0;
      while (start < buf.length) {
        const bIdx = buf.indexOf(boundary, start);
        if (bIdx === -1) break;
        const after = bIdx + boundary.length;
        if (buf[after] === 45 && buf[after + 1] === 45) break; // --
        const headerEnd = buf.indexOf(Buffer.from('\r\n\r\n'), after);
        if (headerEnd === -1) break;
        const headerStr = buf.slice(after + 2, headerEnd).toString();
        const dataStart = headerEnd + 4;
        const nextBound = buf.indexOf(boundary, dataStart);
        const dataEnd   = nextBound === -1 ? buf.length : nextBound - 2;
        const data = buf.slice(dataStart, dataEnd);
        const nameM = headerStr.match(/name="([^"]+)"/);
        const fileM = headerStr.match(/filename="([^"]+)"/);
        if (nameM) parts.push({ name: nameM[1], filename: fileM?.[1], data });
        start = nextBound === -1 ? buf.length : nextBound;
      }
      resolve(parts);
    });
    req.on('error', reject);
  });
}


function serveStatic(res, filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const mime = {
    '.html': 'text/html',
    '.css':  'text/css',
    '.js':   'text/javascript',
    '.json': 'application/json',
    '.png':  'image/png',
    '.jpg':  'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.webp': 'image/webp',
    '.gif':  'image/gif',
    '.svg':  'image/svg+xml',
    '.ico':  'image/x-icon',
    '.woff2':'font/woff2',
  }[ext] || 'application/octet-stream';

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
      return;
    }
    res.writeHead(200, {
      'Content-Type':  mime,
      'Cache-Control': ext === '.html' ? 'no-cache' : 'max-age=86400'
    });
    res.end(data);
  });
}

function paginate(arr, query) {
  const page  = Math.max(1, parseInt(query.page)  || 1);
  const limit = Math.min(50, parseInt(query.limit) || 20);
  const start = (page - 1) * limit;
  return {
    data:  arr.slice(start, start + limit),
    total: arr.length,
    page,
    limit,
    pages: Math.ceil(arr.length / limit)
  };
}

/* ══════════════════════════════════════
   ROUTE HANDLERS
══════════════════════════════════════ */

// ── ARTWORKS ──────────────────────────
async function handleArtworks(req, res, parts, query) {
  const id     = parts[2];
  const method = req.method;

  // GET /api/artworks
  if (method === 'GET' && !id) {
    let works = DB.read('artworks');
    if (query.category && query.category !== 'all') {
      works = works.filter(w => w.category === query.category);
    }
    if (query.sold !== undefined) {
      works = works.filter(w => w.sold === (query.sold === 'true'));
    }
    if (query.featured) {
      works = works.filter(w => w.featured);
    }
    if (query.q) {
      const q = query.q.toLowerCase();
      works = works.filter(w =>
        w.title.toLowerCase().includes(q) ||
        w.medium.toLowerCase().includes(q) ||
        (w.tags || []).some(t => t.includes(q))
      );
    }
    // Sort
    const sort = query.sort || 'newest';
    if (sort === 'price_asc')  works.sort((a, b) => a.price - b.price);
    if (sort === 'price_desc') works.sort((a, b) => b.price - a.price);
    if (sort === 'newest')     works.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    if (sort === 'popular')    works.sort((a, b) => b.views - a.views);

    return sendJSON(res, 200, paginate(works, query));
  }

  // GET /api/artworks/:id
  if (method === 'GET' && id) {
    const works = DB.read('artworks');
    const idx   = works.findIndex(w => w.id === id);
    if (idx === -1) return sendJSON(res, 404, { error: 'Not found' });
    works[idx].views = (works[idx].views || 0) + 1;
    DB.write('artworks', works);
    return sendJSON(res, 200, works[idx]);
  }

  // POST /api/artworks  (admin)
  if (method === 'POST') {
    if (!requireAdmin(req, res)) return;
    const body  = await readBody(req);
    const works = DB.read('artworks');
    const artwork = {
      id:          uid('aw'),
      title:       body.title       || 'Untitled',
      medium:      body.medium      || '',
      category:    body.category    || 'other',
      size:        body.size        || '',
      price:       Number(body.price) || 0,
      year:        Number(body.year)  || new Date().getFullYear(),
      description: body.description || '',
      shipping:    body.shipping    || 'Free shipping with certificate',
      sold:        false,
      featured:    body.featured    || false,
      image:       body.image       || '',
      tags:        body.tags        || [],
      createdAt:   new Date().toISOString(),
      views:       0
    };
    works.push(artwork);
    DB.write('artworks', works);
    return sendJSON(res, 201, artwork);
  }

  // PUT /api/artworks/:id  (admin)
  if (method === 'PUT' && id) {
    if (!requireAdmin(req, res)) return;
    const body  = await readBody(req);
    const works = DB.read('artworks');
    const idx   = works.findIndex(w => w.id === id);
    if (idx === -1) return sendJSON(res, 404, { error: 'Not found' });
    const allowed = ['title','medium','category','size','price','year','description','shipping','sold','featured','image','tags'];
    allowed.forEach(k => { if (body[k] !== undefined) works[idx][k] = body[k]; });
    works[idx].updatedAt = new Date().toISOString();
    DB.write('artworks', works);
    return sendJSON(res, 200, works[idx]);
  }

  // DELETE /api/artworks/:id  (admin)
  if (method === 'DELETE' && id) {
    if (!requireAdmin(req, res)) return;
    let works = DB.read('artworks');
    const before = works.length;
    works = works.filter(w => w.id !== id);
    if (works.length === before) return sendJSON(res, 404, { error: 'Not found' });
    DB.write('artworks', works);
    return sendJSON(res, 200, { deleted: id });
  }

  sendJSON(res, 405, { error: 'Method not allowed' });
}

// ── ORDERS ───────────────────────────
async function handleOrders(req, res, parts, query) {
  const id     = parts[2];
  const method = req.method;

  // GET /api/orders/me (customer)
  if (method === 'GET' && id === 'me') {
    const user = requireAuth(req, res);
    if (!user) return;
    let orders = DB.read('orders').filter(o => o.userId === user.id);
    orders.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    return sendJSON(res, 200, paginate(orders, query));
  }

  // GET /api/orders (admin)
  if (method === 'GET' && !id) {
    if (!requireAdmin(req, res)) return;
    let orders = DB.read('orders');
    if (query.status) orders = orders.filter(o => o.status === query.status);
    orders.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    return sendJSON(res, 200, paginate(orders, query));
  }

  // POST /api/orders/init-payment — eSewa Initialization
  if (method === 'POST' && id === 'init-payment') {
    const user = requireAuth(req, res);
    if (!user) return;
    const body   = await readBody(req);
    const works  = DB.read('artworks');
    const orders = DB.read('orders');

    const artworkIndex = works.findIndex(w => w.id === body.artworkId);
    if (artworkIndex === -1) return sendJSON(res, 404, { error: 'Artwork not found' });
    const artwork = works[artworkIndex];
    if (artwork.sold) return sendJSON(res, 400, { error: 'Artwork already sold' });

    if (!body.shippingAddress) {
      return sendJSON(res, 400, { error: 'Shipping details required' });
    }

    // Create a pending order
    const orderId = uid('ord');
    const order = {
      id:          orderId,
      userId:      user.id,
      artworkId:   artwork.id,
      artworkTitle:artwork.title,
      price:       artwork.price,
      buyerName:   user.username,
      buyerCity:   body.shippingAddress,
      status:      'pending_payment',
      createdAt:   new Date().toISOString()
    };
    orders.push(order);
    DB.write('orders', orders);

    // Generate eSewa Signature
    const total_amount = artwork.price;
    const transaction_uuid = orderId;
    const product_code = 'EPAYTEST';
    const secret = '8gBm/:&EnhH.1/q';

    const message = `total_amount=${total_amount},transaction_uuid=${transaction_uuid},product_code=${product_code}`;
    const hash = crypto.createHmac('sha256', secret).update(message).digest('base64');

    return sendJSON(res, 200, {
      amount: total_amount,
      tax_amount: 0,
      total_amount: total_amount,
      transaction_uuid: transaction_uuid,
      product_code: product_code,
      product_service_charge: 0,
      product_delivery_charge: 0,
      success_url: 'http://localhost:3000/api/orders/verify-payment',
      failure_url: 'http://localhost:3000/?payment=failed',
      signed_field_names: 'total_amount,transaction_uuid,product_code',
      signature: hash
    });
  }

  // GET /api/orders/verify-payment — eSewa Callback
  if (method === 'GET' && id === 'verify-payment') {
    const urlObj = new URL(req.url, `http://${req.headers.host}`);
    const dataParam = urlObj.searchParams.get('data');
    
    if (!dataParam) {
      res.writeHead(302, { 'Location': '/?payment=failed' });
      return res.end();
    }
    
    let decodedData;
    try {
      const buffer = Buffer.from(dataParam, 'base64');
      decodedData = JSON.parse(buffer.toString('utf-8'));
    } catch (err) {
      res.writeHead(302, { 'Location': '/?payment=failed' });
      return res.end();
    }

    // Verify signature
    const secret = '8gBm/:&EnhH.1/q';
    // eSewa returns total_amount as a string, sometimes with commas. We must ensure it matches.
    const message = `total_amount=${decodedData.total_amount.replace(/,/g, '')},transaction_uuid=${decodedData.transaction_uuid},product_code=${decodedData.product_code}`;
    const hash = crypto.createHmac('sha256', secret).update(message).digest('base64');

    if (hash !== decodedData.signature || decodedData.status !== 'COMPLETE') {
      console.log('eSewa Verification Failed:', decodedData);
      res.writeHead(302, { 'Location': '/?payment=failed' });
      return res.end();
    }

    // Payment is authentic!
    const orders = DB.read('orders');
    const works = DB.read('artworks');
    const orderIndex = orders.findIndex(o => o.id === decodedData.transaction_uuid);
    
    if (orderIndex !== -1 && orders[orderIndex].status === 'pending_payment') {
      orders[orderIndex].status = 'confirmed';
      DB.write('orders', orders);
      
      const artIndex = works.findIndex(w => w.id === orders[orderIndex].artworkId);
      if (artIndex !== -1) {
        works[artIndex].sold = true;
        DB.write('artworks', works);
      }
      console.log(`\\n✅ ESEWA PAYMENT SUCCESS: ${works[artIndex].title} — Order ID: ${decodedData.transaction_uuid}`);
    }

    res.writeHead(302, { 'Location': '/?payment=success' });
    return res.end();
  }

  // POST /api/orders/gpay-checkout — Google Pay Test Simulation
  if (method === 'POST' && id === 'gpay-checkout') {
    const user = requireAuth(req, res);
    if (!user) return;
    const body   = await readBody(req);
    const works  = DB.read('artworks');
    const orders = DB.read('orders');

    const artworkIndex = works.findIndex(w => w.id === body.artworkId);
    if (artworkIndex === -1) return sendJSON(res, 404, { error: 'Artwork not found' });
    const artwork = works[artworkIndex];
    if (artwork.sold) return sendJSON(res, 400, { error: 'Artwork already sold' });

    if (!body.shippingAddress || !body.paymentData) {
      return sendJSON(res, 400, { error: 'Payment data and shipping details required' });
    }

    // Google Pay token received. In test mode we just accept it and mark as sold.
    works[artworkIndex].sold = true;
    DB.write('artworks', works);

    const orderId = uid('ord');
    const order = {
      id:          orderId,
      userId:      user.id,
      artworkId:   artwork.id,
      artworkTitle:artwork.title,
      price:       artwork.price,
      buyerName:   user.username,
      buyerCity:   body.shippingAddress,
      status:      'confirmed', // paid via GPay Test
      createdAt:   new Date().toISOString()
    };
    orders.push(order);
    DB.write('orders', orders);

    console.log(`\n✅ GOOGLE PAY (TEST) SUCCESS: ${artwork.title} — Order ID: ${orderId}`);
    return sendJSON(res, 201, { success: true, orderId: orderId, message: "Google Pay successful!" });
  }

  // POST /api/orders — place enquiry/order
  if (method === 'POST' && !id) {
    const body   = await readBody(req);
    const works  = DB.read('artworks');
    const orders = DB.read('orders');

    // Validate artwork
    const artwork = works.find(w => w.id === body.artworkId);
    if (!artwork)      return sendJSON(res, 404,  { error: 'Artwork not found' });
    if (artwork.sold)  return sendJSON(res, 400,  { error: 'Artwork already sold' });

    const order = {
      id:          uid('ord'),
      artworkId:   artwork.id,
      artworkTitle:artwork.title,
      price:       artwork.price,
      buyerName:   body.name  || '',
      buyerEmail:  body.email || '',
      buyerPhone:  body.phone || '',
      buyerCity:   body.city  || '',
      message:     body.message || '',
      status:      'pending',   // pending → confirmed → shipped → delivered
      createdAt:   new Date().toISOString()
    };

    // Validate
    if (!order.buyerName || !order.buyerEmail) {
      return sendJSON(res, 400, { error: 'Name and email are required' });
    }

    orders.push(order);
    DB.write('orders', orders);

    // Log to console (would email in production)
    console.log(`\n📦 NEW ORDER: ${artwork.title} — ${order.buyerName} (${order.buyerEmail})`);

    return sendJSON(res, 201, { success: true, orderId: order.id, message: "Enquiry received! Dipika will contact you within 24 hours." });
  }

  // PUT /api/orders/:id (admin)
  if (method === 'PUT' && id) {
    if (!requireAdmin(req, res)) return;
    const body   = await readBody(req);
    const orders = DB.read('orders');
    const idx    = orders.findIndex(o => o.id === id);
    if (idx === -1) return sendJSON(res, 404, { error: 'Not found' });
    const allowed = ['status', 'notes', 'trackingNumber'];
    allowed.forEach(k => { if (body[k] !== undefined) orders[idx][k] = body[k]; });

    // If confirmed → mark artwork as sold
    if (body.status === 'confirmed') {
      const works = DB.read('artworks');
      const wi    = works.findIndex(w => w.id === orders[idx].artworkId);
      if (wi !== -1) { works[wi].sold = true; DB.write('artworks', works); }
    }

    orders[idx].updatedAt = new Date().toISOString();
    DB.write('orders', orders);
    return sendJSON(res, 200, orders[idx]);
  }

  sendJSON(res, 405, { error: 'Method not allowed' });
}

// ── COMMISSIONS ──────────────────────
async function handleCommissions(req, res, parts, query) {
  const id     = parts[2];
  const method = req.method;

  // GET /api/commissions (admin)
  if (method === 'GET') {
    if (!requireAdmin(req, res)) return;
    let comms = DB.read('commissions');
    if (query.status) comms = comms.filter(c => c.status === query.status);
    comms.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    return sendJSON(res, 200, paginate(comms, query));
  }

  // POST /api/commissions
  if (method === 'POST') {
    const body  = await readBody(req);
    const comms = DB.read('commissions');

    if (!body.name || !body.email) {
      return sendJSON(res, 400, { error: 'Name and email are required' });
    }

    const commission = {
      id:         uid('comm'),
      name:       body.name    || '',
      email:      body.email   || '',
      phone:      body.phone   || '',
      subject:    body.subject || '',
      size:       body.size    || '',
      budget:     body.budget  || '',
      description:body.description || '',
      status:     'new',   // new → reviewing → accepted → in_progress → delivered
      createdAt:  new Date().toISOString()
    };

    comms.push(commission);
    DB.write('commissions', comms);

    console.log(`\n🎨 NEW COMMISSION: ${commission.name} (${commission.email}) — ${commission.subject}`);

    return sendJSON(res, 201, { success: true, id: commission.id, message: "Commission request received! Dipika will be in touch within 48 hours." });
  }

  // PUT /api/commissions/:id (admin)
  if (method === 'PUT' && id) {
    if (!requireAdmin(req, res)) return;
    const body  = await readBody(req);
    const comms = DB.read('commissions');
    const idx   = comms.findIndex(c => c.id === id);
    if (idx === -1) return sendJSON(res, 404, { error: 'Not found' });
    ['status', 'adminNotes', 'agreedPrice', 'deadline'].forEach(k => {
      if (body[k] !== undefined) comms[idx][k] = body[k];
    });
    comms[idx].updatedAt = new Date().toISOString();
    DB.write('commissions', comms);
    return sendJSON(res, 200, comms[idx]);
  }

  sendJSON(res, 405, { error: 'Method not allowed' });
}

// ── NEWSLETTER ───────────────────────
async function handleNewsletter(req, res, parts, query) {
  const method = req.method;
  const email  = parts[2] ? decodeURIComponent(parts[2]) : null;

  // POST /api/newsletter
  if (method === 'POST') {
    const body = await readBody(req);
    const subs = DB.read('newsletter');
    const addr = (body.email || '').toLowerCase().trim();

    if (!addr || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr)) {
      return sendJSON(res, 400, { error: 'Invalid email address' });
    }
    if (subs.find(s => s.email === addr)) {
      return sendJSON(res, 409, { error: 'Already subscribed' });
    }

    subs.push({ id: uid('sub'), email: addr, subscribedAt: new Date().toISOString() });
    DB.write('newsletter', subs);
    console.log(`\n📧 NEWSLETTER: ${addr} subscribed`);
    return sendJSON(res, 201, { success: true, message: 'You\'re subscribed!' });
  }

  // GET /api/newsletter (admin)
  if (method === 'GET') {
    if (!requireAdmin(req, res)) return;
    const subs = DB.read('newsletter');
    return sendJSON(res, 200, paginate(subs, query));
  }

  // DELETE /api/newsletter/:email
  if (method === 'DELETE' && email) {
    let subs = DB.read('newsletter');
    const before = subs.length;
    subs = subs.filter(s => s.email !== email.toLowerCase());
    if (subs.length === before) return sendJSON(res, 404, { error: 'Email not found' });
    DB.write('newsletter', subs);
    return sendJSON(res, 200, { success: true });
  }

  sendJSON(res, 405, { error: 'Method not allowed' });
}

// ── AUTH ─────────────────────────────
async function handleAuth(req, res, parts) {
  const action = parts[2];
  const method = req.method;

  // POST /api/auth/register
  if (method === 'POST' && action === 'register') {
    const body  = await readBody(req);
    const users = DB.read('users');
    const username = (body.username || '').trim();
    if (!username || !body.password || body.password.length < 6) {
      return sendJSON(res, 400, { error: 'Invalid username or short password' });
    }
    if (users.find(u => u.username === username)) {
      return sendJSON(res, 409, { error: 'Username already exists' });
    }
    const user = {
      id: uid('usr'),
      username,
      passwordHash: sha256(body.password),
      role: 'customer',
      createdAt: new Date().toISOString()
    };
    users.push(user);
    DB.write('users', users);
    const token = issueToken(user.id);
    console.log(`\n🔐 REGISTER: ${user.username} at ${new Date().toISOString()}`);
    return sendJSON(res, 201, {
      token,
      user: { id: user.id, username: user.username, role: user.role }
    });
  }

  // POST /api/auth/login
  if (method === 'POST' && action === 'login') {
    const body  = await readBody(req);
    const users = DB.read('users');
    const user  = users.find(u => u.username === (body.username || '').trim());

    if (!user) return sendJSON(res, 401, { error: 'Invalid credentials' });

    const hash = sha256(body.password || '');
    if (hash !== user.passwordHash) {
      return sendJSON(res, 401, { error: 'Invalid credentials' });
    }

    const token = issueToken(user.id);
    console.log(`\n🔐 LOGIN: ${user.username} at ${new Date().toISOString()}`);
    return sendJSON(res, 200, {
      token,
      user: { id: user.id, username: user.username, role: user.role }
    });
  }

  // POST /api/auth/logout
  if (method === 'POST' && action === 'logout') {
    const auth  = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    if (token) revokeToken(token);
    return sendJSON(res, 200, { success: true });
  }

  // GET /api/auth/me
  if (method === 'GET' && action === 'me') {
    const user = requireAuth(req, res);
    if (!user) return;
    return sendJSON(res, 200, { id: user.id, username: user.username, role: user.role });
  }

  // POST /api/auth/change-password
  if (method === 'POST' && action === 'change-password') {
    const user = requireAuth(req, res);
    if (!user) return;
    const body  = await readBody(req);
    const users = DB.read('users');
    const idx   = users.findIndex(u => u.id === user.id);
    if (idx === -1) return sendJSON(res, 404, { error: 'User not found' });

    const oldHash = sha256(body.oldPassword || '');
    if (oldHash !== users[idx].passwordHash) {
      return sendJSON(res, 400, { error: 'Current password is wrong' });
    }
    if (!body.newPassword || body.newPassword.length < 6) {
      return sendJSON(res, 400, { error: 'New password must be at least 6 characters' });
    }
    users[idx].passwordHash = sha256(body.newPassword);
    DB.write('users', users);
    return sendJSON(res, 200, { success: true });
  }

  sendJSON(res, 404, { error: 'Not found' });
}

// ── STATS ────────────────────────────
async function handleStats(req, res) {
  if (!requireAdmin(req, res)) return;
  const artworks    = DB.read('artworks');
  const orders      = DB.read('orders');
  const commissions = DB.read('commissions');
  const newsletter  = DB.read('newsletter');

  const totalRevenue = orders
    .filter(o => ['confirmed','shipped','delivered'].includes(o.status))
    .reduce((s, o) => s + o.price, 0);

  sendJSON(res, 200, {
    artworks: {
      total:     artworks.length,
      available: artworks.filter(a => !a.sold).length,
      sold:      artworks.filter(a =>  a.sold).length,
      totalViews:artworks.reduce((s, a) => s + (a.views || 0), 0)
    },
    orders: {
      total:     orders.length,
      pending:   orders.filter(o => o.status === 'pending').length,
      confirmed: orders.filter(o => o.status === 'confirmed').length,
      revenue:   totalRevenue
    },
    commissions: {
      total:      commissions.length,
      new:        commissions.filter(c => c.status === 'new').length,
      inProgress: commissions.filter(c => c.status === 'in_progress').length
    },
    newsletter: {
      subscribers: newsletter.length
    },
    recentOrders: orders
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
      .slice(0, 5),
    topArtworks: artworks
      .sort((a, b) => b.views - a.views)
      .slice(0, 5)
      .map(a => ({ id: a.id, title: a.title, views: a.views, price: a.price, sold: a.sold }))
  });
}

/* ══════════════════════════════════════
   FILE UPLOAD HANDLER
══════════════════════════════════════ */
async function handleUpload(req, res) {
  if (req.method !== 'POST') return sendJSON(res, 405, { error: 'Method not allowed' });
  if (!requireAdmin(req, res)) return;

  const UPLOAD_DIR = path.join(PUB_DIR, 'uploads');
  if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

  const parts = await readMultipart(req);
  const filePart = parts.find(p => p.filename);
  if (!filePart) return sendJSON(res, 400, { error: 'No file uploaded' });

  const ext = path.extname(filePart.filename).toLowerCase();
  const allowed = ['.jpg', '.jpeg', '.png', '.webp', '.gif'];
  if (!allowed.includes(ext)) return sendJSON(res, 400, { error: 'Only images are allowed (jpg, png, webp, gif)' });

  const filename = `artwork_${Date.now()}${ext}`;
  const savePath = path.join(UPLOAD_DIR, filename);
  fs.writeFileSync(savePath, filePart.data);

  return sendJSON(res, 200, { url: `/uploads/${filename}` });
}

/* ══════════════════════════════════════
   MAIN REQUEST HANDLER
══════════════════════════════════════ */
const server = http.createServer(async (req, res) => {
  const { pathname, query: rawQuery } = url.parse(req.url, true);
  const parts = pathname.split('/').filter(Boolean); // ['api', 'artworks', 'aw_001']

  // CORS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin':  '*',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Max-Age':       '86400'
    });
    return res.end();
  }

  // API routes
  if (parts[0] === 'api') {
    const resource = parts[1];

    try {
      if (resource === 'artworks')    return await handleArtworks(req, res, parts, rawQuery);
      if (resource === 'orders')      return await handleOrders(req, res, parts, rawQuery);
      if (resource === 'commissions') return await handleCommissions(req, res, parts, rawQuery);
      if (resource === 'newsletter')  return await handleNewsletter(req, res, parts, rawQuery);
      if (resource === 'auth')        return await handleAuth(req, res, parts);
      if (resource === 'stats')       return await handleStats(req, res);
      if (resource === 'upload')      return await handleUpload(req, res);

      return sendJSON(res, 404, { error: `Unknown resource: ${resource}` });
    } catch (err) {
      console.error('API Error:', err);
      return sendJSON(res, 500, { error: 'Internal server error' });
    }
  }

  // Static file serving
  let filePath = path.join(PUB_DIR, pathname === '/' ? 'index.html' : pathname);
  if (pathname === '/admin' || pathname === '/admin/') {
    filePath = path.join(PUB_DIR, 'admin.html');
  }
  serveStatic(res, filePath);
});

server.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════════════════╗
║  🎨  DIPIKA ART — BACKEND RUNNING                    ║
╠══════════════════════════════════════════════════════╣
║  Server:   http://localhost:${PORT}                   ║
║  API:      http://localhost:${PORT}/api               ║
║  Admin:    http://localhost:${PORT}/admin             ║
║  Gallery:  http://localhost:${PORT}/                  ║
╠══════════════════════════════════════════════════════╣
║  Admin login: dipika / dipika123                     ║
╚══════════════════════════════════════════════════════╝
`);
});

server.on('error', err => console.error('Server error:', err));