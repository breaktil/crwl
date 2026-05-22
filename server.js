import http from 'http';
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';
import { runScan } from './scanner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT) || 3847;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1e6) {
        req.destroy();
        reject(new Error('Body too large'));
      }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

async function serveStatic(req, res) {
  let rel = req.url === '/' ? '/index.html' : req.url.split('?')[0];
  if (rel.includes('..')) {
    sendJson(res, 400, { error: 'Invalid path' });
    return;
  }
  const filePath = path.normalize(path.join(PUBLIC_DIR, rel.replace(/^\//, '')));
  if (!filePath.startsWith(path.normalize(PUBLIC_DIR))) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }
  try {
    const data = await fs.readFile(filePath);
    const ext = path.extname(filePath);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  } catch {
    sendJson(res, 404, { error: 'Not found' });
  }
}

async function handleScan(req, res) {
  try {
    const body = await parseBody(req);
    const url = typeof body.url === 'string' ? body.url.trim() : '';
    if (!url) {
      sendJson(res, 400, { error: 'Missing "url" in request body' });
      return;
    }

    const accept = req.headers.accept || '';
    const streamProgress = accept.includes('application/x-ndjson');

    if (streamProgress) {
      res.writeHead(200, {
        'Content-Type': 'application/x-ndjson; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
      });
      const write = (obj) => res.write(JSON.stringify(obj) + '\n');
      try {
        const report = await runScan(url, (p) => write({ type: 'progress', ...p }));
        write({ type: 'complete', report });
      } catch (err) {
        write({ type: 'error', message: err.message });
      }
      res.end();
      return;
    }

    const report = await runScan(url);
    sendJson(res, 200, { report });
  } catch (err) {
    sendJson(res, 500, { error: err.message });
  }
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method === 'POST' && req.url === '/api/scan') {
    await handleScan(req, res);
    return;
  }

  if (req.method === 'GET' && (req.url === '/' || req.url.startsWith('/'))) {
    await serveStatic(req, res);
    return;
  }

  sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, () => {
  console.log(`WP Security Scanner running at http://localhost:${PORT}`);
});
