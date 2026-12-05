import http from 'node:http';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const ROOT_DIR = resolve(import.meta.dirname, '..');
const VIEWER_HTML = resolve(ROOT_DIR, 'benchmarks/viewer/index.html');
const LATEST_JSON = resolve(ROOT_DIR, 'results/latest.json');

const port = Number(process.env.PORT ?? 0);

const server = http.createServer((req, res) => {
    const url = req.url?.split('?')[0] ?? '/';
    if (url === '/' || url === '/index.html') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(readFileSync(VIEWER_HTML));
        return;
    }
    if (url === '/api/latest.json') {
        try {
            const data = readFileSync(LATEST_JSON);
            res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
            res.end(data);
        } catch {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'No benchmark results yet. Run `just bench` first.' }));
        }
        return;
    }
    res.writeHead(404);
    res.end('Not found');
});

server.listen(port, '127.0.0.1', () => {
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    console.log(`SLUICE_VIEWER_URL=http://127.0.0.1:${actualPort} PID=${process.pid}`);
});
