// HTTP/2 over TLS server for the HTTP/2 capture lab (Node's own http2 module, no packages; lab only).
//   node h2_server.mjs PORT CERT KEY [ALT_SVC_PORT]
//   /delay/MS      wait MS, then answer 200 with a 20 kB body     (the delay is in "app")
//   /slow-body/MS  answer at once, wait MS in the middle of the body (the delay is in "transfer")
//   /reset         answer 200 with part of a body, then reset the stream (no end of the response)
//   /page          an HTML page that loads /delay/600?a, /slow-body/500?b and /delay/0?c together
import { createSecureServer } from 'node:http2';
import { readFileSync } from 'node:fs';

const [port, cert, key, alt] = process.argv.slice(2);
const BODY = Buffer.alloc(20000, 'x');
const PAGE = '<!doctype html><title>lab</title><script>' +
  'Promise.all(["/delay/600?a","/slow-body/500?b","/delay/0?c"].map(u=>fetch(u).then(r=>r.text())))' +
  '.then(()=>{document.title="done"})</script>';
const wait = ms => new Promise(r => setTimeout(r, ms));
const server = createSecureServer({ cert: readFileSync(cert), key: readFileSync(key), allowHTTP1: false });
server.on('stream', async (stream, headers) => {
  stream.on('error', () => {});
  const path = headers[':path'].split('?')[0];
  const ms = Number(path.split('/')[2] || 0);
  const head = { ':status': 200, 'cache-control': 'no-store' };
  if (alt) head['alt-svc'] = `h3=":${alt}"; ma=3600`;
  await new Promise(r => { stream.on('end', r); stream.resume(); });   // the whole request first
  if (path === '/page') { stream.respond({ ...head, 'content-type': 'text/html' }); return stream.end(PAGE); }
  if (path === '/favicon.ico') { stream.respond({ ...head, ':status': 404 }); return stream.end(); }
  if (path.startsWith('/slow-body/')) {
    stream.respond(head);
    stream.write(BODY.subarray(0, 10000));
    await wait(ms);
    return stream.end(BODY.subarray(10000));
  }
  if (path === '/reset') {
    stream.respond(head);
    stream.write(BODY.subarray(0, 5000));
    await wait(100);
    return stream.destroy(new Error('lab reset'));   // sends RST_STREAM, no END_STREAM
  }
  await wait(ms);
  stream.respond(head);
  stream.end(BODY);
});
server.listen(Number(port), process.env.LAB_BIND || '127.0.0.1');
