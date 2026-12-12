// The shared lab scenario, run by upstream k6. Each tool gets its own host names so the
// "drop the first query" behaviour of the lab DNS server applies to each tool once.
import http from 'k6/http';
export const options = { vus: 1, iterations: 1 };
const reqs = [
  ['k6-001', 'http://slow-dns-k6.lab.test:8080/delay/0'],
  ['k6-002', 'http://app-k6.lab.test:8080/delay/1500'],
  ['k6-003', 'http://drop-first-k6.lab.test:8080/delay/0'],
  ['k6-004', 'http://reuse-k6.lab.test:8080/delay/100'],
  ['k6-005', 'http://reuse-k6.lab.test:8080/delay/100'],
];
export default function () {
  for (const [id, url] of reqs) {
    const t0 = Date.now();
    const r = http.get(url, { headers: { 'X-Request-ID': id }, tags: { request_id: id } });
    console.log(JSON.stringify({ request_id: id, url: url, started_ms: t0, status: r.status, timings: r.timings }));
  }
}
