import fs from 'node:fs';

const day = '2026-12-10';
const iso = (h, m, s) => `${day}T${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}+07:00`;
const nginx = (ip, h, m, s, method, url, status, ua = 'Mozilla/5.0') =>
  `${ip} - - [10/Dec/2026:${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')} +0700] "${method} ${url} HTTP/1.1" ${status} 512 "-" "${ua}"`;

const access = [
  nginx('10.0.0.5', 9, 0, 1, 'GET', '/', 200),
  nginx('10.0.0.6', 9, 0, 9, 'GET', '/produk', 200),
  nginx('203.0.113.9', 9, 5, 2, 'GET', "/produk?id=1'%20OR%20'1'='1", 200),
  nginx('203.0.113.9', 9, 5, 9, 'GET', '/search?q=<script>alert(1)</script>', 200),
  nginx('203.0.113.9', 9, 5, 12, 'GET', '/files?name=../../etc/passwd', 404),
  nginx('198.51.100.20', 9, 8, 1, 'GET', '/.env', 404, 'sqlmap/1.7'),
  nginx('198.51.100.20', 9, 8, 3, 'GET', '/wp-admin/', 404, 'Nikto/2.5'),
  ...Array.from({ length: 6 }, (_, i) => nginx('198.51.100.66', 9, 10, i * 10, 'POST', '/login', i === 5 ? 200 : 401)),
];
fs.writeFileSync('samples/access.log', `${access.join('\n')}\n`);

const rows = ['timestamp,src_ip,action,dst_port'];
for (let i = 0; i < 12; i++) rows.push(`${iso(10, 0, i * 3)},203.0.113.77,DROP,${20 + i}`);
rows.push(`${iso(10, 1, 0)},10.0.0.5,ALLOW,443`);
fs.writeFileSync('samples/firewall.csv', `${rows.join('\n')}\n`);

const auth = Array.from({ length: 6 }, (_, i) => ({ timestamp: iso(2, 10, i * 20), ip: '198.51.100.99', action: i === 5 ? 'login_success' : 'login_failed', user: 'admin' }));
fs.writeFileSync('samples/auth.json', JSON.stringify(auth, null, 2));
console.log('samples/ dibuat');
