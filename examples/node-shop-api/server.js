// Messy shop API: HTTP server, a request to itself, leftovers in lib/old.
const http = require('http');
const path = require('path');
const probe = require('./lib/probe');
require('./lib/old/currency');

const server = http.createServer((q, r) => r.end('ok'));
server.listen(3000, '127.0.0.1', () => {
  http.get('http://127.0.0.1:3000/health', (res) => {
    res.resume();
    res.on('end', async () => {
      console.log('self health check:', res.statusCode);
      await probe.run(process.argv[2] || path.join(__dirname, 'checks.txt'));
      process.exit(0);
    });
  });
});
