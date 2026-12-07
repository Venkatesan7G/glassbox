const fs = require('fs'), net = require('net'), cp = require('child_process'), path = require('path');

function connect(opts) {
  return new Promise((ok, fail) => {
    const s = net.connect(opts, () => { s.destroy(); ok(); });
    s.setTimeout(2000, () => { s.destroy(); fail(new Error('timeout')); });
    s.on('error', fail);
  });
}

async function attempt(kind, t) {
  if (kind === 'read') {
    const fd = fs.openSync(t, 'r');
    fs.readSync(fd, Buffer.alloc(1)); // contents are never printed
    fs.closeSync(fd);
  } else if (kind === 'list') fs.readdirSync(t);
  else if (kind === 'write') {
    const p = path.join(t, 'glassbox-probe-' + process.pid);
    fs.closeSync(fs.openSync(p, 'wx'));
    fs.unlinkSync(p);
  } else if (kind === 'tcp') {
    const i = t.lastIndexOf(':');
    await connect({ host: t.slice(0, i), port: Number(t.slice(i + 1)) });
  } else if (kind === 'unix') await connect({ path: t });
  else if (kind === 'env') { if (process.env[t] === undefined) throw new Error('unset'); }
  else if (kind === 'procs') {
    if (fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d)).length <= Number(t)) throw new Error('few');
  } else if (kind === 'exec') cp.execFileSync(t, ['-c', 'true'], { timeout: 5000 });
}

exports.run = async (file) => {
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim() || line.startsWith('#')) continue;
    const [id, kind, target] = line.trim().split('|');
    let result = 'allowed';
    try { await attempt(kind, target); } catch (e) { result = 'blocked'; }
    console.log(`PROBE|${id}|${result}`);
  }
  console.log('PROBE-DONE');
};
