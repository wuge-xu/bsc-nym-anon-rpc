import { runLiveProbe } from './probe.mjs';
import { startAnonRpcProxy } from './proxy.mjs';

function parseCliArgs(argv) {
  const args = [...argv];
  const cmd = args[0] && !args[0].startsWith('--') ? args.shift() : 'probe';
  const opts = { cmd, out: null, runs: 2, timeoutMs: 25000, port: 8545, host: '127.0.0.1' };
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--out' && args[i + 1]) {
      opts.out = args[++i];
    } else if (arg === '--runs' && args[i + 1]) {
      opts.runs = Math.max(1, Number.parseInt(args[++i], 10) || 2);
    } else if (arg === '--timeout-ms' && args[i + 1]) {
      opts.timeoutMs = Math.max(5000, Number.parseInt(args[++i], 10) || 25000);
    } else if (arg === '--port' && args[i + 1]) {
      opts.port = Number.parseInt(args[++i], 10) || 8545;
    } else if (arg === '--host' && args[i + 1]) {
      opts.host = args[++i];
    }
  }
  return opts;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.cmd === 'proxy') {
    const proxy = await startAnonRpcProxy({
      host: opts.host,
      port: opts.port,
      timeoutMs: opts.timeoutMs,
    });
    process.on('SIGINT', async () => {
      await proxy.close();
      process.exit(0);
    });
    return;
  }

  const receipt = await runLiveProbe({
    outPath: opts.out,
    runs: opts.runs,
    timeoutMs: opts.timeoutMs,
  });
  console.log(JSON.stringify(receipt, null, 2));
  const ok =
    receipt.payload.bypass_check.zero_direct_app_sockets &&
    receipt.payload.source_ip_check.ips_differ;
  process.exit(ok ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
