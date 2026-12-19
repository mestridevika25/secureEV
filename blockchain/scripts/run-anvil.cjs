const path = require('node:path');
const { spawn } = require('node:child_process');

if (process.platform !== 'win32' || process.arch !== 'x64') {
  throw new Error('The bundled Anvil launcher currently targets Windows x64.');
}

const binary = require.resolve('@foundry-rs/anvil-win32-amd64/bin/anvil.exe');
const statePath = path.resolve(__dirname, '..', 'anvil-state.json');
const anvil = spawn(
  binary,
  [
    '--host', '127.0.0.1',
    '--port', '8545',
    '--chain-id', '1337',
    '--state', statePath,
    '--state-interval', '5',
  ],
  { stdio: 'inherit' },
);

anvil.on('error', (error) => {
  console.error('Could not start the local Anvil node:', error);
  process.exitCode = 1;
});
anvil.on('exit', (code) => {
  process.exitCode = code ?? 0;
});
process.on('SIGINT', () => anvil.kill('SIGINT'));
process.on('SIGTERM', () => anvil.kill('SIGTERM'));
