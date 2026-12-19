const fs = require('node:fs');
const path = require('node:path');
const solc = require('solc');

const contractPath = path.join(__dirname, '..', 'contracts', 'SecurityEventAnchor.sol');
const source = fs.readFileSync(contractPath, 'utf8');
const input = {
  language: 'Solidity',
  sources: { 'SecurityEventAnchor.sol': { content: source } },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      '*': { '*': ['abi', 'evm.bytecode.object'] },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((item) => item.severity === 'error');
if (errors.length) {
  throw new Error(errors.map((item) => item.formattedMessage).join('\n'));
}

const artifact = output.contracts['SecurityEventAnchor.sol'].SecurityEventAnchor;
const outputPath = path.join(__dirname, '..', 'build', 'SecurityEventAnchor.json');
fs.mkdirSync(path.dirname(outputPath), { recursive: true });
fs.writeFileSync(outputPath, JSON.stringify({
  contractName: 'SecurityEventAnchor',
  abi: artifact.abi,
  bytecode: `0x${artifact.evm.bytecode.object}`,
}, null, 2));
console.log(`Compiled SecurityEventAnchor to ${outputPath}`);
