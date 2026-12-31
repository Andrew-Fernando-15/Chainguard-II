const hre = require('hardhat');
const fs = require('fs');
const path = require('path');

async function main() {
  const networkName = hre.network.name;
  const networkInfo = await hre.ethers.provider.getNetwork();
  const chainId = Number(networkInfo.chainId);

  console.log(`Deploying EvidenceContract to ${networkName} (chainId: ${chainId})...`);

  const EvidenceContract = await hre.ethers.getContractFactory('EvidenceContract');
  const contract = await EvidenceContract.deploy();
  await contract.waitForDeployment();

  const address = await contract.getAddress();
  console.log('✅ EvidenceContract deployed at:', address);

  // Save the address + ABI so the backend knows how to talk to it via DEPLOYED_CONTRACT_PATH
  const artifact = await hre.artifacts.readArtifact('EvidenceContract');
  const deployment = {
    address,
    abi: artifact.abi,
    network: networkName,
    chainId,
    deployedAt: new Date().toISOString(),
  };

  const defaultFileName = `deployed-contract.${networkName}.json`;
  const outPath = process.env.DEPLOY_OUTPUT_PATH
    ? path.resolve(process.env.DEPLOY_OUTPUT_PATH)
    : path.join(__dirname, '..', defaultFileName);

  const resolvedOut = path.resolve(outPath);
  const protectedContractPath = path.resolve(__dirname, '..', '..', 'backend', 'src', 'data', 'evidence-contract.json');
  const protectedSnapshotDir = path.resolve(__dirname, '..', '..', 'backend', 'src', 'data', 'historical-snapshot');
  if (
    resolvedOut.toLowerCase() === protectedContractPath.toLowerCase() ||
    resolvedOut.toLowerCase().startsWith((protectedSnapshotDir + path.sep).toLowerCase())
  ) {
    throw new Error('Refusing to overwrite historical contract artifact or snapshot files.');
  }

  fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
  fs.writeFileSync(resolvedOut, JSON.stringify(deployment, null, 2));
  console.log('✅ Saved contract info to', resolvedOut);
  console.log('\nNext: set DEPLOYED_CONTRACT_PATH to this file in your backend environment.');
}

main().catch((err) => {
  console.error('❌ Deployment failed:', err.message);
  process.exit(1);
});
