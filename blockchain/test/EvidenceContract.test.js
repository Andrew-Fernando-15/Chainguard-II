const { expect } = require('chai');
const { ethers } = require('hardhat');

describe('EvidenceContract (Sepolia readiness)', function () {
  async function deployFixture() {
    const [owner, unauthorized] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory('EvidenceContract');
    const contract = await Factory.deploy();
    await contract.waitForDeployment();
    return { contract, owner, unauthorized };
  }

  it('initializes owner and evidenceCount to 74 so first live ID is 75', async function () {
    const { contract, owner } = await deployFixture();
    expect(await contract.owner()).to.equal(owner.address);
    expect(await contract.evidenceCount()).to.equal(74n);

    const sampleHash = 'a'.repeat(64);
    await expect(contract.connect(owner).addEvidence('CASE-2026-STG-001', sampleHash))
      .to.emit(contract, 'EvidenceAdded')
      .withArgs(75n, 'CASE-2026-STG-001', sampleHash, owner.address);

    expect(await contract.evidenceCount()).to.equal(75n);
  });

  it('rejects addEvidence from unauthorized wallets', async function () {
    const { contract, unauthorized } = await deployFixture();
    const sampleHash = 'b'.repeat(64);

    await expect(
      contract.connect(unauthorized).addEvidence('CASE-UNAUTH', sampleHash)
    ).to.be.revertedWith('Caller is not the owner');

    expect(await contract.evidenceCount()).to.equal(74n);
  });

  it('rejects logCustodyEvent from unauthorized wallets', async function () {
    const { contract, owner, unauthorized } = await deployFixture();
    const sampleHash = 'c'.repeat(64);
    await contract.connect(owner).addEvidence('CASE-2026-STG-001', sampleHash);

    await expect(
      contract.connect(unauthorized).logCustodyEvent(75n, 'tampered')
    ).to.be.revertedWith('Caller is not the owner');
  });

  it('allows owner to log custody events and anyone to read/verify', async function () {
    const { contract, owner, unauthorized } = await deployFixture();
    const sampleHash = 'd'.repeat(64);
    await contract.connect(owner).addEvidence('CASE-2026-STG-001', sampleHash);

    await expect(contract.connect(owner).logCustodyEvent(75n, 'viewed'))
      .to.emit(contract, 'CustodyLogged')
      .withArgs(75n, 'viewed', owner.address);

    const reader = contract.connect(unauthorized);
    expect(await reader.verifyEvidence(75n, sampleHash)).to.equal(true);
    expect(await reader.verifyEvidence(75n, 'e'.repeat(64))).to.equal(false);

    const [caseId, storedHash, uploadedBy] = await reader.getEvidence(75n);
    expect(caseId).to.equal('CASE-2026-STG-001');
    expect(storedHash).to.equal(sampleHash);
    expect(uploadedBy).to.equal(owner.address);

    const log = await reader.getCustodyLog(75n);
    expect(log.length).to.equal(2);
    expect(log[0].action).to.equal('uploaded');
    expect(log[1].action).to.equal('viewed');
  });
});

