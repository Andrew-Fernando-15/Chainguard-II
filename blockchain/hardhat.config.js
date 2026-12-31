require('@nomicfoundation/hardhat-toolbox');

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: '0.8.20',
  networks: {
    // Matches the Ganache container from docker-compose.yml
    ganache: {
      url: process.env.BLOCKCHAIN_RPC || 'http://127.0.0.1:8545',
      chainId: 1337,
    },
    sepolia: {
      url: process.env.BLOCKCHAIN_RPC || '',
      chainId: 11155111,
      accounts: process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY
        ? [process.env.BLOCKCHAIN_SIGNER_PRIVATE_KEY]
        : [],
    },
  },
};
