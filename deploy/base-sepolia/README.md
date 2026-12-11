# Base Sepolia contracts for the demo TSN

`DeployPQNet.s.sol` deploys mock USDC, a mock oracle, one fixed-rate market, LiquidityPoolV3 and
VaultManager behind ERC1967 proxies, PositionNFT and AuctionHouse, in the order of
`test/VMBase.t.sol`. The demo cluster's ECDSA address is admin of VaultManager, LiquidityPool and
AuctionHouse. The deployer keeps proxy ownership and the oracle (its `setPrice` is open to anyone).

Dry run passes against surge-lending-contracts `5a32de6` (13.6M gas).

1. Checkout surge-lending-contracts at `5a32de6`, copy this file to `script/`.
2. Deployer: a fresh key in an encrypted Foundry keystore on the laptop (`~/.foundry/keystores/pqnet-deployer`,
   password file beside it, 0600), funded with Base Sepolia ETH. The pqnet box needs no access to the
   private contracts repo: adding a deploy key alerts the org.
3. `TSN_ADMIN=<cluster ECDSA address> forge script script/DeployPQNet.s.sol --rpc-url <base sepolia> --keystore ~/.foundry/keystores/pqnet-deployer --password-file ~/.foundry/pqnet-deployer.pass --broadcast`
4. The TSN signs `VaultManager.setAuctionHouse(<AuctionHouse>)`. Not done yet: the signer has no validation
   type for it (and `accept_admin` is disabled), so this needs a narrow pqnet admin type in PR #328 first.
5. Put the addresses and `deployed_block` (NFT) into the demo cluster's chain-config.json.
6. Mint mock USDC to a lender and deposit it into the pool.

Borrowing against a P2MR vault also needs signer `create_loan` support for P2MR vault addresses,
which PR #328 does not have yet.

Deployed 2026-12-11, see `addresses.json`. Checked on chain: LiquidityPool `admin()` and VaultManager
`getCurrentAdmin()` return the cluster address; VaultManager `auctionHouse()` is still zero.
