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
4. The TSN signs `VaultManager.setAuctionHouse(<AuctionHouse>)`: `deploy/tsn/set-auction-house.py` on the box,
   validation type `pqnet_set_auction_house` (PR #328), refused for any other target, argument or chain.
5. Put the addresses and `deployed_block` (NFT) into the demo cluster's chain-config.json.
6. Mint mock USDC to a lender and deposit it into the pool.

Borrowing against a P2MR vault also needs signer `create_loan` support for P2MR vault addresses,
which PR #328 does not have yet.

Deployed 2026-12-11, see `addresses.json`. Checked on chain: LiquidityPool `admin()` and VaultManager
`getCurrentAdmin()` and the AuctionHouse admin slot hold the cluster address. The cluster set the
AuctionHouse on 2026-12-11, tx `0x61f22bf6e58a3ebf98bab2a8bc66cb4cd1214b78bef81081fd303936e3e4f5db`.
