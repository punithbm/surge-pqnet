// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Base Sepolia contracts for the surge-pqnet demo TSN. Not a release script.
// Copied into a surge-lending-contracts checkout at 5a32de6 (see README.md) and run there.
// Same sequence as test/VMBase.t.sol: mock USDC and oracle, one fixed-rate market,
// pool and VaultManager behind ERC1967 proxies, PositionNFT, AuctionHouse.
//
// Env:
//   TSN_ADMIN     the demo cluster's ECDSA address: VaultManager and AuctionHouse admin,
//                 LiquidityPool admin. The TSN signs every admin call, as on testnet.
//   SURGE_WALLET  receives reserve; defaults to the deployer.
//   BTC_PRICE     oracle price, 1e27 scale; defaults to 60,000 USD.
//
// The deployer keeps proxy ownership (upgrades) and the mock oracle, whose setPrice is open:
// anyone can move the price. Fine for a demo, never for anything holding value.

import {Script, console2} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LiquidityPoolV3} from "../src/LiquidityPoolV3.sol";
import {VaultManagerUpgradeable} from "../src/VaultManagerUpgradeable.sol";
import {AuctionHouseUpgradeable} from "../src/AuctionHouseUpgradeable.sol";
import {PositionNFT} from "../src/PositionNFT.sol";
import {FixedRateMarketProvider} from "../src/markets/FixedRateMarketProvider.sol";
import {MockERC20} from "../test/mocks/MockERC20.sol";
import {MockOracle} from "../test/mocks/MockOracle.sol";

contract DeployPQNet is Script {
    uint256 constant BORROW_APR_BPS = 1000;
    uint256 constant LENDER_APR_BPS = 890;
    uint256 constant RESERVE_RATE_BPS = 1100;
    uint256 constant ORIGINATION_FEE_BPS = 0;
    uint256 constant MAX_LTV_BPS = 8000;
    uint256 constant LIQUIDATION_THRESHOLD_BPS = 8500;
    uint256 constant LIQUIDATION_PENALTY_BPS = 800;

    function run() external {
        require(block.chainid == 84532 || block.chainid == 31337, "Base Sepolia (or a local dry run) only");
        address tsn = vm.envAddress("TSN_ADMIN");
        address deployer = msg.sender;
        address surgeWallet = vm.envOr("SURGE_WALLET", deployer);
        uint256 price = vm.envOr("BTC_PRICE", uint256(60_000e27));

        vm.startBroadcast();
        MockERC20 usdc = new MockERC20("pqnet USD Coin", "USDC", 6);
        MockOracle oracle = new MockOracle(price);
        FixedRateMarketProvider provider = new FixedRateMarketProvider(
            BORROW_APR_BPS, LENDER_APR_BPS, RESERVE_RATE_BPS, ORIGINATION_FEE_BPS, MAX_LTV_BPS, "pqnet"
        );

        // VaultManager proxy is the 4th contract created from here on: pool impl, pool proxy, NFT, VM impl, VM proxy.
        address vmFuture = vm.computeCreateAddress(deployer, vm.getNonce(deployer) + 4);
        LiquidityPoolV3 pool = LiquidityPoolV3(address(new ERC1967Proxy(
            address(new LiquidityPoolV3()), abi.encodeCall(LiquidityPoolV3.initialize, (surgeWallet, vmFuture))
        )));
        PositionNFT nft = new PositionNFT(deployer, vmFuture);   // NFT admin only repoints the VaultManager
        VaultManagerUpgradeable vault = VaultManagerUpgradeable(address(new ERC1967Proxy(
            address(new VaultManagerUpgradeable()),
            abi.encodeCall(VaultManagerUpgradeable.initialize, (tsn, address(nft), address(oracle), address(pool), LIQUIDATION_PENALTY_BPS))
        )));
        require(address(vault) == vmFuture, "VaultManager address mismatch");

        pool.createMarket(address(provider), address(usdc), ORIGINATION_FEE_BPS, RESERVE_RATE_BPS, MAX_LTV_BPS, LIQUIDATION_THRESHOLD_BPS);
        pool.setAdmin(tsn);

        AuctionHouseUpgradeable auction = AuctionHouseUpgradeable(address(new ERC1967Proxy(
            address(new AuctionHouseUpgradeable()), abi.encodeCall(AuctionHouseUpgradeable.initialize, (tsn, address(vault)))
        )));
        vm.stopBroadcast();

        // setAuctionHouse is onlyAdmin on the VaultManager, so the TSN signs it after deploy (README step 4).
        console2.log("USDC          ", address(usdc));
        console2.log("Oracle        ", address(oracle));
        console2.log("MarketProvider", address(provider));
        console2.log("LiquidityPool ", address(pool));
        console2.log("PositionNFT   ", address(nft));
        console2.log("VaultManager  ", address(vault));
        console2.log("AuctionHouse  ", address(auction));
        console2.log("deployed_block", block.number);
    }
}
