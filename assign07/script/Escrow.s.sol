// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {Escrow} from "../src/Escrow.sol";

/// Deploys two escrows on a local Anvil node and drives them through the
/// release path and the dispute path, broadcasting real transactions from the
/// buyer, seller and arbiter accounts.
///
/// Keys are derived from Anvil's public test mnemonic (local development only).
contract EscrowScript is Script {
    string internal constant ANVIL_MNEMONIC = "test test test test test test test test test test test junk";

    function run() external {
        uint256 deployerKey = vm.deriveKey(ANVIL_MNEMONIC, 0);
        uint256 buyerKey = vm.deriveKey(ANVIL_MNEMONIC, 1);
        uint256 sellerKey = vm.deriveKey(ANVIL_MNEMONIC, 2);
        uint256 arbiterKey = vm.deriveKey(ANVIL_MNEMONIC, 3);
        address buyer = vm.addr(buyerKey);
        address seller = vm.addr(sellerKey);
        address arbiter = vm.addr(arbiterKey);
        uint256 price = 1 ether;

        // ---- deal 1: fund -> release -> seller withdraws
        vm.startBroadcast(deployerKey);
        Escrow happy = new Escrow(buyer, seller, arbiter, price, 7 days);
        Escrow disputed = new Escrow(buyer, seller, arbiter, price, 7 days);
        vm.stopBroadcast();

        vm.startBroadcast(buyerKey);
        happy.fund{value: price}();
        happy.release();
        vm.stopBroadcast();

        vm.startBroadcast(sellerKey);
        happy.withdraw();
        vm.stopBroadcast();

        // ---- deal 2: fund -> seller disputes -> arbiter refunds buyer -> buyer withdraws
        vm.startBroadcast(buyerKey);
        disputed.fund{value: price}();
        vm.stopBroadcast();

        vm.startBroadcast(sellerKey);
        disputed.raiseDispute();
        vm.stopBroadcast();

        vm.startBroadcast(arbiterKey);
        disputed.resolve(false);
        vm.stopBroadcast();

        vm.startBroadcast(buyerKey);
        disputed.withdraw();
        vm.stopBroadcast();

        console2.log("HAPPY_ESCROW", address(happy));
        console2.log("DISPUTE_ESCROW", address(disputed));
        console2.log("buyer", buyer);
        console2.log("seller", seller);
        console2.log("arbiter", arbiter);
    }
}
