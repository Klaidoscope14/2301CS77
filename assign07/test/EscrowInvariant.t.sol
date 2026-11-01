// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Escrow} from "../src/Escrow.sol";

/// Random sequences of calls from random roles; failed calls are expected.
contract Handler is Test {
    Escrow public e;
    address[4] public actors;
    uint256 public totalWithdrawn;

    constructor(Escrow e_, address[4] memory actors_) {
        e = e_;
        actors = actors_;
        for (uint256 i = 0; i < 4; i++) {
            vm.deal(actors[i], 100 ether);
        }
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % 4];
    }

    function fund(uint256 who, uint256 amount) external {
        // usually the exact price, so sequences actually reach the later states
        amount = amount % 4 == 0 ? bound(amount, 0, 3 ether) : e.price();
        vm.prank(_actor(who));
        try e.fund{value: amount}() {} catch {}
    }

    function release(uint256 who) external {
        vm.prank(_actor(who));
        try e.release() {} catch {}
    }

    function dispute(uint256 who) external {
        vm.prank(_actor(who));
        try e.raiseDispute() {} catch {}
    }

    function resolve(uint256 who, bool toSeller) external {
        vm.prank(_actor(who));
        try e.resolve(toSeller) {} catch {}
    }

    function recover(uint256 who, uint256 wait) external {
        vm.warp(block.timestamp + bound(wait, 0, 10 days));
        vm.prank(_actor(who));
        try e.recoverAfterTimeout() {} catch {}
    }

    function cancel(uint256 who) external {
        vm.prank(_actor(who));
        try e.approveCancel() {} catch {}
    }

    function withdraw(uint256 who) external {
        address a = _actor(who);
        uint256 before = a.balance;
        vm.prank(a);
        try e.withdraw() {
            totalWithdrawn += a.balance - before;
        } catch {}
    }
}

contract EscrowInvariantTest is Test {
    Escrow internal e;
    Handler internal h;
    address internal buyer = makeAddr("buyer");
    address internal seller = makeAddr("seller");
    address internal arbiter = makeAddr("arbiter");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        e = new Escrow(buyer, seller, arbiter, 1 ether, 1 days);
        h = new Handler(e, [buyer, seller, arbiter, stranger]);
        targetContract(address(h));
    }

    /// The contract's balance always equals what it owes.
    function invariant_balanceEqualsLiabilities() public view {
        assertEq(address(e).balance, e.liabilities());
    }

    /// No more than the deposited price can ever leave the contract.
    function invariant_neverPaysMoreThanDeposited() public view {
        assertLe(h.totalWithdrawn() + address(e).balance, e.price());
    }

    /// The arbiter and outsiders are never credited.
    function invariant_onlyPartiesCredited() public view {
        assertEq(e.credits(arbiter), 0);
        assertEq(e.credits(stranger), 0);
        assertEq(e.totalCredits(), e.credits(buyer) + e.credits(seller));
    }
}
