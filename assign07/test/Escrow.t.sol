// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Escrow} from "../src/Escrow.sol";

/// Seller contract that tries to re-enter `withdraw` from its receive hook.
contract ReentrantSeller {
    Escrow public escrow;
    uint256 public reentryAttempts;
    bool public reentrySucceeded;

    function setEscrow(Escrow e) external {
        escrow = e;
    }

    function pull() external {
        escrow.withdraw();
    }

    receive() external payable {
        reentryAttempts++;
        if (reentryAttempts == 1) {
            try escrow.withdraw() {
                reentrySucceeded = true;
            } catch {}
        }
    }
}

/// Payee whose receive always reverts.
contract RejectingPayee {
    function pull(Escrow e) external {
        e.withdraw();
    }

    receive() external payable {
        revert("no thanks");
    }
}

contract EscrowTest is Test {
    Escrow internal e;
    address internal buyer = makeAddr("buyer");
    address internal seller = makeAddr("seller");
    address internal arbiter = makeAddr("arbiter");
    address internal stranger = makeAddr("stranger");
    uint256 internal constant PRICE = 1 ether;
    uint256 internal constant WINDOW = 7 days;

    event StateChanged(Escrow.State indexed from, Escrow.State indexed to);
    event Funded(address indexed buyer, uint256 amount);
    event Released(address indexed seller, uint256 amount);
    event DisputeRaised(address indexed by, uint256 deadline);
    event Resolved(address indexed arbiter, bool toSeller, uint256 amount);
    event RecoveredAfterTimeout(address indexed by, uint256 amount);
    event CancelApproved(address indexed by);
    event Cancelled();
    event Withdrawn(address indexed payee, uint256 amount);

    function setUp() public {
        e = new Escrow(buyer, seller, arbiter, PRICE, WINDOW);
        vm.deal(buyer, 10 ether);
    }

    // ------------------------------------------------------------ helpers

    /// The core accounting invariant, checked after every action.
    function _checkBooks() internal view {
        assertEq(address(e).balance, e.liabilities(), "balance != liabilities");
        assertEq(e.totalCredits(), e.credits(buyer) + e.credits(seller) + e.credits(arbiter), "credit sum");
    }

    function _fund() internal {
        vm.prank(buyer);
        e.fund{value: PRICE}();
        _checkBooks();
    }

    function _dispute(address by) internal {
        _fund();
        vm.prank(by);
        e.raiseDispute();
        _checkBooks();
    }

    function _expectUnauthorized(address who) internal {
        vm.expectRevert(abi.encodeWithSelector(Escrow.Unauthorized.selector, who));
    }

    function _expectInvalidState(Escrow.State s) internal {
        vm.expectRevert(abi.encodeWithSelector(Escrow.InvalidState.selector, s));
    }

    // ------------------------------------------------------------ constructor

    function test_constructor_setsRoles() public view {
        assertEq(e.buyer(), buyer);
        assertEq(e.seller(), seller);
        assertEq(e.arbiter(), arbiter);
        assertEq(e.price(), PRICE);
        assertEq(uint8(e.state()), uint8(Escrow.State.Created));
        _checkBooks();
    }

    function test_constructor_rejectsZeroAddresses() public {
        vm.expectRevert(Escrow.ZeroAddress.selector);
        new Escrow(address(0), seller, arbiter, PRICE, WINDOW);
        vm.expectRevert(Escrow.ZeroAddress.selector);
        new Escrow(buyer, address(0), arbiter, PRICE, WINDOW);
        vm.expectRevert(Escrow.ZeroAddress.selector);
        new Escrow(buyer, seller, address(0), PRICE, WINDOW);
    }

    function test_constructor_rejectsRoleOverlap() public {
        vm.expectRevert(Escrow.RoleOverlap.selector);
        new Escrow(buyer, buyer, arbiter, PRICE, WINDOW);
        vm.expectRevert(Escrow.RoleOverlap.selector);
        new Escrow(buyer, seller, buyer, PRICE, WINDOW);
        vm.expectRevert(Escrow.RoleOverlap.selector);
        new Escrow(buyer, seller, seller, PRICE, WINDOW);
    }

    function test_constructor_rejectsZeroPriceAndBadWindow() public {
        vm.expectRevert(Escrow.ZeroPrice.selector);
        new Escrow(buyer, seller, arbiter, 0, WINDOW);
        vm.expectRevert(abi.encodeWithSelector(Escrow.BadResolutionWindow.selector, 59 minutes));
        new Escrow(buyer, seller, arbiter, PRICE, 59 minutes);
        vm.expectRevert(abi.encodeWithSelector(Escrow.BadResolutionWindow.selector, 366 days));
        new Escrow(buyer, seller, arbiter, PRICE, 366 days);
    }

    // ------------------------------------------------------------ Created -> Funded

    function test_fund_transitionAndEvents() public {
        vm.expectEmit(true, true, false, false, address(e));
        emit StateChanged(Escrow.State.Created, Escrow.State.Funded);
        vm.expectEmit(true, false, false, true, address(e));
        emit Funded(buyer, PRICE);
        vm.prank(buyer);
        e.fund{value: PRICE}();
        assertEq(uint8(e.state()), uint8(Escrow.State.Funded));
        assertEq(address(e).balance, PRICE);
        _checkBooks();
    }

    function test_fund_rejectsWrongAmount() public {
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(Escrow.WrongAmount.selector, PRICE, PRICE - 1));
        e.fund{value: PRICE - 1}();
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(Escrow.WrongAmount.selector, PRICE, PRICE + 1));
        e.fund{value: PRICE + 1}();
        _checkBooks();
    }

    function test_fund_rejectsNonBuyer() public {
        vm.deal(seller, 2 ether);
        vm.prank(seller);
        _expectUnauthorized(seller);
        e.fund{value: PRICE}();
    }

    function test_fund_rejectsRepeatedFunding() public {
        _fund();
        vm.prank(buyer);
        _expectInvalidState(Escrow.State.Funded);
        e.fund{value: PRICE}();
        assertEq(address(e).balance, PRICE);
    }

    function test_plainEtherTransferReverts() public {
        vm.prank(buyer);
        (bool ok,) = address(e).call{value: 1 ether}("");
        assertFalse(ok);
        _checkBooks();
    }

    // ------------------------------------------------------------ Created -> Cancelled

    function test_cancel_needsBothParties() public {
        vm.expectEmit(true, false, false, false, address(e));
        emit CancelApproved(buyer);
        vm.prank(buyer);
        e.approveCancel();
        assertEq(uint8(e.state()), uint8(Escrow.State.Created), "one approval is not enough");

        vm.expectEmit(false, false, false, false, address(e));
        emit Cancelled();
        vm.prank(seller);
        e.approveCancel();
        assertEq(uint8(e.state()), uint8(Escrow.State.Cancelled));
        _checkBooks();
    }

    function test_cancel_rejectsDoubleApprovalAndOutsiders() public {
        vm.prank(seller);
        e.approveCancel();
        vm.prank(seller);
        vm.expectRevert(Escrow.AlreadyApproved.selector);
        e.approveCancel();
        vm.prank(arbiter);
        _expectUnauthorized(arbiter);
        e.approveCancel();
    }

    function test_cancel_rejectedAfterFunding() public {
        _fund();
        vm.prank(buyer);
        _expectInvalidState(Escrow.State.Funded);
        e.approveCancel();
    }

    // ------------------------------------------------------------ Funded -> Released

    function test_release_creditsSellerWhoWithdraws() public {
        _fund();
        vm.expectEmit(true, false, false, true, address(e));
        emit Released(seller, PRICE);
        vm.prank(buyer);
        e.release();
        assertEq(uint8(e.state()), uint8(Escrow.State.Released));
        assertEq(e.credits(seller), PRICE);
        assertEq(seller.balance, 0, "pull payment: nothing sent yet");
        _checkBooks();

        vm.expectEmit(true, false, false, true, address(e));
        emit Withdrawn(seller, PRICE);
        vm.prank(seller);
        e.withdraw();
        assertEq(seller.balance, PRICE);
        assertEq(address(e).balance, 0);
        _checkBooks();
    }

    function test_release_onlyBuyer() public {
        _fund();
        for (uint256 i = 0; i < 3; i++) {
            address who = [seller, arbiter, stranger][i];
            vm.prank(who);
            _expectUnauthorized(who);
            e.release();
        }
    }

    function test_release_rejectedBeforeFunding() public {
        vm.prank(buyer);
        _expectInvalidState(Escrow.State.Created);
        e.release();
    }

    // ------------------------------------------------------------ Funded -> Disputed

    function test_dispute_byBuyerOrSeller() public {
        _fund();
        vm.expectEmit(true, false, false, true, address(e));
        emit DisputeRaised(seller, block.timestamp + WINDOW);
        vm.prank(seller);
        e.raiseDispute();
        assertEq(uint8(e.state()), uint8(Escrow.State.Disputed));
        _checkBooks();

        Escrow e2 = new Escrow(buyer, seller, arbiter, PRICE, WINDOW);
        vm.startPrank(buyer);
        e2.fund{value: PRICE}();
        e2.raiseDispute();
        vm.stopPrank();
        assertEq(uint8(e2.state()), uint8(Escrow.State.Disputed));
    }

    function test_dispute_rejectsArbiterStrangerAndWrongState() public {
        vm.prank(buyer);
        _expectInvalidState(Escrow.State.Created);
        e.raiseDispute();
        _fund();
        vm.prank(arbiter);
        _expectUnauthorized(arbiter);
        e.raiseDispute();
        vm.prank(stranger);
        _expectUnauthorized(stranger);
        e.raiseDispute();
    }

    // ------------------------------------------------------------ Disputed -> Resolved*

    function test_resolve_toSeller() public {
        _dispute(buyer);
        vm.expectEmit(true, false, false, true, address(e));
        emit Resolved(arbiter, true, PRICE);
        vm.prank(arbiter);
        e.resolve(true);
        assertEq(uint8(e.state()), uint8(Escrow.State.ResolvedToSeller));
        assertEq(e.credits(seller), PRICE);
        _checkBooks();
        vm.prank(seller);
        e.withdraw();
        assertEq(seller.balance, PRICE);
        _checkBooks();
    }

    function test_resolve_toBuyer() public {
        _dispute(seller);
        uint256 before = buyer.balance;
        vm.prank(arbiter);
        e.resolve(false);
        assertEq(uint8(e.state()), uint8(Escrow.State.ResolvedToBuyer));
        vm.prank(buyer);
        e.withdraw();
        assertEq(buyer.balance, before + PRICE);
        _checkBooks();
    }

    function test_resolve_onlyArbiterAndOnlyWhenDisputed() public {
        _fund();
        vm.prank(arbiter);
        _expectInvalidState(Escrow.State.Funded);
        e.resolve(true);
        vm.prank(buyer);
        e.raiseDispute();
        for (uint256 i = 0; i < 3; i++) {
            address who = [buyer, seller, stranger][i];
            vm.prank(who);
            _expectUnauthorized(who);
            e.resolve(true);
        }
    }

    // ------------------------------------------------------------ stretch: timeout recovery

    function test_recovery_onlyAfterWindow() public {
        _dispute(seller);
        uint256 availableAt = block.timestamp + WINDOW;
        vm.warp(availableAt - 1);
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(Escrow.TooEarly.selector, availableAt));
        e.recoverAfterTimeout();

        vm.warp(availableAt);
        vm.expectEmit(true, false, false, true, address(e));
        emit RecoveredAfterTimeout(seller, PRICE);
        vm.prank(seller);
        e.recoverAfterTimeout();
        assertEq(uint8(e.state()), uint8(Escrow.State.ResolvedToBuyer));
        assertEq(e.credits(buyer), PRICE);
        _checkBooks();
    }

    function test_recovery_rejectsArbiterAndStranger() public {
        _dispute(buyer);
        vm.warp(block.timestamp + WINDOW);
        vm.prank(arbiter);
        _expectUnauthorized(arbiter);
        e.recoverAfterTimeout();
        vm.prank(stranger);
        _expectUnauthorized(stranger);
        e.recoverAfterTimeout();
    }

    function test_arbiterCanStillResolveBeforeWindow() public {
        _dispute(buyer);
        vm.warp(block.timestamp + WINDOW - 1);
        vm.prank(arbiter);
        e.resolve(true);
        vm.warp(block.timestamp + 10 days);
        vm.prank(buyer);
        _expectInvalidState(Escrow.State.ResolvedToSeller);
        e.recoverAfterTimeout();
    }

    // ------------------------------------------------------------ terminal states

    /// Drive a fresh escrow into terminal state `t`.
    function _toTerminal(uint256 t) internal returns (Escrow x) {
        x = new Escrow(buyer, seller, arbiter, PRICE, WINDOW);
        if (t == 0) {
            vm.prank(buyer);
            x.approveCancel();
            vm.prank(seller);
            x.approveCancel();
            return x;
        }
        vm.prank(buyer);
        x.fund{value: PRICE}();
        if (t == 1) {
            vm.prank(buyer);
            x.release();
            return x;
        }
        vm.prank(buyer);
        x.raiseDispute();
        if (t == 4) {
            vm.warp(block.timestamp + WINDOW);
            vm.prank(seller);
            x.recoverAfterTimeout();
        } else {
            vm.prank(arbiter);
            x.resolve(t == 2);
        }
    }

    function test_terminalStates_rejectEveryTransition() public {
        for (uint256 t = 0; t < 5; t++) {
            Escrow x = _toTerminal(t);
            assertTrue(x.isTerminal());
            Escrow.State s = x.state();
            bytes memory err = abi.encodeWithSelector(Escrow.InvalidState.selector, s);

            vm.prank(buyer);
            vm.expectRevert(err);
            x.fund{value: PRICE}();
            vm.prank(buyer);
            vm.expectRevert(err);
            x.release();
            vm.prank(buyer);
            vm.expectRevert(err);
            x.raiseDispute();
            vm.prank(arbiter);
            vm.expectRevert(err);
            x.resolve(true);
            vm.prank(arbiter);
            vm.expectRevert(err);
            x.resolve(false);
            vm.prank(seller);
            vm.expectRevert(err);
            x.recoverAfterTimeout();
            vm.prank(seller);
            vm.expectRevert(err);
            x.approveCancel();
            assertEq(address(x).balance, x.liabilities());
        }
    }

    function test_terminalStates_cannotPayTwice() public {
        for (uint256 t = 1; t < 5; t++) {
            Escrow x = _toTerminal(t);
            address payee = x.credits(seller) > 0 ? seller : buyer;
            vm.prank(payee);
            x.withdraw();
            vm.prank(payee);
            vm.expectRevert(Escrow.NothingToWithdraw.selector);
            x.withdraw();
            assertEq(address(x).balance, 0);
            assertEq(x.liabilities(), 0);
        }
    }

    function test_withdraw_nothingOwed() public {
        _fund();
        for (uint256 i = 0; i < 4; i++) {
            address who = [buyer, seller, arbiter, stranger][i];
            vm.prank(who);
            vm.expectRevert(Escrow.NothingToWithdraw.selector);
            e.withdraw();
        }
        _checkBooks();
    }

    // ------------------------------------------------------------ attacks

    function test_reentrancyOnWithdrawIsBlocked() public {
        ReentrantSeller attacker = new ReentrantSeller();
        Escrow x = new Escrow(buyer, address(attacker), arbiter, PRICE, WINDOW);
        attacker.setEscrow(x);
        vm.deal(address(x), 0);
        vm.startPrank(buyer);
        x.fund{value: PRICE}();
        x.release();
        vm.stopPrank();

        attacker.pull();
        assertEq(attacker.reentryAttempts(), 1);
        assertFalse(attacker.reentrySucceeded(), "nested withdraw must fail");
        assertEq(address(attacker).balance, PRICE, "paid exactly once");
        assertEq(address(x).balance, 0);
        assertEq(x.liabilities(), 0);
    }

    function test_failedTransferKeepsCredit() public {
        RejectingPayee payee = new RejectingPayee();
        Escrow x = new Escrow(buyer, address(payee), arbiter, PRICE, WINDOW);
        vm.startPrank(buyer);
        x.fund{value: PRICE}();
        x.release(); // succeeds: pull payments mean a bad payee cannot block the transition
        vm.stopPrank();
        vm.expectRevert(Escrow.TransferFailed.selector);
        payee.pull(x);
        assertEq(x.credits(address(payee)), PRICE, "credit restored by revert");
        assertEq(address(x).balance, x.liabilities());
    }

    function test_unauthorizedUsersCannotRedirectFunds() public {
        _dispute(buyer);
        vm.prank(arbiter);
        e.resolve(true);
        // nobody but the seller can take the seller's credit
        for (uint256 i = 0; i < 3; i++) {
            address who = [buyer, arbiter, stranger][i];
            vm.prank(who);
            vm.expectRevert(Escrow.NothingToWithdraw.selector);
            e.withdraw();
        }
        assertEq(e.credits(seller), PRICE);
        _checkBooks();
    }

    // ------------------------------------------------------------ fuzz

    /// Only the exact price is ever accepted, whatever the buyer sends.
    function testFuzz_depositAmounts(uint96 price, uint96 sent) public {
        vm.assume(price > 0);
        Escrow x = new Escrow(buyer, seller, arbiter, price, WINDOW);
        vm.deal(buyer, sent);
        vm.prank(buyer);
        if (sent != price) {
            vm.expectRevert(abi.encodeWithSelector(Escrow.WrongAmount.selector, uint256(price), uint256(sent)));
            x.fund{value: sent}();
            assertEq(uint8(x.state()), uint8(Escrow.State.Created));
        } else {
            x.fund{value: sent}();
            assertEq(address(x).balance, price);
            vm.prank(buyer);
            x.release();
            vm.prank(seller);
            x.withdraw();
            assertEq(seller.balance, price);
        }
        assertEq(address(x).balance, x.liabilities());
    }

    /// Every privileged function rejects every caller without the right role.
    function testFuzz_callerRoles(address caller) public {
        vm.assume(caller != buyer && caller != seller && caller != arbiter);
        // dealing ETH to the escrow's own address would be "forced ether" (see threat model)
        vm.assume(caller != address(e));
        vm.deal(caller, 2 ether);
        vm.startPrank(caller);
        _expectUnauthorized(caller);
        e.fund{value: PRICE}();
        _expectUnauthorized(caller);
        e.approveCancel();
        vm.stopPrank();
        _fund();
        vm.startPrank(caller);
        _expectUnauthorized(caller);
        e.release();
        _expectUnauthorized(caller);
        e.raiseDispute();
        vm.stopPrank();
        vm.prank(buyer);
        e.raiseDispute();
        vm.startPrank(caller);
        _expectUnauthorized(caller);
        e.resolve(true);
        vm.warp(block.timestamp + WINDOW);
        _expectUnauthorized(caller);
        e.recoverAfterTimeout();
        vm.expectRevert(Escrow.NothingToWithdraw.selector);
        e.withdraw();
        vm.stopPrank();
        _checkBooks();
    }

    /// Whichever party disputes and however long the arbiter waits, exactly one payee gets exactly `price`.
    function testFuzz_disputeOutcome(bool sellerDisputes, bool toSeller, uint32 delay) public {
        _dispute(sellerDisputes ? seller : buyer);
        vm.warp(block.timestamp + delay);
        if (delay >= WINDOW && !toSeller) {
            vm.prank(buyer);
            e.recoverAfterTimeout();
        } else {
            vm.prank(arbiter);
            e.resolve(toSeller);
        }
        address payee = e.credits(seller) > 0 ? seller : buyer;
        assertEq(e.credits(payee), PRICE);
        assertEq(e.totalCredits(), PRICE);
        _checkBooks();
    }
}
