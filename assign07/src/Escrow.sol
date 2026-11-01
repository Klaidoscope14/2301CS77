// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin-contracts/utils/ReentrancyGuard.sol";

/// @title Buyer / seller / arbiter escrow with pull payments
/// @notice Implements docs/spec.md. Transitions only credit balances; money
///         leaves the contract exclusively through `withdraw()`.
contract Escrow is ReentrancyGuard {
    enum State {
        Created,
        Funded,
        Disputed,
        Released,
        ResolvedToBuyer,
        ResolvedToSeller,
        Cancelled
    }

    // ------------------------------------------------------------ errors
    error ZeroAddress();
    error RoleOverlap();
    error ZeroPrice();
    error BadResolutionWindow(uint256 window);
    error Unauthorized(address caller);
    error InvalidState(State current);
    error WrongAmount(uint256 expected, uint256 sent);
    error AlreadyApproved();
    error TooEarly(uint256 availableAt);
    error NothingToWithdraw();
    error TransferFailed();

    // ------------------------------------------------------------ events
    event StateChanged(State indexed from, State indexed to);
    event Funded(address indexed buyer, uint256 amount);
    event Released(address indexed seller, uint256 amount);
    event DisputeRaised(address indexed by, uint256 deadline);
    event Resolved(address indexed arbiter, bool toSeller, uint256 amount);
    event RecoveredAfterTimeout(address indexed by, uint256 amount);
    event CancelApproved(address indexed by);
    event Cancelled();
    event Withdrawn(address indexed payee, uint256 amount);

    // ------------------------------------------------------------ storage
    address public immutable buyer;
    address public immutable seller;
    address public immutable arbiter;
    uint256 public immutable price;
    uint256 public immutable resolutionWindow;

    uint256 public constant MIN_WINDOW = 1 hours;
    uint256 public constant MAX_WINDOW = 365 days;

    State public state;
    uint256 public disputedAt;
    bool public buyerApprovedCancel;
    bool public sellerApprovedCancel;

    /// @notice Pull-payment ledger: amount each address may withdraw.
    mapping(address => uint256) public credits;
    /// @notice Sum of all `credits`.
    uint256 public totalCredits;

    // ------------------------------------------------------------ modifiers
    modifier inState(State expected) {
        if (state != expected) revert InvalidState(state);
        _;
    }

    modifier only(address who) {
        if (msg.sender != who) revert Unauthorized(msg.sender);
        _;
    }

    modifier onlyParty() {
        if (msg.sender != buyer && msg.sender != seller) revert Unauthorized(msg.sender);
        _;
    }

    constructor(address buyer_, address seller_, address arbiter_, uint256 price_, uint256 resolutionWindow_) {
        if (buyer_ == address(0) || seller_ == address(0) || arbiter_ == address(0)) revert ZeroAddress();
        if (buyer_ == seller_ || buyer_ == arbiter_ || seller_ == arbiter_) revert RoleOverlap();
        if (price_ == 0) revert ZeroPrice();
        if (resolutionWindow_ < MIN_WINDOW || resolutionWindow_ > MAX_WINDOW) {
            revert BadResolutionWindow(resolutionWindow_);
        }
        buyer = buyer_;
        seller = seller_;
        arbiter = arbiter_;
        price = price_;
        resolutionWindow = resolutionWindow_;
        // state defaults to Created
    }

    // ------------------------------------------------------------ transitions

    /// @notice Buyer deposits exactly `price`. Only possible once (state check).
    function fund() external payable only(buyer) inState(State.Created) {
        if (msg.value != price) revert WrongAmount(price, msg.value);
        _setState(State.Funded);
        emit Funded(msg.sender, msg.value);
    }

    /// @notice Buyer is satisfied: credit the seller.
    function release() external only(buyer) inState(State.Funded) {
        _setState(State.Released);
        _credit(seller, price);
        emit Released(seller, price);
    }

    /// @notice Buyer or seller disputes a funded escrow.
    function raiseDispute() external onlyParty inState(State.Funded) {
        disputedAt = block.timestamp;
        _setState(State.Disputed);
        emit DisputeRaised(msg.sender, block.timestamp + resolutionWindow);
    }

    /// @notice Arbiter decides a dispute.
    function resolve(bool toSeller) external only(arbiter) inState(State.Disputed) {
        _setState(toSeller ? State.ResolvedToSeller : State.ResolvedToBuyer);
        _credit(toSeller ? seller : buyer, price);
        emit Resolved(msg.sender, toSeller, price);
    }

    /// @notice If the arbiter has not acted within `resolutionWindow`, either
    ///         party can refund the buyer (stretch goal; see spec §6).
    function recoverAfterTimeout() external onlyParty inState(State.Disputed) {
        uint256 availableAt = disputedAt + resolutionWindow;
        if (block.timestamp < availableAt) revert TooEarly(availableAt);
        _setState(State.ResolvedToBuyer);
        _credit(buyer, price);
        emit RecoveredAfterTimeout(msg.sender, price);
    }

    /// @notice Mutual cancellation before funding: both parties must approve.
    function approveCancel() external onlyParty inState(State.Created) {
        if (msg.sender == buyer) {
            if (buyerApprovedCancel) revert AlreadyApproved();
            buyerApprovedCancel = true;
        } else {
            if (sellerApprovedCancel) revert AlreadyApproved();
            sellerApprovedCancel = true;
        }
        emit CancelApproved(msg.sender);
        if (buyerApprovedCancel && sellerApprovedCancel) {
            _setState(State.Cancelled);
            emit Cancelled();
        }
    }

    // ------------------------------------------------------------ payments

    /// @notice Pull your credited funds. Checks-effects-interactions + reentrancy guard.
    function withdraw() external nonReentrant {
        uint256 amount = credits[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        // effects
        credits[msg.sender] = 0;
        totalCredits -= amount;
        emit Withdrawn(msg.sender, amount);
        // interaction (return value checked)
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------ views

    /// @notice What the contract owes: credited amounts plus any deposit still in escrow.
    function liabilities() public view returns (uint256) {
        bool holding = state == State.Funded || state == State.Disputed;
        return totalCredits + (holding ? price : 0);
    }

    function isTerminal() public view returns (bool) {
        return uint8(state) >= uint8(State.Released);
    }

    // ------------------------------------------------------------ internal

    function _setState(State to) private {
        emit StateChanged(state, to);
        state = to;
    }

    function _credit(address to, uint256 amount) private {
        credits[to] += amount;
        totalCredits += amount;
    }
}
