# Escrow threat model

**Assets:** the deposited `price`, and the integrity of the outcome (who gets paid).
**Actors:** the buyer, the seller, the arbiter, arbitrary outsiders, malicious payee contracts, and validators.

| Threat | Mitigation | Test |
|---|---|---|
| An outsider calls a privileged function | Every transition checks its role with the `only` / `onlyParty` modifiers and reverts with `Unauthorized(caller)`. No `tx.origin` is used | `testFuzz_callerRoles`, `*_onlyBuyer`, `*_onlyArbiter…` |
| Funds are redirected to an attacker | Payees are `immutable` constructor parameters. `withdraw()` pays only `msg.sender`'s own credit, so nobody can withdraw someone else's | `test_unauthorizedUsersCannotRedirectFunds`, `invariant_onlyPartiesCredited` |
| Reentrancy in `withdraw()` | Checks-effects-interactions: the credit is zeroed before the call. OpenZeppelin `ReentrancyGuard` is also applied | `test_reentrancyOnWithdrawIsBlocked` |
| Double payment, or paying out of a terminal state | Each transition can run only once because the state machine never re-enters a state. Credits are zeroed when withdrawn | `test_terminalStates_cannotPayTwice`, `test_terminalStates_rejectEveryTransition`, `invariant_neverPaysMoreThanDeposited` |
| A payee with a reverting `receive` blocks progress (DoS) | **Pull payments:** transitions only record credits and never send ETH, so the escrow can still finish while a bad payee only hurts itself. The low-level call's return value is checked, so there is no silent loss | `test_failedTransferKeepsCredit` |
| Repeated funding, or a wrong amount | `fund()` requires `Created` and `msg.value == price` | `test_fund_rejectsRepeatedFunding`, `testFuzz_depositAmounts` |
| Zero addresses or overlapping roles (for example, the arbiter is the seller) | The constructor reverts with `ZeroAddress` / `RoleOverlap` | `test_constructor_*` |
| Funds locked forever | Created holds nothing. In Funded, the buyer can release and either party can dispute. In Disputed, the arbiter resolves, or a party recovers after `resolutionWindow`. Terminal states: the credited party withdraws | `test_recovery_onlyAfterWindow`, the invariant suite |
| Accidental ETH sent to the contract | There is no `receive` or `fallback`, so plain transfers revert | `test_plainEtherTransferReverts` |
| Forced ETH (`selfdestruct`, coinbase) | It can only *increase* the balance. The logic never reads `address(this).balance`, and payouts use the `credits` ledger, so extra ETH can't be stolen or double-counted. It stays stranded, which is accepted | invariant `balance == liabilities` holds for every normal path |
| Timestamp manipulation | The only time check is `block.timestamp >= disputedAt + window` with `window ≥ 1 hour`, so a validator's skew of a few seconds doesn't matter. There are no equality comparisons on timestamps | `test_recovery_onlyAfterWindow` (window − 1 fails, window succeeds) |
| A malicious or colluding arbiter | **Trusted by design:** the arbiter decides disputes, but can never receive funds (role overlap is forbidden), and can only choose between buyer and seller | — |
| Arbiter unavailable | Stretch goal: `recoverAfterTimeout` refunds the buyer. New trust assumption: the seller accepts that a silent arbiter means a refund, and the arbiter must act within the window | `test_arbiterCanStillResolveBeforeWindow` |
| Front-running or MEV | Every action can only be taken by one specific role, so a third party gains nothing from reordering. The buyer's `release` and the seller's `raiseDispute` can race, but whichever lands first is the legitimate outcome | — |
| Unbounded loops causing gas DoS | There are no loops. Every function is O(1) | gas report |
| Integer overflow | Solidity 0.8 checked arithmetic. Amounts are bounded by the deposited `price` | fuzz tests |
| Private-key safety in scripts | The scripts derive keys from Anvil's **public test mnemonic** and only target local chain 31337. No real keys appear in the repo | — |

Residual risks: the arbiter is a trusted party; the deposit is in ETH only; and this code is
unaudited and meant for coursework.
