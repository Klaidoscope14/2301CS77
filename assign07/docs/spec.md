# Escrow specification (written before the Solidity)

## Parties and parameters
- **buyer** funds the escrow and may release payment.
- **seller** receives payment on release or when a dispute is resolved in their favour.
- **arbiter** resolves disputes and never receives funds.
- **price** is the exact amount in wei the buyer must deposit, fixed at deployment and greater than 0.
- **resolutionWindow** is how long the arbiter has to resolve a dispute (stretch goal, see §6), fixed at deployment, between 1 hour and 365 days.

All three addresses are fixed at deployment (`immutable`). The constructor reverts if any
address is zero (`ZeroAddress`) or if any two of them are equal (`RoleOverlap`). An arbiter who
was also buyer or seller could decide their own dispute, and a buyer equal to the seller makes no sense.

## States

| State | Meaning | Contract holds |
|---|---|---|
| `Created` | deployed, not funded | 0 |
| `Funded` | the buyer has deposited `price` | `price` |
| `Disputed` | the buyer or seller has disputed | `price` |
| `Released` *(terminal)* | the buyer released, so the seller is owed `price` | seller's unwithdrawn credit |
| `ResolvedToBuyer` *(terminal)* | refunded by the arbiter or after timeout | buyer's unwithdrawn credit |
| `ResolvedToSeller` *(terminal)* | the arbiter decided for the seller | seller's unwithdrawn credit |
| `Cancelled` *(terminal)* | cancelled by mutual agreement before funding | 0 |

## Transitions (the only state-changing paths)

| From | Function | Caller | To | Effect |
|---|---|---|---|---|
| Created | `fund()` with `msg.value == price` | buyer | Funded | records the deposit |
| Created | `approveCancel()` | buyer, seller | Created → **Cancelled** once *both* have approved | none (nothing was deposited) |
| Funded | `release()` | buyer | Released | `credit[seller] += price` |
| Funded | `raiseDispute()` | buyer or seller | Disputed | `disputedAt = now` |
| Disputed | `resolve(false)` | arbiter | ResolvedToBuyer | `credit[buyer] += price` |
| Disputed | `resolve(true)` | arbiter | ResolvedToSeller | `credit[seller] += price` |
| Disputed | `recoverAfterTimeout()` once `block.timestamp >= disputedAt + resolutionWindow` | buyer or seller | ResolvedToBuyer | `credit[buyer] += price` |
| any | `withdraw()` | anyone with credit > 0 | (unchanged) | pays the credit out (pull payment) |

Every other call reverts:
- the right function in the wrong state → `InvalidState(current)`
- the wrong caller → `Unauthorized(caller)`
- a wrong deposit → `WrongAmount(expected, sent)`
- a repeated cancel approval → `AlreadyApproved()`
- recovery before the deadline → `TooEarly(availableAt)`
- a withdrawal with nothing owed → `NothingToWithdraw()`

Plain ETH transfers revert, because there is no `receive` or `fallback`. Terminal states accept no transition. In those states only
`withdraw()` does anything, and only once per credit.

## Payment rules
1. **Pull payments:** state transitions only *credit* balances, and nobody is ever paid inside a
   transition. A payee with a reverting fallback therefore cannot block a state change.
2. **Checks-effects-interactions** in `withdraw()`: read the credit, set it to zero, reduce `totalCredits`, emit the event,
   and only then make the external `call`. The call result is checked, and failure reverts the whole
   withdrawal with `TransferFailed()`, which restores the credit. `withdraw()` is also `nonReentrant`.
3. **Accounting invariant:** `address(this).balance == liabilities()`, where
   `liabilities() = totalCredits + (state ∈ {Funded, Disputed} ? price : 0)`.
   The tests assert this after every action, and an invariant fuzz test checks it under random call sequences.
   (Ether forced in through `selfdestruct` can only make the balance *larger*. See the threat model.)
4. Funds always have a path out:
   - Created: nothing is held.
   - Funded: the buyer can release, and either party can dispute.
   - Disputed: the arbiter resolves, or after `resolutionWindow` either party can recover the funds to the buyer.
   - Terminal states: the credited party withdraws.

## Events
`Funded(buyer, amount)`, `Released(seller, amount)`, `DisputeRaised(by, deadline)`,
`Resolved(arbiter, toSeller, amount)`, `RecoveredAfterTimeout(by, amount)`,
`CancelApproved(by)`, `Cancelled()`, `Withdrawn(payee, amount)`, and
`StateChanged(from, to)` on every transition.

## 6. Stretch goal: time-bounded recovery
If the arbiter goes silent, a disputed deposit would otherwise stay locked forever. After
`resolutionWindow`, measured with `>=` because exact timestamp equality is never used, the buyer or seller can move the
contract to `ResolvedToBuyer`, restoring the status quo before the deal.

New trust assumptions:
- The arbiter must act within the window or lose the ability to decide.
- The seller accepts that a non-responsive arbiter means a refund.
- Validators can shift `block.timestamp` by a few seconds, which is negligible against a window of an hour or more.

There's no replay surface, because no signatures are involved and each transition can happen
only once thanks to the state check.
