# Escrow state machine

```mermaid
stateDiagram-v2
    [*] --> Created : constructor(buyer, seller, arbiter, price, window)
    Created --> Funded : fund() [buyer, msg.value == price]
    Created --> Cancelled : approveCancel() [buyer AND seller]
    Funded --> Released : release() [buyer] / credit seller
    Funded --> Disputed : raiseDispute() [buyer or seller]
    Disputed --> ResolvedToSeller : resolve(true) [arbiter] / credit seller
    Disputed --> ResolvedToBuyer : resolve(false) [arbiter] / credit buyer
    Disputed --> ResolvedToBuyer : recoverAfterTimeout() [buyer or seller, now ≥ disputedAt + window] / credit buyer
    Released --> [*]
    ResolvedToSeller --> [*]
    ResolvedToBuyer --> [*]
    Cancelled --> [*]

    note right of Released
        Terminal states: no further transition.
        Only withdraw() (pull payment) works,
        once per credit.
    end note
```

ASCII version:

```
            fund() [buyer, exact price]                 release() [buyer]
 Created ───────────────────────────────▶ Funded ─────────────────────────▶ Released ■
    │                                        │
    │ approveCancel() ×2                     │ raiseDispute() [buyer|seller]
    ▼ [buyer AND seller]                     ▼
 Cancelled ■                              Disputed ──resolve(true)  [arbiter]──▶ ResolvedToSeller ■
                                             │
                                             ├──resolve(false) [arbiter]──────────▶ ResolvedToBuyer ■
                                             └──recoverAfterTimeout() [party, ≥ window]──┘
■ = terminal
```
