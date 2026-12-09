# Architecture

```text
Telegram (/trade, /tradespot)     WebTrade     WebTrade2
           \                        |           /
             authenticated local Unix data socket
                            |
             unified backend + execution owner
                    |                 |
             operation journal    perp / spot desks
                                          |
                                    venue agents
```

Clients present previews, collect confirmation, show progress and receipts. The backend validates the registered preview and confirmation fingerprint, fences the owner generation, admits each operation once and dispatches to the selected account and venue agent. Live prices and account state are venue reads, not proof that a write succeeded. No direct client execution fallback is acceptable. A lost response is not a rejected order.

The data socket is distinct from the privileged administrative socket. The latter checks local peer authority and frontend cgroup restrictions. The manifest ties an immutable release to expected code; origin checks associate each running process with the current backend epoch. For the current full configuration there are five roles: backend, Telegram perpetual, Telegram spot, WebTrade and WebTrade2. A healthy HTTP endpoint does not prove those origins. Selecting fewer roles requires future explicit policy, not skipping a missing attestation.

**State lifetime:** `/etc/kam-trade-backend/build.json` identifies the installed build; `/run/kam-trade-backend/` holds the volatile sockets, token and epoch; `/var/lib/kam-trade-backend/` contains durable authoritative owner and journal state. These are software defaults, not operator-specific paths. Read receipts append normally. Never substitute a client journal or initialize over missing or uncertain state.

**Authority lifecycle:** read-only service start → acquire with writes disabled → independent operator decision to enable → drain → reconcile unknowns → verified transfer. Restarting a service is not a grant of authority. Local fencing cannot fence a second machine with the same exchange credentials.
