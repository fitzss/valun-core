# Why Valun Exists

Every generation inherits the plumbing of its economy. Most days nobody notices it, yet its quiet rules decide who may buy, who may sell, who may vouch for a neighbor, and who must ask permission first.

Those rules are being written again. Autonomous software and machines are taking on real economic work—buying compute, hiring repairs, and settling accounts where no human can click "approve" every second. Soon a student, an independent workshop, and a distant research team will all rely on software acting for them.

That shift is civilizational in scale. Valun exists so humanity can share an economy with autonomous software without ever handing the leash to a gatekeeper.

## The False Choice

Today, society is drifting toward two bad futures.

The first is uncaged chaos. Hand an agent your credentials, a card, or a funded wallet, and ask it politely in a prompt to stay on budget. One hostile page, prompt injection, or retry storm drains the account. Promises circulate with no honest way to tell what is backed by real resources. When enough people get burned, the public rightly asks someone powerful to shut it down.

The second is a permissioned leash. In the name of safety, economic life gets routed through a handful of giant platforms, card networks, and custodians. Every agent clears through a central ledger while a policy committee decides which software, merchant, or person may participate. Safety is bought by surrendering agency. A few chokepoints gain quiet power to inspect every exchange, ration who may build, or freeze a livelihood with one flag.

Safety without freedom hardens into dependency. Freedom without safety does not survive its first crisis. Valun was built to dissolve that choice.

## Containment Belongs at Home

You should not need a global committee to keep your own software from ruining you. You need a hard boundary on your own side of the wire.

On day one, Valun is a local, fail-closed spend firewall. Every new agent passport starts at `$0`—not a modest allowance with a polite warning, but zero. Signing keys and owner-signed policies never enter the agent process; they stay outside it, behind a loopback boundary on your own machine.

Authority flows outward only in shrinking pieces: capped, time-limited sub-warrants bound to approved domains and shallow delegation depth. A prompt injection asking for `$50` on a `$5` limit gets blocked with `$0` leaked and a signed denial receipt. Once a signed commitment crosses the wire, that budget stays spent even after a server error or dropped connection, so retries cannot spend twice. Stale passports cannot be rolled back. The kill switch is one local file with no remote server in between.

When containment is local and cryptographic, safety stops being a favor rented from an intermediary.

## Commerce Belongs to the Participants

Local safety protects one person at a time. Letting independent people and agents trade without rebuilding a central tollbooth requires a second half: voluntary, permissionless free banking.

We draw on tested monetary history, not slogans. In eighteenth-century Scotland and New England's Suffolk System, competing issuers kept notes honest without a central bank. Rivals routinely returned one another's claims, cancelled circular debts, and settled only the remaining difference in scarce reserve money. Over-issuance surfaced quickly, and losses stopped with the circuit that took the risk.

Valun brings that discipline into software. It runs no token sale, holds no customer deposits, and never calls an unsecured promise cash. It keeps three things separate: a *signed note* (a promise under an owner's cap, unbacked unless paired with cover), a *capped guarantee* (a backer's explicit, bounded pledge), and a *funded reserve lock* (scarce base money, such as Bitcoin, set aside without a custodian for final settlement).

Three mechanisms keep this open to anyone:

- **Multilateral clearing.** When parties owe one another in a circle, moving scarce base money every time wastes resources and invites tollbooths. Circular balances cancel with exact arithmetic, leaving only the net difference to settle. In our circular-loop tests, 9,500 sats cancelled 9,000 sats (94.74%) into one 500-sat settlement; one-way trade cancels nothing and settles in full.
- **Offline, zero-RPC verification.** A builder or machine should never have to phone a central server—revealing its counterparties—to verify a proof. A recipient checks a claim locally in roughly 300 milliseconds with zero network calls, against a pinned trust policy, bounded before parsing to stop memory-exhaustion payloads.
- **`WorkNote` access starting at `$0`.** A free economy cannot belong only to people who already hold capital. Someone starting at `$0`, or an agent acting for them, can accept a funded `WorkNote` payable on objective, verifiable delivery. Open, unsecured credit starts at zero so strangers cannot drain a system they have not served; every unit of a `WorkNote` is conserved across cancellation, settlement, breach, and remainder. Standing is earned through work, not granted by a gatekeeper.

## Proof Lives in the Plumbing

Anyone can write calm sentences about freedom. The only reason to trust infrastructure is how its builders treat a single stray byte.

All 56 core Python modules run strictly on the Python standard library, and the TypeScript SDK runs on Node built-ins—zero third-party runtime dependencies in either. The owner cockpit and proof viewer are single-file HTML pages with no CDNs. Software guarding your independence should not drag hundreds of opaque packages behind your signing keys.

Before launching, we ran a 1,000-attack adversarial chaos gauntlet against the local loopback proxy: sub-warrant laundering, 64-thread races at the last cent, rollbacks, malicious redirects, decompression bombs, kill-switch races, and HTTP request smuggling.

The first run stopped 998 of 1,000 attacks. The `$10.00` cap held to the penny, yet two `$2.00` requests carrying forbidden headers bypassed header checks through a real bug in Python's standard-library HTTP parser. Given two consecutive bare carriage returns (`\r\r`), it ended the header block with no reported defect and quietly hid subsequent headers, including `Origin` and `Transfer-Encoding`. We added a strict raw header reader ahead of the parser across all three local servers—enforcing exact `\r\n` endings, rejecting bare carriage returns and control bytes, capping headers at 64 KiB, and failing closed with HTTP 400 (plus a signed denial receipt on the proxy). The re-run blocked 1,000 of 1,000 attacks with `$0.00` unauthorized leakage, against `$2,187.58` in unprotected drain.

We are just as plain about what remains unfinished. Those runs reflect local loopback and local Bitcoin regtest, not live mainnet traffic. Real-money mainnet stays fail-closed by default (`MainnetActivationBlockedError`), pending reproducible Linux enclave builds, a release key ceremony, and independent external review.

## Start Small, Build to Last

You do not need a theory of money to use Valun today. Install it for a `$0`-default firewall between autonomous software and your funds. Keep it because, as your tools trade with strangers' tools, the same quiet rules let you verify claims, clear what cancels, and settle what remains without handing anyone the keys to your life.

Freedom does not survive on speeches. It survives on tools ordinary people can inspect, run at home, and pass down intact.
