# Retiring Grok Bot for @bindvalun

Grok Bot previously took a Markdown brief, adapted the copy, attached native media, published threads and looked for conversations to join. The December 13, 2026 handoff moves those jobs to [the engine](../scripts/gtm_engine.py), [the campaign queue](GTM-QUEUE.json) and [the post log](POST-LOG.jsonl). Retain the old briefs for historical context. Use one operator and one current copy of the queue and log.

## What went wrong on December 13

- The [Thesis thread](https://x.com/bindvalun/status/2132252803150320053) rendered `Al` (lowercase L) for `AI` and broke the proof transition across lines as `FAIL\n→> PASS`. The published thread omitted the portal URL and the copyable `uvx` commands. Add the commands under the [existing tail](https://x.com/bindvalun/status/2132252818946064528).
- The [Mars Manifesto video](https://x.com/bindvalun/status/2132262346823217523) went out with zero self-replies. Viewers had no route to the demo or source. Attach two replies to that existing chain. Leave both video roots in place.

## Run from the repo root

Python 3.12+ needs only the standard library. Keep the four `KEY=value` lines for `X_API_KEY`, `X_API_SECRET`, `X_ACCESS_TOKEN` and `X_ACCESS_TOKEN_SECRET` in `C:\Users\fitzd\.valun-secrets\x.env`. Set `X_ENV_PATH` to use another file. Never paste values into commands, briefs or tickets.

**Every write previews by default.** Inspect the rendered text, newlines, weighted lengths, checks, parent and attachment. A future media or reply ID appears as a placeholder until X returns it. Append `--execute` only to the command Fitz approved. Status and radar issue live reads immediately and can consume API credits. Radar does no outreach.

| Operation | Command |
| --- | --- |
| Check copy before the PNGs land | `python scripts/gtm_engine.py lint --queue distribution/GTM-QUEUE.json --skip-media-check` |
| Check copy and all local assets | `python scripts/gtm_engine.py lint --queue distribution/GTM-QUEUE.json` |
| Inspect pending history | `python scripts/gtm_engine.py sync-log` |
| Resolve the five IDs once, with approved reads | `python scripts/gtm_engine.py sync-log --execute` |
| Account, posts, mentions, peer, bank and GitHub | `python scripts/gtm_engine.py status` |
| Machine-readable report | `python scripts/gtm_engine.py status --json` |
| Ranked opportunities, four default searches | `python scripts/gtm_engine.py radar --max-results 10` |
| One targeted search | `python scripts/gtm_engine.py radar --query '"Bitcoin SPV" Ergo' --max-results 10 --json` |
| Mars recovery | `python scripts/gtm_engine.py run-slot mars-reply-rescue` |
| Thesis commands | `python scripts/gtm_engine.py run-slot thesis-reply-commands` |
| V15 thread | `python scripts/gtm_engine.py thread --file v15-zk-darkpool-launch --queue distribution/GTM-QUEUE.json --delay-sec 15` |
| V14, Monday Dec 14 at 10:30 AM ET | `python scripts/gtm_engine.py run-slot --slot v14-finney-btc-spv-launch` |
| Agent challenge, Tuesday Dec 15 at 10:30 AM ET | `python scripts/gtm_engine.py run-slot agent-escape-challenge` |
| Review independent drafts only | `python scripts/gtm_engine.py run-slot staged-human-signoff-replies` |
| Thread from a JSON array of strings or post objects | `python scripts/gtm_engine.py thread --file thread.json --delay-sec 15` |
| Native attachment | `python scripts/gtm_engine.py post --text "Try a split with one extra unit. Does the proof still pass?" --media docs/assets/x-v15-darkpool-16x9.png --campaign split-test` |
| One reply | `python scripts/gtm_engine.py reply --reply-to 2132262346823217523 --text "Which part of the demo would you like to reproduce?"` |
| Quote | `python scripts/gtm_engine.py post --quote 2132252803150320053 --text "What should an agent be allowed to sign on its own?"` |
| Standalone image or video upload | `python scripts/gtm_engine.py upload-media C:/Users/fitzd/GITBILLS-X-LAUNCH/valun-frontier-16x9.mp4` |
| Profile | `python scripts/gtm_engine.py profile --name "Valun" --description "Owner-signed spending limits and peer clearing for coding agents." --url https://fitzss.github.io/valun-core/` |

The queue uses repo-relative asset paths and an absolute Windows path for the 44-second clip. Each slot starts at its optional `in_reply_to`, then replies to the immediately preceding ID. Scheduled times are earliest execution times. The operator starts each run. No background job posts at the deadline.

## Evidence and recovery

- All five December 13 IDs are seeded. While `lookup_pending` is true, `draft_text` comes from the launch briefs and supports provisional similarity checks. The first approved sync or live copy command verifies authorship through X, expands links, removes attachment URLs, records the text and SHA-256, and reruns duplicate checks before publication. A missing post or wrong author stops the write.
- Keep roots free of links, hashtags and handles. Document any deliberate use of `--allow-root-link`, `--allow-long` or `--force-dup` in the launch review. Each flag relaxes only its own check. A Jaccard score of 0.85 or higher counts as a duplicate.
- December 13 evidence supports 67/67 VM proofs, 16/16 public Ergo Testnet transactions and 0.0000 ERG funded on Mainnet. For a subsequent funding claim, independently confirm the specific amount, transaction and confirmations on the [Ergo explorer](https://explorer.ergoplatform.com/), then supply `--mainnet-funded-tx` with its 64-hex ID. The engine checks ID syntax. The operator verifies the claim.
- Each successful create is flushed to the log before continuing. A slot becomes `posted` only after all IDs are saved. On `posting`, `partial` or an uncertain timeout, stop and compare the log with the X timeline. Record any accepted but missing ID. Reply only with the remaining text under the last confirmed ID, then reconcile the slot. Clear a leftover `POST-LOG.lock` only after confirming the writer has exited.
- The two human drafts cannot execute as a batch. Confirm the relevant @upwindstrategy parent manually. Review @chepurnoy’s [Dec 12 post](https://x.com/chepurnoy/status/2131881388962173246) in context. Use a single approved `reply --reply-to` only if eligible under [X’s self-serve reply rules](https://docs.x.com/x-api/posts/manage-tweets/introduction). Otherwise leave the draft staged.

## Shutdown checklist

- [x] Queue, sign-off drafts, telemetry, search, copy checks, media handling, profile updates and post receipts have direct commands. No command depends on Grok Bot.
- [x] Offline tests exercise OAuth, failed and successful requests, chained replies and interrupted runs. Run `pytest tests/test_gtm_engine.py` after changes.
- [ ] With read budget approved, confirm `status --json` identifies @bindvalun and sync the five posts. Check the selected app’s access to v2 posting and v1.1 media/profile endpoints. [X schedules OAuth 1.0a retirement for March 31, 2027](https://docs.x.com/fundamentals/authentication/oauth-1-0a/creating-a-signature). Plan the OAuth 2.0 migration before then.
- [ ] Place `x-v15-darkpool-16x9.png` and `x-v14-btc-spv-16x9.png` in `docs/assets/` and pass full lint. Keep the X UI available for manual pinning and custom thumbnails.
- [ ] Pause Grok Bot launches before the first approved engine run. Verify the public reply chain and saved IDs, then retire Grok Bot’s distribution access. Preserve the engine’s own app credentials.

The checked items establish offline coverage. Confirm the remaining items before declaring live parity.
