# Changelog

## 0.8.4 - 2026-12-22

No wire or file format changes: format 2 is unchanged.

- `withdraw`: a payment the network did not confirm it took is no longer
  given back to the pool. Its notice is kept marked unconfirmed, its change
  is held until it mines, and `-redeliver` delivers it only once it is
  mined, with its proof.
- A payment still unmined after 6 blocks is sent once more. Only a refusal
  naming another spender voids it; otherwise every run warns, with the
  `fund -n 0 -txid` command to take the coin back once the payment is
  known dead.
- A clear refusal at withdraw drops a coin spent elsewhere and returns the
  rest.

## 0.8.3 - 2026-12-21

No wire or file format changes: format 2 is unchanged.

- Listener (`-l`): a caller that sends no beefcat stream at all, such as a
  port scanner, is answered `REFUSED-DECODE` as before but only counted;
  the count is printed at the 1st, 10th, 100th and so on. `-v` shows
  every caller. `-once` always shows its one caller.
- `REFUSED-NOT-FS`: the reason now says in plain words what was refused,
  why, and what the sender can do about it.
- `fund -to KEY -wallet URL`: while it waits for the wallet-paid tree to
  be mined, it prints the tree's txid, then every minute how long it has
  waited and how many blocks have passed; a wait that runs past `-wait`
  says so and that the next `fund` waits for the tree again.
