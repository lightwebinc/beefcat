# Verification

What the far end checks before it writes a byte, what each check proves,
how a failure is reported, and what none of it can tell you.

## The three questions

Someone hands you bytes and says who sent them. beefcat answers three
questions without trusting the connection, the network in between, or
whoever handed the bytes over:

| Question | How it is answered |
| --- | --- |
| Are these the bytes that were sent? | Each carrier's transaction id is a hash of its bytes, and a signature covers the data inside it |
| Who signed them? | The carrier is locked to a key derived from the identity key it names, and signed under that key |
| Did that sender pay to send them? | The carrier spends an output of a transaction whose Merkle path leads to a block header you hold |

The first two are arithmetic on the bytes received. Only the third asks
anything of the outside: your header source, for the Merkle root of one
block.

## The checks, in order

A stream is a sequence of carriers. For each one, in this order, and
stopping at the first that fails:

| # | Check | Refused as |
| --- | --- | --- |
| 1 | The frame is within bounds, is Atomic BEEF, holds no more than a carrier and what it spends, and parses to the transaction it names | `REFUSED-DECODE` |
| 2 | The carrier comes with no Merkle path of its own: a carrier is never mined | `REFUSED-BUMP` |
| 3 | The transaction is a carrier with exactly one beefcat record, with a well-formed header | `REFUSED-DECODE` |
| 4 | The transaction cannot be mined: lock time 1 January 2100, input not final | `REFUSED-MINEABLE` |
| 5 | Its input is unlocked by exactly one canonical signature, so nobody can rewrite it under another transaction id | `REFUSED-UNLOCKING` |
| 6 | Its lock is the key the named identity derives | `REFUSED-KEY-DERIVE` |
| 7 | The signature over the data verifies under that key | `REFUSED-SIG` |
| 8 | Same sender, stream and challenge as the first carrier, sealed or not like it, and the next sequence number | `REFUSED-KEY`, `REFUSED-SEQ`, `REFUSED-DECODE` |
| 8a | At a listener, on the first carrier: the stream answers the challenge this connection was sent (a stream made ahead of time only with `-recorded`); with `-sealed`, it is sealed; with `-fs-only`, it is sealed and holds a one-time wrap that opens with this connection's one-time key | `REFUSED-REPLAY`, `REFUSED-SEALED`, `REFUSED-NOT-FS` |
| 9 | It spends a beefcat funding output of the sender's own, in a transaction that carries its own Merkle path, and that path leads from that transaction | `REFUSED-DECODE`, `REFUSED-BUMP` |
| 10 | No earlier carrier of the stream spent that output | `REFUSED-FORK` |
| 11 | SPV: the input's signature satisfies the funding output, and the Merkle path leads to a root your header source holds at that height | `REFUSED-SIG`, `REFUSED-BUMP` |
| 12 | With `-max-age` or `-min-conf`: the funding transaction lies no more blocks below your header source's tip than you allow, and has the confirmations you require | `REFUSED-STALE` |
| 13 | With `-unspent`: the chain view shows the funding output unspent, or spent by this carrier | `REFUSED-RETRACTED` |
| 14 | With `-seen`: the funding transaction was mined no lower than the height your record of outputs you accepted carriers on was cleared to, and the funding output is not in that record | `REFUSED-STALE`, `REFUSED-REPLAY`, `REFUSED-FORK` |
| 15 | The sender is one you pinned with `-k`, if you pinned any (for a bound stream, at check 18) | `REFUSED-UNTRUSTED` |
| 16 | Sealed: the first carrier holds a well-formed seal block, and one of its wraps opens with your identity to the key its commitment names (skipped with `-sealed-ok`) | `REFUSED-DECODE`, `REFUSED-SEALED` |
| 17 | Sealed: the carrier's ciphertext opens under that key at its own sequence | `REFUSED-DECODE` |
| 18 | Bound, opened: on the first carrier the stream key is the one the identity inside makes out to you, and that identity is one you pinned with `-k`; on every carrier the funding output is postage that identity made out to you. With `-bound`: the stream is bound, and opened | `REFUSED-UNBOUND`, `REFUSED-UNTRUSTED` |

Only then is the carrier's data written. After the carrier that signs
itself as the last:

| Check | Refused as |
| --- | --- |
| The stream ended before a signed last carrier | `REFUSED-TRUNCATED` |
| Anything follows the signed last carrier | `REFUSED-SEQ` |

Check 8 and the two above are what a plain pipe cannot give you. The
order of the data and its end are signed, so a stream that was cut,
shuffled, or spliced with carriers from another stream by the same
sender does not verify, and neither does one with a carrier repeated.

The sender is asked about last, so `REFUSED-UNTRUSTED` always means the
same thing: the data is genuine, and it is not from a sender you pinned.
`REFUSED-SEALED` after it means the same of the readers: the stream is
genuine, and it was not sealed to you. A wallet that does not answer is
no verdict, exit 1, never `REFUSED-SEALED`.
Data that fails any other check is refused for that, whoever sent it.

Check 9 closes a cheap forgery. A transaction that spends a mined coin
verifies by SPV through that coin even if it was never broadcast, so a
sender could sign postage and never pay for it. beefcat requires the
funding transaction itself to be in a block.

## How a failure is reported

A refusal is a verdict: the data should not be believed. It is printed in
a banner on standard error, with a bell and color on a terminal, and
never silenced by `-q`:

```text
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT REFUSED THIS DATA: FORGED OR ALTERED DATA
!!  REFUSED-SIG at carrier 1: carrier: field signature does not verify: the
!!  data is not what the sender signed
!!  The carriers verified before it were signed by 02c6...9a1e.
!!  1000 bytes of the 1 carrier(s) verified before it are already on
!!  standard output. THE OUTPUT IS INCOMPLETE: do not use it as the whole.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: REFUSED-SIG carrier=1
```

The last line is for scripts: the code, and the index of the carrier
refused, from 0.

| Exit | Meaning |
| --- | --- |
| 0 | The whole stream verified |
| 1 | No verdict: the header sources did not answer, disagree, have not reached the proof's block or follow another chain; the chain view did not answer; or reading or writing failed |
| 2 | Usage |
| 3 | Refused: the data did not verify |
| 4 | Refused: the data verified, but its sender is not one you pinned, or it is sealed and not to you |

An outage is never reported as a forgery, and a forgery is never
reported as an outage. Exit 1 says beefcat could not decide.

Over TCP the listener answers the sender with its verdict in one line,
and the sender prints it and exits with the same status. That line is a
courtesy from the far end, not a proof of anything.

### What reaches standard output

A carrier's data is written only after that carrier passed every check,
so nothing unverified is ever written. A stream that fails part way
leaves the data of the carriers before it on standard output: verified,
but incomplete, and the banner says so. To keep nothing of a stream that
did not verify to its end, receive with `-save FILE`: the file appears
only when the whole stream verified. `-save` does not overwrite: a file
left by an earlier run is refused before anything is read.

## Age and replay

A carrier is never mined, so nothing on the chain says an output was
used, and a stream that verified once verifies again. A listener closes
that for live streams: each connection gets a fresh challenge, the
sender signs it into every carrier, and a stream recorded and sent again
answers another challenge (`REFUSED-REPLAY`, check 8a). A stream made
ahead of time, a file, answers none, and a listener refuses it unless
given `-recorded`. For recordings, and for `beefcat verify`, two checks,
both off unless asked for, close it for one receiver.

**Age** (`-max-age N`, `-min-conf N`). A carrier has no time of its own.
The one time the chain vouches for is the height of the block that mined
its postage, and it is believed only after check 11 placed the funding
transaction in that block. Age is the tip's height less that height, in
blocks. `-max-age 144` refuses postage more than 144 blocks old;
`-max-age 24h` is the same, taken at ten minutes a block. `-min-conf 6`
refuses postage with fewer than six confirmations, counting the block
that mined it as the first, for a receiver that will not rest on a block
a reorganization could still replace. The tip is asked of your header
source once per stream. If it does not answer there is no verdict, exit
1. A proof at a height above the tip the source reports counts as the
tip.

**Replay** (`-seen FILE`). The receiver records each funding output as
it accepts a carrier on it, in FILE, and makes the record durable before
it writes that carrier's data. A carrier on an output already there is
refused: `REFUSED-REPLAY` when it is the carrier recorded, and
`REFUSED-FORK` when it is another, which means the sender signed two
carriers on one output. A crash between the record and the write can
lose data and cannot let a stream in twice. The outputs of a stream
refused part way stay recorded: its sender marked them spent before
signing, and sends again on fresh ones.

The two work together. Alone, the record grows by 72 bytes for every
carrier, forever. With `-max-age`, an output older than the limit is
refused for its age, so its record is dropped when the file is next
opened. The height it was cleared to is kept in the file as a floor that
never falls, and postage mined below the floor is refused as
`REFUSED-STALE` whatever limit a later run gives and whatever tip the
header source reports then: what the record forgot, it does not take
again. The file is cleared against the tip when it is opened and a
stream is measured against the tip when it arrives, which for a listener
may be much later; the floor is what makes a lower tip then harmless.

What they do not do:

| Limit | Why |
| --- | --- |
| Age is the postage's, not the data's | A sender can sign on postage at any time, before it is mined or long after, and inside the limit an old stream is as young as a new one. Only the record refuses it |
| A listener not named is not checked | A sender that names its listener (`-listener KEY`, or a single `-to` key) refuses a greeting that key did not sign, so a relay cannot stand in. With no listener named, a relay the sender connects to can pass the listener's challenge through and forward the carriers: the stream is live, but the sender may not have meant this listener. Name the listener when that matters |
| The record is this receiver's | A recording one receiver took still verifies at another whose record is empty. Only a live stream's challenge, or a seal, names who it is for |
| The tip comes from your header sources | With one source, a source that understates its tip makes old postage look young. With several, tips that put it on both sides of the limit are no verdict: see below |

## Pinning the sender

Verification proves that some key signed the data and paid for it. It
cannot know whose data you were expecting. Without `-k`, beefcat writes
data from any sender whose carriers verify, and says so in a warning as
loud as a refusal, naming the key so you can pin it next time.

With `-k KEY` (repeat it, or separate keys with commas), data from any
other sender is refused before a byte is written, with exit 4. The key is
the sender's identity key, which `beefcat init` and `beefcat status`
print. Get it from the sender over a channel you already trust.

`-k borg:HALL:ORIGIN:PERMISSION` pins whoever holds a permission in a
borg organization, read from its chain; see
[usage.md](usage.md#groups-and-permissions-borg).

## What SPV cannot tell you

1. **When the data was made.** The postage has a block height. The data
   was signed at some time after the postage was created; nothing says
   when, and it can be earlier still: a carrier can be signed on
   postage before that postage is mined. `-max-age` bounds how long ago
   the postage was mined, not when the data was signed.
2. **That the data is still current.** SPV proves a transaction was
   mined. It cannot prove an output is still unspent. A sender retracts
   by spending the funding outputs (`beefcat sweep`), and only a view of
   the chain's spends can see that. `-unspent` asks one, and trusts its
   answer: there is no proof of absence.
3. **That the sender is who you think.** A key is a key. Whose it is
   comes from how you learned it.
4. **That this is the stream just sent.** A verified stream proves the
   sender signed it at some time. Someone on the path cannot change a
   stream, but can hand you an older complete stream from the same
   sender in its place, and it verifies. A listener closes that for
   live streams with its challenge (check 8a). For a recording,
   `-seen FILE` refuses a stream this receiver took before, and
   `-max-age` one on postage older than you allow. A stream you never took, on postage still young enough,
   passes both. If freshness matters beyond that, put it in the data: a
   date, a counter, a challenge you chose.
5. **What this message cost.** Postage is a setup cost. Within a stream,
   one funding output backs one carrier, and a second use is refused, so
   a stream needs as many mined outputs of the sender's as it has
   carriers. But a carrier is never mined, so the chain does not record
   an output as used: the same stream can be sent to many receivers, and
   a receiver sees an output that backed an earlier stream only if it
   kept a record of its own (`-seen`), and only of streams it took
   itself. The proof says the sender's key
   paid to exist on the chain, not that it paid for this delivery.
6. **Anything about secrecy.** The proof hides nothing. Unless the
   stream is sealed to its readers (`-to`), the data is signed, not
   encrypted, and anyone on the path can read it.

## How far the header check goes

Your header sources are the one thing you trust. beefcat keeps no chain of
its own and names no header software: it asks the sources you give, or a
header service it finds on this host, or WhatsOnChain
([usage.md](usage.md#header-sources)).

What it checks of a source's answers:

| Check | What it closes |
| --- | --- |
| The chain check: before first use, the source holds the network's root at height 900,000 (on regtest, neither public network's block 1) | A source on another network, whose answers would read as forgeries |
| Each header comes back whole, hashes to itself, meets its own target and, on mainnet, a floor well below real difficulty | A source that makes up a root: a forged header costs a mined block's work at the floor. A source that answers only roots (a plain URL) is taken at its word |
| A proof naming a block above a source's tip is no verdict from it, however far above | A service behind or stalled calling fresh postage forged |
| With several sources, N must agree and none may hold another root | One source, or the path to it, deciding alone |
| A local service found by itself is taken only when a system account or you runs it | Another user on the host answering for you |

What a source you run adds is the chain: `bheaderd` links every header to
its parent, holds each to the exact difficulty rule and its release's
checkpoints, and keeps the chain with the most work among several
upstreams. A forged proof then has to out-work the chain, not one header at
a floor. beefcat does not do that itself, by design: a header service does
it once for every program on the host, and a one-shot command should not
fetch 78 MB of headers.

The tip that `-max-age` and `-min-conf` measure against comes from the same
sources. When their tips put the postage on both sides of a limit, there is
no verdict. With one source, a source that understates its tip still makes
old postage look young: give several.

A header source that fails, rather than answering no, gives no verdict.
A proof naming a block the source will not answer for at all can
therefore end as exit 1 instead of a refusal. Either way nothing is
written.
