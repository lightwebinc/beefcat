# Frozen

What never changes once a release has used it. Each of these is hashed
into a key, matched byte for byte by a reader, or signed, so changing one
would strand coin or make old streams unreadable. They are defined in
package [`wire`](../wire/wire.go). Anything not listed here is policy and
may change.

Format 2, described here, is not yet frozen: it freezes with the release
that binds postage to a reader. Format 1 streams (0.5 and earlier) are
not read by this version.

## Key derivation

| Item | Value |
| --- | --- |
| BRC-43 protocol | security level 1, name `beefcat carrier` |
| Carrier and funding-output key id | `1`, counterparty anyone |
| Fund key id (the coin pool's address) | `fund`, counterparty self |
| Funding tag, the one field of a funding output | the 12 bytes `beefcat fund` |

A carrier is locked by the key the sender's identity key derives under
the first two rows, so a reader holding only the identity key recomputes
the lock.

## The carrier

Defined by bcommon's `carrier` package and unchanged here:

| Item | Value |
| --- | --- |
| Lock time | 4102444800 (1 January 2100 UTC); a reader refuses anything lower |
| Input sequence | below `0xFFFFFFFF`; a reader refuses a final input |
| Inputs | exactly one, unlocked by one canonical signature, `SIGHASH_ALL\|FORKID` |
| Record output | `<key> OP_CHECKSIG <payload> <signature> OP_2DROP`, the signature over SHA-256 of the payload |
| Funding output | `<key> OP_CHECKSIG <tag> OP_DROP` |

## The payload header

Every carrier's payload opens with 95 bytes, integers big-endian:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `BCAT` |
| 4 | 1 | version, `2` |
| 5 | 1 | flags: bit 0 set on the last carrier of a stream; bit 1 on every carrier of a sealed stream; the others zero |
| 6 | 16 | stream id, random per stream |
| 22 | 8 | sequence, from 0 |
| 30 | 33 | the sender's identity key, compressed |
| 63 | 32 | the challenge the listener sent, or zero for a stream made ahead of time |
| 95 | | data, 0 to 4,194,304 bytes; sealed, see below |

A reader refuses an unknown version or a set flag it does not know.

## Sealed data

A sealed stream's first carrier opens its data with a seal block; every
carrier then holds AES-256-GCM ciphertext with its 16-byte tag, no
associated data:

| Item | Value |
| --- | --- |
| Seal block | salt (4 bytes), commitment (32), reader count (1, from 1 to 16), then one 80-byte wrap per reader |
| Stream key | a random key; salt and commitment as BRC-369 defines them (`keyed.SampleSalt`, `keyed.Commitment`) |
| Segment key and IV | BRC-369 `SymmetricKey`, and `SegmentIV(salt, seq)` with the carrier's sequence |
| Wrap | the stream key encrypted by the sender's wallet (BRC-2) to the reader: BRC-43 protocol `beefcat seal`, security level 2, key id the stream id in lowercase hex, counterparty the reader's identity key |
| Ciphertext | 16 to 4,194,320 bytes per carrier |

A reader opens the one wrap made to it, checks the stream key against the
commitment, and opens each carrier by its sequence, so a carrier moved to
another place, or into another stream, does not open.

## The greeting

Over TCP the listener speaks first: 46 bytes, integers big-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `BCATHELO` |
| 8 | 1 | version, `1` |
| 9 | 1 | flags: bit 0, the listener takes only sealed streams; the others zero |
| 10 | 32 | challenge, random per connection |
| 42 | 4 | the oldest postage the listener takes, in blocks; 0 for no limit |

A live sender writes the challenge into every carrier's header.

## The stream

| Item | Value |
| --- | --- |
| Preamble | the 8 bytes `BEEFCAT` and `0x02` |
| Frame | a 4-byte big-endian length, then that many bytes: one carrier in Atomic BEEF (BRC-95) with the funding transaction and its Merkle path (BRC-74) |
| Frame length | 1 to 4,259,840 bytes |
| End | the carrier whose last flag is set; nothing follows it |

## The verdict line

Over TCP, after reading the stream to its end, a listener answers with
one line and closes:

```text
beefcat VERIFIED carriers=<n> bytes=<n> age=<n|not-checked> replay=<checked|not-checked>
beefcat <REFUSED-CODE> carrier=<index> <reason>
beefcat ERROR <reason>
```

The first two words are frozen. The rest is for a person.

## Codes and exit statuses

The refusal codes and exit statuses in
[verification.md](verification.md) are what scripts branch on. A later
version may add a code; it does not change the meaning of one.
