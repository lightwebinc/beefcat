# Frozen

What never changes once a release has used it. Each of these is hashed
into a key, matched byte for byte by a reader, or signed, so changing one
would strand coin or make old streams unreadable. They are defined in
package [`wire`](../wire/wire.go). Anything not listed here is policy and
may change.

Format 2, described here, is frozen as of v0.7.0, the release that binds
postage to a reader. Format 1 streams (0.5 and earlier) are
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

A bound stream uses the same protocol with the reader as counterparty:

| Item | Value |
| --- | --- |
| Stream key (locks and signs every carrier of a bound stream, named in the header) | key id the stream key id (16 random bytes, lowercase hex), counterparty the reader's identity key |
| Bound funding output | key id the tree's key id (16 random bytes per tree, lowercase hex), counterparty the reader's identity key |

Only the reader recomputes either key from the sender's identity (BRC-42
between the two), so neither names the sender on the path.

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
| 5 | 1 | flags: bit 0 set on the last carrier of a stream; bit 1 on every carrier of a sealed stream; bit 2 on every carrier of a bound stream (which is sealed too); the others zero |
| 6 | 16 | stream id, random per stream |
| 22 | 8 | sequence, from 0 |
| 30 | 33 | the sender's identity key, compressed; in a bound stream, the stream key |
| 63 | 32 | the challenge the listener sent, or zero for a stream made ahead of time |
| 95 | | data, 0 to 4,194,304 bytes; sealed, see below |

A reader refuses an unknown version or a set flag it does not know, and a
bound carrier that is not sealed.

In a bound stream the carrier's record is locked to the stream key the
header names, and its funding output to the bound funding key; a reader
without the reader's key checks the signature, the order and the
postage's proof, and cannot tell who sent it. Each carrier's plaintext
opens with a prefix:

| Carrier | Size | Field |
| --- | --- | --- |
| 0 | 33 | the sender's identity key, compressed |
| 0 | 16 | the stream key id |
| every one | 16 | the key id of the tree whose output it spends |

The reader recomputes the stream key and each funding key from the
identity and refuses a mismatch (`REFUSED-UNBOUND`).

Every reader of a bound stream applies this rule: its wraps are
anonymous (BRC-2 from the sender's one-time key, which anyone can make),
so a wrap that opens proves nothing about who sent it. The sender is
known only from the identity inside carrier 0, after the stream key it
names checks against that identity, together with the commitment the
carrier's signature covers. A reader that opens a bound stream and skips
the identity check knows nothing about its sender.

What a bound stream hides, and what it does not:

| Seen by | What it learns |
| --- | --- |
| the path, a relay, a host | not the sender: no identity, no key of the sender's home appears in the stream, its tree or the tree's sweep |
| anyone reading the chain | the wallet coins that paid for the tree, and where the wallet's change went: the sender stays hidden from the path, but the coins that paid can be traced on chain |
| anyone holding two streams | whether they drew on the same tree (the same funding txid): streams on one tree link to each other, never to an identity. One tree has one key id, and a tree is made out to one reader |

A tree made out to a reader is paid by the sender's BRC-100 wallet and
never by the home's pool, whose coins are locked to the fund key that
plain streams show beside the identity. It carries one output after its
carriers under the same key, the sweep reserve, which pays the sweep's
fee; what is left goes to the tombstone, under the tree's key. The home
keeps, with the tree, the fee rate and floor the reserve was sized at,
and sweeps the tree at that rate, so a rate raised later cannot leave the
reserve short and the tree unsweepable.

## Sealed data

A sealed stream's first carrier opens its data with a seal block; every
carrier then holds AES-256-GCM ciphertext with its 16-byte tag, no
associated data:

| Item | Value |
| --- | --- |
| Seal block | salt (4 bytes), commitment (32), flags (1: bit 0, the sender's one-time key follows), with bit 0 the sender's one-time key (33, compressed), reader count (1, from 1 to 16), then one 80-byte wrap per reader |
| Stream key | a random key; salt and commitment as BRC-369 defines them (`keyed.SampleSalt`, `keyed.Commitment`) |
| Segment key and IV | BRC-369 `SymmetricKey`, and `SegmentIV(salt, seq)` with the carrier's sequence |
| Wrap | the stream key encrypted by the sender's wallet (BRC-2) to the reader: BRC-43 protocol `beefcat seal`, security level 2, key id the stream id in lowercase hex, counterparty the reader's identity key. In a bound stream the sender in BRC-2 is the one-time key, not the identity, so the reader opens it before it knows who sent it |
| Ciphertext | 16 to 4,194,320 bytes per carrier |

A one-time wrap is the stream key encrypted (BRC-2's symmetric form:
AES-256-GCM, a 32-byte random IV, IV || ciphertext || tag) under SHA-256
of the 24 bytes `beefcat one-time wrap v1`, the ECDH point of the
sender's and the listener's one-time keys (33, compressed), the sender's
one-time key (33), the listener's one-time key (33), the sender's identity
key (33), the stream id (16) and the greeting's challenge (32). It
replaces the listener's identity wrap (`seal/testdata/onetime-v1.json`).

A group's wrap is the stream key sealed with bcommon's group envelope
(`groupseal`, version 1: the one envelope every application seals to a
borg group with) to the receiving key of the group's current epoch,
under the context of borg's hall, origin, group and epoch, with the
associated data the 21 bytes `beefcat group wrap v1`, the key the header
names (33) and the stream id (16). It is 80 bytes and sits among the
people's wraps in the same reader slots; the seal block does not change.
It names no group or epoch: a member tries the epochs its borg client
holds. The envelope does not commit to its key, so the opened key is
held to the seal block's commitment like any other. A bound stream has
no group wraps (`seal/testdata/group-v1.json`: a fixed receiving key,
context, sender, stream, content key and the randomness the envelope's
ephemeral key is hedged from, with the wrap they give).

Forward secrecy holds only when the sender knows its listener: it named
it (`-listener`, or as the one `-to` reader) and checked the signed
greeting. With two or more `-to` readers and no `-listener`, a relay
that strips the signature from the greeting makes the sender seal to the
identity keys alone, which open a recording later. A listener started
with `-fs-only` refuses such a stream (`REFUSED-NOT-FS`), as it refuses
any stream with no one-time wrap for its connection.

A reader opens the one wrap made to it, checks the stream key against the
commitment, and opens each carrier by its sequence, so a carrier moved to
another place, or into another stream, does not open.

## The greeting

Over TCP the listener speaks first: 46 bytes, or signed 113 plus the
signature, integers big-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `BCATHELO` |
| 8 | 1 | version, `2` |
| 9 | 1 | flags: bit 0, the listener takes only sealed streams; bit 1, signed; the others zero |
| 10 | 32 | challenge, random per connection |
| 42 | 4 | the oldest postage the listener takes, in blocks; 0 for no limit |
| 46 | 33 | signed: the listener's identity key, compressed |
| 79 | 33 | signed: the listener's one-time key for this connection, compressed |
| 112 | 1 | signed: the signature's length, 8 to 72 |
| 113 | | signed: DER ECDSA signature over SHA-256 of bytes 0 to 111, by the identity's key under BRC-43 protocol `beefcat greeting`, security level 1, key id the challenge in lowercase hex, counterparty anyone (`wire/testdata/greeting-v2.hex`) |

A live sender writes the challenge into every carrier's header.

A greeting has no time field, and none is added. A greeting recorded and
played back to a sender can make it seal a stream to a one-time key whose
private half the listener threw away with that connection: nobody can
open that stream, and the sender's postage for it is spent. Replay is a
denial of service only; it opens nothing.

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
