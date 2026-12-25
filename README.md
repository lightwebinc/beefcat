# beefcat

[![CI](https://github.com/lightwebinc/beefcat/actions/workflows/ci.yml/badge.svg)](https://github.com/lightwebinc/beefcat/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lightwebinc/beefcat)](https://github.com/lightwebinc/beefcat/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/lightwebinc/beefcat.svg)](https://pkg.go.dev/github.com/lightwebinc/beefcat)
[![Go version](https://img.shields.io/github/go-mod/go-version/lightwebinc/beefcat)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> [!WARNING]
> **Experimental software.** beefcat builds on [bstack](https://github.com/lightwebinc/bstack). It is published to be built on and improved. Interfaces, formats and behavior may change rapidly between releases; pin an exact version.

netcat for the BEEF data carrier, with SPV.

Any bytes in, sent to an address and port, and the far end proves three
things about them before it writes one: the bytes are exactly what was
sent, a named key signed them, and that key had postage mined on the BSV
blockchain. The proof travels with the data. The receiver
needs nothing but block headers, from a source it chooses, and the proof
is as strong as that source: see
[how far the header check goes](docs/verification.md#how-far-the-header-check-goes).

![A sender signs its bytes into carriers on mined postage, and a receiver with only block headers proves three things before it writes](docs/figures/carrier-stream.svg)

```console
receiver$ beefcat -l 9000 -k 02cafeca...cafecafe -fs-only > received.txt
sender$   beefcat -to 03abbaab...baabbaabba receiver.example.com 9000 < message.txt
```

```text
beefcat: VERIFIED 1 carrier(s), 98 bytes in 333ms
  sender      02cafeca...cafecafe (pinned with -k)
  postage     funding transaction d1ced1ce...d1ced1ce, mined at height 900669
  headers     arcade:http://127.0.0.1:18090, woc:main (2 must agree)
  sealed      to 1 reader(s), opened with this connection's one-time key: forward secret, nothing kept opens it again
```

That is a real run on mainnet with beefcat 0.8.0 (its ids replaced with
example values), sealed to the receiver
with a key made for that one connection: a recording of it opens for no
one later, the receiver included. [docs/walkthrough.md](docs/walkthrough.md)
has all of it, every refusal and what it cost.

The data is never mined. Each chunk rides a **carrier**: a signed
transaction built so that it cannot be mined, spending one output of a
transaction that was. That mined output is the postage; the carrier and
its Merkle path, in one [BEEF](https://github.com/bsv-blockchain/BRCs/blob/master/transactions/0062.md)
envelope, are the proof.

Postage is a setup cost, not a fee per message. beefcat spends one funded
output per carrier and never spends one twice, and enough of them for a
gigabyte costs about 1,800 satoshis in miner fees. But a carrier is never
mined, so nothing on the chain records that an output was used: the same
stream can go to any number of receivers at no further cost. A listener
takes only live streams, signed to a challenge it sent on that
connection, so a recording sent again is refused. A stream can also be
sealed to its readers (`-to KEY`), or to a borg group; anyone else checks it and reads
nothing. A receiver of recordings that must take one only once keeps its own record of the outputs it
accepted (`-seen`), and one that wants recent postage limits its age
(`-max-age`); both are off unless asked for. What the proof shows is that the sender's key paid to
exist on the chain, not what any one message cost.

The proof is of a transaction that was mined, not of outputs that are
still unspent. A sender retracts by spending them, and a receiver sees
that only if it asks: `-unspent`.

## It is loud when it should be

beefcat exists to tell you when data should not be believed, so it does
not whisper. Each of these stops the stream, writes nothing of the
carrier that failed, prints a banner, and exits nonzero:

| What happened | Code | Exit |
| --- | --- | --- |
| Data altered, or signed by someone else | `REFUSED-SIG`, `REFUSED-DECODE` | 3 |
| A sender claiming a key that is not theirs | `REFUSED-KEY-DERIVE` | 3 |
| Postage not on your chain, never mined, or spent twice | `REFUSED-BUMP`, `REFUSED-FORK` | 3 |
| Stream cut short, reordered, spliced or appended to | `REFUSED-TRUNCATED`, `REFUSED-SEQ` | 3 |
| A transaction that could be mined, passed off as a carrier | `REFUSED-MINEABLE` | 3 |
| Data its sender retracted (with `-unspent`) | `REFUSED-RETRACTED` | 3 |
| Postage older than you allow, or not deep enough (with `-max-age`, `-min-conf`) | `REFUSED-STALE` | 3 |
| A stream this receiver took before (with `-seen`), or a live stream sent again | `REFUSED-REPLAY` | 3 |
| Verified, but not from a sender you pinned | `REFUSED-UNTRUSTED` | 4 |
| Verified, but sealed to someone else | `REFUSED-SEALED` | 4 |
| The header sources did not answer, disagree, are behind or follow another chain: no verdict | `ERROR` | 1 |

A stream that verifies from a sender you did not pin is written, with a
warning as loud as a refusal: anyone with a funded key can send data that
verifies, so pin the key you expect with `-k`.

## Start here

| To | Read |
| --- | --- |
| Try it in two minutes on one machine, with no coin | [QUICKSTART.md](QUICKSTART.md) |
| Send on mainnet | [QUICKSTART.md](QUICKSTART.md#on-mainnet) |
| See a real run on mainnet, with every refusal | [docs/walkthrough.md](docs/walkthrough.md) |
| See it on the wire: a packet capture with every byte named | [docs/capture.md](docs/capture.md) |
| Every command and flag, costs and limits | [docs/usage.md](docs/usage.md) |
| What is checked, in what order, and what SPV cannot tell you | [docs/verification.md](docs/verification.md) |
| The formats that never change | [docs/frozen.md](docs/frozen.md) |
| Why it is built this way | [docs/design.md](docs/design.md) |
| What changed in each release | [CHANGELOG.md](CHANGELOG.md) |

## Install

```console
$ go install github.com/lightwebinc/beefcat/cmd/beefcat@latest
```

or take a release tarball. A receiver needs only the binary. A sender
also needs a home (`beefcat init`) and postage (`beefcat fund`).

## License

Apache-2.0: see [LICENSE](LICENSE), [NOTICE](NOTICE) and
[LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
