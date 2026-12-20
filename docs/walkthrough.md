# A run on mainnet

beefcat 0.8.0 on BSV mainnet, with real postage, between two machines:
a sender with a BRC-100 wallet (BSV Desktop) and a listener with nothing
but a beefcat home. Every step below was run on 2026-12-20; the output is
what the commands printed. Host addresses and home paths are replaced
with example ones,
long ids are shortened in places with an ellipsis, and a line that only
said which local header service was passed over is left out. The bytes of
step 2's stream are taken apart in [capture.md](capture.md).

| Fact | Value |
| --- | --- |
| Sender's identity key | `02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692` |
| Listener's (the reader's) identity key | `038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0` |
| Postage | funding transaction [`e0bbdce9…d92cf791`](https://whatsonchain.com/tx/e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791): 32 outputs of one satoshi, 2,047 bytes, block 980,669 |
| Header sources, both ends | a header daemon on the same machine (`bheaderd`, following six public sources) and WhatsOnChain; both must agree |
| Broadcast | GorillaPool's public arcade |
| On chain because of the data | nothing |

What each step cost is in [the last section](#what-it-cost).

## 1. The sender buys postage, once

```console
sender$ beefcat init -headers arcade:http://127.0.0.1:8090,woc:main
created /home/user/.beefcat
identity     02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692
fund address 14aHsJrUhbeS3kXMM35BnP2p2SJNxvmFiM (main)
```

BSV Desktop runs on the same machine. `fund -wallet` asks it to pay the
pool; it shows a spending request, and once that is approved (3,000
satoshis, and 57 of the Desktop's own fee) beefcat waits for the block,
imports the payment and mints 32 funding outputs:

```console
sender$ beefcat fund -n 32 -wallet json+http://127.0.0.1:3321 -sats 3000
beefcat: asking the wallet at json+http://127.0.0.1:3321 to pay 3000 sat into the pool (it may ask you to approve)
beefcat: the wallet paid 3000 sat in 76c561a866c16a38c3b9ff8559f4417c677886726cb5c0a86a884bc5071b377d; waiting for the block that mines it
beefcat: wallet payment 76c561a866c16a38c3b9ff8559f4417c677886726cb5c0a86a884bc5071b377d: mined at height 980668
beefcat: imported 1 output(s), 3000 sat, mined at height 980668; pool 1 output(s), 3000 sat
beefcat: funding tree e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791: 32 output(s) of 1 sat
beefcat: funding tree e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791: settling via arcade:https://arcade.gorillapool.io (2047 bytes)
beefcat: funding tree e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791: mined at height 980669
postage for 32 carrier(s), up to 134217728 bytes of data; pool 1 output(s), 2763 sat
```

The tree cost 237 satoshis: 32 in its outputs and 205 in miner fee. Every
stream below draws on it, and nothing below puts the data on the chain.

## 2. A live stream, sealed, forward secret

The listener has a home of its own, with no coin, so it has an identity:
it signs its greeting and makes a one-time key for each connection.
`-fs-only` takes nothing else. Its home records its own two header
sources (its header daemon listens on port 18090).

```console
listener$ beefcat init -headers arcade:http://127.0.0.1:18090,woc:main
created /home/user/.beefcat
identity     038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0
fund address 1C7MkPKofedVNJcz1aMZjSDvxHhJ2vDqk6 (main)
listener$ beefcat -l 192.0.2.20:19000 -k 02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 -fs-only -save received.txt
beefcat: listening on 192.0.2.20:19000; proofs are checked against arcade:http://127.0.0.1:18090, woc:main (2 must agree)
beefcat: connection from 192.0.2.10:47644
beefcat: VERIFIED 1 carrier(s), 98 bytes in 333ms
  sender      02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 (pinned with -k)
  stream      317c0d381ce5972daaaa616140d24e3c
  postage     funding transaction e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791, mined at height 980669
  headers     arcade:http://127.0.0.1:18090, woc:main (2 must agree)
  retraction  not checked (-unspent)
  age         not checked (-max-age, -min-conf)
  replay      this listener's challenge, answered on this connection
  sealed      to 1 reader(s), opened with this connection's one-time key: forward secret, nothing kept opens it again
  bound       no
```

The sender seals to the listener's key with `-to`. One `-to` key over a
connection names the listener, so the sender checks that the greeting is
signed by that key before it spends anything:

```console
sender$ beefcat -to 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0 listener.example.com 19000 < message.txt
beefcat: the far end signed its greeting as 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0: the stream is sealed to it with a one-time key (forward secret)
beefcat: sent 1 carrier(s), 98 bytes of data (3064 on the wire) in 13ms; stream 317c0d381ce5972daaaa616140d24e3c; postage left for 31 carrier(s)
beefcat: the far end says: VERIFIED carriers=1 bytes=98 age=not-checked replay=not-checked
```

`received.txt` and `message.txt` are the same 98 bytes.

## 3. The recording does not open later

The whole conversation was captured with tcpdump on the way
([capture.md](capture.md)). The sender's half of it, 3,064 bytes, is
`fs-stream.bcat`. Later, the listener's own home, with its identity key,
tries to open it:

```console
listener$ beefcat verify -k 02fd8ca7…7f36a329c692 fs-stream.bcat

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT REFUSED THIS DATA: SEALED, AND NOT TO YOU
!!  REFUSED-SEALED at carrier 0: this data verified and is sealed to 1
!!  reader(s), none of them you (or your wallet would not decrypt for
!!  beefcat)
!!  Nothing was written.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: REFUSED-SEALED carrier=0
```

Exit 4. The stream key was wrapped to the two one-time keys, and both were
forgotten when the connection closed; the identity key is not among the
keys that wrap opens to. The recording is still genuine, and anyone can
check that without opening it:

```console
listener$ beefcat verify -sealed-ok -k 02fd8ca7…7f36a329c692 fs-stream.bcat
beefcat: VERIFIED 1 carrier(s), 0 bytes in 304ms
  sender      02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 (pinned with -k)
  stream      317c0d381ce5972daaaa616140d24e3c
  postage     funding transaction e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791, mined at height 980669
  headers     arcade:http://127.0.0.1:18090, woc:main (2 must agree)
  retraction  not checked (-unspent)
  age         not checked (-max-age, -min-conf)
  replay      not checked (-seen): this stream verifies again if it is sent again
  sealed      to 1 reader(s), not opened (-sealed-ok): nothing was written
  bound       no
```

For contrast, the same message written to a file (`-o`) and sealed to
the same key has no listener and so no one-time key. It is wrapped to the
identity key, and that key opens it whenever it is asked:

```console
sender$ beefcat -to 038188ce…e3ce3acfd0 -o recorded.bcat < message.txt
beefcat: sent 1 carrier(s), 98 bytes of data (3031 on the wire) in 7ms; stream 9d8adbe6e1e803f8078090bf4945d66d; postage left for 28 carrier(s)
listener$ beefcat verify -k 02fd8ca7…7f36a329c692 recorded.bcat
hello from beefcat on mainnet: a signed greeting, a one-time wrap, and nothing left to open later
beefcat: VERIFIED 1 carrier(s), 98 bytes in 298ms
  ...
  sealed      to 1 reader(s), opened with your key (not forward secret: your identity key opens it again)
```

## 4. Sent again: refused

The recording from step 3, sent to the listener again with plain netcat:

```console
listener$ beefcat -l 192.0.2.20:19000 -k 02fd8ca7…7f36a329c692 -once
beefcat: connection from 192.0.2.30:39450

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT REFUSED THIS DATA: REPLAY: SENT BEFORE, OR NOT SENT TO YOU NOW
!!  REFUSED-REPLAY at carrier 0: this stream answers another challenge
!!  than the one this listener sent: it was recorded and sent again, not
!!  sent to you now
!!  Nothing was written.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: REFUSED-REPLAY carrier=0
```

```console
other$ nc listener.example.com 19000 < fs-stream.bcat
...beefcat REFUSED-REPLAY carrier=0 this stream answers another challenge than the one this listener sent: it was recorded and sent again, not sent to you now
```

(The first bytes netcat prints are the listener's greeting, which it
cannot answer.)

## 5. Something in the middle: refused before anything is spent

The sender names its listener (`-to` its key), so whatever sits between
them cannot pass a stream through to itself. Three far ends that are not
that listener, each refused before a carrier is signed:

| Far end | What the sender says | Exit |
| --- | --- | --- |
| A listener with no identity (an unsigned greeting): what a relay that strips the signature looks like | `refused the far end: you named the listener 038188ce…e3ce3acfd0 (with -listener, or as the one -to reader) and the far end did not sign its greeting: it is not that listener, or a relay is between you. A far end with no identity takes the stream with -any-listener, not forward secret. Nothing was sent` | 1 |
| Another listener, with an identity of its own (`03334d45…6b3372e957`) | `refused the far end: you named the listener 038188ce…e3ce3acfd0 (with -listener, or as the one -to reader) and the greeting is signed by 03334d45665ab51eb88d94b392923a3c3bb176613ef4ec3d3e43b6cc6b3372e957: a relay or another listener. To send through another listener, use -any-listener. Nothing was sent` | 1 |
| A relay in front of the right listener that changes one bit of its greeting (the challenge) | `refused the far end: beefcat: the greeting's signature does not verify under its identity key. Nothing was sent` | 1 |

The sender's postage count did not move across the three (31 left
before, 31 after). A relay that passes the greeting through unchanged
gets a stream sealed to the real listener's one-time key, which it cannot
open.

## 6. The listener refuses a sender, or a stream that is not forward secret

These two spent one carrier each: the refusal comes after the listener
has read the carrier.

A listener that pins another key:

```console
listener$ beefcat -l 192.0.2.20:19000 -k 03334d45…6b3372e957 -once

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT REFUSED THIS DATA: UNTRUSTED SENDER
!!  REFUSED-UNTRUSTED at carrier 0: this data verified, but its sender
!!  02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 may
!!  not send here: not a key you pinned, nor one holding the permission
!!  you named
!!  Nothing was written.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: REFUSED-UNTRUSTED carrier=0
```

The sender gets the same verdict and exits 4.

A listener with `-fs-only`, and a sender that seals to someone else while
naming this listener (`-to` another key, `-listener` this one), so no
reader gets a one-time key:

```console
sender$ beefcat -to 03334d45…6b3372e957 -listener 038188ce…e3ce3acfd0 listener.example.com 19000 < message.txt
beefcat: the far end signed its greeting as 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0, which is not one of -to: no reader gets a one-time key
beefcat: sent 1 carrier(s), 98 bytes of data (3030 on the wire) in 16ms; stream d43b3c2506fc1132e520b2dada426a7b; postage left for 29 carrier(s)

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  THE FAR END REFUSED THIS DATA: NOT FORWARD SECRET: A RECORDING OF IT
!!  COULD BE OPENED LATER
!!  beefcat REFUSED-NOT-FS carrier=0 this stream has no one-time wrap for
!!  this connection, and you take only forward secret streams (-fs-only):
!!  its sender sealed it to your identity key, which would open a
!!  recording of it later
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
```

Exit 3 at both ends. (The reason's last clause names the usual case, a
stream sealed to the listener's identity key; here it was sealed to
another reader, and refused all the same.)

## 7. Cut short, or checked against another chain

Both use the recording from step 3 and spend nothing.

```console
listener$ head -c 2000 fs-stream.bcat | beefcat verify -sealed-ok -k 02fd8ca7…7f36a329c692

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT REFUSED THIS DATA: STREAM CUT SHORT
!!  REFUSED-TRUNCATED at carrier 0: the stream ended inside a frame: it
!!  was cut short
!!  Nothing was written.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: REFUSED-TRUNCATED carrier=0
```

A receiver whose headers come from testnet: every signature is good, and
the postage's Merkle path does not lead to a block on that chain.

```console
anyone$ beefcat verify -network test -sealed-ok -k 02fd8ca7…7f36a329c692 fs-stream.bcat

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT REFUSED THIS DATA: FRAUDULENT POSTAGE: NOT PROVEN ON YOUR
!!  CHAIN
!!  REFUSED-BUMP at carrier 0: the funding transaction
!!  e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791 is
!!  not in the chain your header source serves: invalid merkle path for
!!  transaction
!!  e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791
!!  Nothing was written.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: REFUSED-BUMP carrier=0
```

From the receiver's side, postage on another chain and forged postage are
the same thing.


## 8. Postage made out to one reader

`fund -to KEY -wallet URL` mints a tree whose outputs count only at that
reader. BSV Desktop pays for it whole (a spending request named "Postage
for a beefcat reader", 229 satoshis: four outputs of one satoshi, a sweep
reserve of 104 and a miner fee of 121), so no coin of the sender's home
appears in it.

```console
sender$ beefcat fund -to 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0 -wallet json+http://127.0.0.1:3321 -n 4
beefcat: asking the wallet at json+http://127.0.0.1:3321 to pay a funding tree of 4 output(s) and its sweep reserve, 108 sat (it may ask you to approve)
beefcat: funding tree 61e232c35206966f175361ea161f63fef8f3454d814678dd4d84e1c31a26ba4b: mined at height 980672
postage made out to 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0 for 4 carrier(s); pool 1 output(s), 2763 sat
```

The tree took three blocks rather than one: the wallet's own broadcast
had not reached a miner after two blocks, and the same transaction sent
again through the public arcade was mined in the next.

A listener that takes only bound streams, and a bound send:

```console
listener$ beefcat -l 192.0.2.20:19000 -bound -k 02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 -save received.txt
beefcat: listening on 192.0.2.20:19000; proofs are checked against arcade:http://127.0.0.1:18090, woc:main (2 must agree)
beefcat: connection from 192.0.2.10:50992
beefcat: VERIFIED 1 carrier(s), 98 bytes in 313ms
  sender      02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 (pinned with -k)
  stream      bde5d6ca2993a8cd503956435c6bc86b
  postage     funding transaction 61e232c35206966f175361ea161f63fef8f3454d814678dd4d84e1c31a26ba4b, mined at height 980672
  headers     arcade:http://127.0.0.1:18090, woc:main (2 must agree)
  retraction  not checked (-unspent)
  age         not checked (-max-age, -min-conf)
  replay      this listener's challenge, answered on this connection
  sealed      to 1 reader(s), opened with this connection's one-time key: forward secret, nothing kept opens it again
  bound       yes: the sender was hidden on the path, and its stream key and every carrier's postage are made out to you
```

```console
sender$ beefcat -bound -to 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0 listener.example.com 19000 < message.txt
beefcat: the far end signed its greeting as 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0: the stream is sealed to it with a one-time key (forward secret)
beefcat: sent 1 carrier(s), 98 bytes of data (1564 on the wire) in 7ms; stream bde5d6ca2993a8cd503956435c6bc86b; postage left for 28 carrier(s)
beefcat: the far end says: VERIFIED carriers=1 bytes=98 age=not-checked replay=not-checked
```

(The postage count is of plain postage; `beefcat status` shows the tree
made out to the reader with 3 of 4 left.) The stream is half the size of
step 2's, because its tree is small.

What the path saw: the same bytes, captured, checked with no key. They
verify, signed by a key that is not the sender's identity:

```console
relay$ beefcat verify -sealed-ok bound-stream.bcat

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
!!  BEEFCAT WARNING: THE SENDER IS NOT PINNED
  ...
!!  -k 02cca8e55a2432c8b171101ef31f151d47397b330515fcfdff5bb4aed7ed3031ec
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
beefcat: VERIFIED 1 carrier(s), 0 bytes in 432ms
  sender      02cca8e55a2432c8b171101ef31f151d47397b330515fcfdff5bb4aed7ed3031ec (NOT PINNED)
  ...
  bound       yes, not checked (not opened): the sender is hidden inside
```

`02cca8e5…d3031ec` is a key made for this stream and this reader; only
the reader can tie it to `02fd8ca7…7f36a329c692`. Any other reader is
refused, and so is a stream that is not bound:

| Who | Command | Outcome |
| --- | --- | --- |
| Another reader (`03334d45…6b3372e957`) | `beefcat verify -bound bound-stream.bcat` | `REFUSED-SEALED`, "sealed to 1 reader(s), none of them you", exit 4 |
| The reader, given step 2's plain stream | `beefcat verify -bound -k 02fd8ca7…7f36a329c692 fs-stream.bcat` | `REFUSED-UNBOUND`, "this stream is not bound to you, and you take only bound streams (-bound)", exit 3 |

## 9. A group, through borg

A stream can be sealed to a [borg](https://github.com/lightwebinc/borg)
group rather than to named readers: the sender looks up the group's
current key on the organization's chain, and each member opens it with
its own key. Here the organization's root key is BSV Desktop's identity
key, so every change to the organization is signed in the Desktop.

borg needs a host to read organizations through. For this run one was
stood up for the purpose (an overlay engine with the borg module, on
mainnet, at `https://borg-host.example`), with a header daemon of its own
that follows six public sources. beefcat asks for two or more hosts,
so that one host holding something back is covered; this run had one, and
the host is trusted for nothing: every answer is checked against the
reader's own two header sources.

The organization and its group, made in borg on the sender's machine
(`borg -h` has every flag):

```console
sender$ borg -wallet json+http://127.0.0.1:3321 -hosts https://borg-host.example -min 1 -chain woc:main -fee-amount 1000 ... init
root     03a116f010c0918b1fa60b20092eb281356590055cd16e52117e6d0edc8be6e68c (the wallet's identity key)
sender$ borg hall new beefcatproof
hall     beefcatproof_xmqhtmvasp
sender$ borg org create 'beefcat mainnet proof'
origin   03ff9ce8d6bde92a4b240fd353e289bde70e6952d3dab1e532f56f94d8adbe6500000000
token    512547c92e7c97eb74b146c6b54403e81ed6bfdcacaecc3e64f25a664c0dd84b (seq 0)
sender$ borg group create ops -member 038188ce…3ce3acfd0 -member 03334d45…6b3372e957
grant    038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0
grant    03334d45665ab51eb88d94b392923a3c3bb176613ef4ec3d3e43b6cc6b3372e957
group    d1e847075a4e88f47772e1adc4609c3a ops epoch 0, 3 members
token    77adfef24d3a4ef7cd5fe950af5163a0f3a1e06b3dd24074a61f9c5dcaa69463 (seq 1)
borg: sent; a carrier waits for its funding tree to mine: run borg confirm after the next block
sender$ borg confirm
confirmed 1
```

The third member is the organization's own custody key. Below,
`GROUP` stands for
`borg:beefcatproof_xmqhtmvasp:03ff9ce8d6bde92a4b240fd353e289bde70e6952d3dab1e532f56f94d8adbe6500000000:ops`.

The reader listens as a member of the group, and the sender seals to the
group:

```console
listener$ beefcat -l 19000 -k 02fd8ca7…7f36a329c692 -group GROUP -borg-hosts https://borg-host.example
```

```console
sender$ beefcat -to GROUP -borg-hosts https://borg-host.example listener.example.com 19000 < message.txt
beefcat: sealing to borg:beefcatproof_xmqhtmvasp:03ff9ce8…adbe6500000000:ops: epoch 0
beefcat: the far end signed its greeting as 038188ce36e4446153cd56e7da4a68871888f47b00782c992df84489e3ce3acfd0, which is not one of -to: no reader gets a one-time key
beefcat: sent 1 carrier(s), 98 bytes of data (3031 on the wire) in 6ms; stream b34e07f4fcc77834c02de48ffa0a81f6; postage left for 27 carrier(s)
beefcat: the far end says: VERIFIED carriers=1 bytes=98 age=not-checked replay=not-checked
```

```console
beefcat: VERIFIED 1 carrier(s), 98 bytes in 11.855s
  sender      02fd8ca72815e7bb56ed46bb74bd210cd337fb8f29f039626973817f36a329c692 (pinned with -k)
  stream      b34e07f4fcc77834c02de48ffa0a81f6
  ...
  sealed      to 1 reader(s), opened with your key (not forward secret: your identity key opens it again)
  bound       no
```

A group stream is not forward secret: it is sealed to the group's key,
which every member can open again. The 12 seconds are the group lookup
and its proofs.

The other member opens the recorded stream later with its own key; without
`-group` it is one more stranger:

| Who | Command | Outcome |
| --- | --- | --- |
| The other member (`03334d45…6b3372e957`) | `beefcat verify -group GROUP -borg-hosts https://borg-host.example -k 02fd8ca7…7f36a329c692 group-stream.bcat` | `VERIFIED`, the same 98 bytes |
| The same member, without `-group` | `beefcat verify -k 02fd8ca7…7f36a329c692 group-stream.bcat` | `REFUSED-SEALED`, "sealed to 1 reader(s), none of them you", exit 4 |

Then the other member leaves the group. That is a new epoch with a new
key, released to the members who stay:

```console
sender$ borg org remove 03334d45…6b3372e957 -group ops
group    d1e847075a4e88f47772e1adc4609c3a ops epoch 1, 2 members
token    9a90d0656873e6266f298ee6218a304c72c97c46a69b48c482a54366036ecf56 (seq 2)
borg: sent; the hosts take the token once it mines: run borg confirm after the next block
sender$ borg confirm
confirmed 1
```

The same send, after that block, seals to epoch 1:

```console
sender$ beefcat -to GROUP -borg-hosts https://borg-host.example listener.example.com 19000 < message.txt
beefcat: sealing to borg:beefcatproof_xmqhtmvasp:03ff9ce8…adbe6500000000:ops: epoch 1
...
beefcat: sent 1 carrier(s), 98 bytes of data (3032 on the wire) in 8ms; stream 687b36930c0821c4228d74b6e320b211; postage left for 26 carrier(s)
beefcat: the far end says: VERIFIED carriers=1 bytes=98 age=not-checked replay=not-checked
```

| Who | Stream | Outcome |
| --- | --- | --- |
| The reader, still a member | epoch 1, live | `VERIFIED`, the same 98 bytes |
| The member who left | epoch 1, recorded | `REFUSED-SEALED`, exit 4 |
| The member who left | epoch 0, recorded before | `VERIFIED`: what they could open stays open to them |

Each change to the organization is one small transaction, paid from coins
BSV Desktop gave borg for fees; the costs are below.

## What it cost

Everything above, in satoshis. "From the wallet" is what BSV Desktop paid
out; "back" is what came back to it at the end.

| Transaction | What | From the wallet | Miner fee |
| --- | --- | --- | --- |
| [`76c561a8…5071b377d`](https://whatsonchain.com/tx/76c561a866c16a38c3b9ff8559f4417c677886726cb5c0a86a884bc5071b377d) | the sender's pool (step 1) | 3,057 | 57 |
| [`e0bbdce9…d92cf791`](https://whatsonchain.com/tx/e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791) | 32 carriers of postage (step 1) | | 205 |
| [`61e232c3…31a26ba4b`](https://whatsonchain.com/tx/61e232c35206966f175361ea161f63fef8f3454d814678dd4d84e1c31a26ba4b) | 4 carriers made out to the reader (step 8) | 229 | 121 |
| [`6dcd4446…c1f90e469`](https://whatsonchain.com/tx/6dcd4446359524a006e64608e1e2586b79550ee2d292e4e381c6315c1f90e469) | a 1,000-satoshi coin for borg's fees (step 9) | 1,057 | 57 |
| [`3c6c71b9…291488044`](https://whatsonchain.com/tx/3c6c71b9ddd751dbddaf7ca2016657a87b141df7f65e67e16ba4daf291488044) | a second coin for borg's fees (step 9) | 1,057 | 57 |
| [`65beadd8…6e89cff03`](https://whatsonchain.com/tx/65beadd8946ff532e5b1dad352690ee7bd89e253d30f244b2ae9bdd6e89cff03) | the organization's chain (step 9) |  | 100 |
| [`512547c9…64c0dd84b`](https://whatsonchain.com/tx/512547c92e7c97eb74b146c6b54403e81ed6bfdcacaecc3e64f25a664c0dd84b) | the organization's first token (step 9) |  | 100 |
| [`784d7fe1…1b41e4fc3`](https://whatsonchain.com/tx/784d7fe15f232fe1291e400067424a88f9613833b2cffa19ba287421b41e4fc3) | the group's records and key wraps, funded (step 9) |  | 255 |
| [`77adfef2…dcaa69463`](https://whatsonchain.com/tx/77adfef24d3a4ef7cd5fe950af5163a0f3a1e06b3dd24074a61f9c5dcaa69463) | the token that made the group (step 9) |  | 118 |
| [`9a90d065…6036ecf56`](https://whatsonchain.com/tx/9a90d0656873e6266f298ee6218a304c72c97c46a69b48c482a54366036ecf56) | the token that removed a member (step 9) |  | 104 |
| [`4387afac…47b61b738`](https://whatsonchain.com/tx/4387afacac650791a1663b72743b4b8a8bfd89b3f8ab210f5572e5047b61b738) | the pool, back to the wallet | back 2,743 | 20 |
| [`074c2cdd…c3de019c7`](https://whatsonchain.com/tx/074c2cddfbb3ac177f6758bd7c59d5c72af35ca9172f974d59e16f1c3de019c7) | borg's unspent fee coins, back to the wallet | back 1,239 | 34 |

Steps 2 to 7 cost nothing more: each stream used one carrier of the
postage bought in step 1, and a sender that refused the greeting used
none.

| Sum | Satoshis |
| --- | --- |
| Paid out by the wallet | 5,400 |
| Back to the wallet | 3,982 |
| Spent | 1,418 |
| of which miner fees | 1,228 |
| of which left in outputs of one satoshi or so: 26 + 3 carriers not used, the reader's tree's sweep reserve (104), carriers already used, and borg's records | 190 |

An organization and its group took about 700 satoshis of fees to set up and about 100 for each
change to it; a stream sealed to the group costs what any stream costs.
