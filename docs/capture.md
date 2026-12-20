# On the wire

One short message sent with beefcat 0.8.0 on BSV mainnet postage, sealed
to its listener with forward secrecy, captured with tcpdump, and every
byte of it named. The capture is in this directory and opens in
Wireshark:

| File | What it is |
| --- | --- |
| [capture/beefcat-mainnet-fs.pcap](capture/beefcat-mainnet-fs.pcap) | the raw capture: 12 packets between two hosts |
| [capture/message.txt](capture/message.txt) | the 98 bytes that were sent |
| [capture/decode.py](capture/decode.py) | the decoder that produced the tables below; it needs only Python 3 |

The sender and the listener ran on two machines; their addresses in the
capture are replaced with example ones (192.0.2.10 sends, 192.0.2.20
listens), and nothing else is changed. The postage is real: the funding
transaction is
[`e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791`](https://whatsonchain.com/tx/e0bbdce9f2b2f807cde2419c2fa00ef28ecbd019c1c07dcdb3a4964cd92cf791),
mined in block 980,669 on mainnet. The carrier,
`aa88eb1849ae54e81b6ffccafc97118787c3e4057e4806689899362c9292d6f1`, is on
no chain and never will be.

This is the stream of [walkthrough.md](walkthrough.md), step 2, and the
same bytes that step 3 fails to open with the listener's identity key.
Wireshark has no dissector for beefcat, so it shows the payload as TCP
data; "Follow TCP Stream" shows the same bytes as the tables here.

## The conversation

The listener speaks first: a signed greeting of 183 bytes with a fresh
challenge and a one-time key made for this connection. The sender checks
the signature against the key it named, seals the message, and writes the
whole stream, 3,064 bytes, in one segment. The listener verifies, which
is arithmetic plus one request to each of its two header sources for one
block's Merkle root, and answers with one line.

| ms | Direction | Flags | Payload |
| --- | --- | --- | --- |
| 0.00 | sender → listener | SYN |  |
| 0.03 | listener → sender | SYN ACK |  |
| 0.05 | sender → listener | ACK |  |
| 0.71 | listener → sender | PSH ACK | 183 bytes |
| 0.73 | sender → listener | ACK |  |
| 14.51 | sender → listener | PSH ACK | 3,064 bytes |
| 14.53 | listener → sender | ACK |  |
| 14.57 | sender → listener | FIN ACK |  |
| 55.33 | listener → sender | ACK |  |
| 333.83 | listener → sender | PSH ACK | 72 bytes |
| 333.88 | listener → sender | FIN ACK |  |
| 333.90 | sender → listener | ACK |  |

The sender wrote its stream 14 ms after the greeting arrived. The
listener's verdict came 319 ms after the stream, most of it spent waiting
on its header sources: one of the two is a public service across the
internet (WhatsOnChain), the other a header daemon on the same machine.

## What the bytes are for

Every byte the sender wrote has one of six roles.

| Role | Bytes |
| --- | --- |
| Delivery | 12 |
| Proof | 436 |
| Mined | 1,906 |
| Carrier | 92 |
| Keys and signatures | 504 |
| Data | 114 |

Of 3,064 bytes, 114 are the message: 98 bytes of ciphertext and its
16-byte tag. Most of the rest is the funding transaction, which holds 32
funding outputs and travels with every carrier that spends one of them;
a sender with short messages funds a smaller tree (see
[usage.md](usage.md#limits)).

## Every field

Offsets are from the first byte each side wrote: the greeting and the
verdict from the listener's, the stream from the sender's. Long values
are shortened in the middle; the capture has them whole.
### The greeting (listener to sender)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 0 | 8 | Delivery | Magic | `"BCATHELO"` | The listener speaks first. |
| 8 | 1 | Delivery | Version | `2` |  |
| 9 | 1 | Delivery | Flags | `0x03 (signed) (sealed only)` | Bit 0: takes only sealed streams. Bit 1: signed. |
| 10 | 32 | Delivery | Challenge | `a3089648935c7b32e99a…d517fa8a724eb3092c9d` | Random for this connection. The sender writes it into every carrier, so the stream answers this connection and no other. |
| 42 | 4 | Delivery | Oldest postage taken | `0` | In blocks; 0 for no limit. |
| 46 | 33 | Keys and signatures | Listener's identity key | `038188ce36e4446153cd…992df84489e3ce3acfd0` | Who is listening. A sender that named this key refuses a greeting signed by any other, or not signed. |
| 79 | 33 | Keys and signatures | Listener's one-time key | `03b090cf6f3e45db925f…37e28acf7567c6490748` | Made for this connection and forgotten when it ends. The stream key is wrapped to it, so a recording does not open later, not even with the identity key. |
| 112 | 1 | Keys and signatures | Signature length | `70` |  |
| 113 | 70 | Keys and signatures | Greeting signature (DER) | `70 bytes` | By the identity key, over SHA-256 of every byte before the length: a relay that changes the challenge or the one-time key is caught. |

### The verdict (listener to sender)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 183 | 72 | Delivery | Verdict line | `beefcat VERIFIED carriers=1 bytes=98 age=not-checked replay=not-checked` | One line after the stream has been read to its end; the listener then closes. |

### Stream

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 0 | 8 | Delivery | Preamble | `BEEFCAT + 0x02` | Opens every stream: the letters BEEFCAT and the format version. |
| 8 | 4 | Delivery | Frame length | `3,052 bytes` | Big-endian byte count of the one frame that follows. One frame is one carrier. |

### Atomic BEEF envelope

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 12 | 4 | Proof | Atomic BEEF marker | `0x01010101` | BRC-95: this envelope proves exactly one subject transaction. |
| 16 | 32 | Proof | Subject txid | `aa88eb1849ae54e81b6f…06689899362c9292d6f1` | The carrier this envelope is about. A receiver refuses the frame if these are not the bytes of that transaction. |
| 48 | 4 | Proof | BEEF version | `0xEFBE0002` | BRC-96, BEEF V2. |

### Merkle path (BUMP)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 52 | 1 | Proof | Path count | `1` | One Merkle path: the funding transaction's. |
| 53 | 5 | Proof | Block height | `980669` | The block the funding transaction was mined in. The receiver asks its own header sources for this block's Merkle root. |
| 58 | 1 | Proof | Tree height | `9` | Levels from the transaction up to the root. |
| 59 | 1 | Proof | Level 0: leaf count | `2` |  |
| 60 | 1 | Proof | Level 0: offset | `4` | Position of this hash in its level of the block's Merkle tree. |
| 61 | 1 | Proof | Level 0: flags | `2` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 62 | 32 | Proof | Level 0: hash | `e0bbdce9f2b2f807cde2…7dcdb3a4964cd92cf791` | The funding transaction's id. |
| 94 | 1 | Proof | Level 0: offset | `5` | Position of this hash in its level of the block's Merkle tree. |
| 95 | 1 | Proof | Level 0: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 96 | 32 | Proof | Level 0: hash | `b85ba9b3fadec5d63b3b…798291919cda687fb7b6` | A sibling hash. Hashed with the working hash to climb one level. |
| 128 | 1 | Proof | Level 1: leaf count | `1` |  |
| 129 | 1 | Proof | Level 1: offset | `3` | Position of this hash in its level of the block's Merkle tree. |
| 130 | 1 | Proof | Level 1: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 131 | 32 | Proof | Level 1: hash | `e46422814cccff0c79f8…3d8c9252e2571508df4f` | A sibling hash. Hashed with the working hash to climb one level. |
| 163 | 1 | Proof | Level 2: leaf count | `1` |  |
| 164 | 1 | Proof | Level 2: offset | `0` | Position of this hash in its level of the block's Merkle tree. |
| 165 | 1 | Proof | Level 2: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 166 | 32 | Proof | Level 2: hash | `99abf4c57bbb455fa576…2865e293d343d4125c4c` | A sibling hash. Hashed with the working hash to climb one level. |
| 198 | 1 | Proof | Level 3: leaf count | `1` |  |
| 199 | 1 | Proof | Level 3: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 200 | 1 | Proof | Level 3: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 201 | 32 | Proof | Level 3: hash | `904540be793e2dcd300c…d50313efde39f7403b84` | A sibling hash. Hashed with the working hash to climb one level. |
| 233 | 1 | Proof | Level 4: leaf count | `1` |  |
| 234 | 1 | Proof | Level 4: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 235 | 1 | Proof | Level 4: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 236 | 32 | Proof | Level 4: hash | `254637e7262422e4b0b5…572e8c53940ae147a42d` | A sibling hash. Hashed with the working hash to climb one level. |
| 268 | 1 | Proof | Level 5: leaf count | `1` |  |
| 269 | 1 | Proof | Level 5: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 270 | 1 | Proof | Level 5: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 271 | 32 | Proof | Level 5: hash | `3dbf208ad56a284ba60e…24867d4f3837827b4dc5` | A sibling hash. Hashed with the working hash to climb one level. |
| 303 | 1 | Proof | Level 6: leaf count | `1` |  |
| 304 | 1 | Proof | Level 6: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 305 | 1 | Proof | Level 6: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 306 | 32 | Proof | Level 6: hash | `dd83b7a52850febfbf51…1b63bb04893d3e950b9d` | A sibling hash. Hashed with the working hash to climb one level. |
| 338 | 1 | Proof | Level 7: leaf count | `1` |  |
| 339 | 1 | Proof | Level 7: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 340 | 1 | Proof | Level 7: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 341 | 32 | Proof | Level 7: hash | `c4e794737b0b5ec7e240…34fa3a24e63e4384a9f8` | A sibling hash. Hashed with the working hash to climb one level. |
| 373 | 1 | Proof | Level 8: leaf count | `1` |  |
| 374 | 1 | Proof | Level 8: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 375 | 1 | Proof | Level 8: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 376 | 32 | Proof | Level 8: hash | `151b2b1003d1eaa316e6…6bf9a819291f40c223b6` | A sibling hash. Hashed with the working hash to climb one level. |

### Transactions

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 408 | 1 | Proof | Transaction count | `2` | Two: the mined funding transaction, then the carrier that spends it. |

### Funding transaction (mined)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 409 | 1 | Proof | Entry format | `1` | 1 = a raw transaction with a Merkle path. |
| 410 | 1 | Proof | Path index | `0` | Which Merkle path above proves this transaction. |
| 411 | 4 | Mined | Version | `1` |  |
| 415 | 1 | Mined | Input count | `1` |  |
| 416 | 32 | Mined | Input: previous txid | `76c561a866c16a38c3b9…c0a86a884bc5071b377d` | The coin that paid for the funding tree. |
| 448 | 4 | Mined | Input: output index | `0` |  |
| 452 | 1 | Keys and signatures | Unlocking script length | `106` |  |
| 453 | 106 | Keys and signatures | Unlocking script | `106 bytes` | Signature and public key that spent the payment into this tree. |
| 559 | 4 | Mined | Input: sequence | `0xffffffff` | Final. |
| 563 | 1 | Mined | Output count | `33` | 32 funding outputs and one change output. |
| 564 | 8 | Mined | Funding output 0: value | `1 satoshi` | One satoshi. This is the output the carrier spends. |
| 572 | 1 | Mined | Funding output 0: script length | `49` |  |
| 573 | 1 | Keys and signatures | Push opcode | `push 33 bytes` |  |
| 574 | 33 | Keys and signatures | Sender's derived key | `02450b65de843d13f2fc…039a89453239b7e00f1a` | The key the sender's identity key derives. The carrier is locked by the same key, which is how a receiver ties both to one sender. |
| 607 | 1 | Mined | OP_CHECKSIG | `0xac` | Spendable by one signature from that key. |
| 608 | 1 | Mined | Push opcode | `push 12 bytes` |  |
| 609 | 12 | Mined | Funding tag | `"beefcat fund"` | Marks the output as postage. |
| 621 | 1 | Mined | OP_DROP | `0x75` |  |
| 622 | 1,832 | Mined | Funding outputs 1 to 31, and change | `32 outputs, 1,832 bytes` | The rest of the postage, unspent, and the change returned to the sender's pool. |
| 2,454 | 4 | Mined | Lock time | `0` | None. |

### Carrier (never mined)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,458 | 1 | Proof | Entry format | `0` | 0 = a raw transaction with no proof of its own. A carrier never has one. |
| 2,459 | 4 | Carrier | Version | `1` |  |
| 2,463 | 1 | Carrier | Input count | `1` |  |
| 2,464 | 32 | Proof | Input: previous txid | `e0bbdce9f2b2f807cde2…7dcdb3a4964cd92cf791` | The funding transaction. This is the link SPV follows: the carrier is never mined, but it spends an output of a transaction that was. |
| 2,496 | 4 | Proof | Input: output index | `0` | Which funding output this carrier spends. One output pays for one carrier. |
| 2,500 | 1 | Keys and signatures | Unlocking script length | `72` |  |
| 2,501 | 1 | Keys and signatures | Push opcode | `push 71 bytes` | One push, and nothing else: a receiver refuses any other unlocking script, so nobody can rewrite the carrier under another id. |
| 2,502 | 70 | Keys and signatures | Input signature (DER) | `70 bytes` | The sender's ECDSA signature over the whole carrier, including its data. It satisfies the funding output's lock. |
| 2,572 | 1 | Keys and signatures | Sighash type | `0x41` | SIGHASH_ALL \| FORKID: the signature covers every input and output. |
| 2,573 | 4 | Carrier | Input: sequence | `0x00000000` | Zero, not final. With the lock time below, this keeps the carrier out of every block. |
| 2,577 | 1 | Carrier | Output count | `1` | One output: the record. |
| 2,578 | 8 | Carrier | Output value | `1 satoshi` | The funding output's satoshi, carried forward. The carrier pays no fee, because it is never mined. |
| 2,586 | 3 | Carrier | Locking script length | `471` |  |
| 2,589 | 1 | Keys and signatures | Push opcode | `push 33 bytes` |  |
| 2,590 | 33 | Keys and signatures | Sender's derived key | `02450b65de843d13f2fc…039a89453239b7e00f1a` | Derived from the identity key named in the payload. A receiver recomputes it from that identity and refuses a mismatch. |
| 2,623 | 1 | Carrier | OP_CHECKSIG | `0xac` |  |
| 2,624 | 1 | Carrier | OP_PUSHDATA2 |  |  |
| 2,625 | 2 | Carrier | Payload length | `360 bytes` |  |

### Signed payload: the header

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,627 | 4 | Carrier | Magic | `"BCAT"` | Marks a beefcat record. |
| 2,631 | 1 | Carrier | Version | `2` |  |
| 2,632 | 1 | Carrier | Flags | `0x03 last sealed` | Bit 0: the last carrier of the stream (the end is signed, so a stream cut short is refused). Bit 1: sealed. Bit 2: bound. |
| 2,633 | 16 | Carrier | Stream id | `317c0d381ce5972daaaa616140d24e3c` | Random per stream. Carriers of another stream cannot be spliced in. |
| 2,649 | 8 | Carrier | Sequence | `0` | Position in the stream, from 0. Order is signed. |
| 2,657 | 33 | Keys and signatures | Sender's identity key | `02fd8ca72815e7bb56ed…626973817f36a329c692` | Who claims to have sent this. The receiver pins this key with -k. |
| 2,690 | 32 | Carrier | Challenge | `a3089648935c7b32e99a…d517fa8a724eb3092c9d` | The one the listener's greeting carried: the stream answers that connection only, so a recording sent again is refused. |

### Signed payload: the seal block

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,722 | 4 | Keys and signatures | Salt | `b3d8978d` | BRC-369: with the sequence, the IV of each carrier's ciphertext. |
| 2,726 | 32 | Keys and signatures | Commitment | `e0fa7fcbd2c7448b7ec8…3d80819a1b3db02eeae2` | To the stream key: a key that opens a wrap is checked against it before any data is decrypted. |
| 2,758 | 1 | Keys and signatures | Seal flags | `0x01` | Bit 0: the sender's one-time key follows. |
| 2,759 | 33 | Keys and signatures | Sender's one-time key | `022a3a21009b44d94529…11f511a034bb9419e504` | Made for this stream and forgotten when it ends. With the listener's one-time key from the greeting it wraps the stream key: nothing kept by either side opens that wrap later. |
| 2,792 | 1 | Keys and signatures | Reader count | `1` | How many wraps follow. No reader is named: each reader tries its own key. |
| 2,793 | 80 | Keys and signatures | Wrap 0 | `80 bytes` | The stream key, encrypted to one reader: here to the listener's one-time key (BRC-2's symmetric form, 32-byte IV, 32-byte key, 16-byte tag). |

### Signed payload: the data

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,873 | 114 | Data | Sealed data | `98 bytes of ciphertext and a 16-byte tag` | AES-256-GCM ciphertext of the sender's bytes, then its 16-byte tag. Anyone checks the signature, order and postage over it; only the reader opens it. |

### Carrier (never mined), after the payload

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,987 | 1 | Keys and signatures | Push opcode | `push 71 bytes` |  |
| 2,988 | 71 | Keys and signatures | Field signature (DER) | `71 bytes` | The sender's signature over SHA-256 of the payload: the data is the key holder's, whatever happens to the spend. |
| 3,059 | 1 | Carrier | OP_2DROP | `0x6d` |  |
| 3,060 | 4 | Carrier | Lock time | `4,102,444,800 (2100-01-01 UTC)` | 1 January 2100. No node may mine this before then: a consensus rule, not a policy. |

## What the receiver did with them

| Check | Fields it reads | Refused as |
| --- | --- | --- |
| The frame is Atomic BEEF and holds the transaction it names | Atomic BEEF marker, Subject txid, the carrier's bytes | `REFUSED-DECODE` |
| The carrier cannot be mined | Lock time, Input: sequence | `REFUSED-MINEABLE` |
| Its input is one canonical signature | Push opcode, Input signature, Sighash type | `REFUSED-UNLOCKING` |
| It is locked by the key the named identity derives | Sender's identity key, Sender's derived key | `REFUSED-KEY-DERIVE` |
| The payload is what the sender signed | Field signature, the whole payload | `REFUSED-SIG` |
| It is the next carrier of this stream, and the last is marked | Stream id, Sequence, Flags | `REFUSED-SEQ`, `REFUSED-TRUNCATED` |
| It answers this connection's challenge | Challenge, the greeting's Challenge | `REFUSED-REPLAY` |
| It spends a funding output of the same sender's | Input: previous txid, Input: output index, Funding output 0 | `REFUSED-DECODE` |
| The funding transaction is in a block both header sources hold | Merkle path, Block height | `REFUSED-BUMP` |
| The sender is the one the receiver pinned | Sender's identity key | `REFUSED-UNTRUSTED` |
| It opens with this connection's one-time key, and the key matches the commitment | Sender's one-time key, Wrap 0, Commitment, Salt, Sealed data | `REFUSED-SEALED`, `REFUSED-NOT-FS` (with `-fs-only`) |

The sender did one check of its own before it signed anything: the
greeting's signature, by the listener's identity key under protocol
`beefcat greeting`, over the challenge and the one-time key. A greeting
signed by another key, not signed, or changed on the way is refused, and
nothing is sent (walkthrough step 5).

All but the header lookups are arithmetic on the bytes above.
[verification.md](verification.md) has the checks in full.

## Decode it yourself

```console
$ python3 docs/capture/decode.py docs/capture/beefcat-mainnet-fs.pcap fields.json
$ python3 docs/capture/decode.py docs/capture/beefcat-mainnet-fs.pcap --md
```

The decoder walks the greeting and the stream by the formats in
[frozen.md](frozen.md) and stops if a byte is unaccounted for. It also
checks three things a receiver checks: the carrier's bytes hash to the id
the envelope names, the funding transaction's bytes hash to the id the
carrier spends, and the stream answers the challenge the greeting sent.
It cannot open the sealed data: the two one-time keys that could were
forgotten when the connection closed.
