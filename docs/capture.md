# On the wire

One short message sent with beefcat 0.8.0, sealed to its listener with
forward secrecy, captured with tcpdump, and every byte of it named. The
capture is in this directory and opens in Wireshark:

| File | What it is |
| --- | --- |
| [capture/beefcat-fs.pcap](capture/beefcat-fs.pcap) | the raw capture: 11 packets between two hosts |
| [capture/message.txt](capture/message.txt) | the 98 bytes that were sent |
| [capture/decode.py](capture/decode.py) | the decoder that produced the tables below; it needs only Python 3 |

It was made on beefcat's local stand-in chain (`devchain`, as in
[QUICKSTART.md](../QUICKSTART.md)), with the same commands as step 2 of
[walkthrough.md](walkthrough.md), which ran on mainnet. The bytes are
the same formats either way; on mainnet the funding transaction's proof
has more levels and its coin more history. The two ends' addresses are
replaced with example ones (192.0.2.10 sends, 192.0.2.20 listens), and
nothing else is changed.

Wireshark has no dissector for beefcat, so it shows the payload as TCP
data; "Follow TCP Stream" shows the same bytes as the tables here.

## The conversation

The listener speaks first: a signed greeting of 184 bytes with a fresh
challenge and a one-time key made for this connection. The sender checks
the signature against the key it named, seals the message, and writes the
whole stream, 2,783 bytes, in one segment. The listener verifies, which
is arithmetic plus one request to its header source for one block's
Merkle root, and answers with one line.

| ms | Direction | Flags | Payload |
| --- | --- | --- | --- |
| 0.00 | sender → listener | SYN |  |
| 0.01 | listener → sender | SYN ACK |  |
| 0.02 | sender → listener | ACK |  |
| 0.54 | listener → sender | PSH ACK | 184 bytes |
| 0.55 | sender → listener | ACK |  |
| 3.40 | sender → listener | PSH ACK | 2,783 bytes |
| 3.41 | listener → sender | ACK |  |
| 3.44 | sender → listener | FIN ACK |  |
| 4.73 | listener → sender | PSH ACK | 72 bytes |
| 4.75 | listener → sender | FIN ACK |  |
| 4.76 | sender → listener | ACK |  |

On one machine, as here, the whole exchange takes under 5 ms. On mainnet
(walkthrough step 2) the verdict took about 330 ms, most of it spent
waiting on two header sources, one of them across the internet.

## What the bytes are for

Every byte the sender wrote has one of six roles.

| Role | Bytes |
| --- | --- |
| Delivery | 12 |
| Proof | 154 |
| Mined | 1,906 |
| Carrier | 92 |
| Keys and signatures | 505 |
| Data | 114 |

Of 2,783 bytes, 114 are the message: 98 bytes of ciphertext and its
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
| 10 | 32 | Delivery | Challenge | `3d79cc8b461109ef74db…f390d2748e18e9f81196` | Random for this connection. The sender writes it into every carrier, so the stream answers this connection and no other. |
| 42 | 4 | Delivery | Oldest postage taken | `0` | In blocks; 0 for no limit. |
| 46 | 33 | Keys and signatures | Listener's identity key | `02c480c73fdcea89db83…bb445363449826691321` | Who is listening. A sender that named this key refuses a greeting signed by any other, or not signed. |
| 79 | 33 | Keys and signatures | Listener's one-time key | `0344f265782919b461f2…21cad941c3e67ff7c2a4` | Made for this connection and forgotten when it ends. The stream key is wrapped to it, so a recording does not open later, not even with the identity key. |
| 112 | 1 | Keys and signatures | Signature length | `71` |  |
| 113 | 71 | Keys and signatures | Greeting signature (DER) | `71 bytes` | By the identity key, over SHA-256 of every byte before the length: a relay that changes the challenge or the one-time key is caught. |

### The verdict (listener to sender)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 184 | 72 | Delivery | Verdict line | `beefcat VERIFIED carriers=1 bytes=98 age=not-checked replay=not-checked` | One line after the stream has been read to its end; the listener then closes. |

### Stream

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 0 | 8 | Delivery | Preamble | `BEEFCAT + 0x02` | Opens every stream: the letters BEEFCAT and the format version. |
| 8 | 4 | Delivery | Frame length | `2,771 bytes` | Big-endian byte count of the one frame that follows. One frame is one carrier. |

### Atomic BEEF envelope

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 12 | 4 | Proof | Atomic BEEF marker | `0x01010101` | BRC-95: this envelope proves exactly one subject transaction. |
| 16 | 32 | Proof | Subject txid | `cf6b7fba36af4c9a4fee…30abe3b6bbd05c10e42e` | The carrier this envelope is about. A receiver refuses the frame if these are not the bytes of that transaction. |
| 48 | 4 | Proof | BEEF version | `0xEFBE0002` | BRC-96, BEEF V2. |

### Merkle path (BUMP)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 52 | 1 | Proof | Path count | `1` | One Merkle path: the funding transaction's. |
| 53 | 3 | Proof | Block height | `802` | The block the funding transaction was mined in. The receiver asks its own header sources for this block's Merkle root. |
| 56 | 1 | Proof | Tree height | `1` | Levels from the transaction up to the root. |
| 57 | 1 | Proof | Level 0: leaf count | `2` |  |
| 58 | 1 | Proof | Level 0: offset | `0` | Position of this hash in its level of the block's Merkle tree. |
| 59 | 1 | Proof | Level 0: flags | `0` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 60 | 32 | Proof | Level 0: hash | `33333333333333333333…33333333333333333333` | A sibling hash. Hashed with the working hash to climb one level. |
| 92 | 1 | Proof | Level 0: offset | `1` | Position of this hash in its level of the block's Merkle tree. |
| 93 | 1 | Proof | Level 0: flags | `2` | 0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction's own id. |
| 94 | 32 | Proof | Level 0: hash | `6bd948730591757efac9…92e5b9e465b34b19e72f` | The funding transaction's id. |

### Transactions

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 126 | 1 | Proof | Transaction count | `2` | Two: the mined funding transaction, then the carrier that spends it. |

### Funding transaction (mined)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 127 | 1 | Proof | Entry format | `1` | 1 = a raw transaction with a Merkle path. |
| 128 | 1 | Proof | Path index | `0` | Which Merkle path above proves this transaction. |
| 129 | 4 | Mined | Version | `1` |  |
| 133 | 1 | Mined | Input count | `1` |  |
| 134 | 32 | Mined | Input: previous txid | `2b4a3b1edf1c0a4056f2…4f7c1df2885d5bf566d8` | The coin that paid for the funding tree. |
| 166 | 4 | Mined | Input: output index | `0` |  |
| 170 | 1 | Keys and signatures | Unlocking script length | `107` |  |
| 171 | 107 | Keys and signatures | Unlocking script | `107 bytes` | Signature and public key that spent the payment into this tree. |
| 278 | 4 | Mined | Input: sequence | `0xffffffff` | Final. |
| 282 | 1 | Mined | Output count | `33` | 32 funding outputs and one change output. |
| 283 | 8 | Mined | Funding output 0: value | `1 satoshi` | One satoshi. This is the output the carrier spends. |
| 291 | 1 | Mined | Funding output 0: script length | `49` |  |
| 292 | 1 | Keys and signatures | Push opcode | `push 33 bytes` |  |
| 293 | 33 | Keys and signatures | Sender's derived key | `02a6f23dbbfc79579305…0523c62bb317926f5f0a` | The key the sender's identity key derives. The carrier is locked by the same key, which is how a receiver ties both to one sender. |
| 326 | 1 | Mined | OP_CHECKSIG | `0xac` | Spendable by one signature from that key. |
| 327 | 1 | Mined | Push opcode | `push 12 bytes` |  |
| 328 | 12 | Mined | Funding tag | `"beefcat fund"` | Marks the output as postage. |
| 340 | 1 | Mined | OP_DROP | `0x75` |  |
| 341 | 1,832 | Mined | Funding outputs 1 to 31, and change | `32 outputs, 1,832 bytes` | The rest of the postage, unspent, and the change returned to the sender's pool. |
| 2,173 | 4 | Mined | Lock time | `0` | None. |

### Carrier (never mined)

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,177 | 1 | Proof | Entry format | `0` | 0 = a raw transaction with no proof of its own. A carrier never has one. |
| 2,178 | 4 | Carrier | Version | `1` |  |
| 2,182 | 1 | Carrier | Input count | `1` |  |
| 2,183 | 32 | Proof | Input: previous txid | `6bd948730591757efac9…92e5b9e465b34b19e72f` | The funding transaction. This is the link SPV follows: the carrier is never mined, but it spends an output of a transaction that was. |
| 2,215 | 4 | Proof | Input: output index | `0` | Which funding output this carrier spends. One output pays for one carrier. |
| 2,219 | 1 | Keys and signatures | Unlocking script length | `73` |  |
| 2,220 | 1 | Keys and signatures | Push opcode | `push 72 bytes` | One push, and nothing else: a receiver refuses any other unlocking script, so nobody can rewrite the carrier under another id. |
| 2,221 | 71 | Keys and signatures | Input signature (DER) | `71 bytes` | The sender's ECDSA signature over the whole carrier, including its data. It satisfies the funding output's lock. |
| 2,292 | 1 | Keys and signatures | Sighash type | `0x41` | SIGHASH_ALL \| FORKID: the signature covers every input and output. |
| 2,293 | 4 | Carrier | Input: sequence | `0x00000000` | Zero, not final. With the lock time below, this keeps the carrier out of every block. |
| 2,297 | 1 | Carrier | Output count | `1` | One output: the record. |
| 2,298 | 8 | Carrier | Output value | `1 satoshi` | The funding output's satoshi, carried forward. The carrier pays no fee, because it is never mined. |
| 2,306 | 3 | Carrier | Locking script length | `470` |  |
| 2,309 | 1 | Keys and signatures | Push opcode | `push 33 bytes` |  |
| 2,310 | 33 | Keys and signatures | Sender's derived key | `02a6f23dbbfc79579305…0523c62bb317926f5f0a` | Derived from the identity key named in the payload. A receiver recomputes it from that identity and refuses a mismatch. |
| 2,343 | 1 | Carrier | OP_CHECKSIG | `0xac` |  |
| 2,344 | 1 | Carrier | OP_PUSHDATA2 |  |  |
| 2,345 | 2 | Carrier | Payload length | `360 bytes` |  |

### Signed payload: the header

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,347 | 4 | Carrier | Magic | `"BCAT"` | Marks a beefcat record. |
| 2,351 | 1 | Carrier | Version | `2` |  |
| 2,352 | 1 | Carrier | Flags | `0x03 last sealed` | Bit 0: the last carrier of the stream (the end is signed, so a stream cut short is refused). Bit 1: sealed. Bit 2: bound. |
| 2,353 | 16 | Carrier | Stream id | `9c6a6ce254c8a28bdd97a178237565ea` | Random per stream. Carriers of another stream cannot be spliced in. |
| 2,369 | 8 | Carrier | Sequence | `0` | Position in the stream, from 0. Order is signed. |
| 2,377 | 33 | Keys and signatures | Sender's identity key | `03d0133fc88d2de282b1…af7212ac292429e455d1` | Who claims to have sent this. The receiver pins this key with -k. |
| 2,410 | 32 | Carrier | Challenge | `3d79cc8b461109ef74db…f390d2748e18e9f81196` | The one the listener's greeting carried: the stream answers that connection only, so a recording sent again is refused. |

### Signed payload: the seal block

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,442 | 4 | Keys and signatures | Salt | `e3865e26` | BRC-369: with the sequence, the IV of each carrier's ciphertext. |
| 2,446 | 32 | Keys and signatures | Commitment | `99b4225d33d7706d0fa1…fc5dc6fcd3bbe2903458` | To the stream key: a key that opens a wrap is checked against it before any data is decrypted. |
| 2,478 | 1 | Keys and signatures | Seal flags | `0x01` | Bit 0: the sender's one-time key follows. |
| 2,479 | 33 | Keys and signatures | Sender's one-time key | `0375ad7cb11bb835d8a8…8d289af99467d0f62c28` | Made for this stream and forgotten when it ends. With the listener's one-time key from the greeting it wraps the stream key: nothing kept by either side opens that wrap later. |
| 2,512 | 1 | Keys and signatures | Reader count | `1` | How many wraps follow. No reader is named: each reader tries its own key. |
| 2,513 | 80 | Keys and signatures | Wrap 0 | `80 bytes` | The stream key, encrypted to one reader: here to the listener's one-time key (BRC-2's symmetric form, 32-byte IV, 32-byte key, 16-byte tag). |

### Signed payload: the data

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,593 | 114 | Data | Sealed data | `98 bytes of ciphertext and a 16-byte tag` | AES-256-GCM ciphertext of the sender's bytes, then its 16-byte tag. Anyone checks the signature, order and postage over it; only the reader opens it. |

### Carrier (never mined), after the payload

| Offset | Bytes | Role | Field | Value | Meaning |
| --- | --- | --- | --- | --- | --- |
| 2,707 | 1 | Keys and signatures | Push opcode | `push 70 bytes` |  |
| 2,708 | 70 | Keys and signatures | Field signature (DER) | `70 bytes` | The sender's signature over SHA-256 of the payload: the data is the key holder's, whatever happens to the spend. |
| 2,778 | 1 | Carrier | OP_2DROP | `0x6d` |  |
| 2,779 | 4 | Carrier | Lock time | `4,102,444,800 (2100-01-01 UTC)` | 1 January 2100. No node may mine this before then: a consensus rule, not a policy. |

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
| The funding transaction is in a block every header source holds | Merkle path, Block height | `REFUSED-BUMP` |
| The sender is the one the receiver pinned | Sender's identity key | `REFUSED-UNTRUSTED` |
| It opens with this connection's one-time key, and the key matches the commitment | Sender's one-time key, Wrap 0, Commitment, Salt, Sealed data | `REFUSED-SEALED`, `REFUSED-NOT-FS` (with `-fs-only`) |

The sender did one check of its own before it signed anything: the
greeting's signature, by the listener's identity key under protocol
`beefcat greeting`, over the challenge and the one-time key. A greeting
signed by another key, not signed, or changed on the way is refused, and
nothing is sent ([walkthrough.md](walkthrough.md), step 5).

All but the header lookups are arithmetic on the bytes above.
[verification.md](verification.md) has the checks in full.

## Decode it yourself

```console
$ python3 docs/capture/decode.py docs/capture/beefcat-fs.pcap fields.json
$ python3 docs/capture/decode.py docs/capture/beefcat-fs.pcap --md
```

The decoder walks the greeting and the stream by the formats in
[frozen.md](frozen.md) and stops if a byte is unaccounted for. It also
checks three things a receiver checks: the carrier's bytes hash to the id
the envelope names, the funding transaction's bytes hash to the id the
carrier spends, and the stream answers the challenge the greeting sent.
It cannot open the sealed data: the two one-time keys that could were
forgotten when the connection closed.
