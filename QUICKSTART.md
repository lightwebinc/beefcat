# Quickstart

Two ways in. **In the sandbox** everything runs on one machine over a
local stand-in chain, and no coin is needed. **On mainnet** the sender
pays for postage once from its own wallet; the receiver needs nothing but
the binary.

## In the sandbox

Build the two commands from a checkout:

```console
$ make beefcat devchain
$ export PATH=$PWD/bin:$PATH
```

Start the local chain in one terminal. It is a stand-in for a node, a
broadcaster and a header source; it mines every transaction at once, and
nothing it mines is money.

```console
$ devchain -listen 127.0.0.1:18080
```

Create the sender's home and mine postage for 8 carriers:

```console
$ beefcat init -devchain http://127.0.0.1:18080
created /home/user/.beefcat
identity     02c6...9a1e
fund address n1AE...Y8X (regtest)
$ beefcat fund -n 8 -coinbase
postage for 8 carrier(s), up to 33554432 bytes of data; pool 101 output(s), ...
```

Listen in a second terminal, pinning the sender's identity key:

```console
$ beefcat -l 127.0.0.1:9000 -network regtest -headers http://127.0.0.1:18080 \
    -k 02c6...9a1e > received.bin
```

Send:

```console
$ head -c 5000000 /dev/urandom > sent.bin
$ beefcat 127.0.0.1 9000 < sent.bin
beefcat: sent 2 carrier(s), 5000000 bytes of data ...
beefcat: the far end says: VERIFIED carriers=2 bytes=5000000 age=not-checked replay=not-checked
$ cmp sent.bin received.bin
```

### Now break it

Write a stream to a file, so it can be tampered with:

```console
$ beefcat -o stream.bcat < sent.bin
$ RX="-network regtest -headers http://127.0.0.1:18080"
```

| Try | Command | Outcome |
| --- | --- | --- |
| Cut it short | `head -c 3000000 stream.bcat \| beefcat verify $RX -k 02c6...9a1e` | `REFUSED-TRUNCATED`, exit 3 |
| Lose a byte | `{ head -c 2000000 stream.bcat; tail -c +2000002 stream.bcat; } \| beefcat verify $RX -k 02c6...9a1e` | refused, exit 3 |
| Expect someone else | `beefcat verify $RX -k 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 stream.bcat` | `REFUSED-UNTRUSTED`, exit 4 |
| Expect no one | `beefcat verify $RX stream.bcat` | verified, with a loud warning |
| Retract it | `beefcat sweep -yes`, then `beefcat verify $RX -chain asset:http://127.0.0.1:18080 -unspent -k 02c6...9a1e stream.bcat` | `REFUSED-RETRACTED`, exit 3 |

### Seal it

A sealed stream is readable only by the readers it names. Give a reader
a home of its own (no postage needed), then seal to its identity key:

```console
$ beefcat init -home reader -devchain http://127.0.0.1:18080
identity     03a1...77c0
$ beefcat -to 03a1...77c0 -o sealed.bcat < sent.bin
```

| Try | Command | Outcome |
| --- | --- | --- |
| The reader | `beefcat verify $RX -home reader -k 02c6...9a1e sealed.bcat` | the data, exit 0 |
| Anyone else | `beefcat verify $RX -k 02c6...9a1e sealed.bcat` | `REFUSED-SEALED`, exit 4 |
| Check without opening | `beefcat verify $RX -sealed-ok -k 02c6...9a1e sealed.bcat` | verified, nothing written |

`make quickstart-check` runs this page as a script.

## On mainnet

The sender needs a wallet holding a little BSV. No node is needed: the
defaults read headers and the chain from WhatsOnChain and broadcast
through a public arcade. A header service of your own beside it is
better, and two sources that must agree better still; see
[docs/usage.md](docs/usage.md#sources). [docs/walkthrough.md](docs/walkthrough.md)
is a full run on mainnet with every refusal and what each step cost.

Create the home and note the fund address and the identity key:

```console
$ beefcat init
created /home/user/.beefcat
identity     02c6...9a1e
fund address 1Kq3...Vb7 (main)
```

Pay the fund address from your own wallet. Postage for 32 carriers
(128 MiB of data) cost 237 satoshis in December 2026, 64 carriers about
460; a few thousand satoshis is plenty. Once that payment is mined,
import it and mint the postage:

```console
$ beefcat fund -n 32 -txid 5e1f...77ab
```

With a BRC-100 wallet such as BSV Desktop running on the same machine,
let it pay instead, with no address to copy (it asks you to approve; BSV
Desktop adds a fee of about 57 satoshis):

```console
$ beefcat fund -n 32 -wallet json+http://127.0.0.1:3321 -sats 3000
```

Each `fund -wallet` asks the wallet to pay again: if one times out
waiting for the block, import its payment with `fund -n 32 -txid TXID`
(the txid it printed) rather than run it again. Pay what is left back to
the wallet the same way:
`beefcat withdraw -wallet json+http://127.0.0.1:3321 -yes`.

`fund` broadcasts one funding transaction and waits for the block that
mines it, about ten minutes on average. If it times out, run the same
command again: it asks what became of the transaction and never mints
twice.

Give the receiver your identity key. Then, on the receiver:

```console
$ beefcat -l 9000 -k 02c6...9a1e > received.bin
```

and on the sender:

```console
$ beefcat receiver.example.com 9000 < file
```

Sending asks nothing of the chain: the postage is already mined, and
every carrier carries its proof.

### Sealed, and forward secret

A receiver with a home of its own (`beefcat init`, no coin needed) has an
identity: it signs its greeting and makes a one-time key for each
connection. Seal to it by its identity key, and a recording of the stream
cannot be opened later, not even with that key:

```console
receiver$ beefcat -l 9000 -k 02c6...9a1e -fs-only > received.bin
sender$   beefcat -to 03a1...77c0 receiver.example.com 9000 < file
beefcat: the far end signed its greeting as 03a1...77c0: the stream is sealed to it with a one-time key (forward secret)
```

The sender checks that the greeting is signed by the key it sealed to,
and refuses anything else before it spends a carrier: a relay, another
listener, or a greeting changed on the way. `-fs-only` refuses a stream
that is not forward secret.

### Postage made out to one reader

`fund -to KEY -wallet URL` mints a small tree that counts only at that
reader, paid by the wallet (in December 2026, BSV Desktop asked 229
satoshis for four carriers). `-bound` sends on it, and hides the sender
from everyone but the reader:

```console
sender$   beefcat fund -to 03a1...77c0 -wallet json+http://127.0.0.1:3321 -n 4
receiver$ beefcat -l 9000 -bound -k 02c6...9a1e > received.bin
sender$   beefcat -bound -to 03a1...77c0 receiver.example.com 9000 < file
```

### A group, through borg

`-to borg:HALL:ORIGIN:GROUP` seals to whoever is in a
[borg](https://github.com/lightwebinc/borg) group now, and a member opens
with `-group` and the same name. Both need the organization's hosts
(`-borg-hosts`). A member who leaves cannot open what is sent after; what
they could open stays open. [Step 9 of the walkthrough](docs/walkthrough.md#9-a-group-through-borg)
runs one on mainnet, with an organization whose root key is in BSV Desktop.
A group stream is sealed to the group's key, so it is not forward secret.
