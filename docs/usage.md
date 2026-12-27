# Usage

Every command and flag, the sources beefcat reads, what things cost, and
the limits.

## Commands

```text
beefcat [flags] HOST PORT          send standard input to HOST:PORT
beefcat [flags] -o FILE            write the stream to FILE (- is standard output)
beefcat [flags] -l [ADDR:]PORT     receive one stream, verify it, write it to standard output
beefcat verify [flags] [FILE]      verify a stream from FILE or standard input
beefcat headers                    check the header sources: network, tip, speed

beefcat init                       create the sender's home and identity
beefcat fund                       mine postage: funding outputs for carriers
beefcat status                     the home: identity, pool, postage left
beefcat sweep                      spend funding outputs: retract what they carried
beefcat withdraw                   pay coin out of the pool, to an address or an identity key
beefcat version
```

A receiver needs no home, no key and no coin. A sender needs a home
(`init`) and postage (`fund`).

`-q`, on any command, prints nothing on standard error when all is well:
no progress notes and no report of a verified stream. Banners and errors
are always printed.

### Sending

| Flag | Default | Meaning |
| --- | --- | --- |
| `-o FILE` | | write the stream to a file instead of a connection; `-` is standard output |
| `-chunk SIZE` | `4M` | data per carrier, at most 4M; bytes, or with `K` or `M` |
| `-lines` | off | one carrier per line of input, sent as each line arrives |
| `-to KEY` | none | seal the data to a reader's identity key, or to a borg group (`borg:HALL:ORIGIN:GROUP`, see [Groups and permissions](#groups-and-permissions-borg)); repeat, or separate several with commas, up to 16 |
| `-group-max-age N` | `4320` (30 days) | refuse a group key whose epoch began more than N blocks below the tip; a duration such as `720h` is taken at ten minutes a block; `0` leaves only the organization's own limit |
| `-group-cached` | off | when a group's current key cannot be confirmed on its chain, seal to the key this home last confirmed for it instead of stopping |
| `-borg-hosts URL` | none | the borg hosts of the hall, for any `borg:` name; repeat, or separate with commas |
| `-bound` | off | send a bound stream to the one `-to` reader: sealed, the sender hidden on the path, on postage made out to that reader (`fund -to KEY -wallet URL`) |
| `-listener KEY` | the one `-to` key | the far end's identity key: refuse a far end whose greeting this key did not sign |
| `-any-listener` | off | with one `-to` key, take a far end that is not that reader (no identity, or another key); the stream is then not forward secret |
| `-w DURATION` | `2m` | how long to wait for the far end to take a write, and for its verdict |
| `-max-age N` | no limit | spend only postage mined no more than N blocks below the header source's tip; a duration such as `24h` is taken at ten minutes a block |

One carrier spends one funding output. Sealing adds 4 + 32 + 1 + 1 + 80
per reader bytes to the first carrier (33 more with a one-time wrap) and
16 to each carrier.

`-to` seals the stream: only the readers it names can read the data,
and anyone else, the path included, sees only its length. Verification
does not need the key: anyone checks a sealed stream's sender, order,
end and postage. How it is built is in [frozen.md](frozen.md#sealed-data).
 Standard input is cut into chunks
of `-chunk` bytes; the last carrier is signed as the last. With a file on
standard input the size is known, and a send the home's postage cannot
finish is refused before anything is spent. With a pipe, a send that runs
out of postage stops, and the far end refuses the stream as cut short.

`-max-age` is for a far end that limits the age of postage. The send
asks the header source for its tip, skips trees older than the limit,
and is refused before anything is spent when no postage is young enough.
`beefcat fund -max-age N` mints what is missing.

`-lines` is for a conversation: each line goes out as soon as it is read
and costs one funding output, and the end of input costs one more for the
empty carrier that closes the stream.

Over TCP the listener speaks first: its greeting carries a fresh
challenge, which the sender writes into every carrier, so the stream
answers this connection and no other. The greeting also says when the
listener takes only sealed streams, and the oldest postage it takes. A
sender with no `-to` stops before spending anything if the far end takes
only sealed streams, and a sender adopts the far end's `-max-age` when it
is stricter than its own. A stream written with `-o` answers no
challenge: it is a recording.

`-bound` hides the sender: the header names a stream key the wallet
derives for this stream and this reader, and the identity travels inside
the sealed data, so a relay checks the signature, the order and the
postage without learning who sent it. The reader checks the stream key
and every carrier's postage against the identity inside
(`REFUSED-UNBOUND`). It takes exactly one `-to` key and postage made out
to it; over a connection that reader is the listener. A sealed first
carrier of a bound stream carries 65 more bytes, each later one 16.

**Forward secrecy covers only a stream sent live to a listener you know
by its identity key.** A recording (`-o`), any reader other than the
listener, and a send with `-any-listener` are wrapped to identity keys:
whoever later holds that reader's identity key opens them.

A listener with an identity (its home's, or `-wallet`) signs its
greeting and offers a one-time key made for that connection. A stream
sealed to that listener (`-to` its key) is wrapped to the one-time key in
place of its identity key, and both sides forget their one-time keys when
the stream ends: a recording of it does not open later, not even with the
listener's identity key (forward secrecy). Other readers named with `-to`,
and every stream written with `-o`, are wrapped to identity keys. The
listener's report says which kind it opened.

`-listener KEY` names the far end, and a send with exactly one `-to` key
names that reader as the far end: a greeting not signed by that key,
unsigned or signed by another, is refused before anything is spent, so a
relay cannot pass a listener's challenge through to you and cannot
downgrade the stream to one without forward secrecy. `-any-listener`
lifts that for one `-to` key, for a far end that is not the reader. A
signed greeting changed on the path is refused whatever was named.

A listener with an identity never greets unsigned: when its wallet does
not sign (10 seconds), it closes that connection and keeps listening. It
asks for one signature before its port opens; a BRC-100 wallet asks once
to grant the protocol "beefcat greeting" to beefcat, and after that signs
each greeting without asking (BSV Desktop 3.3.1: about a quarter of a
second).

The sender waits for the far end's one-line verdict and exits with it: 0
verified, 3 refused, 4 refused because the far end pinned another sender
or the stream was sealed to someone else. A refusal arrives as soon as the far end reaches it and
stops the send. Carriers are signed a few ahead of the one being written,
one per core and at most 16, so that many more than were sent may have
been spent.

### Receiving

| Flag | Default | Meaning |
| --- | --- | --- |
| `-l [ADDR:]PORT` | | listen until one stream verifies, then exit |
| `-once` | off | with `-l`, take one connection and exit with its verdict, whatever it is |
| `-v` | off | with `-l`, show every caller, also those that sent no beefcat stream at all (`REFUSED-DECODE`), which are otherwise only counted |
| `-recorded` | off | with `-l`, also take a stream made ahead of time (`-o`), which answers no challenge |
| `-sealed` | off | with `-l`, take only sealed streams, and say so in the greeting |
| `-fs-only` | off | with `-l`, take only forward secret streams: sealed, with a one-time wrap for this connection (`REFUSED-NOT-FS` otherwise). It refuses the downgrade a relay can make when a sender with two or more `-to` readers names no `-listener`. Implies `-sealed`; not with `-recorded` or `-sealed-ok` |
| `-sealed-ok` | off | take a sealed stream without opening it: check everything and write none of its data; a plain stream is written as usual |
| `-wallet URL` | the home's key | the BRC-100 wallet that opens sealed streams; without one, the home's identity |
| `-bound` | off | take only bound streams: sealed to you, the sender hidden inside, on postage made out to you |
| `-k KEY` | none | who may send: a sender's identity key, or `borg:HALL:ORIGIN:PERMISSION` for whoever holds that permission in a borg organization; repeat, or separate several with commas. Any other sender is refused |
| `-group REF` | none | also open sealed streams as a member of this borg group, `borg:HALL:ORIGIN:GROUP`; repeat for several |
| `-borg-fresh DURATION` | `30s` | how long a borg permission's answer is reused: a revoked permission is refused within this |
| `-borg-stale DURATION` | `10m` | how long an allow stands while the organization cannot be read; `0` makes every failed read no verdict |
| `-unspent` | off | also ask the chain view whether each funding output is spent by another transaction, and refuse data its sender retracted |
| `-save FILE` | | write the data to FILE only if the whole stream verified, instead of standard output; FILE must not exist |
| `-max-age N` | no limit | refuse a carrier whose postage was mined more than N blocks below the header source's tip; a duration such as `24h` is taken at ten minutes a block |
| `-min-conf N` | `1` | refuse postage with fewer than N confirmations; the block that mined it is the first |
| `-seen FILE` | | keep a record in FILE of the funding outputs accepted, and refuse a carrier on one already there |
| `-w DURATION` | `2m` | how long a silent connection is kept |

`beefcat verify` takes the same flags but `-l` and `-w`, and reads a
stream from a file or standard input. What is checked, and how each
failure is reported, is in [verification.md](verification.md).

`-seen FILE` makes a receiver take a stream once. FILE is created when it
is not there, holds 72 bytes per carrier accepted, and is used by one
receiver at a time (`FILE.lock` beside it). Each output is recorded
before its carrier's data is written. Without `-max-age` the file grows
forever, and beefcat says so on every run. With it, outputs older than
the limit are dropped each time the file is opened (a listener's file
when it starts, against the tip then; its stream is measured against
the tip when it arrives), and postage mined
below the height the file was cleared to is refused from then on, even
by a run with a longer limit. A receiver that restarts for each
stream, as `-l -once` does, shares one FILE across its runs; another receiver
with another file knows nothing of it.

`-l PORT` listens on every address. Give an address to listen on one:
`-l 127.0.0.1:9000`. A listener answers each connection with its
verdict and goes on listening until a stream verifies, so a port scanner
or a bad stream ends nothing. It also stops once it has written any data,
even from a stream that was then refused, so standard output never holds
two streams. `-once` takes the first connection, whatever it brings.

A port open to the Internet is probed by scanners, which send something
that is not a beefcat stream, or nothing. Each is answered
`REFUSED-DECODE` as before, but the listener prints nothing for it: it
counts them and says so at the 1st, 10th, 100th and so on ("3 caller(s)
so far sent no beefcat stream"). A caller whose stream verified in part,
or was refused for any other reason, is shown in full, with the address
it came from. `-v` shows every caller, and `-once` always shows its one.

A listener takes only live streams unless given `-recorded`: a stream
recorded on its way to one listener and sent again, to it or another,
answers another challenge and is refused (`REFUSED-REPLAY`). To send a
recording to plain netcat, or through anything that cannot answer a
greeting, write it with `beefcat -o - | nc HOST PORT`, and receive with
`beefcat verify` or `beefcat -l PORT -recorded`.

A sealed stream is opened with the receiver's identity: the home's key,
or the wallet given with `-wallet`. A receiver that is not among its
readers refuses it (`REFUSED-SEALED`, exit 4) and writes nothing. A wallet that does not answer
within two minutes, every call together, is no verdict (exit 1): a
receiver opens unattended, so grant its wallet the `beefcat seal`
protocol ahead of time if the wallet asks before decrypting.

### Groups and permissions (borg)

beefcat can read [borg](https://github.com/lightwebinc/borg)
organizations for two things. Neither changes the stream: a group is
one more reader, and a permission one more answer to "may this sender
send here?". An organization is named by its hall and origin, as borg
prints them (`borg:HALL:ORIGIN:...`, the origin in 72 hex digits), and
read through `-borg-hosts` (two or more, so that one withholding is
covered; a host is trusted for nothing), checked against your own
header sources (which must serve full headers) and chain view (`-chain`).

**Who may send.** `-k borg:HALL:ORIGIN:beefcat/send/ops` takes a stream
from anyone who holds that permission in the organization, alongside
any keys pinned with `-k`. One who does not is refused
(`REFUSED-UNTRUSTED`, exit 4). An answer is reused for `-borg-fresh`, so
a permission revoked in borg is refused within that, also part way
through one long stream (`-lines`): a carrier checked after the answer
is that old asks again, and what was written before stays written. An
organization that is halted, or whose latest token has an unmined spend
(contested), lets no one send. When the
organization cannot be read, an allow from the last `-borg-stale`
stands (and beefcat says so); with none, there is no verdict (exit 1).

**Who may read.** `-to borg:HALL:ORIGIN:GROUP` seals to a group, named
by its id or its name (a name is refused when any of the organization's
groups cannot be read, since it might carry the name too); you need not
be in it. Before each send the
group's current receiving key is looked up on its organization's chain:

| Situation | Result |
| --- | --- |
| The current key, within the age limit | sealed to it |
| A key whose epoch began more than `-group-max-age` blocks below the tip, or past the organization's own limit | refused, nothing sent (exit 1) |
| An epoch lower than this home has seen of the group (kept in `groups.json` in the home) | refused, nothing sent (exit 1) |
| The lookup cannot be confirmed | stopped, nothing sent (exit 1); `-group-cached` seals to the key this home last confirmed for the group's highest epoch, still within the smaller of `-group-max-age` and the organization's own limit as that lookup read it. It takes the group by its id only |

A member opens with `-group borg:HALL:ORIGIN:GROUP` beside its own key
(the home's, or `-wallet`): beefcat hands each group wrap to the borg
client, which opens the epoch keys released to this member and gives
back the stream key only. A member removed from a group cannot open a
stream sealed after the epoch that removed them; streams they could
already open stay open to them. A group and named people can share one
stream, one wrap each, within the 16 readers. `-bound` takes no group.

### init

```text
beefcat init [-network main|test|regtest] [-headers S] [-chain S] [-settle S] [-rpc URL] [-devchain URL]
```

Creates the home (mode 0700) with a new identity key and an empty coin
pool, records the network and sources in `config.json`, and prints the
identity key and the fund address. A home that exists keeps its identity;
sources given on the command line are saved over the recorded ones.

The home is `~/.beefcat`, or `BEEFCAT_HOME`, or `-home DIR` on any
command. `identity.json` in it is the private key: whoever holds it can
send as you. Back it up, and keep it private.

### One host at a time

A home holds coin and the record of what it spent, so it is used from one
host at a time; two hosts would each spend what the other already spent.
`init`, `fund`, `sweep`, `withdraw` and sending take the home's lock (the
file `lock`), which excludes another such command on the same host. A lock
does not reach across hosts on a shared or synchronized file tree, so the
first command that takes it also writes the file `lease`, naming this
host, and the lease stays when the command ends. A command on another host
is refused (exit 1) with the name of the host that holds the lease.

To move a home to another host:

1. Stop every command that uses it on the old host.
2. Bring the files across (wait for the synchronized folder, or copy the
   whole directory).
3. Run the next command that takes the lock on the new host once with
   `-take-lease`, for example `beefcat fund -take-lease -n 0`. Later
   commands need no flag; `status` only reads and takes nothing.

A host with no lasting identity of its own, above all a container (a new
host name each time it is made), sets `-host-id ID` or `BEEFCAT_HOST_ID`
to a value that stays the same across restarts and differs between
instances. It is not kept in the home, which may move: a `host_id` written
into the home's `config.json` is ignored, not used. A lease taken under
a host id is that identity's alone, so the first run with a new or changed
host id takes the lease with `-take-lease`. Only the flag takes a lease;
there is no variable for it. `-host-id` on the command line overrides
`BEEFCAT_HOST_ID`.

`status`, `verify` and receiving (`-l`) take no lock, and refuse
`-take-lease` and `-host-id` (exit 2). A build for a system other than
Unix has no lease: its lock is a lock file only, and the commands that
take the home accept the two flags and ignore them there.

The lease is a record, not an arbiter: two hosts that start on a home with
no lease in the same moment can both succeed, and on a tree that is copied
rather than shared a host sees the other's lease only once it has been
copied. The rules are bcommon's
[`homelock`](https://github.com/lightwebinc/bcommon/blob/main/docs/configuration.md#home-lock-homelock).

| What you see | Exit | Fix |
| --- | --- | --- |
| `the home is in use by another beefcat command: DIR` | 1 | Another command on this host holds the home; wait for it |
| `homelock: the home DIR is leased to the host "NAME" ...` | 1 | The home is used from another host. If nothing there uses it any more, run one command with `-take-lease` |

### fund

```text
beefcat fund [-n N] [-max-age N] [-txid TXID | -beef FILE|- | -wallet URL -sats S] [-wait DURATION]
beefcat fund [-n N] -to KEY -wallet URL       postage made out to one reader
beefcat fund [-n N] -coinbase                 regtest only
```

Makes sure the home has postage for N carriers (default 64). It mints one
funding tree holding the outputs that are missing, broadcasts it, and
waits up to `-wait` (default 30 minutes) for the block that mines it. A
tree holds at most 1,023 outputs; a larger N is minted as several trees,
one block each.

`fund` is a top-up, so it is safe to run again. A run that timed out
waiting for a block left a record of the transaction it broadcast; the
next run asks the chain what became of it before minting anything.

The tree is paid from the home's coin pool. Fill the pool by paying the
fund address from your own wallet, then import that payment:

| Flag | Meaning |
| --- | --- |
| `-txid TXID` | import a mined payment, read from the chain view and checked against the header source |
| `-beef FILE` | import a mined payment as the BEEF your wallet hands over, binary or hex, with no lookup; `-` is standard input |
| `-wallet URL -sats S` | have a BRC-100 wallet pay S satoshis into the pool: its `createAction` pays the fund address (the wallet asks you to approve) and keeps its own change; beefcat imports the payment once mined, and when the wallet paid from change of its own not yet mined it reads the payment from the chain view after its block, asking a view that has not indexed the block yet again for up to five minutes. BSV Desktop: `json+http://127.0.0.1:3321`; a plain `http://` URL is the wallet wire. Loopback only |
| `-coinbase` | mine coinbase to the fund address on a local chain. Coinbase: only on a regtest chain you run, for development and tests. It needs the node's JSON-RPC (`-rpc URL`, here or recorded by `init`) and an `asset:URL` chain view; `init -devchain` records both |

`fund -n 0 -txid TXID` imports a payment and mints nothing.

`fund -to KEY -wallet URL -n N` makes postage out to one reader: each
tree's outputs are locked to a key only that reader can tie to you, one
random key id per tree, and count only toward `-bound` streams to it. Your
BRC-100 wallet pays for every such tree and keeps its own change: the
pool's coin is locked to the home's fund key, which plain streams show
beside your identity, so a tree paid from it would name you. The tree
carries one output more than it has carriers, the sweep reserve, which
pays for its sweep later, so `sweep` needs no pool coin for it either.
Sending to a thousand readers this way costs a thousand trees, and a first
contact waits a block for its tree. `status` shows which reader each tree
is made out to. A run that stops after the wallet broadcast a tree and
before its block leaves the tree in the home's record: the next `fund`
adopts it by its txid once it is mined, and the wallet pays nothing twice.
While it waits for a tree's block, `fund` says what it waits for (the
tree's txid) and, every minute, how long it has waited and how many blocks
have passed. A tree not mined within `-wait` ends the run with that said:
it may still be mined, or the network may have dropped it; the next `fund`
waits for it again.
The wallet's coins that paid for a tree can still be
followed on the chain, and the streams that draw on one tree can be tied
to each other by it, though not to you.

With `-max-age N` only postage mined within N blocks of the tip counts
toward `-n`, and what is missing is minted fresh. Older postage stays in
the home and is still spent by a send without `-max-age`. A tree is
mined in a block of its own, so N blocks hold at most N+1 trees: a `-n`
above 1,023 times N+1 is refused. Postage that ages out while a tree is
mined is minted again in the same run, up to the trees the window holds;
a run in which blocks pass faster than trees are mined stops there.

### status

Prints the home, network, identity key, fund address, sources, pool,
postage left, each funding tree, and totals sent. It reads only. With
`-age` it asks the header source for its tip and prints how many blocks
old each tree's postage is.

### sweep

```text
beefcat sweep [-tree TXID] -yes
```

Spends every funding output of the home's trees, or of one tree, in one
mined transaction per tree, and waits up to `-wait` (default 30 minutes)
for its block. This is how a sender retracts: once the sweep is mined, a
receiver that checks spends
(`-unspent`) refuses every carrier those outputs funded. Outputs not yet
used go with them, so the tree funds nothing more. The sweep's miner fee
comes from the pool. Without `-yes` it prints what it would do and spends
nothing.

A sweep not mined within `-wait` is waited for again by the next
`sweep -yes`. A sweep the network refuses, because a coin it spends is
spent by another transaction, never mines and retracts nothing: beefcat
says so in a banner and exits nonzero, and the next `sweep -yes` sweeps
the tree with a new transaction. When that coin is one of the tree's
outputs, which only the home's key can spend, another copy of the home
spent it: that spend retracts what it spends once it is mined, and no
sweep of the whole tree can mine beside it. The banner of a sweep an
earlier run broadcast also names its fee coin, which is not in the pool,
and `beefcat fund -n 0 -txid TXID` takes back that coin if nothing else
spent it.

A retraction reaches only receivers that look. A receiver that verified
the data before the sweep, or that does not use `-unspent`, still has it.

### withdraw

```text
beefcat withdraw [-sats N] [-messagebox URL] -yes TO
beefcat withdraw [-sats N] -wallet URL -yes
beefcat withdraw -redeliver TXID [-wallet URL | -messagebox URL]
```

Pays coin out of the home's pool. Without `-sats` it pays the pool's
largest coin whole, less the miner fee. The fee is the network rate on
the payment's size (100 satoshis per 1000 bytes: about 23 satoshis), and
change of 20 satoshis or more comes back to the pool.

With `-wallet URL` the payment goes back to a BRC-100 wallet (BSV
Desktop: `json+http://127.0.0.1:3321`): a BRC-29 payment to the wallet's
own identity key, handed to it at once by `internalizeAction`, with no
message box. Taking a payment in spends nothing, so the wallet does not
ask. Funding outputs already minted are
postage, not coin, and are not withdrawn. Without `-yes` it prints what it
would do and spends nothing. It waits up to `-wait` (default 30 minutes)
for the block that mines the payment.

A payment not mined by then is broadcast and can still mine. Its change
is held, not spendable, and the next `fund`, `sweep` or `withdraw` asks
the chain view about it and puts it in the pool once the payment has
mined.

A broadcast that gives an error, such as a timeout, may still have reached
the network, so the payment is waited for the same way and its coin is not
given back to the pool. Not mined within `-wait`, its change is held, the
withdraw exits nonzero, and its notice is marked unconfirmed: `-redeliver`
delivers it only once the chain view shows it mined. Still unmined 6 blocks
later, the next `fund`, `sweep`, `withdraw` or `-redeliver` sends it again,
once. Unless the network then refuses it as below, each run warns: the
coin stays out of the pool until you have made sure the payment will never
mine and take the coin back with `beefcat fund -n 0 -txid TXID`.

A payment the network refuses, because a coin it spends is spent by
another transaction, never mines and pays the recipient nothing. beefcat
says so in a banner and books none of its change. Found while `withdraw`
waits, the refusal also ends it with a nonzero exit status; found by a
later command, it is reported and that command goes on. A notice already
delivered for the payment names one that is void. The kept notice is
marked refused, and `-redeliver` refuses it in a banner rather than
deliver it.

| TO | Payment |
| --- | --- |
| an address | a plain payment to it |
| an identity key (66 hex characters), with `-messagebox URL` | a BRC-29 payment: locked to a key derived for this one payment, which only that identity's wallet can spend |
| `peerpay:KEY?url=URL` | the same, with the message box taken from the link |

A wallet cannot see a BRC-29 payment until it is told the derivation, so
beefcat hands the recipient a PeerPay notice: the payment with its proofs
and the derivation, encrypted to the recipient, put in its
`payment_inbox` at the message box server over an authenticated
connection (BRC-103). A wallet that speaks PeerPay lists it as an
incoming payment.

The notice is written to `payments/<txid>.json` in the home before the
payment is broadcast. If the message box does not take it, beefcat says so
loudly and exits nonzero; the payment is made and nothing is lost.
`-redeliver TXID` sends the kept notice again and spends nothing. A message
box that charges for delivery is refused, not paid.

## Sources

| Setting | Flag | Default on main and test | What it is |
| --- | --- | --- | --- |
| headers | `-headers` | one found on this host, else `woc:<network>` | the header sources every proof is checked against: see [Header sources](#header-sources) |
| chain | `-chain` | `woc:<network>` | the chain view, for importing a payment, waiting for a block, and `-unspent`: `woc:main`, `woc:test`, `asset:URL` (a node) |
| settle | `-settle` | `arcade:<network>` | where funding trees and sweeps are broadcast: `arcade:main`, `arcade:test`, `arcade:URL`, `arc:URL`, `rpc:URL` |

A sender's home records them at `init`; a flag overrides one for a run.
A receiver with no home uses the defaults for `-network` (default
`main`), or what its flags say. Network `regtest` has no defaults: name
every source, or use `init -devchain URL`.

### Header sources

A receiver's verdict rests on its header sources. beefcat keeps no chain of
its own and names no header software: a source is anything that speaks one
of these dialects.

| Specification | What it is | Work checked |
| --- | --- | --- |
| `woc:main`, `woc:test` | the public WhatsOnChain API | yes |
| `arcade:URL` | chaintracks v2 routes under `URL/chaintracks/v2` that answer bare values: a header daemon such as `bheaderd`, or an Arcade installation's header server | yes |
| `chaintracks:URL` | a chaintracks v2 service that answers in a status envelope | yes |
| `bhs:URL` | a block-headers-service (`/api/v1` is added to a URL with no path) | yes |
| `wallet:URL` | a BRC-100 wallet's HTTP interface: the headers the wallet follows | yes |
| a plain URL | routes that answer `/v1/root/<height>` and `/v1/tip`: an overlay bridge, or a header daemon's native routes | no: a root is taken at its word |

"Work checked" means each header comes back whole and beefcat hashes it and
holds it to its own target and, on mainnet, a floor. A header service that
keeps its own chain (linked, at the exact difficulty, the most work among
several sources, as `bheaderd` does) is the strongest source, and on the
same host it answers in a few milliseconds.

**Found on this host.** With no `-headers` and none recorded in the home,
beefcat looks for a header service before it falls back to WhatsOnChain:
the one the operator names in `OVERLAY_CHAIN_TRACKER_URL`, then
`127.0.0.1:8090`, each read as `arcade:URL`. Port 8090 is looked at only on
a system with `/proc/net/tcp` (Linux), and only when the program listening
on it runs as a system account (id 999 or below) or as you: any user can
bind that port, and a service found this way is trusted alone. Either one is
taken only if it passes the chain check below; one that does not is named
in a note and passed over. A service found this way is the only source, so
on testnet, where headers carry no floor of work, name your sources.
`beefcat init` records a header source only when one was given, so a home
with none goes on looking at each run.

**The chain check.** Before a source is used, it is asked for the root at
height 900,000, and on `-network main` or `test` must hold that network's
(the two differ there; the genesis root does not). On `regtest` it must not
hold either public network's block 1. A source that fails is not used: on
a network it does not follow, its answers would be read as forgeries.

**Several sources.** Repeat `-headers`, or separate sources with commas.
Then `-headers-agree N` of them must give the same answer (default 2; 1
when one source is given):

| The sources | Verdict |
| --- | --- |
| At least N hold the proof's root, none holds another | it passes |
| At least N hold another root, none holds the proof's | `REFUSED-BUMP` |
| Some hold the proof's root and some another, whatever N | no verdict, exit 1, each source's answer named |
| Fewer than N answer either way | no verdict, exit 1 |

A source that fails, or has not reached the block, counts as neither. So
with `-headers-agree 1`, one source holding the root and the rest down
passes. A source that lies can stop a verdict; it can make one only when
it is at least N sources, with no source that holds that block answering
otherwise. One source, or N of 1, is only as honest as that source.

`-max-age` and `-min-conf` are measured against each tip the sources give.
When the highest and lowest tips put the postage on both sides of your
limit, the sources disagree, and that is no verdict: a lagging source
cannot refuse postage, and one that misreports its tip cannot admit it
alone. `fund`, `sweep`, `withdraw`, `status -age` and a send's `-max-age`
use the first source.

**A source behind.** A proof naming a block above a source's tip gets no
verdict from it, never a refusal, however far above: from one source, a
block that does not exist and a source that is behind or stalled look the
same, and fresh postage must not be called forged. The data is not written
either way. `beefcat headers` shows each source's tip.

`beefcat headers` asks each source for its chain check and tip, and how
long each takes:

```console
$ beefcat headers -headers woc:main -headers arcade:http://127.0.0.1:8090
source   woc:main
  dialect  whatsonchain
  work     checked here
  chain    main (named by the source)
  tip      980261 (in 311ms)

source   arcade:http://127.0.0.1:8090
  dialect  arcade
  work     checked here
  chain    main (checked in 1ms)
  tip      980261 (in 0s)

agree    2 of 2
```

It exits 1 when any source cannot be used.

### What talks to the network

| Command | Reaches |
| --- | --- |
| send | the far end only |
| send with `-max-age` | also the header source, once, for its tip |
| receive, `verify` | the far end; each header source, once for its chain check and at most once per carrier; with none named, a header service on this host first |
| receive with `-max-age` or `-min-conf` | also the header source's tip, once per stream |
| receive with `-unspent` | also the chain view, once per carrier |
| send with `-to borg:...` | also the hall's borg hosts, the header sources and the chain view, once per group per send |
| receive with `-k borg:...` or `-group` | also the hall's borg hosts, the header sources and the chain view: once per sender within `-borg-fresh`, and per sealed stream for a group |
| `fund`, `sweep`, `withdraw` | the header source, the chain view and the settlement leg |
| `withdraw` to an identity key | also the recipient's message box server |
| `init`, `status` | nothing |
| `status -age` | the header source, once, for its tip |

## Costs

The sender pays miner fees for postage, once, and nothing per byte sent.
The receiver pays nothing. No payment moves between the two.

Postage bounds what it costs to set a sender up, not what a message or a
receiver costs. beefcat itself spends one funding output per carrier and
never one twice, so the table below is what its own sends consume. A
carrier is never mined, though, so the chain keeps no record of an output
having been used: one stream can be sent to any number of receivers for
the postage of one, and a receiver sees an output that already backed
another stream only in its own record (`-seen`).

A receiver that limits the age of postage (`-max-age`) changes this for
its senders: postage older than the limit is worth nothing there, so a
sender who keeps sending pays for a fresh tree every window. At a limit
of 144 blocks, a day, the table below is a daily cost.

A funding tree is one mined transaction of about 190 bytes plus 58 bytes
per output. Each output holds one satoshi. At the network's rate of 100
satoshis per 1,000 bytes, rounded up, with a 20 satoshi minimum, plus the
satoshi each output holds:

| Outputs | Data at 4 MiB a carrier | Transaction | Cost |
| --- | --- | --- | --- |
| 1 | 4 MiB | 249 bytes | 26 satoshis |
| 32 | 128 MiB | 2,047 bytes | 237 satoshis |
| 64 | 256 MiB | 3,904 bytes | 455 satoshis |
| 256 | 1 GiB | 15,042 bytes | 1,761 satoshis |
| 1,023 | 4 GiB | 59,528 bytes | 6,976 satoshis |

The 32-output and 64-output trees were measured on mainnet (the first
in [walkthrough.md](walkthrough.md), December 2026; the second in
November 2026), the two largest on a local chain at that rate; the one-output tree is that rate applied to its
size, 25 satoshis of fee.
Cost is per carrier, not per
byte: a thousand one-line messages cost as much postage as 4 GiB.

## Limits

| Limit | Value |
| --- | --- |
| Data in one carrier | 0 to 4 MiB (4,194,304 bytes) |
| One frame | 4,259,840 bytes |
| Outputs in one funding tree | 1,023 |
| A stream | any length; 2^64 carriers |
| Connections per listener | one at a time; it exits once a stream verified or data was written, or after the first connection with `-once` |

Each carrier carries the funding tree it spends from, so the bytes on the
wire are the data plus, per carrier, the tree's size and about 430 bytes.
From a 256-output tree that is 0.4 % over the data at 4 MiB a carrier,
and 1.4 % from a 1,023-output tree. For short messages, fund a small tree:
a one-line message from a 1-output tree is about 700 bytes on the wire,
and about 60,000 from a 1,023-output tree.

## Speed

Carriers are signed and verified on several cores at once, one per core
and at most 16, each holding one carrier in memory. Measured with 1 GiB
of random data on a local chain:

| Run | Time | Rate |
| --- | --- | --- |
| Send to a file, 32-thread workstation | 0.9 s | about 1.2 GB/s |
| Verify a file, same machine | 1.0 s | about 1.1 GB/s |
| Verify the same file with `-seen FILE` on NVMe | 7 % longer | 256 records, made durable in groups |
| Send over a 10 GbE link to a 16-thread host, verified there | 1.4 s | about 750 MB/s |

The work is hashing, so a CPU without SHA extensions is several times
slower per core. A receiver's first proof costs one request to its header
source: about 0.3 s against a public service, which is most of the time a
small transfer takes. A header service of your own removes it.

The connection is plain TCP. Unless a stream is sealed (`-to`), its data
is signed, not encrypted, and anyone on the path can read it. Nobody on
the path can change it unnoticed. A listener refuses a live stream sent
again; a receiver that takes recordings (`beefcat verify`, `-recorded`)
and does not use `-seen` and `-max-age` can be handed an older stream
from the same sender:
see [verification.md](verification.md#what-spv-cannot-tell-you).
