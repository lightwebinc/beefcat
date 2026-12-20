#!/usr/bin/env python3
"""Decode a beefcat capture (stream format 2) into packets and named byte fields.

    decode.py CAPTURE.pcap OUT.json       the packets, every field, the facts (JSON)
    decode.py CAPTURE.pcap --md           the tables of docs/capture.md (Markdown)

It needs only Python 3. It walks the listener's greeting and the sender's
stream by the formats in docs/frozen.md, stops if a byte is unaccounted for,
and checks what a receiver checks of the bytes alone: the carrier hashes to
the id its envelope names, and it spends the funding transaction carried
with it.
"""
import hashlib
import json
import struct
import sys

ROLES = {'wire': 'Delivery', 'proof': 'Proof', 'chain': 'Mined', 'carrier': 'Carrier',
         'party': 'Keys and signatures', 'data': 'Data'}


def packets_of(path):
    d = open(path, 'rb').read()
    magic, _, _, _, _, _, link = struct.unpack('<IHHiIII', d[:24])
    assert magic == 0xa1b2c3d4 and link == 1, 'a little-endian Ethernet pcap'
    off, pk = 24, []
    while off < len(d):
        ts, us, cap, _ = struct.unpack('<IIII', d[off:off + 16])
        off += 16
        pk.append((ts + us / 1e6, d[off:off + cap]))
        off += cap
    t0 = pk[0][0]
    packets, streams, port, isn = [], {True: b'', False: b''}, None, {}
    for t, p in pk:
        ihl = (p[14] & 15) * 4
        tcp = 14 + ihl
        sp, dp, seq, _ = struct.unpack('>HHII', p[tcp:tcp + 12])
        doff = (p[tcp + 12] >> 4) * 4
        fl = p[tcp + 13]
        tot = struct.unpack('>H', p[16:18])[0]
        pay = p[tcp + doff:14 + tot]
        if port is None:
            port = dp
        to_rx = dp == port
        isn.setdefault(to_rx, seq)
        flags = ' '.join(n for b, n in ((2, 'SYN'), (1, 'FIN'), (8, 'PSH'), (16, 'ACK')) if fl & b)
        packets.append(dict(t=round((t - t0) * 1000, 3), toRx=to_rx, flags=flags, len=len(pay)))
        streams[to_rx] += pay
    return packets, streams, port


class Walk:
    """A cursor over one direction's bytes, recording a field per step."""

    def __init__(self, buf, who):
        self.c, self.pos, self.who, self.fields, self.sec = buf, 0, who, [], ''

    def f(self, n, cat, name, note='', val=None):
        b = self.c[self.pos:self.pos + n]
        assert len(b) == n, (name, self.pos, n)
        self.fields.append(dict(who=self.who, s=self.pos, e=self.pos + n, cat=cat, name=name, note=note,
                                val='' if val is None else val, sec=self.sec))
        self.pos += n
        return b

    def set(self, val):
        self.fields[-1]['val'] = val

    def varint(self, cat, name, note=''):
        p = self.c[self.pos]
        n = {0xfd: 3, 0xfe: 5, 0xff: 9}.get(p, 1)
        v = p if n == 1 else int.from_bytes(self.c[self.pos + 1:self.pos + n], 'little')
        self.f(n, cat, name, note, str(v))
        return v

    def fold(self, start, cat, name, note, val):
        self.fields.append(dict(who=self.who, s=start, e=self.pos, cat=cat, name=name, note=note, val=val,
                                sec=self.sec, fold=True))


def rev(b):
    return b[::-1].hex()


def greeting(g):
    g.sec = 'The greeting (listener to sender)'
    g.f(8, 'wire', 'Magic', 'The listener speaks first.', '"BCATHELO"')
    g.set('"' + g.c[0:8].decode() + '"')
    v = g.f(1, 'wire', 'Version', '', None)[0]
    g.set(str(v))
    fl = g.f(1, 'wire', 'Flags', 'Bit 0: takes only sealed streams. Bit 1: signed.')[0]
    g.set(f'0x{fl:02x}' + (' (signed)' if fl & 2 else '') + (' (sealed only)' if fl & 1 else ''))
    ch = g.f(32, 'wire', 'Challenge', 'Random for this connection. The sender writes it into every carrier, so the stream answers this connection and no other.')
    g.set(ch.hex())
    age = int.from_bytes(g.f(4, 'wire', 'Oldest postage taken', 'In blocks; 0 for no limit.'), 'big')
    g.set(str(age))
    facts = dict(challenge=ch.hex(), signed=bool(fl & 2))
    if fl & 2:
        idk = g.f(33, 'party', 'Listener\'s identity key', 'Who is listening. A sender that named this key refuses a greeting signed by any other, or not signed.')
        g.set(idk.hex())
        ot = g.f(33, 'party', 'Listener\'s one-time key', 'Made for this connection and forgotten when it ends. The stream key is wrapped to it, so a recording does not open later, not even with the identity key.')
        g.set(ot.hex())
        sl = g.f(1, 'party', 'Signature length', '')[0]
        g.set(str(sl))
        g.f(sl, 'party', 'Greeting signature (DER)', 'By the identity key, over SHA-256 of every byte before the length: a relay that changes the challenge or the one-time key is caught.', f'{sl} bytes')
        facts.update(listener=idk.hex(), oneTime=ot.hex())
    facts['greeting'] = g.pos
    verdict = g.c[g.pos:]
    g.sec = 'The verdict (listener to sender)'
    g.f(len(verdict), 'wire', 'Verdict line', 'One line after the stream has been read to its end; the listener then closes.', verdict.decode().strip())
    return facts


def stream(c):
    w = Walk(c, 'sender')
    w.sec = 'Stream'
    w.f(8, 'wire', 'Preamble', 'Opens every stream: the letters BEEFCAT and the format version.', 'BEEFCAT + 0x02')
    flen = int.from_bytes(w.f(4, 'wire', 'Frame length', 'Big-endian byte count of the one frame that follows. One frame is one carrier.'), 'big')
    w.set(f'{flen:,} bytes')
    frame_end = w.pos + flen

    w.sec = 'Atomic BEEF envelope'
    w.f(4, 'proof', 'Atomic BEEF marker', 'BRC-95: this envelope proves exactly one subject transaction.', '0x01010101')
    subject = w.f(32, 'proof', 'Subject txid', 'The carrier this envelope is about. A receiver refuses the frame if these are not the bytes of that transaction.')
    w.set(rev(subject))
    w.f(4, 'proof', 'BEEF version', 'BRC-96, BEEF V2.', '0xEFBE0002')

    w.sec = 'Merkle path (BUMP)'
    w.varint('proof', 'Path count', 'One Merkle path: the funding transaction\'s.')
    height = w.varint('proof', 'Block height', 'The block the funding transaction was mined in. The receiver asks its own header sources for this block\'s Merkle root.')
    th = w.f(1, 'proof', 'Tree height', 'Levels from the transaction up to the root.')[0]
    w.set(str(th))
    for lvl in range(th):
        n = w.varint('proof', f'Level {lvl}: leaf count')
        for _ in range(n):
            w.varint('proof', f'Level {lvl}: offset', 'Position of this hash in its level of the block\'s Merkle tree.')
            fl = w.f(1, 'proof', f'Level {lvl}: flags', '0 = a sibling hash follows, 1 = duplicate the working hash, 2 = this is the transaction\'s own id.')[0]
            w.set(str(fl))
            if fl & 1 == 0:
                h = w.f(32, 'proof', f'Level {lvl}: hash', 'The funding transaction\'s id.' if fl == 2 else 'A sibling hash. Hashed with the working hash to climb one level.')
                w.set(rev(h))

    w.sec = 'Transactions'
    ntx = w.varint('proof', 'Transaction count', 'Two: the mined funding transaction, then the carrier that spends it.')
    spent = peek_spent(c, w.pos)
    ids, facts = {}, {}
    for i in range(ntx):
        kind = 'funding' if i == 0 else 'carrier'
        w.sec = 'Funding transaction (mined)' if i == 0 else 'Carrier (never mined)'
        fmt = w.f(1, 'proof', 'Entry format', '1 = a raw transaction with a Merkle path.' if i == 0 else '0 = a raw transaction with no proof of its own. A carrier never has one.')[0]
        w.set(str(fmt))
        if fmt == 1:
            w.varint('proof', 'Path index', 'Which Merkle path above proves this transaction.')
        ids[kind] = tx(w, kind, spent, facts)
    assert w.pos == frame_end == len(c), (w.pos, frame_end, len(c))
    assert ids['carrier'] == subject, 'the carrier does not hash to the subject txid'
    spends = next(x['val'] for x in w.fields if x['sec'] == 'Carrier (never mined)' and x['name'] == 'Input: previous txid')
    assert spends == rev(ids['funding']), 'the carrier does not spend the funding transaction in the envelope'
    facts.update(bytes=len(c), frame=flen, height=height, spent=spent, funding=rev(ids['funding']), carrier=rev(ids['carrier']))
    return w, facts


def peek_spent(c, p):
    """Which funding output the carrier spends: walk the first transaction, then read the carrier's input."""
    fmt = c[p]
    p += 1
    if fmt == 1:
        p += 1
    p += 4
    nin = c[p]
    p += 1
    for _ in range(nin):
        p += 36
        sl = c[p]
        p += 1 + sl + 4
    nout = c[p]
    p += 1
    for _ in range(nout):
        p += 8
        sl = c[p]
        p += 1 + sl
    p += 4
    p += 1 + 4 + 1 + 32  # entry format, version, input count, prev txid
    return int.from_bytes(c[p:p + 4], 'little')


def tx(w, kind, spent, facts):
    c, start = w.c, w.pos
    chain = kind == 'funding'
    cat = 'chain' if chain else 'carrier'
    w.f(4, cat, 'Version', '', '1')
    nin = w.varint(cat, 'Input count')
    for _ in range(nin):
        ptx = w.f(32, cat if chain else 'proof', 'Input: previous txid',
                  'The coin that paid for the funding tree.' if chain else 'The funding transaction. This is the link SPV follows: the carrier is never mined, but it spends an output of a transaction that was.')
        w.set(rev(ptx))
        v = int.from_bytes(w.f(4, cat if chain else 'proof', 'Input: output index',
                               '' if chain else 'Which funding output this carrier spends. One output pays for one carrier.'), 'little')
        w.set(str(v))
        sl = w.varint('party', 'Unlocking script length')
        if chain:
            w.f(sl, 'party', 'Unlocking script', 'Signature and public key that spent the payment into this tree.', f'{sl} bytes')
        else:
            push = w.f(1, 'party', 'Push opcode', 'One push, and nothing else: a receiver refuses any other unlocking script, so nobody can rewrite the carrier under another id.')[0]
            w.set(f'push {push} bytes')
            w.f(push - 1, 'party', 'Input signature (DER)', 'The sender\'s ECDSA signature over the whole carrier, including its data. It satisfies the funding output\'s lock.', f'{push - 1} bytes')
            w.f(1, 'party', 'Sighash type', 'SIGHASH_ALL | FORKID: the signature covers every input and output.', '0x41')
        s = int.from_bytes(w.f(4, cat, 'Input: sequence', 'Final.' if chain else 'Zero, not final. With the lock time below, this keeps the carrier out of every block.'), 'little')
        w.set(f'0x{s:08x}')
    nout = w.varint(cat, 'Output count', f'{"" if not chain else "Funding outputs and one change output."}' if chain else 'One output: the record.')
    if chain:
        w.fields[-1]['note'] = f'{nout - 1} funding outputs and one change output.'
        first = w.pos
        for i in range(nout):
            p = w.pos + 8
            sl = c[p]
            assert sl < 0xfd
            if i == spent:
                if w.pos > first:
                    w.fold(first, 'chain', f'Funding outputs 0 to {i - 1}', 'Each is one satoshi locked to the sender\'s key with the tag "beefcat fund". Each pays for one carrier.', f'{i} outputs, {w.pos - first:,} bytes')
                w.f(8, 'chain', f'Funding output {i}: value', 'One satoshi. This is the output the carrier spends.', '1 satoshi')
                w.varint('chain', f'Funding output {i}: script length')
                w.f(1, 'party', 'Push opcode', '', 'push 33 bytes')
                k = w.f(33, 'party', 'Sender\'s derived key', 'The key the sender\'s identity key derives. The carrier is locked by the same key, which is how a receiver ties both to one sender.')
                w.set(k.hex())
                w.f(1, 'chain', 'OP_CHECKSIG', 'Spendable by one signature from that key.', '0xac')
                tl = w.f(1, 'chain', 'Push opcode')[0]
                w.set(f'push {tl} bytes')
                tag = w.f(tl, 'chain', 'Funding tag', 'Marks the output as postage.')
                w.set('"' + tag.decode() + '"')
                w.f(1, 'chain', 'OP_DROP', '', '0x75')
                first = w.pos
            else:
                w.pos += 8 + 1 + sl
        if w.pos > first:
            w.fold(first, 'chain', f'Funding outputs {spent + 1} to {nout - 2}, and change', 'The rest of the postage, unspent, and the change returned to the sender\'s pool.', f'{nout - 1 - spent} outputs, {w.pos - first:,} bytes')
    else:
        v = int.from_bytes(w.f(8, cat, 'Output value', 'The funding output\'s satoshi, carried forward. The carrier pays no fee, because it is never mined.'), 'little')
        w.set(f'{v} satoshi')
        w.varint(cat, 'Locking script length')
        w.f(1, 'party', 'Push opcode', '', 'push 33 bytes')
        k = w.f(33, 'party', 'Sender\'s derived key', 'Derived from the identity key named in the payload. A receiver recomputes it from that identity and refuses a mismatch.')
        w.set(k.hex())
        w.f(1, cat, 'OP_CHECKSIG', '', '0xac')
        op = c[w.pos]
        if op == 0x4c:
            w.f(1, cat, 'OP_PUSHDATA1')
            plen = w.f(1, cat, 'Payload length')[0]
        elif op == 0x4d:
            w.f(1, cat, 'OP_PUSHDATA2')
            plen = int.from_bytes(w.f(2, cat, 'Payload length'), 'little')
        elif op == 0x4e:
            w.f(1, cat, 'OP_PUSHDATA4')
            plen = int.from_bytes(w.f(4, cat, 'Payload length'), 'little')
        else:
            plen = w.f(1, cat, 'Push opcode')[0]
        w.set(f'{plen} bytes')
        pend = w.pos + plen
        payload(w, pend, facts)
        w.sec = 'Carrier (never mined), after the payload'
        sp = w.f(1, 'party', 'Push opcode')[0]
        w.set(f'push {sp} bytes')
        w.f(sp, 'party', 'Field signature (DER)', 'The sender\'s signature over SHA-256 of the payload: the data is the key holder\'s, whatever happens to the spend.', f'{sp} bytes')
        w.f(1, cat, 'OP_2DROP', '', '0x6d')
    lt = int.from_bytes(w.f(4, cat, 'Lock time', 'None.' if chain else '1 January 2100. No node may mine this before then: a consensus rule, not a policy.'), 'little')
    w.set(f'{lt:,}' + (' (2100-01-01 UTC)' if lt == 4102444800 else ''))
    raw = c[start:w.pos]
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


def payload(w, pend, facts):
    w.sec = 'Signed payload: the header'
    w.f(4, 'carrier', 'Magic', 'Marks a beefcat record.', '"BCAT"')
    v = w.f(1, 'carrier', 'Version')[0]
    w.set(str(v))
    fl = w.f(1, 'carrier', 'Flags', 'Bit 0: the last carrier of the stream (the end is signed, so a stream cut short is refused). Bit 1: sealed. Bit 2: bound.')[0]
    w.set(f'0x{fl:02x}' + ''.join(s for b, s in ((1, ' last'), (2, ' sealed'), (4, ' bound')) if fl & b))
    sid = w.f(16, 'carrier', 'Stream id', 'Random per stream. Carriers of another stream cannot be spliced in.')
    w.set(sid.hex())
    sq = int.from_bytes(w.f(8, 'carrier', 'Sequence', 'Position in the stream, from 0. Order is signed.'), 'big')
    w.set(str(sq))
    idk = w.f(33, 'party', 'Sender\'s identity key', 'Who claims to have sent this. The receiver pins this key with -k.')
    w.set(idk.hex())
    ch = w.f(32, 'carrier', 'Challenge', 'The one the listener\'s greeting carried: the stream answers that connection only, so a recording sent again is refused.')
    w.set(ch.hex())
    facts.update(stream=sid.hex(), sender=idk.hex(), payloadChallenge=ch.hex(), sealed=bool(fl & 2))
    if not fl & 2:
        w.sec = 'Signed payload: the data'
        data = w.f(pend - w.pos, 'data', 'Data', 'The sender\'s bytes, exactly as given. Written out only after every check has passed.')
        w.set(data.decode('utf-8', 'replace'))
        facts['data'] = len(data)
        return
    w.sec = 'Signed payload: the seal block'
    w.f(4, 'party', 'Salt', 'BRC-369: with the sequence, the IV of each carrier\'s ciphertext.')
    w.set(w.c[w.pos - 4:w.pos].hex())
    cm = w.f(32, 'party', 'Commitment', 'To the stream key: a key that opens a wrap is checked against it before any data is decrypted.')
    w.set(cm.hex())
    sf = w.f(1, 'party', 'Seal flags', 'Bit 0: the sender\'s one-time key follows.')[0]
    w.set(f'0x{sf:02x}')
    if sf & 1:
        ot = w.f(33, 'party', 'Sender\'s one-time key', 'Made for this stream and forgotten when it ends. With the listener\'s one-time key from the greeting it wraps the stream key: nothing kept by either side opens that wrap later.')
        w.set(ot.hex())
        facts['senderOneTime'] = ot.hex()
    n = w.f(1, 'party', 'Reader count', 'How many wraps follow. No reader is named: each reader tries its own key.')[0]
    w.set(str(n))
    for i in range(n):
        w.f(80, 'party', f'Wrap {i}', 'The stream key, encrypted to one reader: here to the listener\'s one-time key (BRC-2\'s symmetric form, 32-byte IV, 32-byte key, 16-byte tag).' if sf & 1 and n == 1 else 'The stream key, encrypted to one reader.', '80 bytes')
    w.sec = 'Signed payload: the data'
    ct = w.f(pend - w.pos, 'data', 'Sealed data', 'AES-256-GCM ciphertext of the sender\'s bytes, then its 16-byte tag. Anyone checks the signature, order and postage over it; only the reader opens it.', None)
    w.set(f'{len(ct) - 16} bytes of ciphertext and a 16-byte tag')
    facts['data'] = len(ct) - 16


def md(packets, gfields, sfields, facts):
    out = []
    p = out.append
    p('| ms | Direction | Flags | Payload |')
    p('| --- | --- | --- | --- |')
    for k in packets:
        d = 'sender → listener' if k['toRx'] else 'listener → sender'
        p(f"| {k['t']:.2f} | {d} | {k['flags']} | {k['len']:,} bytes |" if k['len'] else f"| {k['t']:.2f} | {d} | {k['flags']} |  |")
    p('')
    tot = {}
    for x in sfields:
        tot[x['cat']] = tot.get(x['cat'], 0) + x['e'] - x['s']
    p('| Role | Bytes |')
    p('| --- | --- |')
    for k in ('wire', 'proof', 'chain', 'carrier', 'party', 'data'):
        p(f'| {ROLES[k]} | {tot.get(k, 0):,} |')
    p('')
    for title, fields in (('greeting', gfields), ('stream', sfields)):
        sec = None
        for x in fields:
            if x['sec'] != sec:
                sec = x['sec']
                p('')
                p(f'### {sec}')
                p('')
                p('| Offset | Bytes | Role | Field | Value | Meaning |')
                p('| --- | --- | --- | --- | --- | --- |')
            val = str(x['val'])
            if len(val) > 44 and ' ' not in val:
                val = val[:20] + '…' + val[-20:]
            val = val.replace('|', '\\|')
            note = x['note'].replace('|', '\\|')
            p(f"| {x['s']:,} | {x['e'] - x['s']:,} | {ROLES[x['cat']]} | {x['name']} | `{val}` | {note} |" if val else
              f"| {x['s']:,} | {x['e'] - x['s']:,} | {ROLES[x['cat']]} | {x['name']} |  | {note} |")
    return '\n'.join(out)


def main():
    packets, streams, port = packets_of(sys.argv[1])
    g = Walk(streams[False], 'listener')
    gfacts = greeting(g)
    w, facts = stream(streams[True])
    facts.update(gfacts)
    assert facts['payloadChallenge'] == facts['challenge'], 'the stream answers another challenge than the greeting sent'
    if sys.argv[2] == '--md':
        print(md(packets, g.fields, w.fields, facts))
        return
    json.dump(dict(packets=packets, port=port, fields=g.fields + w.fields, facts=facts), open(sys.argv[2], 'w'), indent=1)
    print(len(g.fields) + len(w.fields), 'fields;', len(packets), 'packets; funding', facts['funding'], 'carrier', facts['carrier'], 'spends output', facts['spent'])


if __name__ == '__main__':
    main()
