"""Live, isolated TRUC regtest. Run with Bitcoin Core 28.1+ on PATH or VALUN_BITCOIND_BIN.

On Windows also try the Wave 4 Ubuntu installation. Only the negative probes
assemble transactions below the public builders' policy checks.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from valun_core import taproot as btc
from valun_core import taproot_adaptor as a

WSL = ["wsl", "-d", "Ubuntu", "-e"]
WSL_BITCOIND = "/home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind"
WSL_TMP = Path(r"\\wsl.localhost\Ubuntu\tmp")
X, Y, Z, FEE = (a._be(i) for i in (11, 12, 13, 14))
FEE_KEY = btc.bip340_pubkey(FEE)
T_SECRET = 6
POINT = a.encode_point(a._mul(T_SECRET))


def _installation():
    candidates = [([], os.getenv("VALUN_BITCOIND_BIN")), ([], shutil.which("bitcoind"))]
    if os.name == "nt" and shutil.which("wsl"):
        candidates.append((WSL, WSL_BITCOIND))
    for prefix, binary in candidates:
        if not binary:
            continue
        try:
            banner = subprocess.check_output([*prefix, binary, "--version"], timeout=15,
                                             stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        version = re.search(rb"Bitcoin Core version v(\d+)\.(\d+)", banner)
        if version and tuple(map(int, version.groups())) >= (28, 1):
            if prefix:
                cli = str(PurePosixPath(binary).with_name("bitcoin-cli"))
            else:
                sibling = Path(binary).with_name("bitcoin-cli" + Path(binary).suffix)
                cli = str(sibling) if sibling.is_file() else shutil.which("bitcoin-cli")
                assert cli, "bitcoin-cli required alongside bitcoind or on PATH"
            return prefix, binary, cli, int(version[1])
    pytest.skip("bitcoind v28.1+ not available")


def _free_port(prefix):
    if prefix:
        # Reserve the address in the daemon's network namespace.
        probe = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
        return int(subprocess.check_output([*prefix, "python3", "-c", probe], timeout=10))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Regtest:
    def __init__(self, cli):
        self.cli = cli

    def rpc(self, method, *args):
        # Use the datadir's cookie and stdin to avoid quoting JSON across WSL.
        payload = "".join((arg if isinstance(arg, str) else json.dumps(arg)) + "\n" for arg in args)
        opts = ["-rpcwait", "-rpcwaittimeout=20"] if method == "getblockchaininfo" else []
        result = subprocess.run([*self.cli, *opts, "-stdin", method], input=payload.encode(),
                                capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError(f"{method}: {result.stderr.decode(errors='replace')}")
        raw = result.stdout.decode().strip()
        if raw.startswith(("{", "[")) or method == "getblockcount":
            return json.loads(raw)
        return raw

    def mine(self, count=1):
        return self.rpc("generatetoaddress", count, self.address)[-1]

    def fund(self, key, sats, *, confirm=True):
        descriptor = self.rpc("getdescriptorinfo", f"rawtr({key.hex()})")["descriptor"]
        address, = self.rpc("deriveaddresses", descriptor)
        assert address.startswith("bcrt1p")
        txid = self.rpc("sendtoaddress", address, f"{sats / 100_000_000:.8f}")
        tx = self.rpc("getrawtransaction", txid, True)
        script = btc.p2tr_scriptpubkey(key).hex()
        output, = [o for o in tx["vout"] if o["scriptPubKey"]["hex"] == script]
        assert round(output["value"] * 100_000_000) == sats
        index = output["n"]
        if confirm:
            self.mine()
        confs = self.rpc("gettxout", txid, index)["confirmations"]
        assert confs == int(confirm)
        return a.FeeUTXO(bytes.fromhex(txid)[::-1] + a._le(index), sats, key, confs, True, tx["version"])

    def vault(self):
        template = a.TaprootVault(*(btc.bip340_pubkey(k) for k in (X, Y, Z)), bytes(36), 100_000)
        coin = self.fund(template.script_pubkey[2:], template.principal_sats)
        vault = replace(template, outpoint=coin.outpoint)
        msg = vault.claim_sighash()
        pre = a.btc_pre_sign(X, msg, POINT)
        witness = a.btc_complete(vault.x, msg, POINT, pre, T_SECRET)
        assert len(witness) == 65 and witness[-1] == 0x83
        return vault, self.rpc("getblockcount"), pre, witness

    def check(self, spend, reject=None):
        result, = self.rpc("testmempoolaccept", [spend.wire.hex()])
        if reject:
            reason = result.get("reject-reason", "") + " " + result.get("reject-details", "")
            assert result["allowed"] is False and reject in reason, result
        else:
            assert result["allowed"] is True and result["vsize"] == spend.vbytes, result
            assert round(result["fees"]["base"] * 100_000_000) == spend.fee_sats

    def send(self, spend):
        self.check(spend)
        txid = self.rpc("sendrawtransaction", spend.wire.hex())
        entry = self.rpc("getmempoolentry", txid)
        assert (entry["weight"], entry["vsize"]) == (spend.weight_wu, spend.vbytes)
        return txid

    def confirmed(self, txid):
        block = self.mine()
        tx = self.rpc("getrawtransaction", *a.fetch_confirmed_tx_rpc_params(txid, block))
        assert tx["blockhash"] == block and tx["confirmations"] == 1 and tx["version"] == 3
        return tx


def _wsl_node_pids(datadir):
    ps = subprocess.run([*WSL, "pgrep", "-ax", "bitcoind"], capture_output=True,
                        text=True, timeout=10)
    assert ps.returncode in (0, 1), ps.stderr
    return [line.split()[0] for line in ps.stdout.splitlines() if f"-datadir={datadir}" in line.split()]


def _wait_for_exit(proc, prefix, datadir):
    # The Windows process handle belongs to wsl.exe. Only signal Linux
    # processes with this test's unique datadir if graceful shutdown fails.
    for timeout, sig in ((30, "-TERM"), (10, "-KILL")):
        try:
            proc.wait(timeout=timeout)
            break
        except subprocess.TimeoutExpired:
            if prefix:
                for pid in _wsl_node_pids(datadir):
                    subprocess.run([*prefix, "kill", sig, pid], check=True, timeout=5)
            elif sig == "-TERM":
                proc.terminate()
            else:
                proc.kill()
    proc.wait(timeout=10)
    if prefix:
        assert not _wsl_node_pids(datadir)
    assert proc.returncode == 0


@pytest.fixture(scope="module")
def node():
    prefix, binary, cli, major = _installation()
    port = _free_port(prefix)
    with tempfile.TemporaryDirectory(prefix="valun-truc-", dir=WSL_TMP if prefix else None) as tmp:
        datadir = "/tmp/" + Path(tmp).name if prefix else tmp
        common = ["-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        rpc = Regtest([*prefix, cli, *common, "-rpcconnect=127.0.0.1"])
        flags = ["-listen=0", "-connect=0", "-dnsseed=0", "-discover=0", "-natpmp=0",
                 "-networkactive=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
                 "-txindex=0", "-fallbackfee=0.0001", "-printtoconsole=0"]
        if major == 28:
            flags.append("-upnp=0")
        else:  # UPnP removed in 29. Pin the 28.1 incremental relay policy.
            flags.append("-incrementalrelayfee=0.00001")
        proc = subprocess.Popen([*prefix, binary, *common, *flags], stdout=subprocess.DEVNULL)
        try:
            assert rpc.rpc("getblockchaininfo")["chain"] == "regtest"
            rpc.rpc("setnetworkactive", False)
            net = rpc.rpc("getnetworkinfo")
            assert net["networkactive"] is False and net["connections"] == 0
            assert net["version"] >= 280100
            assert rpc.rpc("getmempoolinfo")["incrementalrelayfee"] == 0.00001
            assert "txindex" not in rpc.rpc("getindexinfo")
            rpc.rpc("createwallet", "valun_truc")
            rpc.address = rpc.rpc("getnewaddress", "miner", "bech32m")
            rpc.mine(110)
            yield rpc
        finally:
            try:
                if proc.poll() is None:
                    rpc.rpc("stop")
            finally:
                _wait_for_exit(proc, prefix, datadir)
    assert not Path(tmp).exists()


def _claim(node, vault, height, witness, coin, rate, previous=0):
    tip = node.rpc("getblockcount")
    watcher = a.FeeEscalationWatcher(True, tip, rate, previous_fee_sats=previous)
    return a.build_claim(vault, witness, Y, coin, FEE, rate_sat_vb=rate, btc_height=tip,
                         funding_height=height, safety_margin=6, max_fee_sats=66_000,
                         min_net_sats=34_000, watcher=watcher, network="regtest",
                         allow_below_equilibrium_floor=True)


def _input(coin):
    return a._Input(coin.outpoint, coin.amount_sats, btc.p2tr_scriptpubkey(coin.output_key))


def _probe_claim(vault, witness, coin, change, *, swap=False):
    """Sign Y and the sponsor over deliberate policy violations, retaining X verbatim."""
    inputs = (vault.coin, _input(coin))
    if swap:
        inputs = inputs[::-1]
    outputs = (vault.payout, a._le(change, 8) + a._compact(btc.p2tr_scriptpubkey(coin.output_key)))
    y = btc.bip340_sign(Y, a._sighash(inputs, outputs, int(swap), vault.claim_script))
    fee = btc.bip340_sign(FEE, a._sighash(inputs, outputs, int(not swap)))
    stacks = ((y, witness, vault.claim_script, vault.claim_control), (fee,))
    return a._serialize(inputs, outputs, stacks[::-1] if swap else stacks, coin.amount_sats - change)


def test_live_rbf_and_block_extraction(node):
    small = node.fund(FEE_KEY, 20_000)
    large = node.fund(FEE_KEY, 100_000)
    vault, height, pre, witness = node.vault()
    node.check(_probe_claim(vault, witness, small, 18_690, swap=True), "Invalid Schnorr signature")
    previous, previous_txid = 0, None
    for rate, coin in ((5, small), (50, small), (250, large)):
        spend = _claim(node, vault, height, witness, coin, rate, previous)
        assert (spend.weight_wu, spend.vbytes, spend.fee_sats) == (1047, 262, 262 * rate)
        txid = node.send(spend)
        pool = node.rpc("getrawmempool")
        assert txid in pool and previous_txid not in pool
        tx = node.rpc("getrawtransaction", txid, True)
        assert tx["version"] == 3 and len(tx["vout"]) == 2
        assert tx["vin"][1]["txid"] == coin.outpoint[:32][::-1].hex()
        assert tx["vin"][0]["txinwitness"][1] == witness.hex()
        previous, previous_txid = spend.fee_sats, txid
        if rate == 5:
            node.check(_probe_claim(vault, witness, coin, coin.amount_sats - previous - 261),
                       "insufficient fee")
            node.check(_claim(node, vault, height, witness, coin, 6, previous))
    mined = node.confirmed(txid)
    with pytest.raises(RuntimeError, match=r"error code: -5"):
        node.rpc("getrawtransaction", txid, True)
    assert mined["vin"][0]["txinwitness"][1] == witness.hex()
    recovered = a.extract_adaptor_from_rpc_tx(mined, vault.x, vault.claim_sighash(), POINT, pre)
    assert recovered == T_SECRET and a.encode_point(a._mul(recovered)) == POINT


def test_live_dustless_claim(node):
    coin = node.fund(FEE_KEY, 2949)
    assert coin.version == 2 and coin.confirmations >= 1
    vault, height, pre, witness = node.vault()
    node.check(_probe_claim(vault, witness, coin, 329), "dust")
    node.check(_probe_claim(vault, witness, coin, 330))
    initial = _claim(node, vault, height, witness, coin, 5)
    initial_id = node.send(initial)
    tx = node.rpc("getrawtransaction", initial_id, True)
    assert len(tx["vout"]) == 2 and tx["vin"][0]["txinwitness"][1] == witness.hex()
    spend = _claim(node, vault, height, witness, coin, 10, initial.fee_sats)
    assert (spend.weight_wu, spend.vbytes, spend.fee_sats) == (875, 219, 2949)
    txid = node.send(spend)
    assert initial_id not in node.rpc("getrawmempool")
    mined = node.confirmed(txid)
    assert len(mined["vout"]) == 1 and mined["vout"][0]["value"] == 0.001
    assert mined["vin"][0]["txinwitness"][1] == witness.hex()
    block = node.rpc("getblock", mined["blockhash"], 2)
    tx, = [tx for tx in block["tx"] if tx["txid"] == mined["txid"]]
    assert a.extract_adaptor_from_rpc_tx(tx, vault.x, vault.claim_sighash(), POINT, pre) == T_SECRET


def test_live_csv_boundary_and_late_claim(node):
    coin = node.fund(FEE_KEY, 20_000)
    vault, height, pre, witness = node.vault()
    early = _claim(node, vault, height, witness, coin, 5)
    refund = a.build_refund(vault, Z, rate_sat_vb=100, network="regtest")
    assert (refund.weight_wu, refund.vbytes) == (549, 138)
    node.mine(34)
    assert node.rpc("getblockcount") == height + 34
    node.check(refund, "non-BIP68-final")
    node.mine()
    assert node.rpc("getblockcount") == a.csv_mempool_eligible_height(height) == height + 35
    node.check(refund)
    with pytest.raises(ValueError, match="safe claim window"):
        _claim(node, vault, height, witness, coin, 5)

    # Releasing an old signed claim now would reveal t even if the refund wins.
    late = node.send(early)
    tx = node.rpc("getrawtransaction", late, True)
    assert a.extract_adaptor_from_rpc_tx(tx, vault.x, vault.claim_sighash(), POINT, pre) == T_SECRET
    winner = node.send(refund)
    assert late not in node.rpc("getrawmempool")
    mined = node.confirmed(winner)
    assert mined["vin"][0]["sequence"] == 36
    assert node.rpc("getblockcount") == height + 36


def _key_spend(coin, outputs):
    """Build v3 key-path parents and policy probes with the adaptor's wire primitives."""
    inputs = (_input(coin),)
    sig = btc.bip340_sign(FEE, a._sighash(inputs, outputs, 0))
    fee = coin.amount_sats - sum(int.from_bytes(out[:8], "little") for out in outputs)
    return a._serialize(inputs, outputs, ((sig,),), fee)


def _child_coin(txid, index, amount):
    return a.FeeUTXO(bytes.fromhex(txid)[::-1] + a._le(index), amount, FEE_KEY, 0, True, 3)


def test_live_truc_topology_and_sibling_eviction(node):
    root = node.fund(FEE_KEY, 500_000)
    vault, height, pre, witness = node.vault()
    unconfirmed = node.fund(FEE_KEY, 25_000, confirm=False)
    assert unconfirmed.version == 2
    with pytest.raises(ValueError, match="unconfirmed fee UTXO"):
        _claim(node, vault, height, witness, unconfirmed, 10)
    node.check(_probe_claim(vault, witness, unconfirmed, 22_380), "TRUC-violation")
    node.mine()

    output = a._output(1000, FEE_KEY)
    oversized = _key_spend(root, (output,) * 235)
    assert oversized.vbytes > a.TRUC_MAX_ROOT_VBYTES
    node.check(oversized, "TRUC-violation")
    for amount, reason in ((0, "dust"), (240, None)):
        anchor = a._le(amount, 8) + a._compact(a.P2A_SCRIPT_PUBKEY)
        node.check(_key_spend(root, (a._output(498_000, FEE_KEY), anchor)), reason)

    parent = node.send(_key_spend(root, (a._output(249_000, FEE_KEY),) * 2))
    left, right = (_child_coin(parent, i, 249_000) for i in (0, 1))
    oversized = _key_spend(right, (a._output(9_000, FEE_KEY),) * 25)
    assert oversized.vbytes > a.TRUC_MAX_CHILD_VBYTES
    node.check(oversized, "TRUC-violation")
    with pytest.raises(ValueError, match="unconfirmed fee UTXO"):
        _claim(node, vault, height, witness, left, 10)

    # Core accepts this unsafe child. Its unconfirmed sibling can evict it
    # without sharing either of the claim's inputs, even after t is public.
    victim = node.send(_probe_claim(vault, witness, left, 246_380))
    tx = node.rpc("getrawtransaction", victim, True)
    assert a.extract_adaptor_from_rpc_tx(tx, vault.x, vault.claim_sighash(), POINT, pre) == T_SECRET
    grandchild = _key_spend(_child_coin(victim, 1, 246_380), (a._output(240_000, FEE_KEY),))
    node.check(grandchild, "TRUC-violation")
    assert right.outpoint not in (vault.outpoint, left.outpoint)
    evictor = node.rpc("sendrawtransaction", _key_spend(right, (a._output(234_000, FEE_KEY),)).wire.hex())
    pool = node.rpc("getrawmempool")
    assert parent in pool and evictor in pool and victim not in pool
    node.confirmed(evictor)
    assert node.rpc("gettxout", parent, 0)["confirmations"] == 1
    node.check(_claim(node, vault, height, witness, replace(left, confirmations=1), 10))
