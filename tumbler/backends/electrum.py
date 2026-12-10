"""Electrum-Backend: JSON-RPC über einen SSL-Socket (z. B. electrum.blockstream.info:50002).

Protokoll: newline-delimited JSON, Request/Response über feste ID.
Unterstützt nur P2WPKH-Adressen (das kann der ganze Tumbler ohnehin).
"""

from __future__ import annotations

import json
import socket
import ssl

from ..chain.encoding import address_to_script
from ..chain.tx import Transaction, txid_hex_to_internal  # noqa: F401 (txid-Konvertierung)
from .base import ChainBackend, Utxo

DEFAULT_SERVER = "electrum.blockstream.info"
DEFAULT_PORT = 50002


class ElectrumChain(ChainBackend):
    name = "electrum"

    def __init__(self, server: str = DEFAULT_SERVER, port: int = DEFAULT_PORT,
                 timeout: float = 30.0, fee_rate_sat_vb: int | None = None):
        host, _, p = server.partition(":")
        self._host = host or server
        self._port = int(p) if p else port
        self._timeout = timeout
        self._fee_override = fee_rate_sat_vb
        self._sock: ssl.SSLSocket | None = None
        self._rpc_id = 0
        self._txheight_cache: dict[str, int] = {}

    # ------------------------------------------------------------ RPC-Transport

    def _connect(self) -> None:
        ctx = ssl.create_default_context()
        raw = socket.create_connection((self._host, self._port), timeout=self._timeout)
        self._sock = ctx.wrap_socket(raw, server_hostname=self._host)

    def _call(self, method: str, *params):
        for attempt in (1, 2):  # einmal reconnecten, falls Socket tot
            try:
                if self._sock is None:
                    self._connect()
                self._rpc_id += 1
                rid = self._rpc_id
                payload = json.dumps({"id": rid, "method": method, "params": list(params)})
                self._sock.sendall(payload.encode() + b"\n")
                buf = b""
                while True:
                    line = self._sock.readline()
                    if not line:
                        raise ConnectionError("Server hat Verbindung geschlossen")
                    buf += line
                    try:
                        msg = json.loads(buf)
                    except json.JSONDecodeError:
                        continue  # mehrere Zeilen im Puffer
                    if msg.get("id") == rid:
                        if "error" in msg:
                            err = msg["error"]
                            raise RuntimeError(f"{method}: {err.get('message', err)}")
                        return msg["result"]
            except (ConnectionError, OSError, ssl.SSLError):
                self._close()
                if attempt == 2:
                    raise
        raise RuntimeError("unerreichbar")

    def _close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # ------------------------------------------------------------ Chain-Interface

    def height(self) -> int:
        sub = self._call("blockchain.headers.subscribe")
        return int(sub["height"])

    def address_utxos(self, address: str) -> list[Utxo]:
        _, script = address_to_script(address)  # P2WPKH-Prüfung + Script
        rows = self._call("blockchain.address.listunspent", address) or []
        out = []
        for r in rows:
            txid_hex = r["tx_hash"]
            height = self._txheight_cache.get(txid_hex)
            if height is None:
                try:
                    height = int(self._call("blockchain.transaction.get_txheight", txid_hex))
                except RuntimeError:
                    height = 0  # Mempool
                self._txheight_cache[txid_hex] = height
            out.append(Utxo(txid_hex=txid_hex, vout=int(r["tx_pos"]),
                            value_sat=int(round(float(r["value"]) * 1e8)),
                            address=address, height=height))
        return sorted(out, key=lambda u: (u.height, u.txid_hex))

    def broadcast(self, tx: Transaction) -> str:
        raw = tx.serialize_witness().hex()
        result = self._call("blockchain.transaction.broadcast", raw)
        # Electrum liefert je nach Server txid oder "ok"; verifizieren:
        if isinstance(result, str) and len(result) == 64:
            return result.lower()
        info = self._call("blockchain.transaction.get", tx.txid(), True)
        if not info or info.get("txid") != tx.txid():
            raise RuntimeError(f"Broadcast unbestätigt: {tx.txid()}")
        return tx.txid()

    def fee_rate_sat_vb(self) -> int:
        if self._fee_override is not None:
            return self._fee_override
        try:
            rate = self._call("blockchain.estimatefee", 2)
            if rate and rate > 0:
                return max(1, int(rate))
        except RuntimeError:
            pass
        return 2  # konservativer Default

    def confirmations(self, utxo: Utxo) -> int:
        h = self.height()
        return max(0, h - utxo.height + 1) if utxo.height else 0