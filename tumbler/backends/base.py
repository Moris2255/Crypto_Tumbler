"""Gemeinsame Schnittstelle für Chain-Backends (sim / electrum).

Ein Backend antwortet auf drei Fragen:
- Wie hoch ist die Chain?            -> height()
- Welche UTXOs liegen auf einer Adresse? -> address_utxos(address)
- Tx in die Chain bringen             -> broadcast(tx)
Plus Fee-Schätzung für den Mixer.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Utxo:
    txid_hex: str      # Anzeige-Order (hex, wie Electrum sie liefert)
    vout: int
    value_sat: int
    address: str       # P2WPKH-Adresse des Outputs
    height: int = 0    # Bestätigungshöhe; 0 = Mempool/unbestätigt

    @property
    def outpoint(self) -> str:
        return f"{self.txid_hex}:{self.vout}"


class ChainBackend:
    """Basisinterface – Subklassen überschreiben die Methoden."""

    name: str = "base"

    def height(self) -> int:
        raise NotImplementedError

    def address_utxos(self, address: str) -> list[Utxo]:
        raise NotImplementedError

    def broadcast(self, tx) -> str:
        """Tx (Transaction aus chain.tx) broadcasten -> txid_hex."""
        raise NotImplementedError

    def fee_rate_sat_vb(self) -> int:
        """Ziel-Fee in sat/vB."""
        return 1


def make_backend(kind: str, **kwargs) -> ChainBackend:
    if kind == "sim":
        from .sim import SimChain
        return SimChain(**kwargs)
    if kind == "electrum":
        from .electrum import ElectrumChain
        return ElectrumChain(**kwargs)
    raise ValueError(f"unbekanntes Backend: {kind}")