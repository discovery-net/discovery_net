"""Namespace reserved for memory and disk check stores.

Abstracts persistence behind ``checking.backends.CheckStore``: bounded storage
for conclusive ``Record``s and serialized ``Bundle``s, active eviction pins,
and atomic preservation of ``Dispute``s across close and restart.

Store implementations are pure key-value vaults keyed by ``CheckKey``; they
know nothing about Lean, graph membership, or ``Mode`` eligibility rules.
"""
