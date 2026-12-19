"""Reserved for memory and disk implementations of evidence.ports.EvidenceStore.

Store records and pins. Only Evidence decides reuse. Closing a store releases
resources without authorizing deletion of durable disagreements.
"""
