# ADR-0003 — Application-layer signatures and own certificate format

Status: Accepted · Date: 2026-12-02

## Context
Authority must survive relaying through untrusted peers and storage on untrusted hosts. TLS protects
a channel, not an object that is forwarded.

## Decision
Every authority-bearing object is a signed JSON object (RIB-ICD-006 §2) with domain separation by
kind and threshold verification. Ribosome certificates are signed JSON objects carrying an Ed25519
signing key and an X25519 key-exchange key. DIDs, proof-of-work and stake mechanisms are not used.

## Consequences
Objects can be relayed by anyone and verified by everyone. Link encryption is optional (RR-6);
inference payloads are end-to-end encrypted. Integration with an enterprise X.509 PKI is possible by
having the PKI certify the CA key, and is out of scope for 0.1.0.
