# Hybrid PKI TFM — Source Code

Source code repository associated with the Master's Thesis on a hybrid classical and post-quantum Public Key Infrastructure (PKI).

## Contents

- `codigo/01-emision/`: certificate issuance and signing scripts.
- `codigo/02-wireguard/`: WireGuard configuration templates.
- `codigo/03-certdist/`: certificate distribution service and client.
- `codigo/04-phc-client/`: C implementation of the hybrid client, verification components, and auxiliary tools.
- `codigo/05-tamanos/`: experiments involving certificate, CRL, and OCSP sizes.
- `codigo/06-rendimiento/`: performance and TLS experiments.
- `codigo/07-revocacion/`: certificate revocation and OCSP/CRL propagation experiments.
- `codigo/08-degradacion/`: compatibility, manipulation, and downgrade testing.
- `codigo/09-escala/`: automation and scalability test analysis.
## Security Notice

This package contains source code and configuration templates, not private keys or access credentials intentionally. Before making the repository public, review configuration values, IP addresses, hostnames, identifiers, and any other information that could disclose details about the laboratory environment. Replace environment-specific values with variables or examples whenever necessary.

Do not add private keys, personal certificates, passwords, tokens, `.env` files, or copies of data directories. WireGuard templates contain placeholders and must be completed locally using keys generated for each device.

## Requirements and Reproducibility

Specific requirements depend on the experiment. Refer to the comments in each script and to the included `CMakeLists.txt`, `Dockerfile`, and service unit files. The laboratory configuration (EJBCA, OpenSSL/oqs-provider, WireGuard, addresses, and paths) must be adapted to the environment in which the experiments are reproduced.


The laboratory configuration and credentials required to connect to EJBCA and the Composite PKI must be configured locally before running the application.

## Scope

This repository contains the source code developed and used for the Master's Thesis. Experimental results and the methodological discussion are documented in the thesis manuscript. The exact version associated with the final submission should be identified using a Git tag (for example, `v1.0-tfm`).
