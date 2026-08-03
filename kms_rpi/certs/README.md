Place your ETSI 014 / QKD box mutual-TLS material here:

  alice_sae_client.crt / alice_sae_client.key   - Alice SAE's client identity
  bob_sae_client.crt   / bob_sae_client.key     - Bob SAE's client identity
  ca.crt                                          - CA that signed the QKD box KMS's server cert(s)

These match the naming used in config.example.json - rename or repoint
the config if your existing cert files (from generate_certs.sh /
deploy_group.sh) use different filenames.

Do not commit real certs/keys to version control - this directory should
be in .gitignore for anything beyond this README.
