# Trust anchors

The trusted approval key is deliberately not pre-populated.

To activate signature verification:
1. Generate the RSA keypair with the private Ghost runner's approval-keygen command.
2. Keep the encrypted private key and its passphrase outside Ghost, this repository, and every automated workflow.
3. Export only the public key in PEM format to a local file.
4. Compute its SHA-256 fingerprint over DER SubjectPublicKeyInfo, exactly as the verifier does.
5. Add the public key file to this directory and add its lowercase 64-character fingerprint to `policy/policy.json` in a separately reviewed policy change.

The verifier rejects every candidate while the trusted fingerprint list is empty. Do not commit a private key, passphrase, token, or credential here.
