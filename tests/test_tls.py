import asyncio, datetime, ssl


def _pki(tmp):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "peering test ca")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=2))
          .not_valid_after(now + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))

    def leaf(name, start, end, issuer_key=ca_key, issuer=ca_name):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(start).not_valid_after(end)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(issuer_key, hashes.SHA256()))
        cert_path, key_path = tmp / f"{name}-{start.timestamp()}.pem", tmp / f"{name}-{start.timestamp()}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return cert_path, key_path

    ca_path = tmp / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    self_key = ec.generate_private_key(ec.SECP256R1())
    self_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "peer.test")])
    return ca_path, leaf, (self_key, self_name), now


async def test_tls_failures_are_classified(tmp_path, monkeypatch):
    from wf_peering.utils import netcheck
    from wf_peering.protocol.netpolicy import Target
    ca_path, leaf, (self_key, self_name), now = _pki(tmp_path)

    def trusting():
        context = ssl.create_default_context(cafile=str(ca_path))
        return context

    monkeypatch.setattr(netcheck, "tls_context", trusting)

    async def run(cert, key, server_name, port):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)

        async def handle(reader, writer):
            try: await reader.read(10)
            except Exception: pass
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", port, ssl=context)
        try:
            return await netcheck.tls(Target("https", server_name, port, False), "127.0.0.1")
        finally:
            server.close()

    valid = await run(*leaf("peer.test", now - datetime.timedelta(days=1), now + datetime.timedelta(days=20)), "peer.test", 8581)
    assert valid["ok"] and valid["days_left"] >= 19 and len(valid["key"]) == 64, valid
    mismatch = await run(*leaf("peer.test", now - datetime.timedelta(days=1), now + datetime.timedelta(days=20)), "other.test", 8582)
    assert mismatch == { **mismatch, "ok": False, "error": "HOSTNAME_MISMATCH" }
    expired = await run(*leaf("peer.test", now - datetime.timedelta(days=20), now - datetime.timedelta(days=1)), "peer.test", 8583)
    assert expired["error"] == "CERT_EXPIRED"
    rogue = await run(*leaf("peer.test", now - datetime.timedelta(days=1), now + datetime.timedelta(days=5),
                            issuer_key=self_key, issuer=self_name), "peer.test", 8584)
    assert rogue["error"] in ("UNTRUSTED_ISSUER", "CERT_INVALID", "SELF_SIGNED_CHAIN")
