use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use config::TlsConfig;
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Configured TLS acceptor and handshake timeout shared across accepted TCP sockets.
#[derive(Clone)]
pub struct TlsAcceptorConfig {
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
}

impl std::fmt::Debug for TlsAcceptorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsAcceptorConfig")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl TlsAcceptorConfig {
    /// Builds a [`TlsAcceptorConfig`] from PEM-encoded certificate chain and private key slices.
    pub fn from_pem_slices(
        cert_pem: &[u8],
        key_pem: &[u8],
        handshake_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .context("failed to parse TLS certificate chain PEM")?;
        if certs.is_empty() {
            anyhow::bail!("TLS certificate PEM contains no certificates");
        }

        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .context("failed to parse TLS private key PEM")?;

        Self::from_der(certs, key, handshake_timeout)
    }

    /// Loads a [`TlsAcceptorConfig`] from PEM files on disk.
    pub fn from_pem_files(
        cert_path: &str,
        key_path: &str,
        handshake_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .with_context(|| format!("failed to open TLS certificate file '{cert_path}'"))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse TLS certificate chain in '{cert_path}'"))?;
        if certs.is_empty() {
            anyhow::bail!("TLS certificate file '{cert_path}' contains no certificates");
        }

        let key = PrivateKeyDer::from_pem_file(key_path)
            .with_context(|| format!("failed to load TLS private key file '{key_path}'"))?;

        Self::from_der(certs, key, handshake_timeout)
    }

    fn from_der(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        handshake_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let server_config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .context("failed to configure rustls protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("invalid TLS certificate or private key")?;

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            handshake_timeout: handshake_timeout.max(Duration::from_millis(1)),
        })
    }

    /// Returns the configured maximum TLS handshake timeout.
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Performs the server-side TLS handshake on `stream`.
    pub async fn accept<IO>(&self, stream: IO) -> std::io::Result<TlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.acceptor.accept(stream).await
    }
}

/// Validates `config` and loads a [`TlsAcceptorConfig`] when both `cert_path` and `key_path` are set.
pub fn load_tls_acceptor(config: &TlsConfig) -> anyhow::Result<Option<TlsAcceptorConfig>> {
    config
        .validate()
        .map_err(|msg| anyhow::anyhow!("invalid TLS configuration: {msg}"))?;

    let (Some(cert_path), Some(key_path)) = (&config.cert_path, &config.key_path) else {
        return Ok(None);
    };

    let acceptor = TlsAcceptorConfig::from_pem_files(
        cert_path.trim(),
        key_path.trim(),
        config.handshake_timeout(),
    )?;
    Ok(Some(acceptor))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use config::TlsConfig;
    use rustls::crypto::ring;
    use rustls::{ClientConfig, RootCertStore};
    use rustls_pki_types::ServerName;
    use rustls_pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_rustls::TlsConnector;

    use super::{TlsAcceptorConfig, load_tls_acceptor};

    pub(crate) const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBvTCCAWOgAwIBAgIUO4n2SGvoPQEX+U63CEdKvTof6xIwCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMjIyNDMyM1oXDTM2MTEyOTIy\n\
NDMyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n\
AQcDQgAEuH7UZTHf5hAcf09NDwvUFxQQ6sQ+e/7n9/4CLZlBXud9k0GqOJtI1lpV\n\
5EwGVBPbl/nUacaMyMY3Bgb/qBlff6OBkjCBjzAdBgNVHQ4EFgQU/B+ifVH11zYa\n\
XWp8UiwmDjaYAzQwHwYDVR0jBBgwFoAU/B+ifVH11zYaXWp8UiwmDjaYAzQwDAYD\n\
VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw\n\
GgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqGSM49BAMCA0gAMEUCIQCz\n\
9GsCyPJE+UOtEPnyDEhEwCIYqZ5f0YsWU4YNHLZY0QIgEBO1OjqnTwX5ThahpJIJ\n\
izyFlB/DzKTG/ay4vFsnxsk=\n\
-----END CERTIFICATE-----\n";

    pub(crate) const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOH8y1Vr70WCcJnsT\n\
Q6RzrtgYe9MQeSn82IN9QkzjJAuhRANCAAS4ftRlMd/mEBx/T00PC9QXFBDqxD57\n\
/uf3/gItmUFe532TQao4m0jWWlXkTAZUE9uX+dRpxozIxjcGBv+oGV9/\n\
-----END PRIVATE KEY-----\n";

    #[test]
    fn load_tls_acceptor_validates_disabled_partial_invalid_and_valid_files() {
        assert!(load_tls_acceptor(&TlsConfig::default()).unwrap().is_none());

        let partial = TlsConfig {
            cert_path: Some("/tmp/missing.crt".to_string()),
            key_path: None,
            handshake_timeout_secs: 5,
        };
        assert!(load_tls_acceptor(&partial).is_err());

        assert!(
            TlsAcceptorConfig::from_pem_slices(
                b"not-a-cert",
                TEST_KEY_PEM.as_bytes(),
                Duration::from_secs(5),
            )
            .is_err()
        );

        let dir = std::env::temp_dir().join(format!("chat-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_file = dir.join("cert.pem");
        let key_file = dir.join("key.pem");
        std::fs::write(&cert_file, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_file, TEST_KEY_PEM).unwrap();

        let cfg = TlsConfig {
            cert_path: Some(cert_file.to_string_lossy().into_owned()),
            key_path: Some(key_file.to_string_lossy().into_owned()),
            handshake_timeout_secs: 7,
        };
        let loaded = load_tls_acceptor(&cfg).unwrap().unwrap();
        assert_eq!(loaded.handshake_timeout(), Duration::from_secs(7));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_acceptor_completes_encrypted_handshake_and_round_trip() {
        let acceptor = TlsAcceptorConfig::from_pem_slices(
            TEST_CERT_PEM.as_bytes(),
            TEST_KEY_PEM.as_bytes(),
            Duration::from_secs(5),
        )
        .unwrap();

        let mut roots = RootCertStore::empty();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(TEST_CERT_PEM.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let (client_io, server_io) = duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.flush().await.unwrap();
        });

        let server_name = ServerName::try_from("localhost").unwrap();
        let mut client_stream = connector.connect(server_name, client_io).await.unwrap();
        client_stream.write_all(b"ping").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut reply = [0u8; 4];
        client_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        server_task.await.unwrap();
    }
}
