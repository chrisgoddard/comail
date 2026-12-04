//! SMTP sending via lettre, with password or XOAUTH2 auth.

use crate::error::{CoreError, Result};
use crate::models::AccountConfig;
use lettre::address::Envelope;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{AsyncSmtpConnection, AsyncTokioStream, Tls};
use lettre::transport::smtp::commands::{Data, Mail, Rcpt};
use lettre::transport::smtp::extension::{ClientId, Extension, MailBodyParameter, MailParameter};
use lettre::{Executor, Tokio1Executor};
use std::error::Error as _;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

const TIMEOUT: Duration = Duration::from_secs(60);

pub enum SmtpAuth {
    Password(String),
    XOAuth2(String),
}

fn tls_config(cfg: &AccountConfig) -> Result<Tls> {
    use lettre::transport::smtp::client::TlsParameters;

    let mut params = TlsParameters::builder(cfg.smtp_host.clone());
    if crate::imap::tls_insecure() {
        params = params
            .dangerous_accept_invalid_certs(true)
            .dangerous_accept_invalid_hostnames(true);
    }
    let params = params
        .build_rustls()
        .map_err(|e| CoreError::Smtp(e.to_string()))?;
    Ok(if cfg.smtp_port == 465 {
        Tls::Wrapper(params)
    } else {
        Tls::Required(params)
    })
}

/// Wrapper around `mail_tls::SecureStream` for `AsyncSmtpConnection::connect_with_transport`.
///
/// After a STARTTLS upgrade, RFC 3207 servers expect an encrypted `EHLO`
/// immediately without sending a second `220` greeting, whereas lettre's
/// `connect_with_transport` always reads a `220` banner before sending `EHLO`.
/// Supplying a one-shot synthetic `220` satisfies that banner read while
/// keeping every real command (`EHLO`, `AUTH`, `MAIL`, ...) on the TLS stream.
#[derive(Debug)]
struct TrustedSmtpStream {
    inner: crate::mail_tls::SecureStream,
    peer_addr: SocketAddr,
    prefix: &'static [u8],
}

impl TrustedSmtpStream {
    fn new(
        inner: crate::mail_tls::SecureStream,
        peer_addr: SocketAddr,
        prefix: &'static [u8],
    ) -> Self {
        Self {
            inner,
            peer_addr,
            prefix,
        }
    }
}

impl AsyncTokioStream for TrustedSmtpStream {
    fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }
}

impl AsyncRead for TrustedSmtpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            self.prefix = &self.prefix[take..];
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrustedSmtpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read one bounded SMTP reply (`XYZ ...` or multi-line `XYZ-...` ending in `XYZ ...`).
async fn read_smtp_reply(reader: &mut BufReader<TcpStream>) -> Result<(u16, Vec<String>)> {
    const MAX_REPLY_BYTES: usize = 64 * 1024;
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    let mut expected_code: Option<u16> = None;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|e| CoreError::Network(format!("SMTP read: {e}")))?;
        if read == 0 {
            return Err(CoreError::Network(
                "SMTP connection closed during STARTTLS negotiation".into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(read);
        if total_bytes > MAX_REPLY_BYTES {
            return Err(CoreError::Smtp("SMTP reply exceeded size limit".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let bytes = trimmed.as_bytes();
        if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
            return Err(CoreError::Smtp("malformed SMTP reply".into()));
        }
        let code: u16 = trimmed[..3]
            .parse()
            .map_err(|_| CoreError::Smtp("malformed SMTP status code".into()))?;
        if let Some(prev) = expected_code {
            if prev != code {
                return Err(CoreError::Smtp("mismatched multi-line SMTP reply".into()));
            }
        } else {
            expected_code = Some(code);
        }
        let sep = bytes.get(3).copied();
        let text = trimmed.get(4..).unwrap_or("").to_string();
        lines.push(text);
        match sep {
            Some(b'-') => continue,
            Some(b' ') | None => return Ok((code, lines)),
            _ => return Err(CoreError::Smtp("malformed SMTP reply separator".into())),
        }
    }
}

/// Perform RFC 3207 STARTTLS negotiation before upgrading the TCP stream to TLS.
async fn negotiate_starttls(tcp: TcpStream, hello_name: &ClientId) -> Result<TcpStream> {
    let mut reader = BufReader::new(tcp);
    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 220 {
        return Err(CoreError::Tls(format!(
            "SMTP server rejected greeting before STARTTLS (code {code})"
        )));
    }
    let ehlo = format!("EHLO {hello_name}\r\n");
    reader
        .get_mut()
        .write_all(ehlo.as_bytes())
        .await
        .map_err(|e| CoreError::Network(format!("SMTP EHLO write: {e}")))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|e| CoreError::Network(format!("SMTP EHLO flush: {e}")))?;
    let (code, caps) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        return Err(CoreError::Tls(format!(
            "SMTP server rejected EHLO before STARTTLS (code {code})"
        )));
    }
    let supports_starttls = caps.iter().any(|cap| {
        cap.split_ascii_whitespace()
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("STARTTLS"))
    });
    if !supports_starttls {
        return Err(CoreError::Tls(
            "SMTP server does not support STARTTLS".into(),
        ));
    }
    reader
        .get_mut()
        .write_all(b"STARTTLS\r\n")
        .await
        .map_err(|e| CoreError::Network(format!("SMTP STARTTLS write: {e}")))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|e| CoreError::Network(format!("SMTP STARTTLS flush: {e}")))?;
    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 220 {
        return Err(CoreError::Tls(format!(
            "SMTP server rejected STARTTLS (code {code})"
        )));
    }
    // Reject buffered plaintext trailing the STARTTLS reply (response injection).
    if !reader.buffer().is_empty() {
        return Err(CoreError::Tls(
            "unexpected plaintext data after SMTP STARTTLS reply".into(),
        ));
    }
    Ok(reader.into_inner())
}

async fn connect_with_trusted_certificate(
    cfg: &AccountConfig,
    pem: &str,
) -> Result<AsyncSmtpConnection> {
    let connector = crate::mail_tls::connector(Some(pem))?;
    let hello_name = ClientId::default();
    let tcp = TcpStream::connect((cfg.smtp_host.as_str(), cfg.smtp_port))
        .await
        .map_err(|e| {
            CoreError::Network(format!("connect {}:{}: {e}", cfg.smtp_host, cfg.smtp_port))
        })?;
    let peer_addr = tcp
        .peer_addr()
        .map_err(|e| CoreError::Network(e.to_string()))?;
    tcp.set_nodelay(true).ok();

    let (tcp, prefix): (TcpStream, &'static [u8]) = if cfg.smtp_port == 465 {
        (tcp, b"")
    } else {
        (
            negotiate_starttls(tcp, &hello_name).await?,
            b"220 STARTTLS\r\n",
        )
    };
    let tls = connector.connect(&cfg.smtp_host, tcp).await?;
    let stream = Box::new(TrustedSmtpStream::new(tls, peer_addr, prefix));
    AsyncSmtpConnection::connect_with_transport(stream, &hello_name)
        .await
        .map_err(preflight_error)
}

/// Only failures before message bytes are sent can be retried as offline.
fn preflight_error(err: lettre::transport::smtp::Error) -> CoreError {
    if err.is_permanent() {
        return CoreError::ActionRejected(err.to_string());
    }
    // DNS failures can have an OS-specific I/O kind. Keep invalid input,
    // permission errors and invalid TLS data visible as configuration failures.
    let network_unavailable = err
        .source()
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .is_some_and(|io| {
            !matches!(
                io.kind(),
                ErrorKind::InvalidInput
                    | ErrorKind::InvalidData
                    | ErrorKind::PermissionDenied
                    | ErrorKind::Unsupported
            )
        });
    if network_unavailable {
        CoreError::Network(err.to_string())
    } else {
        CoreError::Smtp(err.to_string())
    }
}

pub(crate) async fn connect(cfg: &AccountConfig, auth: &SmtpAuth) -> Result<AsyncSmtpConnection> {
    let mut connection = if let Some(pem) = cfg.trusted_certificate.as_deref() {
        timeout(TIMEOUT, connect_with_trusted_certificate(cfg, pem))
            .await
            .map_err(|_| CoreError::Network("SMTP connection timed out".into()))??
    } else {
        let tls = tls_config(cfg)?;
        timeout(
            TIMEOUT,
            Tokio1Executor::connect(
                &cfg.smtp_host,
                cfg.smtp_port,
                Some(TIMEOUT),
                &ClientId::default(),
                &tls,
            ),
        )
        .await
        .map_err(|_| CoreError::Network("SMTP connection timed out".into()))?
        .map_err(preflight_error)?
    };
    let (secret, mechanisms): (&String, &[Mechanism]) = match auth {
        SmtpAuth::Password(secret) => (secret, &[Mechanism::Plain, Mechanism::Login]),
        SmtpAuth::XOAuth2(secret) => (secret, &[Mechanism::Xoauth2]),
    };
    timeout(
        TIMEOUT,
        connection.auth(
            mechanisms,
            &Credentials::new(cfg.username.clone(), secret.clone()),
        ),
    )
    .await
    .map_err(|_| CoreError::Network("SMTP authentication timed out".into()))?
    .map_err(|err| {
        if err.is_permanent() || err.is_client() {
            CoreError::Auth(format!("smtp auth: {err}"))
        } else {
            preflight_error(err)
        }
    })?;
    Ok(connection)
}

pub(crate) fn envelope(from: &str, recipients: &[String]) -> Result<Envelope> {
    let from_addr = from
        .parse()
        .map_err(|e| CoreError::Smtp(format!("bad from address: {e}")))?;
    let mut tos = Vec::with_capacity(recipients.len());
    for r in recipients {
        tos.push(
            r.parse()
                .map_err(|e| CoreError::Smtp(format!("bad recipient {r}: {e}")))?,
        );
    }
    Envelope::new(Some(from_addr), tos).map_err(|e| CoreError::Smtp(e.to_string()))
}

/// Negotiate the envelope before the caller commits to sending message bytes.
pub(crate) async fn prepare(
    connection: &mut AsyncSmtpConnection,
    envelope: &Envelope,
    raw: &[u8],
) -> Result<()> {
    let mut options = Vec::new();
    if envelope
        .from()
        .into_iter()
        .chain(envelope.to())
        .any(|address| {
            let address: &str = address.as_ref();
            !address.is_ascii()
        })
    {
        if !connection
            .server_info()
            .supports_feature(Extension::SmtpUtfEight)
        {
            return Err(CoreError::ActionRejected("SMTPUTF8 is unavailable".into()));
        }
        options.push(MailParameter::SmtpUtfEight);
    }
    if !raw.is_ascii() {
        if !connection
            .server_info()
            .supports_feature(Extension::EightBitMime)
        {
            return Err(CoreError::ActionRejected("8BITMIME is unavailable".into()));
        }
        options.push(MailParameter::Body(MailBodyParameter::EightBitMime));
    }
    timeout(TIMEOUT, async {
        connection
            .command(Mail::new(envelope.from().cloned(), options))
            .await?;
        for recipient in envelope.to() {
            connection
                .command(Rcpt::new(recipient.clone(), vec![]))
                .await?;
        }
        connection.command(Data).await
    })
    .await
    .map_err(|_| CoreError::Network("SMTP envelope negotiation timed out".into()))?
    .map_err(preflight_error)
    .and_then(|response| {
        if response.has_code(354) {
            Ok(())
        } else {
            Err(CoreError::Smtp(
                "unexpected reply to SMTP DATA command".into(),
            ))
        }
    })
}

pub(crate) enum DispatchError {
    Rejected(CoreError),
    Unconfirmed(CoreError),
}

fn upload_timeout(bytes: usize) -> Duration {
    // Allow slow uploads alongside the time reserved for the relay's final reply.
    TIMEOUT + Duration::from_secs((bytes as u64).div_ceil(8 * 1024))
}

pub(crate) async fn dispatch(
    connection: &mut AsyncSmtpConnection,
    raw: &[u8],
) -> std::result::Result<(), DispatchError> {
    match timeout(upload_timeout(raw.len()), connection.message(raw)).await {
        Ok(Ok(response)) if response.has_code(250) => Ok(()),
        Ok(Ok(_)) => Err(DispatchError::Unconfirmed(CoreError::Smtp(
            "unexpected final SMTP reply".into(),
        ))),
        Ok(Err(error)) if error.is_permanent() => Err(DispatchError::Rejected(
            CoreError::ActionRejected(error.to_string()),
        )),
        Ok(Err(error)) if error.is_transient() => {
            Err(DispatchError::Rejected(CoreError::Smtp(error.to_string())))
        }
        Ok(Err(error)) => Err(DispatchError::Unconfirmed(CoreError::Smtp(
            error.to_string(),
        ))),
        Err(_) => Err(DispatchError::Unconfirmed(CoreError::Smtp(
            "SMTP dispatch timed out".into(),
        ))),
    }
}

/// Send a fully built RFC 5322 message outside the draft queue.
pub async fn send_raw(
    cfg: &AccountConfig,
    auth: &SmtpAuth,
    from: &str,
    recipients: &[String],
    raw: &[u8],
) -> Result<()> {
    let envelope = envelope(from, recipients)?;
    let mut connection = connect(cfg, auth).await?;
    prepare(&mut connection, &envelope, raw).await?;
    dispatch(&mut connection, raw)
        .await
        .map_err(|error| match error {
            DispatchError::Rejected(error) | DispatchError::Unconfirmed(error) => error,
        })
}

pub async fn test_connection(cfg: &AccountConfig, auth: &SmtpAuth) -> Result<()> {
    let mut connection = connect(cfg, auth).await?;
    if timeout(TIMEOUT, connection.test_connected())
        .await
        .unwrap_or(false)
    {
        // lettre's abort sends QUIT on a healthy connection, then shuts down
        // the encrypted stream. The authenticated NOOP already proved access.
        let _ = timeout(Duration::from_secs(2), connection.abort()).await;
        Ok(())
    } else {
        Err(CoreError::Smtp("connection test failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn large_messages_can_take_longer_than_the_handshake_timeout() {
        assert_eq!(upload_timeout(0), TIMEOUT);
        let twenty_mib = 20 * 1024 * 1024;
        let slow_upload = Duration::from_secs(20 * 1024 * 1024 * 8 / 1_000_000);
        assert!(upload_timeout(twenty_mib) >= slow_upload + TIMEOUT);
    }

    #[tokio::test]
    async fn final_reply_distinguishes_acceptance_rejection_and_lost_confirmation() {
        for (reply, expected) in [
            (Some("250 accepted\r\n"), "accepted"),
            (Some("451 retry later\r\n"), "rejected"),
            (Some("554 transaction failed\r\n"), "permanent"),
            (None, "unconfirmed"),
            (None, "preflight"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut conn = BufReader::new(stream);
                conn.get_mut()
                    .write_all(b"220 synthetic relay\r\n")
                    .await
                    .unwrap();
                for (command, response) in [
                    ("EHLO ", "250 synthetic relay\r\n"),
                    ("MAIL FROM:", "250 ok\r\n"),
                    ("RCPT TO:", "250 ok\r\n"),
                    ("DATA", "354 send data\r\n"),
                ] {
                    let mut line = String::new();
                    conn.read_line(&mut line).await.unwrap();
                    assert!(line.starts_with(command), "{line:?}");
                    if command == "DATA" && expected == "preflight" {
                        return;
                    }
                    conn.get_mut().write_all(response.as_bytes()).await.unwrap();
                }
                let mut lines = conn.lines();
                let mut received = false;
                while let Some(line) = lines.next_line().await.unwrap() {
                    received |= line == "Synthetic mail";
                    if line == "." {
                        break;
                    }
                }
                assert!(received);
                if let Some(reply) = reply {
                    lines
                        .get_mut()
                        .get_mut()
                        .write_all(reply.as_bytes())
                        .await
                        .unwrap();
                }
            });
            let mut conn = AsyncSmtpConnection::connect_tokio1(
                address,
                Some(TIMEOUT),
                &ClientId::default(),
                None,
                None,
            )
            .await
            .unwrap();
            let envelope = envelope("from@example.test", &["to@example.test".into()]).unwrap();
            let raw = b"Subject: Test\r\n\r\nSynthetic mail";
            let prepared = prepare(&mut conn, &envelope, raw).await;
            if expected == "preflight" {
                assert!(prepared.is_err());
                peer.await.unwrap();
                continue;
            }
            prepared.unwrap();
            let actual = match dispatch(&mut conn, raw).await {
                Ok(()) => "accepted",
                Err(DispatchError::Rejected(CoreError::ActionRejected(_))) => "permanent",
                Err(DispatchError::Rejected(_)) => "rejected",
                Err(DispatchError::Unconfirmed(_)) => "unconfirmed",
            };
            assert_eq!(actual, expected);
            peer.await.unwrap();
        }
    }
}
